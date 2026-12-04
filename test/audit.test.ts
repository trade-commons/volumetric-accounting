/**
 * The audit pass, and the adversarial scenarios the design says it must run.
 *
 * The register refuses most of these at the point of writing, so a book that
 * contains them had to be built by something that did not enforce them. That
 * is the point: an auditor is handed a copy, and a copy can be malformed in
 * ways a register would never have created.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { generateKeyPair, signerFor, staticResolver } from "../src/crypto.js";
import { countersign, signHead, statement } from "../src/head.js";
import { Register } from "../src/register.js";
import { Witness, LazyWitness } from "../src/witness.js";
import { audit, auditInputFrom, type AuditInput } from "../src/audit.js";
import { digestOf } from "../src/canonical.js";
import { treeHash } from "../src/log.js";
import { leafHash, fromHex } from "../src/hash.js";
import { hashableEntry, type AttributeRule, type Entry } from "../src/entry.js";

const REG = "did:webvh:registry.example.th:smelter-chonburi";
const CERT = "https://schemes.example.org/copper-mark/responsible-production";
const RULES: AttributeRule[] = [{
  attribute: CERT, kind: "mass-share", direction: "benefit",
  custodyModel: "mass-balance", apportionment: "elective", unit: "TNE",
}];

const key = generateKeyPair(`${REG}#log-signing`);
const wk = generateKeyPair("did:webvh:witness.example.th:aggregator#sig-2026");
const resolve = staticResolver([key, wk]);

/**
 * A passport reference, as every claim-bearing allocation now needs one.
 *
 * The digest is what matters: it is the difference between naming a document
 * and binding it, and binding it is what stops a fraction being changed
 * afterwards.
 */
function passportFor(batch: string): { id: string; digestMultibase: string } {
  return {
    id: `https://smelter.example.th/dpp/${batch}`,
    digestMultibase: "z" + createHash("sha256").update(batch).digest("hex").slice(0, 44),
  };
}

function quarter() {
  let t = 0, r = 0;
  const reg = new Register({
    register: REG, signer: signerFor(key),
    now: () => `2026-02-${String(Math.min(++t, 28)).padStart(2, "0")}T00:00:00Z`,
    random: (n) => { const b = new Uint8Array(n); b.fill(++r % 251); return b; },
  });
  const heads = [];
  reg.openPeriod({ rules: RULES, balancingPeriod: { from: "2026-01-01", to: "2026-03-31" } });
  reg.receive({ attribute: [CERT], quantity: 900, unit: "TNE", massBasis: "contained-dry",
                derivedFrom: "did:webvh:registry.example.cl:mine-b#9" });
  reg.writeOff({ attribute: [CERT], quantity: 18, unit: "TNE", reason: "process-loss" });
  heads.push(sign(reg));
  for (const q of [9, 171, 140, 100, 120, 80, 150, 100]) {
    reg.allocate({ attribute: [CERT], quantity: q, unit: "TNE", massBasis: "contained-dry",
                   counterparty: `did:web:buyer-${q}.example`, passport: passportFor(`b-${q}`) });
  }
  heads.push(sign(reg));
  reg.expire({ attribute: [CERT], quantity: 12, unit: "TNE" });
  reg.closePeriod();
  heads.push(sign(reg));
  return { reg, heads };
}

function sign(reg: Register) {
  const s = reg.head();
  return countersign(signHead(s, signerFor(key)), new Witness(signerFor(wk)).countersign(s));
}

test("an honest quarter passes every check", () => {
  const { reg, heads } = quarter();
  const report = audit(auditInputFrom(reg, heads), resolve);
  assert.deepEqual(report.findings, [], JSON.stringify(report.findings, null, 1));
  assert.ok(report.ok);
  assert.equal(report.checksRun.length, 17);
});

/** Hand the auditor a copy with one entry's quantity edited after the fact. */
function tampered(): AuditInput {
  const { reg, heads } = quarter();
  const input = auditInputFrom(reg, heads);
  const entries = input.entries.map((e) =>
    e.type === "allocation" && e.quantity === 9 ? { ...e, quantity: 90 } : e);
  return { ...input, entries };
}

test("an entry edited after the fact no longer folds to its own head", () => {
  const report = audit(tampered(), resolve);
  const names = report.findings.map((x) => x.invariant);
  assert.ok(names.includes("head-folds"), `got ${names.join(", ")}`);
  assert.ok(!report.ok);
});

test("two heads at one size are reported as equivocation", () => {
  const { reg, heads } = quarter();
  const other = statement(REG, fromHex("aa".repeat(32)), heads[2]!.treeSize, "2026-03-31T00:00:00Z");
  const second = countersign(signHead(other, signerFor(key)),
                             new LazyWitness(signerFor(wk)).countersign(other));
  const report = audit(auditInputFrom(reg, [...heads, second]), resolve);
  assert.ok(report.findings.some((x) => x.invariant === "no-equivocation"));
});

test("a forged witness proof is reported rather than ignored", () => {
  const { reg, heads } = quarter();
  const stranger = generateKeyPair(wk.verificationMethod);
  const s = reg.head();
  const forged = countersign(signHead(s, signerFor(key)),
                             new LazyWitness(signerFor(stranger)).countersign(s));
  const report = audit(auditInputFrom(reg, [...heads, forged]), resolve);
  assert.ok(report.findings.some((x) => /forged proof/.test(x.detail)));
});

test("one delivery counted twice is caught, which no counterparty can catch", () => {
  const { reg, heads } = quarter();
  const input = auditInputFrom(reg, heads);
  const dup: Entry = { ...input.entries[1]!, sequence: input.entries.length + 1 };
  const report = audit({ ...input, entries: [...input.entries, dup],
                         nonces: new Map([...input.nonces, [dup.sequence, new Uint8Array(32)]]) },
                       resolve);
  assert.ok(report.findings.some((x) => x.invariant === "duplicate-upstream"),
    "two inbound entries drawing on one upstream allocation");
});

test("a sum root that publishes a total it cannot rebuild is caught", () => {
  const { reg, heads } = quarter();
  const input = auditInputFrom(reg, heads);
  const entries = input.entries.map((e) =>
    e.type === "sum-root" && e.sumRoot
      ? { ...e, sumRoot: { ...e.sumRoot, total: 700 } }
      : e);
  const report = audit({ ...input, entries }, resolve);
  assert.ok(report.findings.some((x) => x.invariant === "sum-root-total"
    && /publishes 700 against 870/.test(x.detail)));
});

test("a leaf digest that does not open to the committed quantity is caught", () => {
  const { reg, heads } = quarter();
  const input = auditInputFrom(reg, heads);
  const entries = input.entries.map((e) => {
    if (e.type !== "sum-root" || !e.sumRoot) return e;
    const digests = [...e.sumRoot.leafDigests];
    digests[0] = "00".repeat(32);
    return { ...e, sumRoot: { ...e.sumRoot, leafDigests: digests } };
  });
  const report = audit({ ...input, entries }, resolve);
  assert.ok(report.findings.some((x) => x.invariant === "leaf-digests"),
    "a holder told its nine tonnes was committed would find otherwise here");
});

test("a breach tidied up before the close still shows in the trajectory", () => {
  // The closing figure is lawful. The running total was not, at entry 4.
  const entries: Entry[] = [
    { type: "period-open", register: REG, sequence: 1, recordedAt: "2026-01-01T00:00:00Z",
      attribute: [], rules: RULES, balancingPeriod: { from: "a", to: "b" } },
    { type: "inbound", register: REG, sequence: 2, recordedAt: "2026-01-02T00:00:00Z",
      attribute: [CERT], quantity: 100, unit: "TNE" },
    { type: "allocation", register: REG, sequence: 3, recordedAt: "2026-01-03T00:00:00Z",
      attribute: [CERT], quantity: 250, unit: "TNE", counterparty: "did:web:x.example" },
    { type: "inbound", register: REG, sequence: 4, recordedAt: "2026-01-04T00:00:00Z",
      attribute: [CERT], quantity: 200, unit: "TNE" },
  ];
  const nonces = new Map(entries.map((e) => [e.sequence, new Uint8Array(32).fill(e.sequence)]));
  const leaves = entries.map((e) => leafHash(nonces.get(e.sequence)!, hashableEntry(e)));
  const s = statement(REG, treeHash(leaves), entries.length, "2026-01-05T00:00:00Z");
  const report = audit({ register: REG, entries, nonces, secrets: new Map(),
                         heads: [signHead(s, signerFor(key))] }, resolve);
  const running = report.findings.filter((x) => x.invariant === "running-total");
  assert.equal(running.length, 1);
  assert.match(running[0]!.detail, /went 150 short/);
  assert.equal(report.findings.some((x) => x.invariant === "attribute-conservation"), false,
    "the closing balance is lawful, which is exactly why the trajectory check exists");
});

test("a holding left dangling at close is reported", () => {
  let t = 0, r = 0;
  const reg = new Register({
    register: REG, signer: signerFor(key),
    now: () => `2026-02-${String(Math.min(++t, 28)).padStart(2, "0")}T00:00:00Z`,
    random: (n) => { const b = new Uint8Array(n); b.fill(++r % 251); return b; },
  });
  reg.openPeriod({ rules: RULES, balancingPeriod: { from: "a", to: "b" } });
  reg.receive({ attribute: [CERT], quantity: 100, unit: "TNE" });
  reg.allocate({ attribute: [CERT], quantity: 60, unit: "TNE",
                 counterparty: "did:web:x.example", passport: passportFor("b") });
  reg.closePeriod();                       // 40 t neither allocated nor expired
  const report = audit(auditInputFrom(reg, [sign(reg)]), resolve);
  assert.ok(report.findings.some((x) => x.invariant === "unresolved-holdings"
    && /40 still held at close/.test(x.detail)));
});

test("a book that was never written leaves everything green", () => {
  // The honest result, and the reason the conservation audit exists. A
  // facility that simply omits a sale produces a perfect audit.
  const { reg, heads } = quarter();
  const report = audit(auditInputFrom(reg, heads), resolve);
  assert.ok(report.ok, "nothing here can see a transaction that was never recorded");
});

test("an allocation that names an event but no shipment identifier is caught", () => {
  const { reg, heads } = quarter();
  const input = auditInputFrom(reg, heads);
  // An event is named, not bound by digest, because an event is handed over
  // rather than published and both parties keep a copy. What makes the naming
  // checkable is the shipment identifier: the holder matches its own copy of
  // the event on it. Drop the identifier and the reference asserts something
  // nobody can line up against anything.
  const entries = input.entries.map((e) => {
    if (e.type !== "allocation" || e.attribute.length === 0) return e;
    const { shipmentId: _dropped, ...rest } = e;
    return { ...rest, event: { id: "https://smelter.example.th/dte/ship-1" } } as Entry;
  });
  const report = audit({ ...input, entries }, resolve);
  assert.ok(report.findings.some((x) => x.invariant === "claim-provenance"
    && /no shipment identifier/.test(x.detail)),
    JSON.stringify(report.findings, null, 1));
});

test("naming an event alongside its shipment identifier is enough", () => {
  const { reg, heads } = quarter();
  const input = auditInputFrom(reg, heads);
  const entries = input.entries.map((e) =>
    e.type === "allocation" && e.attribute.length > 0
      ? { ...e, event: { id: "https://smelter.example.th/dte/ship-1" },
          shipmentId: "urn:uuid:5f2b1c77-3a4e-4d1b-9c8f-6e0a2b4d7f13" } as Entry
      : e);
  const report = audit({ ...input, entries }, resolve);
  assert.deepEqual(report.findings.filter((x) => x.invariant === "claim-provenance"), [],
    "no digest is wanted here, and its absence is not a finding");
});

test("a binding whose document cannot be produced is caught", () => {
  const { reg, heads } = quarter();
  const event = { id: "https://smelter.example.th/dte/move-4417", moved: 12 };
  const dpp = { id: "https://smelter.example.th/dpp/real", fraction: 0.75 };

  // Real refs over real documents, both kinds: a seller's allocation binds the
  // passport it issued, and a buyer's inbound cites the event it received. The
  // harness's own `passportFor` makes synthetic digests that match no document,
  // which is fine for every other check and useless for this one.
  const entries = reg.entries.map((e) => {
    if (e.type === "inbound") {
      return { ...e, evidence: [{ role: "event" as const, issuer: "did:web:smelter.example.th",
                                  locator: event.id, digestMultibase: digestOf(event) }] };
    }
    if (e.type === "allocation" && e.passport) {
      return { ...e, passport: { id: dpp.id, digestMultibase: digestOf(dpp) } };
    }
    return e;
  });
  const base = auditInputFrom(reg, heads);
  const findings = (r: ReturnType<typeof audit>) =>
    r.findings.filter((x) => x.invariant === "documents-retained");

  // Shown both documents, every binding checks out.
  assert.deepEqual(
    findings(audit({ ...base, entries, documents: [event, dpp] }, resolve)), [],
    JSON.stringify(findings(audit({ ...base, entries, documents: [event, dpp] }, resolve))));

  // Produce the passport but not the event and only the event citation fails,
  // which is the case that distinguishes the two bindings.
  const noEvent = findings(audit({ ...base, entries, documents: [dpp] }, resolve));
  assert.ok(noEvent.length > 0 && noEvent.every((x) => /dte\/move-4417/.test(x.detail)),
    JSON.stringify(noEvent));

  // Produce nothing and both fail.
  const neither = findings(audit({ ...base, entries, documents: [] }, resolve));
  assert.ok(neither.some((x) => /binds passport/.test(x.detail)));
  assert.ok(neither.some((x) => /binds event/.test(x.detail)));

  // Produce a different document at the same identifier and the check says
  // which way out it is, rather than only that something differs.
  const altered = findings(audit(
    { ...base, entries, documents: [{ ...event, moved: 20 }, dpp] }, resolve));
  assert.ok(altered.some((x) => /digests to/.test(x.detail)), JSON.stringify(altered));

  // Shown no store at all, the question was not put and nothing is claimed.
  assert.deepEqual(findings(audit({ ...base, entries }, resolve)), [],
    "absent is not the same as passing, and must not be reported as a failure either");
});
