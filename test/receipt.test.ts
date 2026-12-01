/**
 * What travels, and what a holder can do with it alone.
 *
 * The claim under test is the strong one: a holder checks its own line with
 * nothing but the receipt and a way to resolve keys. No network, no cooperation
 * from the issuer, and the issuer never learns it happened.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { generateKeyPair, signerFor, staticResolver } from "../src/crypto.js";
import { countersign, signHead } from "../src/head.js";
import { Register } from "../src/register.js";
import { Witness } from "../src/witness.js";
import { consistencyProof } from "../src/log.js";
import { toHex } from "../src/hash.js";
import { issueReceipt, periodBundle, verifyBundle, verifyReceipt,
         type Receipt } from "../src/receipt.js";
import type { AttributeRule } from "../src/entry.js";

const REG = "did:webvh:registry.example.th:smelter-chonburi";
const CERT = "https://schemes.example.org/copper-mark/responsible-production";
const RULES: AttributeRule[] = [{
  attribute: CERT, kind: "mass-share", direction: "benefit",
  custodyModel: "mass-balance", apportionment: "elective", unit: "TNE",
}];

const smelterKey = generateKeyPair(`${REG}#log-signing`);
const witnessKey = generateKeyPair("did:webvh:witness.example.th:aggregator#sig-2026");
const resolve = staticResolver([smelterKey, witnessKey]);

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

function build() {
  let t = 0, r = 0;
  const reg = new Register({
    register: REG,
    signer: signerFor(smelterKey),
    now: () => `2026-02-${String(Math.min(++t, 28)).padStart(2, "0")}T00:00:00Z`,
    random: (n) => { const b = new Uint8Array(n); b.fill(++r % 251); return b; },
  });
  reg.openPeriod({ rules: RULES, balancingPeriod: { from: "2026-01-01", to: "2026-03-31" } });
  reg.receive({ attribute: [CERT], quantity: 900, unit: "TNE", massBasis: "contained-dry",
                derivedFrom: "did:webvh:registry.example.cl:mine-b#9" });
  reg.writeOff({ attribute: [CERT], quantity: 18, unit: "TNE", reason: "process-loss" });
  const sales = [9, 171, 140, 100, 120, 80, 150, 100].map((q) =>
    reg.allocate({ attribute: [CERT], quantity: q, unit: "TNE", massBasis: "contained-dry",
                   counterparty: `did:web:buyer-${q}.example`,
                   passport: passportFor(`batch-${q}`) }));
  return { reg, sales };
}

function headWithWitness(reg: Register) {
  const s = reg.head();
  const w = new Witness(signerFor(witnessKey));
  return countersign(signHead(s, signerFor(smelterKey)), w.countersign(s));
}

test("a receipt at the moment of sale carries no total, and still proves membership", () => {
  const { reg, sales } = build();
  const r = issueReceipt(reg, sales[0]!.sequence, headWithWitness(reg));
  assert.equal(r.sumPaths, undefined, "the totals publish once a period, not per sale");
  const check = verifyReceipt(r, resolve);
  assert.ok(check.leafRebuilds && check.foldsToHead);
  assert.ok(check.head.signedByRegister);
  assert.deepEqual(check.head.validWitnesses, [witnessKey.verificationMethod]);
  assert.ok(check.ok);
});

test("after close the receipt folds to the published total and opens its own digest", () => {
  const { reg, sales } = build();
  reg.closePeriod();
  const r = issueReceipt(reg, sales[0]!.sequence, headWithWitness(reg));
  const check = verifyReceipt(r, resolve);
  assert.equal(check.sums.length, 1);
  assert.equal(check.sums[0]!.total, 870);
  assert.ok(check.sums[0]!.foldsToSumRoot);
  assert.equal(check.sums[0]!.ownDigestMatches, true,
    "the tree committed this holder's nine tonnes, not a zero");
  assert.ok(check.ok);
});

test("a receipt verifies with nothing but itself and a key resolver", () => {
  const { reg, sales } = build();
  reg.closePeriod();
  const wire = JSON.parse(JSON.stringify(
    issueReceipt(reg, sales[1]!.sequence, headWithWitness(reg)))) as Receipt;
  // nothing of the register is in scope here: only what was handed over
  assert.ok(verifyReceipt(wire, resolve).ok);

  // The notes said "about a kilobyte" until this was measured. It is a little
  // over two for a minimal entry with one attribute and one sum path; an entry
  // carrying evidence blocks and a second quality is larger again.
  const size = Buffer.byteLength(JSON.stringify(wire));
  assert.ok(size > 2000 && size < 2600, `a receipt is ${size} bytes`);
});

test("a tampered quantity does not verify", () => {
  const { reg, sales } = build();
  reg.closePeriod();
  const r = issueReceipt(reg, sales[0]!.sequence, headWithWitness(reg));
  const forged: Receipt = { ...r, entry: { ...r.entry, quantity: 90 } };
  const check = verifyReceipt(forged, resolve);
  assert.equal(check.foldsToHead, false, "the book tree catches it");
  assert.equal(check.ok, false);
});

test("a receipt whose head was signed by somebody else does not verify", () => {
  const { reg, sales } = build();
  const stranger = generateKeyPair(`${REG}#log-signing`);
  const s = reg.head();
  const r = issueReceipt(reg, sales[0]!.sequence, signHead(s, signerFor(stranger)));
  assert.equal(verifyReceipt(r, resolve).head.signedByRegister, false);
});

test("the period bundle restaples every receipt against the final head", () => {
  const { reg, sales } = build();
  const early = headWithWitness(reg);
  const earlyReceipts = sales.slice(0, 3).map((e) => issueReceipt(reg, e.sequence, early));
  reg.closePeriod();
  const final = headWithWitness(reg);

  const bundle = periodBundle(reg, final, sales.map((e) => e.sequence), "2026-03-31T23:59:59Z");
  assert.equal(bundle.receipts.length, 8);
  assert.ok(bundle.receipts.every((r) => r.sumPaths?.length === 1),
    "the sum paths a receipt could not carry at the time arrive here");
  const check = verifyBundle(bundle, resolve);
  assert.ok(check.connected);
  assert.ok(check.ok);
  assert.ok(check.receipts.every((r) => r.ok));
  // the early receipts are still true about the tree as it stood
  assert.ok(earlyReceipts.every((r) => verifyReceipt(r, resolve).ok));
});

test("an early receipt stays true, and connects forward over the public chain", () => {
  const { reg, sales } = build();
  const early = headWithWitness(reg);
  const atSale = issueReceipt(reg, sales[0]!.sequence, early);
  assert.ok(verifyReceipt(atSale, resolve).ok, "true against the tree as it stood");

  reg.closePeriod();
  const final = headWithWitness(reg);
  assert.ok(final.treeSize > early.treeSize);

  // Still true: a head is a statement about a moment and stays true for ever.
  assert.ok(verifyReceipt(atSale, resolve).ok);

  // And the bundle is what connects that moment to the present.
  const bundle = periodBundle(reg, final, sales.map((e) => e.sequence), "2026-03-31");
  const withStale = { ...bundle, receipts: [atSale, ...bundle.receipts] };
  const check = verifyBundle(
    { ...withStale,
      consistency: [...bundle.consistency,
                    { from: early.treeSize,
                      proof: consistencyProof(reg.leaves(), early.treeSize, final.treeSize)
                        .map(toHex) }] },
    resolve);
  assert.ok(check.connected, "the old head provably extends to the new one");
  assert.ok(check.ok);
});

test("a bundle claiming a head the log never had does not connect", () => {
  const { reg, sales } = build();
  reg.closePeriod();
  const final = headWithWitness(reg);
  const bundle = periodBundle(reg, final, sales.map((e) => e.sequence), "2026-03-31");
  const forged = { ...bundle, head: { ...final, root: "00".repeat(32) } };
  assert.equal(verifyBundle(forged, resolve).ok, false);
});
