/**
 * The smelter's quarter, driven through the operations.
 *
 * This is the first test that runs the design rather than checking a structure:
 * material arrives, a batch loses some of it, product ships, and the period
 * closes. The refusals are as much the subject as the writes.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { generateKeyPair, signerFor } from "../src/crypto.js";
import { Register, RefusedError } from "../src/register.js";
import { foldSum, verifySum, buildSumTree, leafDigest, leafNonce } from "../src/sumtree.js";
import { verifyInclusion } from "../src/log.js";
import { leafHash, fromHex, toHex } from "../src/hash.js";
import { hashableEntry, type AttributeRule } from "../src/entry.js";

const REG = "did:webvh:registry.example.th:smelter-chonburi";
const CERT = "https://schemes.example.org/copper-mark/responsible-production";

const RULES: AttributeRule[] = [{
  attribute: CERT, kind: "mass-share", direction: "benefit",
  custodyModel: "mass-balance", apportionment: "elective", unit: "TNE",
}];

/** Deterministic, so a failure is reproducible. */
function makeRegister(): Register {
  let t = 0;
  let r = 0;
  return new Register({
    register: REG,
    signer: signerFor(generateKeyPair(`${REG}#log-signing`)),
    now: () => `2026-01-${String(++t).padStart(2, "0")}T00:00:00Z`.replace(/-(\d\d)T/, (_, d) =>
      `-${String(Math.min(Number(d), 28)).padStart(2, "0")}T`),
    random: (n) => { const b = new Uint8Array(n); b.fill(++r % 251); return b; },
  });
}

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

function quarter(): Register {
  const reg = makeRegister();
  reg.openPeriod({
    rules: RULES,
    balancingPeriod: { from: "2026-01-01T00:00:00Z", to: "2026-03-31T23:59:59Z" },
    witnesses: ["did:webvh:witness.example.th:aggregator"],
    sumRootSchedule: "period-close",
  });
  reg.receive({ attribute: [CERT], quantity: 99, unit: "TNE", massBasis: "contained-dry",
                derivedFrom: "did:webvh:registry.example.cl:mine-a#9" });
  reg.receive({ attribute: [CERT], quantity: 801, unit: "TNE", massBasis: "contained-dry",
                derivedFrom: "did:webvh:registry.example.cl:mine-b#9" });
  reg.writeOff({ attribute: [CERT], quantity: 18, unit: "TNE", massBasis: "contained-dry",
                 reason: "process-loss" });
  reg.receive({ attribute: [], quantity: 450, unit: "TNE", massBasis: "contained-dry" });
  reg.writeOff({ attribute: [], quantity: 9, unit: "TNE", massBasis: "contained-dry",
                 reason: "process-loss" });
  for (const q of [9, 171, 140, 100, 120, 80, 150, 100]) {
    reg.allocate({ attribute: [CERT], quantity: q, unit: "TNE", massBasis: "contained-dry",
                   counterparty: `did:web:buyer-${q}.example`, passport: passportFor(`b-${q}`) });
  }
  reg.allocate({ attribute: [], quantity: 441, unit: "TNE", massBasis: "contained-dry",
                 counterparty: "did:web:various.example" });
  return reg;
}

test("nothing ships before there is a holding to draw it from", () => {
  const reg = makeRegister();
  reg.openPeriod({ rules: RULES, balancingPeriod: { from: "a", to: "b" } });
  assert.throws(
    () => reg.allocate({
      attribute: [CERT], quantity: 9, unit: "TNE",
      counterparty: "did:web:buyer.example", passport: passportFor("b"),
    }),
    (e: unknown) => e instanceof RefusedError && e.invariant === "allocation-bound"
      && /Nothing ships until there is a holding/.test(e.message),
  );
  reg.receive({ attribute: [CERT], quantity: 9, unit: "TNE" });
  assert.doesNotThrow(() => reg.allocate({
    attribute: [CERT], quantity: 9, unit: "TNE",
    counterparty: "did:web:buyer.example", passport: passportFor("b"),
  }));
  assert.throws(() => reg.allocate({
    attribute: [CERT], quantity: 0.1, unit: "TNE",
    counterparty: "did:web:buyer.example", passport: passportFor("b"),
  }), RefusedError, "and the holding is now spent");
});

test("the quarter balances exactly as the whiteboard says", () => {
  const reg = quarter();
  const m = reg.material();
  assert.equal(m.inbound, 1350);
  assert.equal(m.lost, 27);
  assert.equal(m.allocated, 1311);
  assert.equal(m.closing, 12);

  const c = reg.attribute(CERT);
  assert.equal(c.inbound, 900);
  assert.equal(c.lost, 18);
  assert.equal(c.allocated, 870);
  assert.equal(c.closing, 12);
  assert.deepEqual(reg.findings(), []);
});

test("an unattributed sale eats unattributed stock first", () => {
  const reg = quarter();
  const uncertified = reg.entries.find((e) => e.type === "allocation" && e.attribute.length === 0)!;
  const drawn = (uncertified.parent ?? []).map((p) => p.entry);
  assert.deepEqual(drawn, [`${REG}#5`],
    "441 t of plain copper comes off the plain holding, not off certified stock");
});

test("a certified sale draws proportionally across the certified holdings", () => {
  const reg = quarter();
  const first = reg.entries.find((e) => e.type === "allocation")!;
  const parents = first.parent ?? [];
  assert.equal(parents.length, 2, "two certified deliveries, so two parents");
  assert.equal(parents.reduce((a, p) => a + p.quantity, 0), 9);
  assert.ok(parents[1]!.quantity > parents[0]!.quantity,
    "the larger delivery carries the larger share");
});

test("closing the period publishes one total, a mapping and a digest row", () => {
  const reg = quarter();
  const { sumRoots, listCommitments, close } = reg.closePeriod();
  assert.equal(sumRoots.length, 1);
  const sr = sumRoots[0]!.sumRoot!;
  assert.equal(sr.total, 870);
  assert.equal(sr.leafCount, 8);
  assert.equal(sr.mapping.length, 8);
  assert.equal(sr.leafDigests.length, 8);
  assert.deepEqual(sr.mapping.map((m) => m.sequence), [7, 8, 9, 10, 11, 12, 13, 14]);

  // One commitment per attribute, because the total that bounds a claim is the
  // total that arrived carrying it. The unattributed total is published too,
  // as the denominator a coverage figure is quoted against.
  assert.equal(listCommitments.length, 2);
  const certified = listCommitments.find((e) => e.attribute.includes(CERT))!;
  assert.equal(certified.list!.leafCount, 2, "two certified deliveries");
  assert.equal(certified.list!.quantity, 900, "and 900 t is what bounds the 870 claimed");
  assert.equal(certified.list!.unit, "TNE");
  assert.equal(certified.list!.massBasis, "contained-dry");
  assert.equal(certified.list!.evidenceProfile.committedDocument, 2);

  const plain = listCommitments.find((e) => e.attribute.length === 0)!;
  assert.equal(plain.list!.leafCount, 1);
  assert.equal(plain.list!.quantity, 450);
  assert.equal(plain.list!.evidenceProfile.typedIn, 1,
    "the delivery that arrived with no proof shows as typed in");

  // The cap check, which is the whole point of publishing both: what was
  // claimed against what arrived, as arithmetic over two public numbers.
  assert.ok(sr.total <= certified.list!.quantity! - 18,
    `${sr.total} claimed against ${certified.list!.quantity} arrived less 18 lost`);

  assert.equal(close.closing!.find((c) => c.attribute === CERT)!.quantity, 12);
  assert.throws(() => reg.closePeriod(), RefusedError);
});

test("a buyer verifies its own entry and reads the total, from what it was handed", () => {
  const reg = quarter();
  reg.closePeriod();
  const mine = reg.entries.find((e) => e.type === "allocation" && e.quantity === 9)!;

  // the log side: its own entry is in the book
  const leaf = leafHash(reg.nonceOf(mine.sequence)!, hashableEntry(mine));
  const proof = reg.proofFor(mine.sequence);
  assert.ok(verifyInclusion(leaf, mine.sequence - 1, reg.entries.length, proof, reg.root()));

  // the sum side: its own leaf folds to the published total
  const sp = reg.sumProofFor(CERT, mine.sequence)!;
  assert.equal(sp.index, 0);
  assert.deepEqual(sp.proof.map((p) => p.quantity), [171, 240, 450]);
  const folded = foldSum(sp.leaf, sp.index, 8, sp.proof);
  assert.equal(folded.quantity, 870);
  assert.ok(verifySum(sp.leaf, sp.index, 8, sp.proof, buildSumTree(reg.sumTree(CERT)!.leaves)));

  // and the public digest row confirms the tree committed nine tonnes, not zero
  const sr = reg.entries.find((e) => e.type === "sum-root")!.sumRoot!;
  const mineDigest = leafDigest(leafNonce(reg.secretOf(mine.sequence)!, sr.version),
                                { sequence: mine.sequence, quantity: 9 }, `${CERT}/${sr.version}`);
  assert.equal(sr.leafDigests[0], toHex(mineDigest));
});

test("the digest row does not open for a quantity the tree did not commit", () => {
  const reg = quarter();
  reg.closePeriod();
  const mine = reg.entries.find((e) => e.type === "allocation" && e.quantity === 9)!;
  const sr = reg.entries.find((e) => e.type === "sum-root")!.sumRoot!;
  const asZero = leafDigest(leafNonce(reg.secretOf(mine.sequence)!, sr.version),
                            { sequence: mine.sequence, quantity: 0 }, `${CERT}/${sr.version}`);
  assert.notEqual(sr.leafDigests[0], toHex(asZero),
    "a tree that committed zero for this holder would be caught here");
});

test("a terminal entry cannot be drawn on, and a period opens once", () => {
  const reg = quarter();
  const loss = reg.entries.find((e) => e.type === "loss")!;
  assert.throws(() => reg.allocate({
    attribute: [CERT], quantity: 1, unit: "TNE", counterparty: "did:web:x.example",
    passport: passportFor("b"),
    from: [{ entry: `${REG}#${loss.sequence}`, quantity: 1 }],
  }), (e: unknown) => e instanceof RefusedError && e.invariant === "terminal-acquittal");
  assert.throws(() => reg.openPeriod({ rules: RULES, balancingPeriod: { from: "a", to: "b" } }),
    RefusedError);
});

test("customer X's 180 tonnes is refused, not recorded and caught later", () => {
  const reg = quarter();
  assert.throws(() => reg.allocate({
    attribute: [CERT], quantity: 180, unit: "TNE", massBasis: "contained-dry",
    counterparty: "did:web:customer-x.example", passport: passportFor("b"),
  }), (e: unknown) => e instanceof RefusedError && /12 available/.test(e.message));
  assert.deepEqual(reg.findings(), [], "and the book is still clean");
});

test("the head moves with every entry and the root changes with it", () => {
  const reg = makeRegister();
  reg.openPeriod({ rules: RULES, balancingPeriod: { from: "a", to: "b" } });
  const first = reg.head();
  reg.receive({ attribute: [CERT], quantity: 1, unit: "TNE" });
  const second = reg.head();
  assert.equal(first.treeSize, 1);
  assert.equal(second.treeSize, 2);
  assert.notEqual(first.root, second.root);
  assert.ok(fromHex(second.root).length === 32);
});

test("a partly claimed movement is two entries, and the volume is all there", () => {
  // The case the whole model turns on. Three hundred tonnes of cathode leave
  // the gate and two thirds of the batch carries the claim. If the book
  // recorded only the attributed two hundred, the facility would appear to
  // still hold a hundred tonnes it has shipped.
  const reg = makeRegister();
  reg.openPeriod({
    rules: RULES,
    balancingPeriod: { from: "2026-01-01T00:00:00Z", to: "2026-03-31T23:59:59Z" },
  });
  reg.receive({ attribute: [CERT], quantity: 200, unit: "TNE", massBasis: "contained-dry",
                derivedFrom: "did:webvh:registry.example.cl:mine-a#4" });
  reg.receive({ attribute: [], quantity: 150, unit: "TNE", massBasis: "contained-dry" });

  const { claim, remainder } = reg.allocateDerived({
    attribute: CERT, volume: 300, fraction: 2 / 3, unit: "TNE",
    massBasis: "contained-dry", counterparty: "did:web:buyer.example.jp",
    shipmentId: "urn:uuid:split", passport: passportFor("cathode-q1"),
  });
  assert.equal(claim.quantity, 200);
  assert.ok(remainder, "the unclaimed part of the volume is an entry too");
  assert.equal(remainder.quantity, 100);
  assert.deepEqual(remainder.attribute, []);
  assert.equal(remainder.shipmentId, claim.shipmentId, "one shipment, two lines");

  const material = reg.material();
  assert.equal(material.allocated, 300, "the full volume left the facility");
  assert.equal(reg.attribute(CERT).allocated, 200, "and the claim was only on part of it");
  assert.equal(material.closing, 50);
  assert.equal(reg.attribute(CERT).closing, 0, "the certified stock is spent exactly");
  assert.deepEqual(reg.findings(), [], "and the book closes");

  // The draw is tier-first, so the claimed part came out of certified stock
  // and the remainder out of uncertified. A proportional draw would have eaten
  // certified tonnes to cover an unclaimed sale.
  const drawn = (e: typeof claim) => (e.parent ?? []).map((p) => p.entry);
  assert.ok(drawn(claim).every((id) => id.endsWith("#2")));
  assert.ok(drawn(remainder).every((id) => id.endsWith("#3")));
});

test("a fully claimed movement stays one entry", () => {
  const reg = makeRegister();
  reg.openPeriod({
    rules: RULES,
    balancingPeriod: { from: "2026-01-01T00:00:00Z", to: "2026-03-31T23:59:59Z" },
  });
  reg.receive({ attribute: [CERT], quantity: 100, unit: "TNE", massBasis: "contained-dry",
                derivedFrom: "did:webvh:registry.example.cl:mine-a#4" });
  const { claim, remainder } = reg.allocateDerived({
    attribute: CERT, volume: 100, fraction: 1, unit: "TNE",
    counterparty: "did:web:buyer.example.jp", passport: passportFor("conc-1"),
  });
  assert.equal(claim.quantity, 100);
  assert.equal(remainder, undefined, "nothing to say about a remainder of nothing");
});

test("a buyer records the volume it received, not just the claimed share", () => {
  const reg = makeRegister();
  reg.openPeriod({
    rules: RULES,
    balancingPeriod: { from: "2026-01-01T00:00:00Z", to: "2026-03-31T23:59:59Z" },
  });
  const { claim, remainder } = reg.receiveDerived({
    attribute: CERT, volume: 300, fraction: 2 / 3, unit: "TNE",
    massBasis: "contained-dry", shipmentId: "urn:uuid:split",
    derivedFrom: "did:web:smelter.example.th#9",
    remainderFrom: "did:web:smelter.example.th#10",
  });
  assert.equal(claim.quantity, 200);
  assert.equal(remainder!.quantity, 100);
  assert.equal(reg.material().inbound, 300);
  assert.equal(reg.attribute(CERT).inbound, 200);
  assert.equal(remainder!.derivedFrom, "did:web:smelter.example.th#10",
    "each line points at the one it came from, so neither reads as the same delivery twice");
});

test("a register outlives its periods, and stock crosses the boundary", () => {
  // The design says one long-lived register with periods delimited by entries
  // inside it, because consistency proofs, the opening balance and any stock
  // at all cross the boundary. The code used to refuse a second period, which
  // made a register a period and broke all three.
  const reg = makeRegister();
  reg.openPeriod({
    rules: RULES,
    balancingPeriod: { from: "2026-01-01T00:00:00Z", to: "2026-03-31T23:59:59Z" },
  });
  reg.receive({ attribute: [CERT], quantity: 300, unit: "TNE", massBasis: "contained-dry",
                derivedFrom: "did:webvh:registry.example.cl:mine-a#4" });
  reg.allocate({ attribute: [CERT], quantity: 120, unit: "TNE", massBasis: "contained-dry",
                 counterparty: "did:web:buyer.example.jp", passport: passportFor("q1") });
  const q1 = reg.closePeriod();
  assert.equal(q1.sumRoots[0]!.sumRoot!.total, 120);
  assert.equal(q1.sumRoots[0]!.sumRoot!.leafCount, 1);

  assert.throws(() => reg.allocate({
    attribute: [CERT], quantity: 1, unit: "TNE", counterparty: "did:web:x.example",
    passport: passportFor("q1"),
  }), /no open period/, "nothing can be written while no period is open to read it under");

  reg.openPeriod({
    rules: RULES,
    balancingPeriod: { from: "2026-04-01T00:00:00Z", to: "2026-06-30T23:59:59Z" },
  });
  assert.equal(reg.available([CERT]), 180, "the 180 tonnes still held carried over, undisturbed");
  reg.allocate({ attribute: [CERT], quantity: 50, unit: "TNE", massBasis: "contained-dry",
                 counterparty: "did:web:buyer2.example.jp", passport: passportFor("q2") });
  const q2 = reg.closePeriod();

  // The second period's total is the second period's, not the register's life.
  assert.equal(q2.sumRoots[0]!.sumRoot!.total, 50);
  assert.equal(q2.sumRoots[0]!.sumRoot!.leafCount, 1);
  assert.equal(q2.sumRoots[0]!.sumRoot!.version, 2);
  assert.notEqual(q1.sumRoots[0]!.sumRoot!.root, q2.sumRoots[0]!.sumRoot!.root);

  // And one tree over the whole register, so a holder from the first period can
  // still connect its head to the present.
  assert.ok(reg.entries.length > q1.close.sequence);
  assert.deepEqual(reg.findings(), []);
});

test("a period cannot be opened twice over, or closed when none is open", () => {
  const reg = makeRegister();
  assert.throws(() => reg.closePeriod(), /no open period/);
  reg.openPeriod({
    rules: RULES,
    balancingPeriod: { from: "2026-01-01T00:00:00Z", to: "2026-03-31T23:59:59Z" },
  });
  assert.throws(() => reg.openPeriod({
    rules: RULES,
    balancingPeriod: { from: "2026-04-01T00:00:00Z", to: "2026-06-30T23:59:59Z" },
  }), /already has an open period/);
  reg.closePeriod();
  assert.throws(() => reg.closePeriod(), /already closed/);
});
