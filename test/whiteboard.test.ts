/**
 * The worked example, as tests.
 *
 * Every number here comes from the smelter in whiteboard-trees.md. If these
 * pass, the explanation and the code agree; if one of them is edited without
 * the other, this fails. That is the point of testing against the documents'
 * own figures rather than against fixtures invented here.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  buildSumTree, foldSum, leafDigest, leafNonce, sumInclusionProof, verifySum,
  type SumNode,
} from "../src/sumtree.js";
import {
  consistencyProof, inclusionProof, treeHash, verifyConsistency, verifyInclusion,
} from "../src/log.js";
import { leafHash, equal } from "../src/hash.js";
import { canonicalise } from "../src/canonical.js";

const SCOPE = "copper-mark-certified/2026Q1";

/** The eight certified sales, in the order they were written. */
const CERTIFIED = [9, 171, 140, 100, 120, 80, 150, 100];

/** Carbon, at 4,270 t CO2e over 1,323 t of output produced. */
const INTENSITY = 4270 / 1323;
const CARBON_ALLOCATIONS = [9, 171, 140, 100, 120, 80, 150, 100, 441];
const CLOSING_STOCK = 12;

function sumLeaves(quantities: readonly number[], firstSequence = 7): SumNode[] {
  const secret = randomBytes(32);
  return quantities.map((quantity, i) => ({
    quantity,
    hash: leafDigest(leafNonce(secret, 1), { sequence: firstSequence + i, quantity }, SCOPE),
  }));
}

test("the certified sales total 870", () => {
  const root = buildSumTree(sumLeaves(CERTIFIED));
  assert.equal(root.quantity, 870);
});

test("the buyer's walk folds 9 through 180, 420 and 870", () => {
  const leaves = sumLeaves(CERTIFIED);
  const proof = sumInclusionProof(leaves, 0);
  assert.deepEqual(proof.map((p) => p.quantity), [171, 240, 450],
    "the three subtotals the buyer learns, and the honest cost of verifying");
  const folded = foldSum(leaves[0]!, 0, leaves.length, proof);
  assert.equal(folded.quantity, 870);
  assert.ok(verifySum(leaves[0]!, 0, leaves.length, proof, buildSumTree(leaves)));
});

test("870 claimed sits inside 882 that survived the furnace", () => {
  const certifiedIn = 900, lost = 18;
  assert.equal(buildSumTree(sumLeaves(CERTIFIED)).quantity, 870);
  assert.ok(870 <= certifiedIn - lost, "attribute conservation: claimed <= in less losses");
});

test("the material balance closes: 1,350 in = 1,311 out + 27 lost + 12 held", () => {
  const inbound = 99 + 801 + 450;
  assert.equal(inbound, 1350);
  assert.equal(inbound, 1311 + 27 + 12);
});

test("gross times grade gives contained copper", () => {
  assert.equal(300 * 0.33, 99);
  assert.equal(2670 * 0.30, 801);
  assert.equal(1500 * 0.30, 450);
});

test("the carbon tree has ten leaves and folds to the pool", () => {
  const leaves = sumLeaves(
    [...CARBON_ALLOCATIONS, CLOSING_STOCK].map((t) => t * INTENSITY));
  assert.equal(leaves.length, 10, "nine allocations and one leaf for closing stock");
  const root = buildSumTree(leaves);
  assert.ok(Math.abs(root.quantity - 4270) < 1e-9, `pool came to ${root.quantity}`);

  const proof = sumInclusionProof(leaves, 0);
  assert.equal(proof.length, 4, "four siblings, because ten leaves is four levels");
  assert.deepEqual(proof.map((p) => Number(p.quantity.toFixed(2))),
    [551.9, 774.6, 1452.38, 1462.06]);
  assert.ok(Math.abs(foldSum(leaves[0]!, 0, 10, proof).quantity - 4270) < 1e-9);
});

test("the buyer's nine tonnes carries 29 t CO2e at an intensity of 3.23", () => {
  assert.equal(Number(INTENSITY.toFixed(2)), 3.23);
  assert.equal(Number((9 * INTENSITY).toFixed(1)), 29.0);
});

test("a negative leaf is refused, because it could cancel a sibling subtree", () => {
  assert.throws(() => buildSumTree([
    { quantity: 150, hash: leafDigest(randomBytes(32), { sequence: 1, quantity: 150 }, SCOPE) },
    { quantity: -150, hash: new Uint8Array(32) },
  ]), /negative quantity/);
});

test("zero padding reproduces the same tree one level down", () => {
  // The obvious fix, and the reason it is not in the design: pairing every leaf
  // with a zero leaves the neighbour's figure visible one level up.
  const padded = sumLeaves(CERTIFIED.flatMap((q) => [q, 0]));
  const proof = sumInclusionProof(padded, 0);
  assert.equal(proof[0]!.quantity, 0, "the first sibling reads zero, as promised");
  assert.equal(proof[1]!.quantity, 171, "and 171 comes straight back at the next level");
  assert.equal(proof.length, 4, "one more hash than the unpadded tree's three");
});

test("the log tree proves one entry without disclosing the others", () => {
  const entries = Array.from({ length: 8 }, (_, i) => ({ type: "entry", sequence: i + 1 }));
  const nonces = entries.map(() => randomBytes(32));
  const leaves = entries.map((e, i) => leafHash(nonces[i]!, e));
  const root = treeHash(leaves);

  const proof = inclusionProof(leaves, 6);          // entry #7, the buyer's
  assert.equal(proof.length, 3, "three hashes for eight entries");
  assert.ok(verifyInclusion(leaves[6]!, 6, 8, proof, root));
  assert.ok(!verifyInclusion(leaves[5]!, 6, 8, proof, root), "another entry must not verify");
});

test("a log of fifty million needs twenty-six hashes", () => {
  assert.equal(Math.ceil(Math.log2(50_000_000)), 26);
});

test("an old head connects to a later one over the public head chain", () => {
  const leaves = Array.from({ length: 20 }, (_, i) => leafHash(randomBytes(32), { sequence: i }));
  const atSale = treeHash(leaves.slice(0, 8));
  const now = treeHash(leaves);
  assert.ok(verifyConsistency(8, atSale, 20, now, consistencyProof(leaves, 8, 20)));
  assert.ok(!verifyConsistency(8, atSale, 20, treeHash(leaves.slice(0, 19)), consistencyProof(leaves, 8, 20)));
});

test("canonical form sorts keys and survives a round trip", () => {
  assert.equal(canonicalise({ b: 1, a: [2, { d: 4, c: 3 }] }), '{"a":[2,{"c":3,"d":4}],"b":1}');
  assert.throws(() => canonicalise({ x: Number.NaN as unknown as number }), /non-finite/);
});

test("the two nonces differ, or one disclosure opens the other", () => {
  const secret = randomBytes(32);
  assert.ok(!equal(leafNonce(secret, 1), leafNonce(secret, 2)),
    "a republished root must not reuse a leaf nonce");
});
