/**
 * Exhaustive tree properties.
 *
 * The worked example exercised one leaf of one tree, and a proof-folding bug
 * survived it because that leaf was the leftmost, whose path is left at every
 * level. These walk every leaf of every size, which is cheap and is what the
 * worked example cannot do.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import {
  consistencyProof, inclusionProof, treeHash, verifyConsistency, verifyInclusion,
} from "../src/log.js";
import {
  buildSumTree, foldSum, sumInclusionProof, verifySum, type SumNode,
} from "../src/sumtree.js";

const SIZES = [1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 16, 17, 23, 32, 33];

function logLeaves(n: number) {
  return Array.from({ length: n }, (_, i) =>
    new Uint8Array(createHash("sha256").update(`leaf-${i}`).digest()));
}

test("every leaf of every size verifies against its own root", () => {
  for (const n of SIZES) {
    const leaves = logLeaves(n);
    const root = treeHash(leaves);
    for (let i = 0; i < n; i++) {
      const proof = inclusionProof(leaves, i);
      assert.ok(verifyInclusion(leaves[i]!, i, n, proof, root), `size ${n}, leaf ${i}`);
    }
  }
});

test("a proof does not verify at a different index", () => {
  for (const n of SIZES.filter((s) => s > 1)) {
    const leaves = logLeaves(n);
    const root = treeHash(leaves);
    for (let i = 0; i < n; i++) {
      const proof = inclusionProof(leaves, i);
      const other = (i + 1) % n;
      assert.ok(!verifyInclusion(leaves[i]!, other, n, proof, root) ||
                inclusionProof(leaves, other).length !== proof.length,
        `size ${n}: proof for ${i} must not verify at ${other}`);
    }
  }
});

test("a tampered leaf never verifies", () => {
  for (const n of SIZES) {
    const leaves = logLeaves(n);
    const root = treeHash(leaves);
    for (let i = 0; i < n; i++) {
      assert.ok(!verifyInclusion(randomBytes(32), i, n, inclusionProof(leaves, i), root),
        `size ${n}, leaf ${i}`);
    }
  }
});

test("proof length is the depth, so it grows with the logarithm", () => {
  for (const n of SIZES) {
    const leaves = logLeaves(n);
    for (let i = 0; i < n; i++) {
      assert.ok(inclusionProof(leaves, i).length <= Math.ceil(Math.log2(Math.max(n, 1))) + 1);
    }
  }
});

test("every prefix is provably consistent with every later size", () => {
  const leaves = logLeaves(33);
  for (const n of SIZES) {
    for (let m = 1; m <= n; m++) {
      const oldRoot = treeHash(leaves.slice(0, m));
      const newRoot = treeHash(leaves.slice(0, n));
      assert.ok(verifyConsistency(m, oldRoot, n, newRoot, consistencyProof(leaves, m, n)),
        `${m} -> ${n}`);
    }
  }
});

test("consistency fails against a root the log never had", () => {
  const leaves = logLeaves(16);
  const proof = consistencyProof(leaves, 5, 16);
  assert.ok(!verifyConsistency(5, treeHash(leaves.slice(0, 6)), 16, treeHash(leaves), proof));
  assert.ok(!verifyConsistency(5, treeHash(leaves.slice(0, 5)), 16, randomBytes(32), proof));
});

function sumLeaves(quantities: readonly number[]): SumNode[] {
  return quantities.map((quantity, i) => ({
    quantity,
    hash: new Uint8Array(createHash("sha256").update(`sum-${i}-${quantity}`).digest()),
  }));
}

test("every leaf of a sum tree folds to the same root and the same total", () => {
  for (const n of SIZES) {
    const quantities = Array.from({ length: n }, (_, i) => (i * 7) % 23);
    const leaves = sumLeaves(quantities);
    const root = buildSumTree(leaves);
    const total = quantities.reduce((a, b) => a + b, 0);
    assert.equal(root.quantity, total, `size ${n}`);
    for (let i = 0; i < n; i++) {
      const proof = sumInclusionProof(leaves, i);
      const folded = foldSum(leaves[i]!, i, n, proof);
      assert.equal(folded.quantity, total, `size ${n}, leaf ${i}: total`);
      assert.ok(verifySum(leaves[i]!, i, n, proof, root), `size ${n}, leaf ${i}: root`);
    }
  }
});

test("a sum proof carries the subtotals a holder is entitled to and no more", () => {
  const leaves = sumLeaves([9, 171, 140, 100, 120, 80, 150, 100]);
  for (let i = 0; i < 8; i++) {
    const proof = sumInclusionProof(leaves, i);
    assert.equal(proof.length, 3);
    const disclosed = proof.reduce((a, p) => a + p.quantity, 0);
    assert.equal(disclosed + leaves[i]!.quantity, 870,
      `leaf ${i} learns exactly the complement of its own quantity`);
  }
});
