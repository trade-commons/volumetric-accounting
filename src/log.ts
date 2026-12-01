/**
 * The append-only log tree: a Merkle tree over a facility's own entries.
 *
 * Shape follows RFC 6962, so a tree of any size is defined without padding: the
 * root of n leaves splits at the largest power of two below n. That matters
 * here because padding is not free — a pad is a leaf no holder will ever demand,
 * and an unowned leaf is where a negative quantity would hide.
 *
 * Nothing in this tree carries a quantity, which is why its interior can be
 * published in full while a sum tree's cannot.
 */
import { nodeHash, equal, type Digest } from "./hash.js";

/** Largest power of two strictly less than n. */
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Merkle tree hash of a run of leaf hashes. */
export function treeHash(leaves: readonly Digest[]): Digest {
  if (leaves.length === 0) {
    throw new RangeError("a log with no entries has no root");
  }
  if (leaves.length === 1) return leaves[0]!;
  const k = split(leaves.length);
  return nodeHash(treeHash(leaves.slice(0, k)), treeHash(leaves.slice(k)));
}

/**
 * The siblings a holder needs to rebuild the root from its own leaf, lowest
 * first. The holder supplies its own leaf and the index; everything else on the
 * path it recomputes.
 */
export function inclusionProof(leaves: readonly Digest[], index: number): Digest[] {
  if (index < 0 || index >= leaves.length) {
    throw new RangeError(`leaf ${index} is not in a log of ${leaves.length}`);
  }
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return index < k
    ? [...inclusionProof(leaves.slice(0, k), index), treeHash(leaves.slice(k))]
    : [...inclusionProof(leaves.slice(k), index - k), treeHash(leaves.slice(0, k))];
}

/**
 * Fold a leaf and its siblings back to a root.
 *
 * The index is what says whether each sibling goes on the left or the right;
 * without it the folding is ambiguous and a proof can be replayed at the wrong
 * position.
 */
export function foldInclusion(
  leaf: Digest,
  index: number,
  size: number,
  proof: readonly Digest[],
): Digest {
  const path = pathTo(index, size);
  if (proof.length !== path.length) {
    throw new RangeError(`proof has ${proof.length} siblings, path needs ${path.length}`);
  }
  let hash = leaf;
  for (let i = 0; i < path.length; i++) {
    const sibling = proof[i]!;
    hash = path[i] ? nodeHash(hash, sibling) : nodeHash(sibling, hash);
  }
  return hash;
}

/**
 * Whether the leaf sits in the left half at each level, ordered from the leaf
 * upward so it lines up with a proof, which is given lowest sibling first.
 *
 * Descending to find the path and then reversing is the whole of it. Consuming
 * a bottom-up proof while descending from the root silently produces a wrong
 * root for every leaf except the leftmost, whose path is left at every level.
 */
function pathTo(index: number, size: number): boolean[] {
  if (index < 0 || index >= size) {
    throw new RangeError(`leaf ${index} is not in a log of ${size}`);
  }
  const path: boolean[] = [];
  let i = index;
  let n = size;
  while (n > 1) {
    const k = split(n);
    if (i < k) {
      path.push(true);
      n = k;
    } else {
      path.push(false);
      i -= k;
      n -= k;
    }
  }
  return path.reverse();
}

export function verifyInclusion(
  leaf: Digest,
  index: number,
  size: number,
  proof: readonly Digest[],
  root: Digest,
): boolean {
  try {
    return equal(foldInclusion(leaf, index, size, proof), root);
  } catch {
    return false;
  }
}

/**
 * Proof that a log of `m` entries is a prefix of the same log at `n`.
 *
 * This is what lets a receipt issued against an old head be connected to the
 * present without the issuer's cooperation: heads are public, so a holder can
 * walk forward on its own.
 */
export function consistencyProof(leaves: readonly Digest[], m: number, n: number): Digest[] {
  if (m <= 0 || m > n || n > leaves.length) {
    throw new RangeError(`cannot prove consistency from ${m} to ${n}`);
  }
  if (m === n) return [];
  return subproof(leaves.slice(0, n), m, true);
}

function subproof(leaves: readonly Digest[], m: number, isComplete: boolean): Digest[] {
  if (m === leaves.length) return isComplete ? [] : [treeHash(leaves)];
  const k = split(leaves.length);
  return m <= k
    ? [...subproof(leaves.slice(0, k), m, isComplete), treeHash(leaves.slice(k))]
    : [...subproof(leaves.slice(k), m - k, false), treeHash(leaves.slice(0, k))];
}

export function verifyConsistency(
  m: number,
  oldRoot: Digest,
  n: number,
  newRoot: Digest,
  proof: readonly Digest[],
): boolean {
  if (m === n) return proof.length === 0 && equal(oldRoot, newRoot);
  if (m <= 0 || m > n) return false;
  let p = [...proof];
  // A proof for an m that is already a complete subtree omits that subtree's
  // hash, because the verifier can supply it from the old root.
  let isComplete = (m & (m - 1)) === 0;
  if (isComplete) p = [oldRoot, ...p];
  if (p.length === 0) return false;

  let node = p[0]!;
  let fromOld = p[0]!;
  let fnode = m - 1;
  let snode = n - 1;
  while (fnode % 2 === 1) {
    fnode >>= 1;
    snode >>= 1;
  }
  let step = 1;
  while (snode > 0) {
    if (step >= p.length) return false;
    const next = p[step++]!;
    if (fnode % 2 === 1 || fnode === snode) {
      node = nodeHash(next, node);
      if (!isComplete) fromOld = nodeHash(next, fromOld);
      while (fnode % 2 === 0 && fnode !== 0) {
        fnode >>= 1;
        snode >>= 1;
      }
      isComplete = false;
    } else {
      node = nodeHash(node, next);
    }
    fnode >>= 1;
    snode >>= 1;
  }
  return step === p.length && equal(node, newRoot) && equal(fromOld, oldRoot);
}
