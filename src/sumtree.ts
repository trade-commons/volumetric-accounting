/**
 * The sum-committing tree: the same shape as the log tree, with a quantity in
 * every node.
 *
 * A plain Merkle tree proves membership and adds nothing up, so this is what
 * lets a holder read a total as a by-product of verifying its own leaf. The
 * interior is never published, because every node carries a subtotal and a
 * published tree would disclose the distribution of allocation sizes.
 *
 * One tree per attribute, denominated in that attribute's own unit, so one
 * allocation is a leaf in several trees with a different quantity in each.
 */
import { createHash, hkdfSync } from "node:crypto";
import { canonicalBytes } from "./canonical.js";
import { equal, type Digest } from "./hash.js";

export interface SumLeaf {
  /** Position in this tree, which is not the entry's position in the log. */
  readonly index: number;
  /** The log entry this leaf stands for. */
  readonly sequence: number;
  readonly quantity: number;
}

export interface SumNode {
  readonly quantity: number;
  readonly hash: Digest;
}

const LEAF = 0x02;
const NODE = 0x03;

function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function digest(tag: number, ...parts: Uint8Array[]): Digest {
  const h = createHash("sha256");
  h.update(Uint8Array.of(tag));
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

/** Quantities are encoded in their canonical JSON form, as everything else is. */
function qty(n: number): Uint8Array {
  if (!Number.isFinite(n)) throw new TypeError("quantity must be finite");
  if (n < 0) throw new RangeError(`negative quantity ${n}: a negative leaf can cancel a sibling subtree`);
  return canonicalBytes(n);
}

/**
 * The per-rewrite nonce, derived rather than drawn.
 *
 * A sum tree is rebuilt whenever its root is republished. A freshly drawn nonce
 * each time would leave the holder unable to check the current entry without
 * being sent something, which is the delivery problem all over again. Deriving
 * it from one secret issued in the receipt means the holder can compute the
 * nonce for any version, and an observer cannot follow one leaf across versions.
 */
export function leafNonce(leafSecret: Uint8Array, sumRootVersion: number): Uint8Array {
  const info = new TextEncoder().encode(`sum-root/${sumRootVersion}`);
  return new Uint8Array(hkdfSync("sha256", leafSecret, new Uint8Array(0), info, 32));
}

/**
 * The published digest for one leaf.
 *
 * Scope binds the attribute and period so a digest cannot be replayed into a
 * different tree; the nonce is what stops sequence-and-quantity being guessed.
 */
export function leafDigest(
  nonce: Uint8Array,
  leaf: Pick<SumLeaf, "sequence" | "quantity">,
  scope: string,
): Digest {
  return digest(LEAF, nonce, canonicalBytes(leaf.sequence), qty(leaf.quantity),
                new TextEncoder().encode(scope));
}

export function sumNodeHash(left: SumNode, right: SumNode): Digest {
  return digest(NODE, qty(left.quantity), left.hash, qty(right.quantity), right.hash);
}

/** Build the tree over leaves already in their published order. */
export function buildSumTree(leaves: readonly SumNode[]): SumNode {
  if (leaves.length === 0) throw new RangeError("a sum tree with no leaves has no root");
  if (leaves.length === 1) return leaves[0]!;
  const k = split(leaves.length);
  const left = buildSumTree(leaves.slice(0, k));
  const right = buildSumTree(leaves.slice(k));
  return { quantity: left.quantity + right.quantity, hash: sumNodeHash(left, right) };
}

/** The siblings on one leaf's path, lowest first, each carrying its subtotal. */
export function sumInclusionProof(leaves: readonly SumNode[], index: number): SumNode[] {
  if (index < 0 || index >= leaves.length) {
    throw new RangeError(`leaf ${index} is not in a tree of ${leaves.length}`);
  }
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return index < k
    ? [...sumInclusionProof(leaves.slice(0, k), index), buildSumTree(leaves.slice(k))]
    : [...sumInclusionProof(leaves.slice(k), index - k), buildSumTree(leaves.slice(0, k))];
}

/**
 * Fold a leaf and its siblings to the root, adding as it goes.
 *
 * The total comes back with the root, which is the whole point: one walk gives
 * a holder both that its own leaf is in the tree and what everything sums to.
 */
export function foldSum(
  leaf: SumNode,
  index: number,
  size: number,
  proof: readonly SumNode[],
): SumNode {
  const path = sumPathTo(index, size);
  if (proof.length !== path.length) {
    throw new RangeError(`proof has ${proof.length} siblings, path needs ${path.length}`);
  }
  let node = leaf;
  for (let i = 0; i < path.length; i++) {
    const sibling = proof[i]!;
    node = path[i]
      ? { quantity: node.quantity + sibling.quantity, hash: sumNodeHash(node, sibling) }
      : { quantity: sibling.quantity + node.quantity, hash: sumNodeHash(sibling, node) };
  }
  return node;
}

/** As the log tree's, and wrong in the same way if the proof is consumed downward. */
function sumPathTo(index: number, size: number): boolean[] {
  if (index < 0 || index >= size) {
    throw new RangeError(`leaf ${index} is not in a tree of ${size}`);
  }
  const path: boolean[] = [];
  let i = index;
  let n = size;
  while (n > 1) {
    const k = split(n);
    if (i < k) { path.push(true); n = k; } else { path.push(false); i -= k; n -= k; }
  }
  return path.reverse();
}

export function verifySum(
  leaf: SumNode,
  index: number,
  size: number,
  proof: readonly SumNode[],
  root: SumNode,
): boolean {
  try {
    const got = foldSum(leaf, index, size, proof);
    return equal(got.hash, root.hash) && got.quantity === root.quantity;
  } catch {
    return false;
  }
}
