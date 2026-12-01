/**
 * Receipts, and the bundle a closed period produces.
 *
 * A receipt is what travels with the goods. Everything a holder needs to check
 * its own line arrives with it or is public, which is why the base protocol has
 * no authenticated query interface: the receipt is pushed once, at the moment
 * of the transaction, and everything after that is verified against public
 * data.
 *
 * What a receipt cannot carry at the moment of sale is a sum path, because the
 * totals publish once per balancing period. That arrives in the bundle.
 */
import { equal, fromHex, leafHash, toHex, type Digest } from "./hash.js";
import { consistencyProof, inclusionProof, treeHash, verifyConsistency,
         verifyInclusion } from "./log.js";
import { verifyHead, type Head, type HeadCheck } from "./head.js";
import { buildSumTree, foldSum, leafDigest, leafNonce, sumInclusionProof,
         type SumNode } from "./sumtree.js";
import { hashableEntry, type Entry } from "./entry.js";
import type { Register } from "./register.js";
import type { ResolveKey } from "./crypto.js";

export interface WireSumNode {
  readonly quantity: number;
  readonly hash: string;
}

export interface SumPath {
  readonly attribute: string;
  /** The log entry that commits to this tree, so the holder can find it. */
  readonly sumRootSequence: number;
  readonly version: number;
  readonly scope: string;
  readonly leafIndex: number;
  readonly leafCount: number;
  readonly leaf: WireSumNode;
  readonly path: readonly WireSumNode[];
  readonly root: string;
  readonly total: number;
}

export interface Receipt {
  readonly register: string;
  readonly entry: Entry;
  /** Rebuilds the book-tree leaf. */
  readonly entryNonce: string;
  /** Derives the sum-tree leaf nonce for this and every later republication. */
  readonly leafSecret?: string;
  readonly leafIndex: number;
  readonly inclusionProof: readonly string[];
  readonly head: Head;
  readonly sumPaths?: readonly SumPath[];
}

export interface PeriodBundle {
  readonly register: string;
  readonly closedAt: string;
  readonly head: Head;
  readonly receipts: readonly Receipt[];
  /** One per distinct head a receipt was issued against. */
  readonly consistency: readonly { readonly from: number; readonly proof: readonly string[] }[];
}

const wire = (n: SumNode): WireSumNode => ({ quantity: n.quantity, hash: toHex(n.hash) });
const unwire = (n: WireSumNode): SumNode => ({ quantity: n.quantity, hash: fromHex(n.hash) });

/**
 * The receipt for one entry, against the register as it stands.
 *
 * A node issues this immediately after the allocation it describes, so the head
 * it carries is the head that covers it.
 */
export type ProofScope =
  /** What exists when the goods move: enough to prove the entry is in the book. */
  | "movement"
  /** Everything, including what only exists once the balance is struck. */
  | "bundle";

export function issueReceipt(
  reg: Register, sequence: number, head: Head, scope: ProofScope = "bundle",
): Receipt {
  const entry = reg.entries[sequence - 1];
  if (!entry) throw new RangeError(`${reg.id}#${sequence} is not in this register`);
  const nonce = reg.nonceOf(sequence);
  if (!nonce) throw new Error(`${reg.id}#${sequence} has no nonce`);
  const secret = reg.secretOf(sequence);

  const sumPaths: SumPath[] = [];
  for (const attribute of scope === "bundle" ? entry.attribute : []) {
    const sr = [...reg.entries].reverse().find(
      (e) => e.type === "sum-root" && e.attribute.includes(attribute));
    const built = reg.sumTree(attribute);
    const sp = reg.sumProofFor(attribute, sequence);
    if (!sr?.sumRoot || !built || !sp) continue;
    sumPaths.push({
      attribute,
      sumRootSequence: sr.sequence,
      version: sr.sumRoot.version,
      scope: built.scope,
      leafIndex: sp.index,
      leafCount: built.leaves.length,
      leaf: wire(sp.leaf),
      path: sp.proof.map(wire),
      root: sr.sumRoot.root,
      total: sr.sumRoot.total,
    });
  }

  return {
    register: reg.id,
    entry,
    entryNonce: toHex(nonce),
    // The secret opens every future digest row, so it travels with the bundle
    // and not with an event that gets forwarded to brokers and customs.
    ...(secret && scope === "bundle" ? { leafSecret: toHex(secret) } : {}),
    leafIndex: sequence - 1,
    inclusionProof: reg.proofFor(sequence, head.treeSize).map(toHex),
    head,
    ...(sumPaths.length ? { sumPaths } : {}),
  };
}

export interface ReceiptCheck {
  /** The entry rebuilds to the leaf the proof was made for. */
  readonly leafRebuilds: boolean;
  /** That leaf folds, with the siblings supplied, to the root in the head. */
  readonly foldsToHead: boolean;
  readonly head: HeadCheck;
  readonly sums: readonly {
    readonly attribute: string;
    /** The path folds to the published root and total. */
    readonly foldsToSumRoot: boolean;
    /** The leaf's own digest is the one the holder can recompute from its secret. */
    readonly ownDigestMatches: boolean | undefined;
    readonly total: number;
  }[];
  readonly ok: boolean;
}

/**
 * Check a receipt with nothing but the receipt and a way to resolve keys.
 *
 * No network, no cooperation from the issuer, and the issuer never learns it
 * happened.
 */
export function verifyReceipt(r: Receipt, resolve: ResolveKey): ReceiptCheck {
  const leaf = leafHash(fromHex(r.entryNonce), hashableEntry(r.entry));
  const leafRebuilds = r.entry.sequence - 1 === r.leafIndex;
  const foldsToHead = verifyInclusion(
    leaf, r.leafIndex, r.head.treeSize, r.inclusionProof.map(fromHex), fromHex(r.head.root));
  const head = verifyHead(r.head, resolve);

  const sums = (r.sumPaths ?? []).map((sp) => {
    const folded = foldSum(unwire(sp.leaf), sp.leafIndex, sp.leafCount, sp.path.map(unwire));
    const foldsToSumRoot = equal(folded.hash, fromHex(sp.root)) && folded.quantity === sp.total;
    let ownDigestMatches: boolean | undefined;
    if (r.leafSecret) {
      const expected = leafDigest(
        leafNonce(fromHex(r.leafSecret), sp.version),
        { sequence: r.entry.sequence, quantity: r.entry.quantity ?? 0 }, sp.scope);
      ownDigestMatches = equal(expected, fromHex(sp.leaf.hash));
    }
    return { attribute: sp.attribute, foldsToSumRoot, ownDigestMatches, total: folded.quantity };
  });

  return {
    leafRebuilds, foldsToHead, head, sums,
    ok: leafRebuilds && foldsToHead && head.signedByRegister
        && head.invalidWitnesses.length === 0
        && sums.every((s) => s.foldsToSumRoot && s.ownDigestMatches !== false),
  };
}

/**
 * The bundle a closed period produces: a final head, every receipt restapled
 * against it, and the consistency proofs that connect them.
 *
 * This is what verifies offline a decade later, and it is also the delivery
 * mechanism for the sum paths a receipt could not carry at the time of sale.
 */
export function periodBundle(
  reg: Register, head: Head, sequences: readonly number[], closedAt: string,
): PeriodBundle {
  const leaves = reg.leaves();
  const receipts = sequences.map((s) => issueReceipt(reg, s, head));
  const sizes = [...new Set(receipts.map((r) => r.head.treeSize))].sort((a, b) => a - b);
  const consistency = sizes
    .filter((m) => m < head.treeSize)
    .map((m) => ({ from: m, proof: consistencyProof(leaves, m, head.treeSize).map(toHex) }));
  return { register: reg.id, closedAt, head, receipts, consistency };
}

export interface BundleCheck {
  readonly head: HeadCheck;
  readonly receipts: readonly ReceiptCheck[];
  readonly connected: boolean;
  readonly ok: boolean;
}

export function verifyBundle(b: PeriodBundle, resolve: ResolveKey): BundleCheck {
  const head = verifyHead(b.head, resolve);
  const receipts = b.receipts.map((r) => verifyReceipt(r, resolve));
  const connected = b.receipts.every((r) => {
    if (r.head.treeSize === b.head.treeSize) return r.head.root === b.head.root;
    const link = b.consistency.find((c) => c.from === r.head.treeSize);
    if (!link) return false;
    return verifyConsistency(r.head.treeSize, fromHex(r.head.root),
                             b.head.treeSize, fromHex(b.head.root), link.proof.map(fromHex));
  });
  return {
    head, receipts, connected,
    ok: head.signedByRegister && head.invalidWitnesses.length === 0
        && connected && receipts.every((r) => r.ok),
  };
}

/** Rebuild a root from leaves, for a verifier that has been given them. */
export function rootOf(leaves: readonly Digest[]): Digest {
  return treeHash(leaves);
}

export { inclusionProof, sumInclusionProof, buildSumTree };
