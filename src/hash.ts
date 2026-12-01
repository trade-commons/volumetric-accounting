/**
 * Hashing, with the domain separation the tree depends on.
 *
 * Leaves and interior nodes are prefixed differently (RFC 6962's convention) so
 * that an interior node's hash can never be presented as a leaf's. Without it a
 * holder could be handed a subtree and told it was an entry.
 */
import { createHash } from "node:crypto";
import { canonicalBytes, type Json } from "./canonical.js";

export type Digest = Uint8Array;

const LEAF = 0x00;
const NODE = 0x01;

export function sha256(...parts: Uint8Array[]): Digest {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

function prefixed(tag: number, ...parts: Uint8Array[]): Digest {
  return sha256(Uint8Array.of(tag), ...parts);
}

/**
 * A log leaf is H(0x00 ‖ nonce ‖ canonical(entry)).
 *
 * The nonce is what makes the leaf safe to hand to a neighbour: entries are
 * low-entropy structured records, so an unsalted leaf would be a guessing game
 * rather than a protection.
 */
export function leafHash(nonce: Uint8Array, entry: Json): Digest {
  return prefixed(LEAF, nonce, canonicalBytes(entry));
}

/** An interior node is H(0x01 ‖ left ‖ right). */
export function nodeHash(left: Digest, right: Digest): Digest {
  return prefixed(NODE, left, right);
}

export function toHex(d: Digest): string {
  return Buffer.from(d).toString("hex");
}

export function fromHex(s: string): Digest {
  return new Uint8Array(Buffer.from(s, "hex"));
}

export function equal(a: Digest, b: Digest): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}
