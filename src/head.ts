/**
 * The head: a root, a size and a time, signed.
 *
 * It is a separate object from the tree and it is what everybody else sees.
 * A witness receives this and nothing else, which is the whole reason the role
 * is fillable: signing a hash it cannot interpret is a service an aggregator
 * can offer across thousands of registers without acquiring knowledge of
 * anyone's trade.
 */
import { canonicalBytes } from "./canonical.js";
import { toHex, type Digest } from "./hash.js";
import { verifySignature, type ResolveKey, type Signer } from "./crypto.js";

export interface Proof {
  readonly verificationMethod: string;
  /** base64url, as signatures travel in credentials. */
  readonly signature: string;
}

export interface HeadStatement {
  readonly register: string;
  readonly root: string;
  readonly treeSize: number;
  readonly timestamp: string;
}

export interface Head extends HeadStatement {
  readonly proof: Proof;
  readonly witnessProofs: readonly Proof[];
}

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const unb64 = (s: string) => new Uint8Array(Buffer.from(s, "base64url"));

/**
 * The bytes everybody signs.
 *
 * Only the four fields of the statement: adding a signature to the signed
 * message would make countersigning order significant, and a witness must be
 * able to sign the same statement as the register did.
 */
export function headBytes(h: HeadStatement): Uint8Array {
  return canonicalBytes({
    register: h.register, root: h.root, treeSize: h.treeSize, timestamp: h.timestamp,
  });
}

export function statement(
  register: string, root: Digest, treeSize: number, timestamp: string,
): HeadStatement {
  if (!Number.isInteger(treeSize) || treeSize < 1) {
    throw new RangeError("a head covers at least one entry");
  }
  return { register, root: toHex(root), treeSize, timestamp };
}

export function signHead(s: HeadStatement, signer: Signer): Head {
  return {
    ...s,
    proof: { verificationMethod: signer.verificationMethod, signature: b64(signer.sign(headBytes(s))) },
    witnessProofs: [],
  };
}

export function countersign(head: Head, proof: Proof): Head {
  if (head.witnessProofs.some((p) => p.verificationMethod === proof.verificationMethod)) {
    return head;
  }
  return { ...head, witnessProofs: [...head.witnessProofs, proof] };
}

export function verifyProof(s: HeadStatement, proof: Proof, resolve: ResolveKey): boolean {
  const key = resolve(proof.verificationMethod);
  if (!key) return false;
  return verifySignature(headBytes(s), unb64(proof.signature), key);
}

export interface HeadCheck {
  readonly signedByRegister: boolean;
  readonly validWitnesses: string[];
  /** Signatures that are present and wrong, which is an attack. */
  readonly invalidWitnesses: string[];
  /** Signatures that could not be checked because the key did not resolve. */
  readonly unresolvedWitnesses: string[];
}

export function verifyHead(head: Head, resolve: ResolveKey): HeadCheck {
  const valid: string[] = [];
  const invalid: string[] = [];
  const unresolved: string[] = [];
  for (const p of head.witnessProofs) {
    if (!resolve(p.verificationMethod)) unresolved.push(p.verificationMethod);
    else if (verifyProof(head, p, resolve)) valid.push(p.verificationMethod);
    else invalid.push(p.verificationMethod);
  }
  return {
    signedByRegister: verifyProof(head, head.proof, resolve),
    validWitnesses: valid,
    invalidWitnesses: invalid,
    unresolvedWitnesses: unresolved,
  };
}

/** How many bytes a witness is asked to look at. */
export function headSize(s: HeadStatement): number {
  return headBytes(s).length;
}
