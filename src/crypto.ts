/**
 * Signing, kept behind an interface.
 *
 * The toolkit signs through `vckit` in production and does not reimplement
 * primitives. What the library needs is the shape of a signer and a verifier,
 * so that the log, the head and the witness can be written and tested without
 * taking a dependency on a credential stack. An Ed25519 implementation over
 * node's own crypto is included because the tests and the sandbox need one.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify,
         type KeyObject } from "node:crypto";

export interface Signer {
  /** The verification method this signer's signatures should be checked against. */
  readonly verificationMethod: string;
  sign(message: Uint8Array): Uint8Array;
}

/** Resolves a verification method to the key that checks it. */
export type ResolveKey = (verificationMethod: string) => KeyObject | undefined;

export interface KeyPair {
  readonly verificationMethod: string;
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
}

export function generateKeyPair(verificationMethod: string): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { verificationMethod, publicKey, privateKey };
}

export function signerFor(pair: KeyPair): Signer {
  return {
    verificationMethod: pair.verificationMethod,
    sign: (message) => new Uint8Array(sign(null, message, pair.privateKey)),
  };
}

export function verifySignature(
  message: Uint8Array,
  signature: Uint8Array,
  key: KeyObject,
): boolean {
  try {
    return verify(null, message, key, signature);
  } catch {
    return false;
  }
}

/** A resolver over a fixed set of keys, which is what a test or a sandbox has. */
export function staticResolver(pairs: readonly KeyPair[]): ResolveKey {
  const byMethod = new Map(pairs.map((p) => [p.verificationMethod, p.publicKey]));
  return (vm) => byMethod.get(vm);
}

export { createPrivateKey, createPublicKey, type KeyObject };
