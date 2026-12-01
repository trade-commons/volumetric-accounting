/**
 * Witnessing, and the one rule that makes it worth anything.
 *
 * A witness signs at most one head per tree size, and only where that head
 * extends the last one it signed. Keeping that state is the whole service. A
 * witness that signs whatever it is handed provides a timestamp and no
 * non-equivocation guarantee at all, which is a governance requirement rather
 * than a cryptographic one and is the part implementations skip — so the lazy
 * variant is here too, to make the difference demonstrable rather than
 * described.
 */
import { fromHex } from "./hash.js";
import { verifyConsistency } from "./log.js";
import { headBytes, type Head, type HeadStatement, type Proof } from "./head.js";
import type { Signer } from "./crypto.js";

export interface WitnessState {
  readonly treeSize: number;
  readonly root: string;
}

export class EquivocationError extends Error {
  constructor(
    readonly register: string,
    readonly signed: WitnessState,
    readonly offered: HeadStatement,
  ) {
    super(
      `${register}: already signed root ${signed.root.slice(0, 12)} at size ${signed.treeSize}, ` +
      `offered ${offered.root.slice(0, 12)} at size ${offered.treeSize}`,
    );
    this.name = "EquivocationError";
  }
}

export class ExtensionError extends Error {}

/**
 * Either the proof itself, or a way to ask for the one that is needed.
 *
 * The second is what a deployment looks like: only the witness knows which
 * size it last signed.
 */
export type ConsistencyProof = readonly string[] | ((fromSize: number) => readonly string[]);

/** What a witness remembers, which is one line per register. */
export interface WitnessStore {
  get(register: string): WitnessState | undefined;
  set(register: string, state: WitnessState): void;
}

export class MemoryStore implements WitnessStore {
  #m = new Map<string, WitnessState>();
  get(register: string) { return this.#m.get(register); }
  set(register: string, state: WitnessState) { this.#m.set(register, state); }
}

export class Witness {
  constructor(
    private readonly signer: Signer,
    private readonly store: WitnessStore = new MemoryStore(),
  ) {}

  get verificationMethod(): string { return this.signer.verificationMethod; }

  /**
   * Countersign a head, or refuse.
   *
   * The consistency proof is how the witness checks the head extends what it
   * last signed, over the only thing it is allowed to know: roots and sizes.
   */
  countersign(head: HeadStatement, consistency: ConsistencyProof = []): Proof {
    const last = this.store.get(head.register);
    if (last) {
      if (head.treeSize === last.treeSize) {
        if (head.root !== last.root) throw new EquivocationError(head.register, last, head);
        // Re-presenting the identical head is not equivocation; sign it again.
      } else if (head.treeSize < last.treeSize) {
        throw new ExtensionError(
          `${head.register}: size ${head.treeSize} is behind the ${last.treeSize} already signed`,
        );
      } else {
        // The witness knows what it last signed, so it asks for exactly the
        // proof it needs rather than making the caller guess. A provider is
        // what a deployment looks like: the register serves the proof on
        // request, over sizes and roots and nothing else.
        const supplied = typeof consistency === "function"
          ? consistency(last.treeSize)
          : consistency;
        const ok = verifyConsistency(
          last.treeSize, fromHex(last.root), head.treeSize, fromHex(head.root),
          supplied.map(fromHex),
        );
        if (!ok) {
          throw new ExtensionError(
            `${head.register}: ${head.treeSize} does not provably extend ${last.treeSize}`,
          );
        }
      }
    }
    this.store.set(head.register, { treeSize: head.treeSize, root: head.root });
    return {
      verificationMethod: this.signer.verificationMethod,
      signature: Buffer.from(this.signer.sign(headBytes(head))).toString("base64url"),
    };
  }
}

/**
 * A witness that keeps no state and signs whatever it is handed.
 *
 * Present in the library on purpose. It timestamps and it guarantees nothing,
 * and the difference between the two is easier to show than to argue.
 */
export class LazyWitness {
  constructor(private readonly signer: Signer) {}
  get verificationMethod(): string { return this.signer.verificationMethod; }
  countersign(head: HeadStatement): Proof {
    return {
      verificationMethod: this.signer.verificationMethod,
      signature: Buffer.from(this.signer.sign(headBytes(head))).toString("base64url"),
    };
  }
}

/**
 * Two heads that cannot both be true.
 *
 * This is what a holder presents when a facility has kept two books: same
 * register, same size, different roots, both carrying that facility's
 * signature. The evidence is permanent and needs nobody's cooperation.
 */
export function isEquivocation(a: Head, b: Head): boolean {
  return a.register === b.register && a.treeSize === b.treeSize && a.root !== b.root;
}
