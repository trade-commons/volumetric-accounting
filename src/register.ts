/**
 * A register: one facility's book, and the ten operations that write to it.
 *
 * Every operation appends exactly one entry and enforces what one book can
 * enforce on its own. The refusals matter as much as the writes: nothing ships
 * until there is a holding to draw it from, which is the allocation bound and
 * not a policy this class invents.
 */
import { randomBytes } from "node:crypto";
import { canonicalise } from "./canonical.js";
import { leafHash, toHex, type Digest } from "./hash.js";
import { inclusionProof, treeHash } from "./log.js";
import { statement, type HeadStatement } from "./head.js";
import { buildSumTree, leafDigest, leafNonce, sumInclusionProof,
         type SumNode } from "./sumtree.js";
import { check, materialBalance, attributeBalance, type Finding } from "./balance.js";
import { checkRule, attributedQuantity, hashableEntry, validateEntry, TERMINAL,
         type AttributeRule, type Entry, type EntryType, type EvidenceRef,
         type DocumentRef, type EventRef, type ListContent, type LossReason,
         type ParentRef } from "./entry.js";
import type { Signer } from "./crypto.js";

export class RefusedError extends Error {
  constructor(readonly invariant: string, message: string) {
    super(message);
    this.name = "RefusedError";
  }
}

export interface RegisterOptions {
  readonly register: string;
  readonly signer: Signer;
  /** Injected so a simulator can run a clock and a seed rather than wall time. */
  readonly now?: () => string;
  readonly random?: (bytes: number) => Uint8Array;
}

/**
 * One movement, recorded as the share that carries a claim and the rest.
 *
 * The remainder is absent only where the whole volume is claimed.
 */
export interface DerivedAllocation {
  readonly claim: Entry;
  readonly remainder?: Entry;
}

/** What a holding has left after everything drawn against it. */
export interface Holding {
  readonly entry: Entry;
  readonly id: string;
  readonly available: number;
}

export interface Declaration {
  readonly rules: readonly AttributeRule[];
  readonly balancingPeriod: { readonly from: string; readonly to: string };
  readonly witnesses?: readonly string[];
  readonly sumRootSchedule?: "period-close" | "fixed-interval";
  readonly emissionsMethod?: "location-based" | "market-based";
  /**
   * Origins the scheme excludes, and the rule that names them.
   *
   * The register holds the list because it has to compute against it. Only the
   * scheme reference and the resulting quantity are published, so a reader
   * learns whether the rule was met and nothing about where the material
   * actually came from.
   */
  readonly excludedOrigins?: {
    readonly scheme: string;
    readonly countries: readonly string[];
  };
}

interface Common {
  readonly attribute?: readonly string[];
  readonly quantity: number;
  readonly unit?: string;
  readonly massBasis?: string;
  readonly evidence?: readonly EvidenceRef[];
}

export class Register {
  readonly id: string;
  #entries: Entry[] = [];
  #nonces = new Map<number, Uint8Array>();
  #secrets = new Map<number, Uint8Array>();
  #drawn = new Map<string, number>();
  #now: () => string;
  #random: (n: number) => Uint8Array;
  #signer: Signer;

  constructor(opts: RegisterOptions) {
    this.id = opts.register;
    this.#signer = opts.signer;
    this.#now = opts.now ?? (() => new Date().toISOString());
    this.#random = opts.random ?? ((n) => new Uint8Array(randomBytes(n)));
  }

  get entries(): readonly Entry[] { return this.#entries; }
  get signer(): Signer { return this.#signer; }
  idOf(sequence: number): string { return `${this.id}#${sequence}`; }
  nonceOf(sequence: number): Uint8Array | undefined { return this.#nonces.get(sequence); }
  secretOf(sequence: number): Uint8Array | undefined { return this.#secrets.get(sequence); }

  get rules(): Map<string, AttributeRule> {
    const open = [...this.#entries].reverse().find((e) => e.type === "period-open");
    return new Map((open?.rules ?? []).map((r) => [r.attribute, r]));
  }

  /**
   * Where the period now open begins, or 0 when none is.
   *
   * A register is long-lived and a period is delimited by entries inside it,
   * because consistency proofs, the opening balance and any stock at all cross
   * the boundary. Everything period-scoped is therefore a window over one log
   * rather than a log of its own.
   */
  periodOpenedAt(): number {
    const open = [...this.#entries].reverse().find((e) => e.type === "period-open");
    if (!open) return 0;
    const closed = this.#entries.some(
      (e) => e.type === "period-close" && e.sequence > open.sequence);
    return closed ? 0 : open.sequence;
  }

  /** The window the last closed period covered, or undefined if none has closed. */
  lastClosedPeriod(): { readonly from: number; readonly to: number } | undefined {
    const close = [...this.#entries].reverse().find((e) => e.type === "period-close");
    if (!close) return undefined;
    const open = [...this.#entries].reverse().find(
      (e) => e.type === "period-open" && e.sequence < close.sequence);
    return { from: open?.sequence ?? 1, to: close.sequence };
  }

  // ---------------------------------------------------------------- the tree
  leaves(): Digest[] {
    return this.#entries.map((e) => {
      const n = this.#nonces.get(e.sequence);
      if (!n) throw new Error(`entry ${e.sequence} has no nonce`);
      return leafHash(n, hashableEntry(e));
    });
  }

  root(): Digest { return treeHash(this.leaves()); }

  head(): HeadStatement {
    return statement(this.id, this.root(), this.#entries.length, this.#now());
  }

  /**
   * The siblings a holder needs for its own entry, against a given tree size.
   *
   * The size matters: a proof is only valid against the head it was made for,
   * because siblings to the right cover regions that are still filling. Pairing
   * a proof built against the current tree with an older head produces
   * something that looks like a receipt and verifies against nothing.
   */
  proofFor(sequence: number, treeSize = this.#entries.length): Digest[] {
    if (sequence > treeSize) {
      throw new RefusedError("inclusion",
        `${this.idOf(sequence)} is not covered by a head of size ${treeSize}`);
    }
    return inclusionProof(this.leaves().slice(0, treeSize), sequence - 1);
  }

  // ------------------------------------------------------------- the holdings
  /**
   * What can still be drawn on for a given scope.
   *
   * Least-attributed first, so an unattributed sale consumes unattributed stock
   * before it starts eating certified holdings. Drawing proportionally across
   * what is left is the default, which is what keeps holdings a set rather than
   * a merged balance.
   */
  holdings(attribute: readonly string[] = []): Holding[] {
    const want = new Set(attribute);
    return this.#entries
      .filter((e) => (e.type === "inbound" || e.type === "genesis")
                     && [...want].every((a) => e.attribute.includes(a)))
      .map((e) => ({ entry: e, id: this.idOf(e.sequence),
                     available: (e.quantity ?? 0) - (this.#drawn.get(this.idOf(e.sequence)) ?? 0) }))
      .filter((h) => h.available > 1e-9)
      .sort((a, b) => a.entry.attribute.length - b.entry.attribute.length
                      || a.entry.sequence - b.entry.sequence);
  }

  available(attribute: readonly string[] = []): number {
    return this.holdings(attribute).reduce((a, h) => a + h.available, 0);
  }

  /**
   * Draw against holdings, or refuse.
   *
   * Two rules, and the order matters. Least-attributed tier first, so a sale
   * carrying no claim consumes plain stock before it starts eating certified
   * holdings: drawing certified material out under no attribute would destroy
   * the certification for nothing. Then proportionally within a tier, which is
   * what keeps holdings a set rather than a merged balance, so that no fusion
   * is the easy path and merging is what takes extra work.
   */
  #draw(attribute: readonly string[], quantity: number, what: string): ParentRef[] {
    const hs = this.holdings(attribute);
    const total = hs.reduce((a, h) => a + h.available, 0);
    if (total + 1e-9 < quantity) {
      throw new RefusedError("allocation-bound",
        `${what}: ${quantity} requested against ${round(total)} available` +
        (attribute.length ? ` for ${attribute.join(", ")}` : "") +
        ". Nothing ships until there is a holding to draw it from.");
    }

    // Under segregation the drawdown comes out of one lot, because the output
    // lot is an input lot or a part of one. The pro-rata spread below is mass
    // balance behaviour: it is the right default where quantities are fungible
    // and the wrong one where they are not, and leaving it to the caller to
    // pass an explicit parent would make the declared model advisory again.
    const segregated = attribute.some((a) => this.rules.get(a)?.custodyModel === "segregated");
    if (segregated) {
      const lot = hs.find((h) => h.available + 1e-9 >= quantity);
      if (!lot) {
        const largest = hs.reduce((a, h) => Math.max(a, h.available), 0);
        throw new RefusedError("custody-model",
          `${what}: ${attribute.join(", ")} is declared segregated and no single holding covers ` +
          `${quantity}. The largest is ${round(largest)}. Under segregation an allocation comes ` +
          `out of one lot, so this needs splitting across shipments or the model is wrong.`);
      }
      return [{ entry: lot.id, quantity }];
    }

    const tiers = new Map<string, Holding[]>();
    for (const h of hs) {
      const key = `${h.entry.attribute.length}:${[...h.entry.attribute].sort().join(",")}`;
      (tiers.get(key) ?? tiers.set(key, []).get(key)!).push(h);
    }
    const order = [...tiers.entries()].sort(
      (a, b) => Number(a[0].split(":")[0]) - Number(b[0].split(":")[0]) || a[0].localeCompare(b[0]));

    const parents: ParentRef[] = [];
    let left = quantity;
    for (const [, group] of order) {
      if (left <= 1e-9) break;
      const pool = group.reduce((a, h) => a + h.available, 0);
      const take = Math.min(left, pool);
      let placed = 0;
      group.forEach((h, i) => {
        const last = i === group.length - 1;
        const q = last ? round(take - placed) : round(take * h.available / pool);
        if (q > 1e-9) {
          parents.push({ entry: h.id, quantity: Math.min(q, round(h.available)) });
          placed = round(placed + q);
        }
      });
      left = round(left - take);
    }
    if (left > 1e-9) {
      throw new RefusedError("allocation-bound", `${what}: ${round(left)} could not be drawn`);
    }
    return parents;
  }

  // ------------------------------------------------------------- the appending
  /**
   * What the declared custody model forbids, at the point of writing.
   *
   * The model was declared on every rule, published in the facility record and
   * read nowhere, so a register would accept `segregated` and then do
   * mass-balance arithmetic without objecting. A declared model that nothing
   * enforces is a claim rather than a control, and it is the claim a reader
   * leans on hardest: the whole difference between "an equivalent quantity was
   * certified" and "this is the material" is which model applies.
   *
   * Two things are checkable here and both come from the design. Segregation
   * binds an allocation to a physical movement, so it needs the shipment
   * identifier that mass balance deliberately does without. And segregation
   * means the output lot is an input lot or a part of one, so drawing on two
   * holdings is commingling: it is the operation mass balance exists to permit
   * and the one segregation exists to forbid.
   */
  /**
   * The origins a drawdown carries, which depends on the declared custody model.
   *
   * Origin is a property of physical material and entitlement is an accounting
   * construct, so the two part company exactly where the custody model says
   * they do. Under segregation the output lot is an input lot, so it carries
   * that lot's origins and no others. Under mass balance the material was
   * blended, so what ships came out of the whole pool and carries every origin
   * in it, including ones that arrived under a different attribute or under
   * none.
   *
   * That second case is the one worth stating, because the lineage reading is
   * the tempting one and it is wrong: tracing the entitlement back through its
   * parents would let a certified line read clean while a contaminated
   * delivery sat in the unattributed pool it was physically blended with. The
   * set widens and never narrows, so one contaminated delivery reaches
   * everything the facility ships afterwards, which is the whole content of an
   * exclusion being all or nothing.
   */
  #originOf(attribute: readonly string[], parent: readonly ParentRef[]): string[] {
    const segregated = attribute.some((a) => this.rules.get(a)?.custodyModel === "segregated");
    const seen = new Set<string>();
    if (segregated) {
      for (const p of parent) {
        const e = this.#entries[Number(p.entry.split("#")[1]) - 1];
        for (const c of e?.origin ?? []) seen.add(c);
      }
      return [...seen].sort();
    }
    const from = this.periodOpenedAt();
    const unit = parent.length
      ? this.#entries[Number(parent[0]!.entry.split("#")[1]) - 1]?.unit
      : undefined;
    for (const e of this.#entries) {
      if (e.sequence <= from) continue;
      if (e.type !== "inbound" && e.type !== "genesis") continue;
      if (unit && e.unit !== unit) continue;
      for (const c of e.origin ?? []) seen.add(c);
    }
    return [...seen].sort();
  }

  #checkCustody(
    attribute: readonly string[], parent: readonly ParentRef[], shipmentId?: string,
  ): void {
    for (const a of attribute) {
      const rule = this.rules.get(a);
      if (!rule || rule.custodyModel !== "segregated") continue;
      if (!shipmentId) {
        throw new RefusedError("custody-model",
          `${a} is declared segregated, so an allocation names the movement it travelled on. ` +
          `Under mass balance the shipment and the entitlement come apart deliberately; under ` +
          `segregation they are the same thing.`);
      }
      if (parent.length > 1) {
        throw new RefusedError("custody-model",
          `${a} is declared segregated and this allocation draws on ${parent.length} holdings. ` +
          `Commingling is what mass balance permits and segregation forbids, so the output lot ` +
          `has to be one input lot or a part of one.`);
      }
    }
  }

  #append(partial: Omit<Entry, "register" | "sequence" | "recordedAt">): Entry {
    const entry: Entry = {
      register: this.id,
      sequence: this.#entries.length + 1,
      recordedAt: this.#now(),
      ...partial,
    };
    validateEntry(entry);
    for (const p of entry.parent ?? []) {
      const parent = this.#entries[Number(p.entry.split("#")[1]) - 1];
      if (!parent) throw new RefusedError("allocation-bound", `${p.entry} is not in this register`);
      if (TERMINAL.has(parent.type)) {
        throw new RefusedError("terminal-acquittal", `${p.entry} is terminal and cannot be drawn on`);
      }
      const drawn = (this.#drawn.get(p.entry) ?? 0) + p.quantity;
      if (drawn > (parent.quantity ?? 0) + 1e-9) {
        throw new RefusedError("allocation-bound",
          `${p.entry}: ${round(drawn)} drawn against a holding of ${parent.quantity}`);
      }
    }
    for (const p of entry.parent ?? []) {
      this.#drawn.set(p.entry, round((this.#drawn.get(p.entry) ?? 0) + p.quantity));
    }
    this.#entries.push(entry);
    this.#nonces.set(entry.sequence, this.#random(32));
    return entry;
  }

  /**
   * Replay one persisted entry.
   *
   * Deliberately a replay rather than a restore. The entry goes back through
   * the same validation and the same drawdown checks it faced when it was
   * written, so a file edited by hand fails to load instead of loading as a
   * valid register. Its nonce comes with it, because a leaf cannot be rebuilt
   * without the nonce it was salted with.
   */
  restore(entry: Entry, nonce?: Uint8Array, secret?: Uint8Array): Entry {
    if (entry.register !== this.id) {
      throw new RefusedError("append-only",
        `${entry.register}#${entry.sequence} does not belong to ${this.id}`);
    }
    if (entry.sequence !== this.#entries.length + 1) {
      throw new RefusedError("sequence-gapless",
        `expected sequence ${this.#entries.length + 1}, found ${entry.sequence}`);
    }
    const { register: _r, sequence: _s, recordedAt, ...rest } = entry;
    const appended = this.#append({ ...rest } as Omit<Entry, "register" | "sequence" | "recordedAt">);
    // #append stamps its own time; keep the one the entry was written with, or
    // the leaf will not rebuild.
    this.#entries[this.#entries.length - 1] = { ...appended, recordedAt };
    if (nonce) this.#nonces.set(entry.sequence, nonce);
    if (secret) this.#secrets.set(entry.sequence, secret);
    return this.#entries[this.#entries.length - 1]!;
  }

  // ------------------------------------------------------------ the operations
  /**
   * 1. Open a period, declaring the rules nothing else can infer.
   *
   * A register outlives its periods. Opening a second one is ordinary, and
   * what is refused is opening one while another is still open.
   */
  openPeriod(d: Declaration): Entry {
    if (this.periodOpenedAt() > 0) {
      throw new RefusedError("append-only", "this register already has an open period");
    }
    for (const r of d.rules) checkRule(r);
    return this.#append({
      type: "period-open", attribute: [], rules: d.rules,
      balancingPeriod: d.balancingPeriod,
      ...(d.witnesses ? { witnesses: d.witnesses } : {}),
      sumRootSchedule: d.sumRootSchedule ?? "period-close",
      ...(d.excludedOrigins ? { excludedOrigins: d.excludedOrigins } : {}),
      ...(d.emissionsMethod ? { emissionsMethod: d.emissionsMethod } : {}),
    });
  }

  /** 2. Issue: origination, where the attribute is created here. */
  issue(a: Common & {
    readonly sourceAssessment?: DocumentRef;
    /** Where this facility's own production comes from. */
    readonly origin?: readonly string[];
  }): Entry {
    this.#requireOpenPeriod("issue");
    return this.#append({
      type: "genesis", attribute: a.attribute ?? [], quantity: a.quantity,
      ...rest(a), ...(a.sourceAssessment ? { sourceAssessment: a.sourceAssessment } : {}),
      ...(a.origin?.length ? { origin: a.origin } : {}),
    });
  }

  /** 3. Receive: an inbound holding, which draws down nothing. */
  receive(a: Common & {
    readonly derivedFrom?: string;
    readonly shipmentId?: string;
    /**
     * The passport the delivery arrived with, bound by digest.
     *
     * The mirror of the seller binding the one it issued. Both books then
     * commit to the same document under their own witnessed heads, written by
     * parties sharing no key, which is what lets an auditor reproduce the
     * derived figure from either side's copy.
     */
    readonly passport?: DocumentRef;
    readonly event?: EventRef;
    /** Where the material came from, as the supplier's passport states it. */
    readonly origin?: readonly string[];
  }): Entry {
    this.#requireOpenPeriod("receive");
    return this.#append({
      type: "inbound", attribute: a.attribute ?? [], quantity: a.quantity, ...rest(a),
      ...(a.derivedFrom ? { derivedFrom: a.derivedFrom } : {}),
      ...(a.shipmentId ? { shipmentId: a.shipmentId } : {}),
      ...(a.passport ? { passport: a.passport } : {}),
      ...(a.event ? { event: a.event } : {}),
      ...(a.origin?.length ? { origin: a.origin } : {}),
    });
  }

  /**
   * 4. Allocate: assign entitlement to a counterparty.
   *
   * An allocation carrying a claim has to name the passport the claim comes
   * from, because a quality is a statement about a product rather than about
   * this entry. Use `allocateDerived` where the figure should come out of the
   * passport's fraction rather than being passed in.
   */
  /**
   * One physical movement, written as its scope entries in a single act.
   *
   * A movement produces several entries: one per attribute scope, and one per
   * unit, because a leaf carries one quantity and a total needs one unit. Those
   * siblings share everything that belongs to the movement rather than to a
   * quantity -- who it was with, the documents, where the material came from,
   * the despatch identifier -- and nothing held them together but the
   * convention that a caller would write the same values twice.
   *
   * It drifted, which is what this exists to stop: the concentrate line of an
   * arrival carried an origin and the carbon line beside it did not, and the
   * claim line cited the supplier's assessment while its sibling cited only the
   * despatch. Here the shared properties are derived once and stamped on every
   * line, so a line cannot carry its own and cannot disagree.
   *
   * It is an API guarantee and not a structural one: a book assembled by some
   * other implementation can still contain anything, which is why the audit
   * checks what a copy contains rather than trusting how it was made. That is
   * the division this design uses everywhere, and the movement is not given an
   * entry of its own because it already has a first-class representation in the
   * traceability event, and a second one inside the ledger would be a copy.
   */
  movement(m: {
    readonly kind: "inbound" | "allocation";
    readonly shipmentId: string;
    /** Shared. The other side of the movement, required when entitlement leaves. */
    readonly counterparty?: string;
    readonly passport?: DocumentRef;
    readonly event?: EventRef;
    readonly origin?: readonly string[];
    /** Shared evidence. A line may cite more, never less. */
    readonly evidence?: readonly EvidenceRef[];
    readonly lines: readonly {
      readonly attribute?: readonly string[];
      readonly quantity: number;
      readonly unit?: string;
      readonly massBasis?: string;
      /** Per line, because each scope draws on a different upstream entry. */
      readonly derivedFrom?: string;
      readonly from?: readonly ParentRef[];
      /** In addition to the movement's own, not instead of it. */
      readonly evidence?: readonly EvidenceRef[];
    }[];
  }): Entry[] {
    if (m.kind === "allocation" && !m.counterparty) {
      throw new RefusedError("allocation-bound",
        "a movement that allocates entitlement names who it went to");
    }
    const shared = {
      shipmentId: m.shipmentId,
      ...(m.passport ? { passport: m.passport } : {}),
      ...(m.event ? { event: m.event } : {}),
      ...(m.origin?.length ? { origin: m.origin } : {}),
    };
    return m.lines.map((l) => {
      const evidence = [...(m.evidence ?? []), ...(l.evidence ?? [])];
      const line = {
        attribute: l.attribute ?? [],
        quantity: l.quantity,
        ...(l.unit ? { unit: l.unit } : {}),
        ...(l.massBasis ? { massBasis: l.massBasis } : {}),
        ...(evidence.length ? { evidence } : {}),
        ...shared,
      };
      return m.kind === "inbound"
        ? this.receive({ ...line, ...(l.derivedFrom ? { derivedFrom: l.derivedFrom } : {}) })
        : this.allocate({ ...line, counterparty: m.counterparty!,
                          ...(l.from ? { from: l.from } : {}) });
    });
  }

  allocate(a: Common & {
    readonly counterparty: string;
    readonly shipmentId?: string;
    readonly from?: readonly ParentRef[];
    readonly passport?: DocumentRef;
    readonly event?: EventRef;
  }): Entry {
    this.#requireOpenPeriod("allocate");
    const attribute = a.attribute ?? [];
    const parent = a.from ?? this.#draw(attribute, a.quantity, "allocate");
    this.#checkCustody(attribute, parent, a.shipmentId);
    const origin = this.#originOf(attribute, parent);
    const e = this.#append({
      type: "allocation", attribute, quantity: a.quantity, parent,
      ...(origin.length ? { origin } : {}),
      counterparty: a.counterparty, ...rest(a),
      ...(a.shipmentId ? { shipmentId: a.shipmentId } : {}),
      ...(a.passport ? { passport: a.passport } : {}),
      ...(a.event ? { event: a.event } : {}),
    });
    this.#secrets.set(e.sequence, this.#random(32));
    return e;
  }

  /**
   * Allocate a movement, with the claimed share derived from the passport.
   *
   * The volume is what moved; the fraction is what the passport says of the
   * product. The attributed figure is their product, so it is recomputable by
   * anybody holding both documents rather than being a number only this
   * facility knows.
   *
   * One movement, two entries, where the fraction is less than one. Three
   * hundred tonnes leaving the gate is three hundred tonnes gone whatever
   * share of it carries a claim, so the rest of the volume is allocated
   * without the claim rather than left out of the book. The material balance
   * then sees the volume and the attribute balance sees the claim, and the
   * draw takes the certified stock for the claimed part and uncertified stock
   * for the remainder, which is what mass balance means.
   */
  allocateDerived(a: {
    readonly attribute: string;
    readonly volume: number;
    readonly fraction: number;
    readonly unit?: string;
    readonly massBasis?: string;
    readonly counterparty: string;
    readonly shipmentId?: string;
    readonly passport: DocumentRef;
    readonly event?: EventRef;
    readonly evidence?: readonly EvidenceRef[];
  }): DerivedAllocation {
    const quantity = attributedQuantity(a.fraction, a.volume);
    const common = {
      counterparty: a.counterparty,
      passport: a.passport,
      ...(a.unit ? { unit: a.unit } : {}),
      ...(a.massBasis ? { massBasis: a.massBasis } : {}),
      ...(a.shipmentId ? { shipmentId: a.shipmentId } : {}),
      ...(a.event ? { event: a.event } : {}),
      ...(a.evidence ? { evidence: a.evidence } : {}),
    };
    const claim = this.allocate({ ...common, attribute: [a.attribute], quantity });
    const rest = round(a.volume - quantity);
    if (rest <= 1e-9) return { claim };
    return { claim, remainder: this.allocate({ ...common, attribute: [], quantity: rest }) };
  }

  /**
   * Receive a movement, recording the volume and the share that carries a claim.
   *
   * The mirror of `allocateDerived`, and split the same way for the same
   * reason: a buyer that recorded only the attributed figure would have a
   * material balance short by the uncertified part of every delivery.
   */
  receiveDerived(a: {
    readonly attribute: string;
    readonly volume: number;
    readonly fraction: number;
    readonly unit?: string;
    readonly massBasis?: string;
    readonly derivedFrom?: string;
    /** The seller's own remainder entry, since each line points at its source. */
    readonly remainderFrom?: string;
    readonly shipmentId?: string;
    readonly evidence?: readonly EvidenceRef[];
    readonly passport?: DocumentRef;
    readonly event?: EventRef;
    readonly origin?: readonly string[];
  }): DerivedAllocation {
    const quantity = attributedQuantity(a.fraction, a.volume);
    const common = {
      ...(a.unit ? { unit: a.unit } : {}),
      ...(a.massBasis ? { massBasis: a.massBasis } : {}),
      ...(a.shipmentId ? { shipmentId: a.shipmentId } : {}),
      ...(a.evidence ? { evidence: a.evidence } : {}),
      // Both lines of a blended delivery came from the same places.
      ...(a.origin?.length ? { origin: a.origin } : {}),
      // Both lines of a blended delivery bind the same documents. The
      // unclaimed remainder came in the same shipment under the same passport,
      // and a book that bound them only to the claimed line would be unable to
      // show where the rest of the volume came from.
      ...(a.passport ? { passport: a.passport } : {}),
      ...(a.event ? { event: a.event } : {}),
    };
    const claim = this.receive({
      ...common, attribute: [a.attribute], quantity,
      ...(a.derivedFrom ? { derivedFrom: a.derivedFrom } : {}),
    });
    const rest = round(a.volume - quantity);
    if (rest <= 1e-9) return { claim };
    const from = a.remainderFrom ?? a.derivedFrom;
    return { claim, remainder: this.receive({
      ...common, attribute: [], quantity: rest, ...(from ? { derivedFrom: from } : {}),
    }) };
  }

  /** 5. Divide: split one holding into two, which keeps holdings a set. */
  divide(holding: string, quantity: number): Entry {
    this.#requireOpenPeriod("divide");
    const parent = this.#entries[Number(holding.split("#")[1]) - 1];
    if (!parent) throw new RefusedError("allocation-bound", `${holding} is not in this register`);
    return this.#append({
      type: "inbound", attribute: parent.attribute, quantity,
      ...(parent.unit ? { unit: parent.unit } : {}),
      ...(parent.massBasis ? { massBasis: parent.massBasis } : {}),
      parent: [{ entry: holding, quantity }],
    });
  }

  /** 6. Acquit: quantification stops here and the chain ends. */
  /**
   * Retire entitlement. Terminal: nothing is drawn from this again.
   *
   * It takes the same references an allocation does, and for a stronger reason.
   * An allocation is corroborated by the holder it went to, who keeps its own
   * entry and can contradict the seller. An acquittal goes to a party that
   * keeps no book by definition, so nobody downstream will ever contradict it.
   * That made it the thinnest line in the register and the only terminal one,
   * which is the combination a facility would reach for if it wanted
   * entitlement to disappear quietly. Goods still moved, so there is still a
   * despatch to name and a shipment identifier to carry.
   */
  acquit(a: Common & {
    readonly counterparty?: string;
    readonly shipmentId?: string;
    readonly passport?: DocumentRef;
    readonly event?: EventRef;
  }): Entry {
    this.#requireOpenPeriod("acquit");
    const attribute = a.attribute ?? [];
    return this.#append({
      type: "acquittal", attribute, quantity: a.quantity,
      parent: this.#draw(attribute, a.quantity, "acquit"),
      ...(a.counterparty ? { counterparty: a.counterparty } : {}),
      ...(a.shipmentId ? { shipmentId: a.shipmentId } : {}),
      ...(a.passport ? { passport: a.passport } : {}),
      ...(a.event ? { event: a.event } : {}),
      ...rest(a),
    });
  }

  /** 7. Write off: material lost, terminal and never allocatable. */
  writeOff(a: Common & { readonly reason: LossReason }): Entry {
    this.#requireOpenPeriod("write off");
    const attribute = a.attribute ?? [];
    return this.#append({
      type: "loss", attribute, quantity: a.quantity, reason: a.reason,
      parent: this.#draw(attribute, a.quantity, "write off"), ...rest(a),
    });
  }

  /** 8. Expire: unallocated balance at period close. */
  expire(a: Common): Entry {
    this.#requireOpenPeriod("expire");
    const attribute = a.attribute ?? [];
    return this.#append({
      type: "expiry", attribute, quantity: a.quantity,
      parent: this.#draw(attribute, a.quantity, "expire"), ...rest(a),
    });
  }

  /** 9. Correct: a superseding assessment, since a written entry is never rewritten. */
  correct(a: Common & { readonly sourceAssessment: DocumentRef }): Entry {
    this.#requireOpenPeriod("correct");
    return this.#append({
      type: "correction", attribute: a.attribute ?? [], quantity: a.quantity,
      sourceAssessment: a.sourceAssessment, ...rest(a),
    });
  }

  /**
   * 10. Close the period.
   *
   * Publishing the totals is the one moment anything about quantities becomes
   * public, and it happens once. A total republished after every allocation
   * could be differenced against the one before it, which hands an observer the
   * sales book one sale at a time.
   */
  closePeriod(): {
    readonly sumRoots: Entry[];
    readonly listCommitments: Entry[];
    readonly close: Entry;
  } {
    if (this.periodOpenedAt() === 0) {
      throw new RefusedError("append-only",
        this.#entries.some((e) => e.type === "period-open")
          ? "this period is already closed"
          : "this register has no open period to close");
    }
    const version = this.#nextSumRootVersion();

    const sumRoots: Entry[] = [];
    for (const [attribute, rule] of this.rules) {
      const built = this.sumTree(attribute, version);
      if (!built) continue;
      sumRoots.push(this.#append({
        type: "sum-root",
        attribute: [attribute],
        quantity: built.root.quantity,
        unit: rule.unit,
        sumRoot: {
          version,
          root: toHex(built.root.hash),
          total: built.root.quantity,
          leafCount: built.leaves.length,
          mapping: built.mapping,
          leafDigests: built.digests.map(toHex),
        },
      }));
    }

    // One per attribute, because the total that bounds a claim is the total
    // that arrived carrying that attribute, and a facility holding several
    // publishes several. The unattributed total is published too, as the
    // denominator a coverage figure is quoted against.
    const listCommitments: Entry[] = [];
    for (const attribute of [...this.rules.keys(), null]) {
      // One commitment per unit, not merely per attribute. The total is what a
      // claim is bounded by, and a total needs one unit: an unattributed scope
      // holding both tonnes of concentrate and megawatt hours of purchased
      // electricity was summing them into a number that measured nothing. That
      // only became reachable once a facility bought energy, which is the sort
      // of thing an unexercised path hides.
      for (const unit of this.#unitsInScope(attribute)) {
        const content = this.#inboundCommitment(attribute, unit);
        if (content.leafCount === 0) continue;
        listCommitments.push(this.#append({
          type: "list-commitment",
          attribute: attribute ? [attribute] : [],
          ...(content.unit ? { unit: content.unit } : {}),
          list: content,
        }));
      }
    }


    const close = this.#append({
      type: "period-close",
      attribute: [],
      closing: [...this.rules.keys()].map((attribute) => ({
        attribute,
        quantity: round(this.available([attribute])),
      })),
    });
    return { sumRoots, listCommitments, close };
  }

  /**
   * What the inbound side commits to: counts and an evidence profile, never a
   * supplier. A facility that admits three typed-in deliveries is making a
   * weaker claim than one that does not, and the weaker claim is the credible
   * one.
   */
  /** The distinct units an inbound scope was measured in, in first-seen order. */
  #unitsInScope(attribute: string | null): (string | undefined)[] {
    const from = this.periodOpenedAt();
    const seen: (string | undefined)[] = [];
    for (const e of this.#entries) {
      if (e.type !== "inbound" || e.sequence <= from) continue;
      const inScope = attribute === null
        ? e.attribute.length === 0
        : e.attribute.includes(attribute);
      if (inScope && !seen.includes(e.unit)) seen.push(e.unit);
    }
    return seen;
  }

  #inboundCommitment(attribute: string | null = null, unit?: string): ListContent {
    const from = this.periodOpenedAt();
    const inbound = this.#entries.filter(
      (e) => e.type === "inbound" && e.sequence > from
             && (unit === undefined || e.unit === unit)
             && (attribute === null
                 ? e.attribute.length === 0
                 : e.attribute.includes(attribute)));
    // The exclusion is over the whole pool, not over this commitment's scope.
    // Contamination is physical: a facility that took one delivery from an
    // excluded origin blended it into everything measured the same way, so an
    // attributed scope cannot be clean while the pool it sits in is not. An
    // earlier version of this computed it per scope, which made a certified
    // commitment read zero while the unattributed one beside it carried the
    // contaminated delivery, and that is precisely the claim the rule exists to
    // refuse. The figure is therefore identical on every commitment sharing a
    // unit, and it carries its own denominator so it cannot be read as a share
    // of the scope it appears on.
    const declared = this.#entries[this.periodOpenedAt() - 1]?.excludedOrigins;
    const pool = this.#entries.filter(
      (e) => e.type === "inbound" && e.sequence > from && e.unit === unitOf(inbound));
    const excluded = declared && pool.length
      ? {
          scheme: declared.scheme,
          quantity: round(pool
            .filter((e) => (e.origin ?? []).some((c) => declared.countries.includes(c)))
            .reduce((t, e) => t + (e.quantity ?? 0), 0)),
          pool: round(pool.reduce((t, e) => t + (e.quantity ?? 0), 0)),
        }
      : undefined;

    const profile = { signedEvent: 0, committedDocument: 0, uncommittedDocument: 0, typedIn: 0 };
    for (const e of inbound) {
      if (e.evidence?.some((v) => v.role === "event" && v.issuer)) profile.signedEvent += 1;
      else if (e.derivedFrom) profile.committedDocument += 1;
      else if (e.evidence?.length) profile.uncommittedDocument += 1;
      else profile.typedIn += 1;
    }
    const units = new Set(inbound.map((e) => e.unit).filter(Boolean));
    const bases = new Set(inbound.map((e) => e.massBasis).filter(Boolean));
    return {
      leafCount: inbound.length,
      sourceCount: new Set(inbound.map((e) => e.derivedFrom ?? `unevidenced:${e.sequence}`)).size,
      quantity: round(inbound.reduce((t, e) => t + (e.quantity ?? 0), 0)),
      ...(units.size === 1 ? { unit: [...units][0] as string } : {}),
      ...(bases.size === 1 ? { massBasis: [...bases][0] as string } : {}),
      evidenceProfile: profile,
      mapping: inbound.map((e, i) => ({ leaf: i + 1, sequence: e.sequence })),
      ...(excluded
        ? { excluded: { ...excluded, ...(units.size === 1 ? { unit: [...units][0] as string } : {}) } }
        : {}),
    };
  }

  // -------------------------------------------------------------- the sum tree
  /** The sum tree for one attribute, over its allocations in log order. */
  /**
   * The version a published sum root carries, read back from the entries.
   *
   * Kept as a derivation rather than a counter because a counter does not
   * survive a reload, and a sum tree rebuilt at the wrong version produces
   * digests that do not open and a path that folds to nothing.
   */
  #currentSumRootVersion(): number {
    return this.#entries.reduce(
      (v, e) => (e.type === "sum-root" && e.sumRoot ? Math.max(v, e.sumRoot.version) : v), 0);
  }

  #nextSumRootVersion(): number { return this.#currentSumRootVersion() + 1; }

  /**
   * The sequence a given sum-root version's period opens after.
   *
   * Versions run in order, so the version is the count of periods closed
   * before this one plus one, and the window starts at the matching
   * `period-open`. Rebuilt from the entries rather than remembered, for the
   * same reason the version is.
   */
  #periodWindowFor(version: number): { from: number; to: number } {
    const opens = this.#entries.filter((e) => e.type === "period-open");
    const closes = this.#entries.filter((e) => e.type === "period-close");
    return {
      from: opens[version - 1]?.sequence ?? 0,
      // Bounded at both ends once the period has closed. Without the upper
      // bound an entry appended afterwards would land inside a window whose
      // total is already public, and recomputing the tree would disagree with
      // the root everybody holds.
      to: closes[version - 1]?.sequence ?? Number.MAX_SAFE_INTEGER,
    };
  }

  /** Every operation but opening a period needs one to be open. */
  #requireOpenPeriod(operation: string): void {
    if (this.periodOpenedAt() > 0) return;
    throw new RefusedError("append-only",
      `${operation}: this register has no open period, so there are no rules to read it under`);
  }

  sumTree(attribute: string, atVersion?: number): {
    readonly leaves: SumNode[];
    readonly root: SumNode;
    readonly mapping: { leaf: number; sequence: number }[];
    readonly digests: Digest[];
    readonly scope: string;
  } | undefined {
    const rule = this.rules.get(attribute);
    if (!rule) return undefined;
    const version = atVersion ?? Math.max(this.#currentSumRootVersion(), 1);
    // One period's allocations, not the register's whole life. A register that
    // ran for three years would otherwise publish a total covering all of it
    // against a bound that covers one period.
    const { from, to } = this.#periodWindowFor(version);
    const allocations = this.#entries.filter(
      (e) => e.type === "allocation" && e.attribute.includes(attribute)
             && e.sequence > from && e.sequence < to);
    if (allocations.length === 0) return undefined;
    const scope = `${attribute}/${version}`;
    const digests = allocations.map((e) => {
      const secret = this.#secrets.get(e.sequence) ?? new Uint8Array(32);
      return leafDigest(leafNonce(secret, version),
                        { sequence: e.sequence, quantity: e.quantity ?? 0 }, scope);
    });
    const leaves: SumNode[] = allocations.map((e, i) => ({
      quantity: e.quantity ?? 0, hash: digests[i]!,
    }));
    return {
      leaves, root: buildSumTree(leaves), digests, scope,
      mapping: allocations.map((e, i) => ({ leaf: i + 1, sequence: e.sequence })),
    };
  }

  sumProofFor(attribute: string, sequence: number, atVersion?: number):
    { leaf: SumNode; index: number; proof: SumNode[] } | undefined {
    const built = this.sumTree(attribute, atVersion);
    if (!built) return undefined;
    const index = built.mapping.findIndex((m) => m.sequence === sequence);
    if (index < 0) return undefined;
    return { leaf: built.leaves[index]!, index, proof: sumInclusionProof(built.leaves, index) };
  }

  // ------------------------------------------------------------------ checking
  findings(): Finding[] { return check(this.#entries); }
  material() { return materialBalance(this.#entries); }
  attribute(a: string) { return attributeBalance(this.#entries, a); }

  toJSON(): string { return canonicalise(JSON.parse(JSON.stringify(this.#entries))); }
}

function rest(a: Common) {
  return {
    ...(a.unit ? { unit: a.unit } : {}),
    ...(a.massBasis ? { massBasis: a.massBasis } : {}),
    ...(a.evidence ? { evidence: a.evidence } : {}),
  };
}

/** The unit a scope is measured in, which is the pool it belongs to. */
function unitOf(entries: readonly Entry[]): string | undefined {
  return entries.find((e) => e.unit)?.unit;
}

function round(n: number): number {
  return Math.round(n * 1e6) / 1e6;
}
