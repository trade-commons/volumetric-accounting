/**
 * The entry model.
 *
 * An entry is a small object carrying one accounting fact and references
 * upward. Every entry in every book has the same shape; most fields are absent
 * on most types.
 */
import type { Json } from "./canonical.js";

export type EntryType =
  | "period-open"
  | "genesis"      // origination: the attribute is created here, bounded by an assessment
  | "capacity"     // an assessed ceiling on throughput, across every attribute at once
  | "inbound"
  | "allocation"
  | "acquittal"    // terminal: quantification stops here
  | "loss"         // terminal, never allocatable
  | "expiry"
  | "correction"
  | "period-close"
  | "sum-root"         // public by rule
  | "list-commitment"; // public by rule

/** Why a quantity left without being transferred to anybody. */
export type LossReason =
  | "process-loss" | "assay-revision" | "weighbridge-difference" | "spillage" | "other";

/** A quality is either a share of the material or a quantity attached to it. */
export type AttributeKind = "mass-share" | "burden";
export type Direction = "benefit" | "burden";
export type CustodyModel = "segregated" | "mass-balance" | "controlled-blending";
export type Apportionment = "elective" | "proportional" | "causal";

export interface AttributeRule {
  readonly attribute: string;
  readonly kind: AttributeKind;
  readonly direction: Direction;
  readonly custodyModel: CustodyModel;
  readonly apportionment: Apportionment;
  /** The unit this attribute is counted in, which need not be the material's. */
  readonly unit: string;
  /**
   * Where this rule comes from.
   *
   * A scheme says how its own entitlement may be allocated; a facility
   * operating under it has no latitude. Citing the criterion makes the
   * declaration a checkable claim about which rule applies rather than a
   * preference, which is what it would read as otherwise.
   */
  readonly referenceCriteria?: string;
}

/**
 * Whether a rule declaration is coherent, before a period opens on it.
 *
 * These are the design's own statements and none of them was enforced. They
 * belong at declaration time rather than at allocation, because an incoherent
 * rule set is not a bad entry, it is a period that should never have opened:
 * every figure struck under it would be uninterpretable in the same way.
 */
export function checkRule(r: AttributeRule): void {
  // A burden may never be elective. Choosing where to put your emissions is how
  // a low-carbon product and an unlabelled high-carbon one leave the same
  // furnace, so a burden is proportional, or causal where the sub-process is
  // genuinely separable.
  if (r.direction === "burden" && r.apportionment === "elective") {
    throw new EntryError(
      `${r.attribute}: a burden cannot be apportioned electively. Choosing which output carries ` +
      `an emission is how a low-carbon product and an unlabelled high-carbon one leave the same ` +
      `furnace. Use proportional, or causal where the sub-process is separable.`);
  }
  // Elective apportionment is a property of mass balance. Under segregation
  // there is nothing to elect, since the attribute travels with the physical
  // lot; under controlled blending the ratio is declared, which is what makes
  // it controlled.
  if (r.apportionment === "elective" && r.custodyModel !== "mass-balance") {
    throw new EntryError(
      `${r.attribute}: elective apportionment belongs to mass balance, not to ` +
      `${r.custodyModel}. Under segregation the attribute travels with the lot and there is ` +
      `nothing to elect; under controlled blending the ratio is declared, which is what makes ` +
      `it controlled.`);
  }
}

export interface EvidenceRef {
  readonly role: "despatch-advice" | "weighbridge-ticket" | "assay-certificate"
    | "assessment" | "event" | "other";
  readonly digestMultibase: string;
  readonly locator?: string;
  readonly mediaType?: string;
  readonly retrievedAt?: string;
  readonly issuer?: string;
}

/**
 * A document this entry depends on, bound by digest.
 *
 * The identifier says where to look and the digest says what was meant. Without
 * the digest a passport can be reissued at the same address with a different
 * fraction, and every figure derived from it changes underneath the entry that
 * relied on it.
 */
export interface DocumentRef {
  readonly id: string;
  readonly digestMultibase: string;
}

/**
 * A document this entry accompanies, named only.
 *
 * For a document that travels rather than being published, where both parties
 * keep a copy and neither can alter the other's. See `Entry.event` for why that
 * distinction decides whether a digest belongs here.
 */
export interface EventRef {
  readonly id: string;
}

export interface ParentRef {
  readonly entry: string;
  readonly quantity: number;
}

/** The public content of a sum-root entry. Published once per balancing period. */
export interface SumRootContent {
  readonly version: number;
  readonly root: string;
  readonly total: number;
  readonly leafCount: number;
  /** Which log entry each leaf stands for: what makes an omission provable. */
  readonly mapping: readonly { readonly leaf: number; readonly sequence: number }[];
  /** One salted digest per leaf, so a holder can confirm its own committed quantity. */
  readonly leafDigests: readonly string[];
}

/** The public content of a list-commitment entry: counts, never identities. */
/**
 * The public content of a list-commitment entry. Published once per period.
 *
 * Deliberately no root. An earlier design made this a second derived tree over
 * the inbound entries, matching the sum tree, so a supplier could fold an
 * inclusion proof to a published root and confirm its delivery was counted.
 * That was dropped: an inclusion proof shows presence and cannot establish a
 * count, so a facility writing two inbound entries against one delivery would
 * answer truthfully about the first and say nothing about the second, leaving
 * double counting an auditor's check either way. Both benefits that survive,
 * a committed denominator for coverage and a fixed input set for the auditor,
 * come from the total sitting in a witnessed entry.
 *
 * So the integrity of this content comes from the entry being a leaf of the
 * log, like every other entry. `mapping` and `leafCount` name the inbound
 * entries the figures were struck over; they do not describe a tree. Adding a
 * root here would be reviving a structure that was considered and rejected.
 */
export interface ListContent {
  readonly leafCount: number;
  readonly sourceCount: number;
  /**
   * Total inbound in scope, on the same basis as what is issued against it.
   *
   * Without it a coverage figure quotes a denominator the facility chose at
   * the moment of publication and can choose differently next time. Committed
   * per period and witnessed, the denominator is fixed before any claim is
   * made against it, and the cap check becomes arithmetic over two published
   * numbers.
   */
  readonly quantity?: number;
  readonly unit?: string;
  readonly massBasis?: string;
  readonly evidenceProfile: {
    readonly signedEvent: number;
    readonly committedDocument: number;
    readonly uncommittedDocument: number;
    readonly typedIn: number;
  };
  readonly mapping: readonly { readonly leaf: number; readonly sequence: number }[];
  /**
   * How much of this arrived from the scheme's excluded set.
   *
   * The whole exclusion claim, in one number. The set is named by reference
   * rather than enumerated, so no sourcing geography leaks, and the figure is
   * normally zero. It is not an attribute and is not allocated: one
   * contaminated input and no output is clean, so what matters is a property of
   * everything that arrived rather than a quantity to apportion.
   *
   * De minimis needs nothing extra. Publish the quantity and let the scheme's
   * threshold decide conformance, rather than compiling the threshold in here.
   */
  readonly excluded?: {
    readonly scheme: string;
    readonly quantity: number;
    /**
     * Everything measured this way that arrived, which is what the quantity is
     * a share of.
     *
     * The exclusion is over the pool and not over this commitment's scope, so
     * the figure is the same on every commitment sharing a unit. Without the
     * denominator a reader would take it as a share of the scope it appears on,
     * which is the misreading the rule exists to prevent.
     */
    readonly pool: number;
    readonly unit?: string;
  };
}

export interface Entry {
  readonly type: EntryType;
  readonly register: string;
  readonly sequence: number;
  readonly recordedAt: string;
  /** The set of qualities this quantity carries; empty for plain material. */
  readonly attribute: readonly string[];
  readonly quantity?: number;
  readonly unit?: string;
  readonly massBasis?: string;
  readonly parent?: readonly ParentRef[];
  readonly derivedFrom?: string;
  /**
   * The assessment that bounds what was originated here, bound by digest.
   *
   * A bare identifier would be the one loose reference in a register where
   * every other document is bound: a buyer downstream binds this same
   * credential by digest when it travels, so the origin naming it loosely and
   * everyone after naming it tightly is the wrong way round. An assessment is
   * published at an address its issuer controls, like a passport, so the same
   * argument applies to it.
   */
  readonly sourceAssessment?: DocumentRef;
  readonly counterparty?: string;
  readonly shipmentId?: string;
  readonly reason?: LossReason;
  /** The passport this entry takes its qualities from, bound by digest. */
  readonly passport?: DocumentRef;
  /**
   * The movement this entry accompanies, named but not bound by digest.
   *
   * The passport is published at a resolvable address, so the issuer can
   * replace it in place with a kinder fraction and every figure derived from it
   * changes underneath. That is what its digest defends against. An event is
   * never published: it is handed over, both parties keep a copy, and the
   * issuer cannot alter the holder's. The attack the digest exists to stop does
   * not arise.
   *
   * Binding it by digest was also circular. The event carries the volumetric
   * proof, the proof carries this entry, and the entry bound the event, so the
   * digest could only ever be of the event before its proof was attached --
   * a document no party ever holds, and unverifiable by anyone. What ties the
   * two together instead is the high-entropy shipment identifier on both
   * sides, the counterparty this entry names, and the arithmetic: the credited
   * quantity is the passport's fraction times the event's volume, so handing
   * over a different event fails that check. The holder binds the document it
   * actually received, complete with its proof, in `evidence`.
   */
  readonly event?: EventRef;
  readonly evidence?: readonly EvidenceRef[];
  /**
   * Where the material in this entry came from, as country codes.
   *
   * A set rather than a value, because a blended holding came from several
   * places and saying otherwise would be the thing this field exists to catch.
   * It travels: a mine's own production carries its country, and an allocation
   * carries the union of the origins it drew on, so the set widens downstream
   * and never narrows.
   *
   * Only the exclusion is safely published. The set itself is sourcing
   * geography, and in a concentrated chain a country names the supplier, so it
   * stays in the book and the commitment publishes one number against it.
   */
  readonly origin?: readonly string[];
  readonly nonce?: string;
  /** Declarations, on `period-open` only. */
  readonly rules?: readonly AttributeRule[];
  readonly balancingPeriod?: { readonly from: string; readonly to: string };
  readonly witnesses?: readonly string[];
  readonly sumRootSchedule?: "period-close" | "fixed-interval";
  /** Origins the scheme excludes, on `period-open` only. Never published. */
  readonly excludedOrigins?: {
    readonly scheme: string;
    readonly countries: readonly string[];
  };
  readonly emissionsMethod?: "location-based" | "market-based";
  /** On `sum-root` only, and public by rule. */
  readonly sumRoot?: SumRootContent;
  /** On `list-commitment` only, and public by rule. */
  readonly list?: ListContent;
  /** On `period-close` only. */
  readonly closing?: readonly { readonly attribute: string; readonly quantity: number }[];
}

/** Entry types that reduce a holding without transferring it to a counterparty. */
export const TERMINAL: ReadonlySet<EntryType> = new Set(["acquittal", "loss", "expiry"]);

/** Entry types that declare rather than move a quantity. */
export const DECLARATIVE: ReadonlySet<EntryType> = new Set([
  "period-open", "period-close", "capacity", "sum-root", "list-commitment",
]);

/** Entry types whose content is public by rule. */
export const PUBLIC: ReadonlySet<EntryType> = new Set(["sum-root", "list-commitment"]);

/** Entry types that move a quantity and therefore need one. */
export const QUANTIFIED: ReadonlySet<EntryType> = new Set([
  "genesis", "inbound", "allocation", "acquittal", "loss", "expiry", "correction",
]);

export class EntryError extends Error {}

/** Structural checks, before anything is hashed. */
/**
 * The attributed quantity, from the passport's fraction and the volume moved.
 *
 * Derived rather than asserted, so that anybody holding both documents can
 * recompute it. The register still has to materialise the figure, because a sum
 * tree has to sum something, but it materialises this.
 */
export function attributedQuantity(fraction: number, volume: number): number {
  if (!(fraction >= 0 && fraction <= 1)) {
    throw new EntryError(`a mass fraction of ${fraction} is not a fraction`);
  }
  if (!(volume >= 0) || !Number.isFinite(volume)) {
    throw new EntryError(`a volume of ${volume} cannot carry a claim`);
  }
  return Math.round(fraction * volume * 1e6) / 1e6;
}

/**
 * Check an entry's figure against the documents it claims to derive from.
 *
 * Returns the discrepancy rather than a boolean, because an auditor wants to
 * see how far out it is and by what.
 */
export function checkDerivation(
  e: Entry,
  documents: { readonly passportDigest?: string; readonly eventId?: string;
               readonly fraction?: number; readonly volume?: number },
): string[] {
  const out: string[] = [];
  const where = `${e.register}#${e.sequence}`;
  if (documents.passportDigest && e.passport
      && e.passport.digestMultibase !== documents.passportDigest) {
    out.push(`${where}: binds passport ${e.passport.digestMultibase.slice(0, 12)}, ` +
             `offered ${documents.passportDigest.slice(0, 12)}: not the document it relied on`);
  }
  if (documents.eventId && e.event && e.event.id !== documents.eventId) {
    out.push(`${where}: names event ${e.event.id}, offered ${documents.eventId}`);
  }
  if (documents.fraction !== undefined && documents.volume !== undefined) {
    const expected = attributedQuantity(documents.fraction, documents.volume);
    if (Math.abs(expected - (e.quantity ?? 0)) > 1e-6) {
      out.push(`${where}: carries ${e.quantity}, but ${documents.fraction} of ` +
               `${documents.volume} is ${expected}`);
    }
  }
  return out;
}

export function validateEntry(e: Entry): void {
  const where = `${e.register}#${e.sequence}`;
  if (!Number.isInteger(e.sequence) || e.sequence < 1) {
    throw new EntryError(`${where}: sequence must be a positive integer`);
  }
  if (QUANTIFIED.has(e.type)) {
    if (typeof e.quantity !== "number" || !Number.isFinite(e.quantity)) {
      throw new EntryError(`${where}: a ${e.type} needs a finite quantity`);
    }
    if (e.quantity < 0) {
      throw new EntryError(`${where}: negative quantity, which could cancel a sibling subtree`);
    }
    if (!e.unit) throw new EntryError(`${where}: a quantity without a unit means nothing`);
  }
  if (e.type === "allocation" && e.attribute.length > 0 && !e.passport) {
    throw new EntryError(
      `${where}: allocates a claim without naming the passport it comes from. ` +
      `A quality is a statement about a product, not about this entry.`);
  }
  if (e.passport && !e.passport.digestMultibase) {
    throw new EntryError(`${where}: a passport reference without a digest can be substituted`);
  }
  if (e.event && !e.event.id) {
    throw new EntryError(`${where}: an event reference has to name the event`);
  }
  if (e.type === "allocation" && !e.counterparty) {
    throw new EntryError(`${where}: an allocation assigns entitlement, so it names a counterparty`);
  }
  if (e.type === "inbound" && e.parent?.length) {
    throw new EntryError(`${where}: an inbound creates a holding and draws down nothing`);
  }
  if (e.type === "loss" && !e.reason) {
    throw new EntryError(`${where}: a loss states why, or a recovery rate cannot be read from the book`);
  }
  if (e.type === "sum-root" && !e.sumRoot) {
    throw new EntryError(`${where}: a sum root publishes a root, a total, a mapping and a digest row`);
  }
  if (e.type === "list-commitment" && !e.list) {
    throw new EntryError(`${where}: a list commitment publishes counts and an evidence profile`);
  }
  if (e.type === "period-open" && !e.rules?.length) {
    throw new EntryError(`${where}: a period declares its rules, none of which can be inferred later`);
  }
  for (const p of e.parent ?? []) {
    if (!(p.quantity > 0)) throw new EntryError(`${where}: drawdown on ${p.entry} must be positive`);
  }
  const seen = new Set(e.attribute);
  if (seen.size !== e.attribute.length) {
    throw new EntryError(`${where}: an attribute is repeated`);
  }
}

/** The object that gets canonicalised and hashed: the entry without its nonce. */
export function hashableEntry(e: Entry): Json {
  const { nonce: _nonce, ...rest } = e;
  return JSON.parse(JSON.stringify(rest)) as Json;
}
