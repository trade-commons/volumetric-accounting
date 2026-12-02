/**
 * Balances and invariants over one register.
 *
 * Everything here is checkable inside a single book, with no reference to
 * anything outside it, which is what makes it enforceable as entries are
 * written. The checks that need a counterparty's book, or physical
 * measurement, are not here and cannot be: they belong to the audit.
 */
import { TERMINAL, type AttributeRule, type Entry } from "./entry.js";

/** Units that measure mass. Anything else is not material and stays out of the material balance. */
export const MASS_UNITS: ReadonlySet<string> = new Set(["TNE", "KGM", "GRM", "LBR"]);

export interface Balance {
  readonly originated: number;
  readonly inbound: number;
  readonly allocated: number;
  readonly lost: number;
  readonly expired: number;
  readonly acquitted: number;
  /** What is left: everything in, less everything out. */
  readonly closing: number;
}

export interface Finding {
  readonly invariant: string;
  readonly entry?: string;
  readonly detail: string;
}

const ZERO: Balance = {
  originated: 0, inbound: 0, allocated: 0, lost: 0, expired: 0, acquitted: 0, closing: 0,
};

function add(b: Balance, e: Entry): Balance {
  const q = e.quantity ?? 0;
  switch (e.type) {
    case "genesis":    return { ...b, originated: b.originated + q, closing: b.closing + q };
    case "inbound":    return { ...b, inbound: b.inbound + q, closing: b.closing + q };
    case "allocation": return { ...b, allocated: b.allocated + q, closing: b.closing - q };
    case "loss":       return { ...b, lost: b.lost + q, closing: b.closing - q };
    case "expiry":     return { ...b, expired: b.expired + q, closing: b.closing - q };
    case "acquittal":  return { ...b, acquitted: b.acquitted + q, closing: b.closing - q };
    default:           return b;
  }
}

/** The material balance: every quantified entry measured in a mass unit, whatever it carries. */
export function materialBalance(entries: readonly Entry[]): Balance {
  return entries
    .filter((e) => e.unit !== undefined && MASS_UNITS.has(e.unit))
    .reduce(add, ZERO);
}

/** The balance for one attribute: every entry whose scope contains it. */
export function attributeBalance(entries: readonly Entry[], attribute: string): Balance {
  return entries.filter((e) => e.attribute.includes(attribute)).reduce(add, ZERO);
}

export function rulesOf(entries: readonly Entry[]): Map<string, AttributeRule> {
  // The period now open, or the last one closed. A register outlives its
  // periods and each one declares its own rules, so the first declaration is
  // the wrong one to read after the first close.
  const open = [...entries].reverse().find((e) => e.type === "period-open");
  return new Map((open?.rules ?? []).map((r) => [r.attribute, r]));
}

/**
 * Check what one book can be checked against on its own.
 *
 * Returns findings rather than throwing, because an auditor wants every
 * failure at once and a node wants to refuse one operation.
 */
export function check(entries: readonly Entry[]): Finding[] {
  const out: Finding[] = [];
  const rules = rulesOf(entries);
  const byId = new Map(entries.map((e) => [`${e.register}#${e.sequence}`, e]));

  // Allocation bound: the children of an entry do not exceed the entry.
  const drawn = new Map<string, number>();
  for (const e of entries) {
    for (const p of e.parent ?? []) {
      drawn.set(p.entry, (drawn.get(p.entry) ?? 0) + p.quantity);
      const parent = byId.get(p.entry);
      if (!parent) {
        out.push({ invariant: "allocation-bound", entry: `${e.register}#${e.sequence}`,
                   detail: `draws on ${p.entry}, which is not in this register` });
        continue;
      }
      if (TERMINAL.has(parent.type)) {
        out.push({ invariant: "terminal-acquittal", entry: `${e.register}#${e.sequence}`,
                   detail: `draws on ${p.entry}, which is terminal and cannot be drawn on` });
      }
    }
  }
  for (const [id, q] of drawn) {
    const parent = byId.get(id);
    if (parent && (parent.quantity ?? 0) + 1e-9 < q) {
      out.push({ invariant: "allocation-bound", entry: id,
                 detail: `${q} drawn against a holding of ${parent.quantity}` });
    }
  }

  // Stock-flow identity, per attribute and for the material as a whole.
  const material = materialBalance(entries);
  const closes = material.originated + material.inbound
    - material.allocated - material.lost - material.expired - material.acquitted;
  if (Math.abs(closes - material.closing) > 1e-9) {
    out.push({ invariant: "stock-flow", detail: `material balance does not close: ${closes} vs ${material.closing}` });
  }
  if (material.closing < -1e-9) {
    out.push({ invariant: "stock-flow", detail: `material closing balance is negative: ${material.closing}` });
  }

  for (const [attribute, rule] of rules) {
    const b = attributeBalance(entries, attribute);

    // Attribute conservation: what is claimed cannot exceed what was held.
    const available = b.originated + b.inbound - b.lost - b.expired;
    if (rule.direction === "benefit" && b.allocated + b.acquitted > available + 1e-9) {
      out.push({ invariant: "attribute-conservation", detail:
        `${attribute}: ${b.allocated + b.acquitted} claimed against ${available} held` });
    }

    // Overlay containment, for a mass-share attribute only. A burden is not a
    // share of the material and is not bounded by it.
    //
    // Worth being exact about what this can and cannot catch here. Because an
    // attributed entry is itself one of the material entries, the attributed
    // total can never exceed the material total by arithmetic, so containment
    // is structural in this entry model rather than something to test. The
    // failure it does catch is a modelling one: a mass-share attribute
    // denominated in something that is not a mass, which means it is not a
    // share of the material at all and its rule is wrong.
    //
    // Relabelling uncertified material as certified does not show up here. It
    // shows up as attribute conservation, because the claim then exceeds what
    // was ever held under that attribute.
    if (rule.kind === "mass-share") {
      if (!MASS_UNITS.has(rule.unit)) {
        out.push({ invariant: "overlay-containment", detail:
          `${attribute}: declared a share of the material but counted in ${rule.unit}` });
      }
      for (const e of entries) {
        if (e.attribute.includes(attribute) && e.unit && !MASS_UNITS.has(e.unit)) {
          out.push({ invariant: "overlay-containment", entry: `${e.register}#${e.sequence}`,
                     detail: `carries ${attribute}, a mass share, but is counted in ${e.unit}` });
        }
      }
    }

    // Full apportionment: a burden is distributed, never merely not exceeded.
    if (rule.direction === "burden") {
      const pool = b.originated + b.inbound;
      const out_ = b.allocated + b.acquitted + Math.max(b.closing, 0);
      if (Math.abs(pool - out_) > 1e-6) {
        out.push({ invariant: "full-apportionment", detail:
          `${attribute}: pool of ${pool} against ${out_} apportioned; a burden does not shrink with loss` });
      }
      if (b.lost > 0) {
        out.push({ invariant: "full-apportionment", detail:
          `${attribute}: ${b.lost} written off, but an emitted burden does not go to slag` });
      }
    }
  }

  // Non-material isolation: an input with no mass never enters the material balance.
  for (const e of entries) {
    if (e.unit && !MASS_UNITS.has(e.unit) && e.massBasis) {
      out.push({ invariant: "non-material-isolation", entry: `${e.register}#${e.sequence}`,
                 detail: `${e.unit} is not a mass unit but carries a massBasis` });
    }
  }

  // Sequences are gapless and monotonic, or entries have been removed.
  const seqs = entries.map((e) => e.sequence);
  for (let i = 1; i < seqs.length; i++) {
    if (seqs[i]! !== seqs[i - 1]! + 1) {
      out.push({ invariant: "append-only", detail: `sequence jumps ${seqs[i - 1]} -> ${seqs[i]}` });
    }
  }
  return out;
}
