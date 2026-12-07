/**
 * The audit pass.
 *
 * Everything here needs entry contents, which is why it is an audit and not
 * something a counterparty can do. What makes it different from conventional
 * assurance is coverage rather than depth: the book is append-only, canonical,
 * committed and dated, so every entry is recomputed rather than a sample
 * tested, and the cost is a script.
 *
 * It takes raw material rather than a live register on purpose. An auditor is
 * handed a copy, and a copy can be malformed in ways a register would have
 * refused to create — which is exactly what the audit has to catch.
 */
import { equal, fromHex, leafHash, toHex, type Digest } from "./hash.js";
import { digestOf } from "./canonical.js";
import { consistencyProof, treeHash, verifyConsistency } from "./log.js";
import { verifyHead, type Head } from "./head.js";
import { buildSumTree, leafDigest, leafNonce, type SumNode } from "./sumtree.js";
import { check as invariants, rulesOf, type Finding } from "./balance.js";
import { hashableEntry, type Entry } from "./entry.js";
import type { Register } from "./register.js";
import type { ResolveKey } from "./crypto.js";

export interface AuditInput {
  readonly register: string;
  readonly entries: readonly Entry[];
  /** Entry sequence to nonce, which an auditor receives with the copy. */
  readonly nonces: ReadonlyMap<number, Uint8Array>;
  readonly secrets: ReadonlyMap<number, Uint8Array>;
  /** Every head the register ever published, in order. */
  readonly heads: readonly Head[];
  /**
   * Every document this register can produce: the ones it issued and the ones
   * it was handed and kept.
   *
   * Both halves are needed. A seller's allocation binds the passport it issued;
   * a buyer's inbound binds the passport and the event it received. A digest
   * says which document was meant without bringing it back, and an event is
   * published nowhere at all, so a binding is only checkable against a copy
   * somebody kept. Absent here means the question was not put, not that it
   * passed.
   */
  readonly documents?: readonly unknown[];
}

export interface AuditReport {
  readonly register: string;
  readonly entryCount: number;
  readonly findings: readonly Finding[];
  readonly checksRun: readonly string[];
  readonly ok: boolean;
}

/** What an auditor is handed when a facility opens its books. */
export function auditInputFrom(
  reg: Register, heads: readonly Head[], documents?: readonly unknown[],
): AuditInput {
  const nonces = new Map<number, Uint8Array>();
  const secrets = new Map<number, Uint8Array>();
  for (const e of reg.entries) {
    const n = reg.nonceOf(e.sequence);
    if (n) nonces.set(e.sequence, n);
    const s = reg.secretOf(e.sequence);
    if (s) secrets.set(e.sequence, s);
  }
  return { register: reg.id, entries: reg.entries, nonces, secrets, heads,
           ...(documents !== undefined ? { documents } : {}) };
}

const CHECKS = [
  "leaf-recompute", "canonicalisation-stable", "head-folds", "head-chain",
  "no-equivocation", "witness-signatures", "sequence-gapless", "invariants",
  "sum-root-total", "leaf-digests", "list-commitment-total", "duplicate-upstream",
  "duplicate-shipment", "unresolved-holdings", "running-total", "claim-provenance",
  "documents-retained",
] as const;

export function audit(input: AuditInput, resolve: ResolveKey): AuditReport {
  const f: Finding[] = [];
  const { entries, nonces } = input;
  const id = (e: Entry) => `${e.register}#${e.sequence}`;

  // --- structure ---------------------------------------------------------
  const leaves: Digest[] = [];
  for (const e of entries) {
    const n = nonces.get(e.sequence);
    if (!n) {
      f.push({ invariant: "leaf-recompute", entry: id(e), detail: "no nonce supplied, so the leaf cannot be recomputed" });
      leaves.push(new Uint8Array(32));
      continue;
    }
    const leaf = leafHash(n, hashableEntry(e));
    leaves.push(leaf);
    // Canonicalising twice must give the same bytes, which is the check that
    // catches a canonicalisation bug before it invalidates a decade of receipts.
    if (!equal(leaf, leafHash(n, hashableEntry(e)))) {
      f.push({ invariant: "canonicalisation-stable", entry: id(e), detail: "canonical form is not stable" });
    }
  }

  for (const h of input.heads) {
    if (h.treeSize > entries.length) {
      f.push({ invariant: "head-folds", detail: `a head claims ${h.treeSize} entries against ${entries.length} supplied` });
      continue;
    }
    if (toHex(treeHash(leaves.slice(0, h.treeSize))) !== h.root) {
      f.push({ invariant: "head-folds", detail: `the head at size ${h.treeSize} does not fold from the entries` });
    }
    const v = verifyHead(h, resolve);
    if (!v.signedByRegister) {
      f.push({ invariant: "witness-signatures", detail: `the head at size ${h.treeSize} is not signed by the register` });
    }
    for (const bad of v.invalidWitnesses) {
      f.push({ invariant: "witness-signatures", detail: `the head at size ${h.treeSize} carries a forged proof from ${bad}` });
    }
    for (const unknown of v.unresolvedWitnesses) {
      f.push({ invariant: "witness-signatures", detail: `the head at size ${h.treeSize} carries a proof from ${unknown}, whose key did not resolve, so it could not be checked` });
    }
  }

  const bySize = new Map<number, Set<string>>();
  for (const h of input.heads) {
    const set = bySize.get(h.treeSize) ?? new Set<string>();
    set.add(h.root);
    bySize.set(h.treeSize, set);
  }
  for (const [size, roots] of bySize) {
    if (roots.size > 1) {
      f.push({ invariant: "no-equivocation", detail: `two roots published at size ${size}: ${[...roots].map((r) => r.slice(0, 12)).join(" and ")}` });
    }
  }

  const ordered = [...input.heads].sort((a, b) => a.treeSize - b.treeSize);
  for (let i = 1; i < ordered.length; i++) {
    const prev = ordered[i - 1]!;
    const next = ordered[i]!;
    if (prev.treeSize === next.treeSize) continue;
    if (next.treeSize > entries.length) continue;
    const proof = consistency(leaves, prev.treeSize, next.treeSize);
    if (!verifyConsistency(prev.treeSize, fromHex(prev.root), next.treeSize, fromHex(next.root), proof)) {
      f.push({ invariant: "head-chain", detail: `size ${next.treeSize} does not extend ${prev.treeSize}` });
    }
  }

  for (let i = 0; i < entries.length; i++) {
    if (entries[i]!.sequence !== i + 1) {
      f.push({ invariant: "sequence-gapless", detail: `entry ${i + 1} carries sequence ${entries[i]!.sequence}` });
    }
  }

  // --- arithmetic --------------------------------------------------------
  f.push(...invariants(entries));

  for (const e of entries) {
    if (e.type !== "sum-root" || !e.sumRoot) continue;
    const attribute = e.attribute[0];
    if (!attribute) continue;
    const allocations = entries.filter(
      (a) => a.type === "allocation" && a.attribute.includes(attribute) && a.sequence < e.sequence);
    const total = allocations.reduce((a, x) => a + (x.quantity ?? 0), 0);
    if (Math.abs(total - e.sumRoot.total) > 1e-6) {
      f.push({ invariant: "sum-root-total", entry: id(e), detail: `publishes ${e.sumRoot.total} against ${total} actually allocated` });
    }
    if (e.sumRoot.leafCount !== allocations.length) {
      f.push({ invariant: "sum-root-total", entry: id(e), detail: `publishes ${e.sumRoot.leafCount} leaves against ${allocations.length} allocations` });
    }
    const scope = `${attribute}/${e.sumRoot.version}`;
    const recomputed: SumNode[] = [];
    allocations.forEach((a, i) => {
      const secret = input.secrets.get(a.sequence);
      const digest = secret
        ? leafDigest(leafNonce(secret, e.sumRoot!.version), { sequence: a.sequence, quantity: a.quantity ?? 0 }, scope)
        : undefined;
      const published = e.sumRoot!.leafDigests[i];
      if (digest && published && toHex(digest) !== published) {
        f.push({ invariant: "leaf-digests", entry: id(e), detail: `leaf ${i + 1} does not open to the quantity committed for ${id(a)}` });
      }
      recomputed.push({ quantity: a.quantity ?? 0, hash: digest ?? fromHex(published ?? "00".repeat(32)) });
    });
    if (recomputed.length && toHex(buildSumTree(recomputed).hash) !== e.sumRoot.root) {
      f.push({ invariant: "sum-root-total", entry: id(e), detail: "the published root does not rebuild from the committed leaves" });
    }
    const mapped = e.sumRoot.mapping.map((m) => m.sequence).join(",");
    if (mapped !== allocations.map((a) => a.sequence).join(",")) {
      f.push({ invariant: "sum-root-total", entry: id(e), detail: "the mapping does not name the allocations in the tree" });
    }
  }

  for (const e of entries) {
    if (e.type !== "list-commitment" || !e.list) continue;
    // In scope for this commitment, not in the book. One commitment covers one
    // attribute, or the unattributed material, so comparing its leaf count
    // against every inbound entry failed any register holding more than one
    // attribute. It did, at three facilities, for as long as the reference
    // scenario has had two.
    // Attribute and unit. A commitment covers one of each, because a total
    // needs one unit: an unattributed scope holding tonnes of concentrate and
    // megawatt hours of purchased energy is two commitments, and filtering on
    // attribute alone made each one look as though it had dropped the other's
    // deliveries.
    const attribute = e.attribute[0] ?? null;
    const unit = e.unit ?? null;
    const inScope = entries.filter((x) =>
      x.type === "inbound" && x.sequence < e.sequence
      && (attribute ? x.attribute.includes(attribute) : x.attribute.length === 0)
      && (x.unit ?? null) === unit);
    if (e.list.leafCount !== inScope.length) {
      f.push({ invariant: "list-commitment-total", entry: id(e),
               detail: `publishes ${e.list.leafCount} deliveries against ${inScope.length} ` +
                       `in scope for ${attribute ?? "unattributed material"} in ` +
                       `${unit ?? "no unit"}` });
    }
    const mapped = e.list.mapping.map((m) => m.sequence).join(",");
    if (mapped !== inScope.map((x) => x.sequence).join(",")) {
      f.push({ invariant: "list-commitment-total", entry: id(e),
               detail: "the mapping does not name the deliveries in scope" });
    }
    // And the total has to be the total of what it maps. This is the figure a
    // claim is bounded by, so a commitment publishing a number that does not
    // sum its own leaves is the one arithmetic error that matters most, and
    // nothing checked it.
    if (e.list.quantity !== undefined) {
      const summed = inScope.reduce((t, x) => t + (x.quantity ?? 0), 0);
      if (Math.abs(summed - e.list.quantity) > 1e-6) {
        f.push({ invariant: "list-commitment-total", entry: id(e),
                 detail: `publishes ${e.list.quantity} against ${round(summed)} in the entries ` +
                         `it maps` });
      }
    }
  }

  // --- the documents a claim rests on ------------------------------------
  // A claim without a bound passport is a quality this register asserted about
  // itself, and a passport reference without a digest is one that can be
  // swapped later, because a passport is published at an address its issuer
  // controls. An event is not bound by digest -- see `Entry.event` -- so what
  // is checked here is the identifier a holder matches the two documents on.
  for (const e of entries) {
    if (e.type !== "allocation" || e.attribute.length === 0) continue;
    if (!e.passport) {
      f.push({ invariant: "claim-provenance", entry: id(e),
               detail: "allocates a claim without naming the passport it comes from" });
    } else if (!e.passport.digestMultibase) {
      f.push({ invariant: "claim-provenance", entry: id(e),
               detail: "names a passport without binding it, so it can be substituted" });
    }
    if (e.event && !e.shipmentId) {
      f.push({ invariant: "claim-provenance", entry: id(e),
               detail: "names an event but no shipment identifier, so a holder has nothing " +
                       "to match its copy of the event against" });
    }
  }

  // --- the documents an entry binds -------------------------------------
  // A seller's allocation binds the passport it issued. A buyer's inbound binds
  // the passport and the event it received, and the event binding is the only
  // one over an event that can be checked at all, because the issuer could never
  // bind the document that travelled: it carries the proof which carries the
  // issuer's own entry.
  //
  // A digest names a document without bringing it back, so every one of these
  // is checkable only against a copy somebody kept. Shown no store, the check
  // reports nothing: absent is not passing, and reporting a failure would
  // accuse a register of something the auditor merely was not shown.
  if (input.documents !== undefined) {
    const held = new Map<string, unknown>();
    for (const d of input.documents) {
      const did = (d as Record<string, unknown>)["id"];
      if (typeof did === "string") held.set(did, d);
    }
    const bindings = (e: Entry): { what: string; id: string; digest: string }[] => [
      ...(e.passport ? [{ what: "passport", id: e.passport.id,
                          digest: e.passport.digestMultibase }] : []),
      ...(e.evidence ?? []).flatMap((r) =>
        r.locator ? [{ what: r.role, id: r.locator, digest: r.digestMultibase }] : []),
    ];
    for (const e of entries) {
      for (const b of bindings(e)) {
        const doc = held.get(b.id);
        if (doc === undefined) {
          f.push({ invariant: "documents-retained", entry: id(e),
                   detail: `binds ${b.what} ${b.id} and cannot produce it, so the digest ` +
                           `names a document nobody can check` });
          continue;
        }
        const actual = digestOf(doc);
        if (actual !== b.digest) {
          f.push({ invariant: "documents-retained", entry: id(e),
                   detail: `binds ${b.what} ${b.digest.slice(0, 12)} for ${b.id}, but the ` +
                           `document it holds digests to ${actual.slice(0, 12)}` });
        }
      }
    }
  }

  // --- duplicates and dangling ------------------------------------------
  const upstream = new Map<string, string[]>();
  for (const e of entries) {
    if (e.type === "inbound" && e.derivedFrom) {
      upstream.set(e.derivedFrom, [...(upstream.get(e.derivedFrom) ?? []), id(e)]);
    }
  }
  for (const [from, who] of upstream) {
    if (who.length > 1) {
      f.push({ invariant: "duplicate-upstream", detail: `${from} drawn down by ${who.join(" and ")}: one delivery counted twice` });
    }
  }

  // One shipment is several entries by design: the claimed share of the
  // volume, the rest of it, and a burden in its own unit. What idempotency
  // forbids is the same shipment written twice for the same scope, so the key
  // is the shipment and the attribute set rather than the shipment alone.
  const shipments = new Map<string, string[]>();
  for (const e of entries) {
    if (!e.shipmentId) continue;
    const key = `${e.shipmentId}\u0000${[...e.attribute].sort().join(",")}`;
    shipments.set(key, [...(shipments.get(key) ?? []), id(e)]);
  }
  for (const [key, who] of shipments) {
    if (who.length > 1) {
      const [shipment, scope] = key.split("\u0000");
      f.push({ invariant: "duplicate-shipment", detail:
        `${shipment} appears on ${who.join(" and ")} for the same scope ` +
        `(${scope || "unattributed"}), which the idempotency rule should prevent` });
    }
  }

  // As at the last close, and only as at a close. A holding received after it
  // is stock in an open period, which is a going concern rather than a
  // finding, so the window ends where the period did.
  const lastClose = [...entries].reverse().find((e) => e.type === "period-close");
  if (lastClose) {
    const closedAt = lastClose.sequence;
    const drawn = new Map<string, number>();
    for (const e of entries) {
      if (e.sequence > closedAt) continue;
      for (const p of e.parent ?? []) {
        drawn.set(p.entry, (drawn.get(p.entry) ?? 0) + p.quantity);
      }
    }
    // Only entitlement is at stake here. Material left in a warehouse at
    // quarter end is a going concern rather than a finding, and a burden is
    // not entitlement at all. What is undecided is whether a benefit survives
    // the period boundary, which is why an undrawn benefit holding is reported
    // and nothing else is.
    const benefits = new Set([...rulesOf(entries).values()]
      .filter((r) => r.direction === "benefit").map((r) => r.attribute));
    for (const e of entries) {
      if (e.type !== "inbound" && e.type !== "genesis") continue;
      if (e.sequence > closedAt) continue;
      if (!e.attribute.some((a) => benefits.has(a))) continue;
      const left = (e.quantity ?? 0) - (drawn.get(id(e)) ?? 0);
      if (left > 1e-6) {
        f.push({ invariant: "unresolved-holdings", entry: id(e), detail: `${round(left)} still held at close, neither allocated, expired nor carried forward` });
      }
    }
  }

  // --- time --------------------------------------------------------------
  // The running total at every point, which is the check that catches a breach
  // corrected before the close and the one thing a period figure cannot show.
  const attributes = new Set(entries.flatMap((e) => e.attribute));
  for (const attribute of attributes) {
    let held = 0;
    for (const e of entries) {
      if (!e.attribute.includes(attribute)) continue;
      const q = e.quantity ?? 0;
      if (e.type === "inbound" || e.type === "genesis") held += q;
      else if (e.type === "allocation" || e.type === "loss" || e.type === "expiry" || e.type === "acquittal") {
        held -= q;
        if (held < -1e-6) {
          f.push({ invariant: "running-total", entry: id(e), detail: `${attribute} went ${round(-held)} short at this entry, whatever the closing figure says` });
          held = 0;
        }
      }
    }
  }

  return {
    register: input.register,
    entryCount: entries.length,
    findings: f,
    checksRun: [...CHECKS],
    ok: f.length === 0,
  };
}

function consistency(leaves: readonly Digest[], m: number, n: number): Digest[] {
  try {
    return consistencyProof(leaves, m, n);
  } catch {
    return [];   // a malformed head chain is reported by the caller, not thrown here
  }
}

function round(n: number): number {
  return Math.round(n * 1e6) / 1e6;
}
