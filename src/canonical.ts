/**
 * JSON Canonicalisation Scheme (RFC 8785), enough of it for entries.
 *
 * This binds every receipt ever issued, so it is deliberately small, dependency
 * free and strict: anything it cannot canonicalise unambiguously is rejected
 * rather than guessed at. JCS mandates ECMAScript number-to-string, which is
 * what `JSON.stringify` already does, so numbers need no special handling —
 * only the cases where ECMAScript has no finite representation are refused.
 */

import { sha256 } from "./hash.js";

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

function assertCanonicalisable(v: unknown, path: string): void {
  if (typeof v === "number" && !Number.isFinite(v)) {
    throw new TypeError(`cannot canonicalise non-finite number at ${path}`);
  }
  if (typeof v === "bigint") {
    throw new TypeError(`cannot canonicalise bigint at ${path}; use a string`);
  }
  if (v === undefined) {
    throw new TypeError(`cannot canonicalise undefined at ${path}; omit the key instead`);
  }
  if (typeof v === "function" || typeof v === "symbol") {
    throw new TypeError(`cannot canonicalise ${typeof v} at ${path}`);
  }
}

/** Serialise a value to its canonical JSON form. */
export function canonicalise(value: Json, path = "$"): string {
  assertCanonicalisable(value, path);
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v, i) => canonicalise(v as Json, `${path}[${i}]`)).join(",") + "]";
  }
  // RFC 8785 sorts members by the UTF-16 code units of their names, which is
  // exactly what the default Array.prototype.sort comparison does for strings.
  const keys = Object.keys(value).sort();
  const parts = keys.map((k) => {
    const v = (value as Record<string, Json>)[k];
    assertCanonicalisable(v, `${path}.${k}`);
    return JSON.stringify(k) + ":" + canonicalise(v as Json, `${path}.${k}`);
  });
  return "{" + parts.join(",") + "}";
}

/** Canonical form as bytes, which is what gets hashed. */
export function canonicalBytes(value: Json): Uint8Array {
  return new TextEncoder().encode(canonicalise(value));
}

/**
 * The multibase digest that binds a document.
 *
 * JCS, SHA-256, base64url without padding, prefixed `z`. Lives here rather than
 * in the issuing layer because an auditor has to recompute it from a retained
 * document, and an auditor does not issue anything.
 */
export function digestOf(document: unknown): string {
  const bytes = canonicalBytes(JSON.parse(JSON.stringify(document)) as Json);
  return "z" + Buffer.from(sha256(bytes)).toString("base64url");
}
