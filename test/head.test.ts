/**
 * Heads and witnessing.
 *
 * The claims under test are the ones the explanation makes out loud: a witness
 * sees about a hundred bytes and never an entry, it signs at most one head per
 * entry count, and a facility that keeps two books needs two signatures at one
 * count which become permanent evidence against it.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { generateKeyPair, signerFor, staticResolver } from "../src/crypto.js";
import {
  countersign, headSize, signHead, statement, verifyHead, type Head,
} from "../src/head.js";
import {
  EquivocationError, ExtensionError, isEquivocation, LazyWitness, Witness,
} from "../src/witness.js";
import { consistencyProof, treeHash } from "../src/log.js";
import { toHex } from "../src/hash.js";

const REG = "did:webvh:registry.example.th:smelter-chonburi";
const leaves = (n: number) => Array.from({ length: n }, (_, i) =>
  new Uint8Array(createHash("sha256").update(`entry-${i}`).digest()));

const smelter = generateKeyPair(`${REG}#log-signing`);
const wA = generateKeyPair("did:webvh:witness.example.th:aggregator#sig-2026");
const wB = generateKeyPair("did:webvh:witness.example.sg:aggregator#sig-2026");
const resolve = staticResolver([smelter, wA, wB]);

function headAt(n: number, from = leaves(32)) {
  return statement(REG, treeHash(from.slice(0, n)), n, "2026-02-14T03:21:10Z");
}

test("a witness is asked to look at under two hundred bytes, and never an entry", () => {
  // The documents said "about a hundred bytes" until this was measured. It is
  // 184 with a 46-character register identifier, and most of that is the
  // identifier and the hex root rather than anything a witness could read.
  const s = headAt(20);
  const size = headSize(s);
  assert.equal(size, 184, "if this moves, the figure quoted in the notes moves with it");
  assert.ok(size < 200);

  // What matters more than the size is what is in it: four fields, no entry,
  // no quantity, no counterparty.
  const fields = Object.keys(s).sort();
  assert.deepEqual(fields, ["register", "root", "timestamp", "treeSize"]);
});

test("a head verifies, and does not after a digit changes", () => {
  const signed = signHead(headAt(20), signerFor(smelter));
  assert.equal(verifyHead(signed, resolve).signedByRegister, true);
  const tampered: Head = { ...signed, treeSize: 21 };
  assert.equal(verifyHead(tampered, resolve).signedByRegister, false);
});

test("witnesses countersign the same statement the register signed", () => {
  const s = headAt(20);
  let head = signHead(s, signerFor(smelter));
  head = countersign(head, new Witness(signerFor(wA)).countersign(s));
  head = countersign(head, new Witness(signerFor(wB)).countersign(s));
  const check = verifyHead(head, resolve);
  assert.equal(check.signedByRegister, true);
  assert.equal(check.validWitnesses.length, 2);
  assert.deepEqual(check.invalidWitnesses, []);
});

test("countersigning twice from one witness does not duplicate the proof", () => {
  const s = headAt(20);
  const w = new Witness(signerFor(wA));
  let head = signHead(s, signerFor(smelter));
  head = countersign(head, w.countersign(s));
  head = countersign(head, w.countersign(s));
  assert.equal(head.witnessProofs.length, 1);
});

test("a witness signs a growing log, given proof that it extends", () => {
  const all = leaves(32);
  const w = new Witness(signerFor(wA));
  w.countersign(headAt(8, all));
  for (const [m, n] of [[8, 12], [12, 20], [20, 32]] as const) {
    const proof = consistencyProof(all, m, n).map(toHex);
    assert.doesNotThrow(() => w.countersign(headAt(n, all), proof));
  }
});

test("a second root at a size already signed is refused", () => {
  const w = new Witness(signerFor(wA));
  w.countersign(headAt(20));
  const other = statement(REG, treeHash(leaves(32).slice(0, 19)), 20, "2026-02-14T03:21:10Z");
  assert.throws(() => w.countersign(other), EquivocationError);
});

test("a head that does not provably extend the last is refused", () => {
  const all = leaves(32);
  const w = new Witness(signerFor(wA));
  w.countersign(headAt(8, all));
  assert.throws(() => w.countersign(headAt(20, all), []), ExtensionError,
    "no consistency proof, no signature");
  const wrong = consistencyProof(all, 9, 20).map(toHex);
  assert.throws(() => w.countersign(headAt(20, all), wrong), ExtensionError);
});

test("a witness will not go backwards", () => {
  const w = new Witness(signerFor(wA));
  w.countersign(headAt(20));
  assert.throws(() => w.countersign(headAt(8)), ExtensionError);
});

test("two books need two signatures at one count, and those are the evidence", () => {
  const all = leaves(32);
  const forAuditor = signHead(headAt(20, all), signerFor(smelter));
  const forCustomers = signHead(
    statement(REG, treeHash(all.slice(0, 19)), 20, "2026-02-14T03:21:10Z"),
    signerFor(smelter));

  assert.ok(isEquivocation(forAuditor, forCustomers));
  assert.equal(verifyHead(forAuditor, resolve).signedByRegister, true);
  assert.equal(verifyHead(forCustomers, resolve).signedByRegister, true);

  // An honest witness signs one of them and refuses the other.
  const honest = new Witness(signerFor(wA));
  honest.countersign(forAuditor);
  assert.throws(() => honest.countersign(forCustomers), EquivocationError);

  // A lazy one signs both, which is exactly the difference.
  const lazy = new LazyWitness(signerFor(wB));
  const one = countersign(forAuditor, lazy.countersign(forAuditor));
  const two = countersign(forCustomers, lazy.countersign(forCustomers));
  assert.equal(verifyHead(one, resolve).validWitnesses.length, 1);
  assert.equal(verifyHead(two, resolve).validWitnesses.length, 1);
  assert.ok(isEquivocation(one, two),
    "both carry a valid witness signature, so the witness has guaranteed nothing");
});

test("a forged witness proof is reported, not merely ignored", () => {
  const s = headAt(20);
  const stranger = generateKeyPair(wA.verificationMethod);   // right name, wrong key
  const head = countersign(signHead(s, signerFor(smelter)),
                           new LazyWitness(signerFor(stranger)).countersign(s));
  const check = verifyHead(head, resolve);
  assert.deepEqual(check.validWitnesses, []);
  assert.deepEqual(check.invalidWitnesses, [wA.verificationMethod]);
});

test("a key that does not resolve is unresolved, not forged", () => {
  const s = headAt(20);
  const unknown = generateKeyPair("did:web:somebody-else.example#sig");
  const head = countersign(signHead(s, signerFor(smelter)),
                           new LazyWitness(signerFor(unknown)).countersign(s));
  const check = verifyHead(head, resolve);
  assert.deepEqual(check.invalidWitnesses, [], "nothing here is an attack");
  assert.deepEqual(check.unresolvedWitnesses, [unknown.verificationMethod]);
  assert.equal(check.signedByRegister, true, "and the register's own signature still stands");
});
