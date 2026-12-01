/**
 * The smelter's book, as a register, checked against its own invariants.
 *
 * Same quarter as whiteboard-trees.md: 894 t of contained copper in across
 * three deliveries, two certified, 27 t to slag, 870 t of certified copper
 * allocated across eight sales and 441 t uncertified, 12 t held at close.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { validateEntry, type AttributeRule, type Entry } from "../src/entry.js";
import { attributeBalance, check, materialBalance } from "../src/balance.js";

const REG = "did:webvh:registry.example.th:smelter-chonburi";
const CERT = "https://schemes.example.org/copper-mark/responsible-production";
const CARBON = "https://schemes.example.org/ghg/cradle-to-gate";

const RULES: AttributeRule[] = [
  { attribute: CERT, kind: "mass-share", direction: "benefit",
    custodyModel: "mass-balance", apportionment: "elective", unit: "TNE" },
  { attribute: CARBON, kind: "burden", direction: "burden",
    custodyModel: "mass-balance", apportionment: "proportional", unit: "TNE" },
];

let seq = 0;
const at = (n: number) => `2026-0${n}-01T00:00:00Z`;
function entry(e: Omit<Entry, "register" | "sequence" | "recordedAt">): Entry {
  return { register: REG, sequence: ++seq, recordedAt: at(1), ...e };
}
const id = (n: number) => `${REG}#${n}`;

function book(): Entry[] {
  seq = 0;
  const es: Entry[] = [
    entry({ type: "period-open", attribute: [], rules: RULES,
            balancingPeriod: { from: at(1), to: at(3) },
            witnesses: ["did:webvh:witness.example.th:aggregator"],
            sumRootSchedule: "period-close", emissionsMethod: "location-based" }),
    entry({ type: "inbound", attribute: [CERT], quantity: 99, unit: "TNE", massBasis: "contained-dry" }),
    entry({ type: "inbound", attribute: [CERT], quantity: 801, unit: "TNE", massBasis: "contained-dry" }),
    entry({ type: "loss", attribute: [CERT], quantity: 18, unit: "TNE", massBasis: "contained-dry",
            reason: "process-loss", parent: [{ entry: id(2), quantity: 2 }, { entry: id(3), quantity: 16 }] }),
    entry({ type: "inbound", attribute: [], quantity: 450, unit: "TNE", massBasis: "contained-dry" }),
    entry({ type: "loss", attribute: [], quantity: 9, unit: "TNE", massBasis: "contained-dry",
            reason: "process-loss", parent: [{ entry: id(5), quantity: 9 }] }),
  ];
  // the eight certified sales
  const sales = [9, 171, 140, 100, 120, 80, 150, 100];
  let fromA = 97, fromB = 785;            // what is left of #2 and #3 after the loss
  for (const q of sales) {
    const a = Math.min(fromA, Math.round(q * 97 / 882));
    const b = q - a;
    fromA -= a; fromB -= b;
    es.push(entry({ type: "allocation", attribute: [CERT], quantity: q, unit: "TNE",
                    massBasis: "contained-dry", counterparty: `did:web:buyer-${q}.example`,
                    parent: [{ entry: id(2), quantity: a }, { entry: id(3), quantity: b }]
                      .filter((p) => p.quantity > 0) }));
  }
  es.push(entry({ type: "allocation", attribute: [], quantity: 441, unit: "TNE",
                  massBasis: "contained-dry", counterparty: "did:web:various.example",
                  parent: [{ entry: id(5), quantity: 441 }] }));
  return es;
}

test("every entry is structurally valid", () => {
  for (const e of book()) validateEntry(e);
});

test("the material balance is the one on the whiteboard", () => {
  const b = materialBalance(book());
  assert.equal(b.inbound, 1350);
  assert.equal(b.lost, 27);
  assert.equal(b.allocated, 1311);
  assert.equal(b.closing, 12);
});

test("the certified balance leaves 12 t held against 882 that survived", () => {
  const b = attributeBalance(book(), CERT);
  assert.equal(b.inbound, 900);
  assert.equal(b.lost, 18);
  assert.equal(b.allocated, 870);
  assert.equal(b.closing, 12);
  assert.equal(b.inbound - b.lost, 882, "what could ever have been claimed");
});

test("an honest book raises no findings", () => {
  assert.deepEqual(check(book()), []);
});

test("claiming more certified tonnes than arrived is caught", () => {
  const es = book();
  es.push(entry({ type: "allocation", attribute: [CERT], quantity: 180, unit: "TNE",
                  massBasis: "contained-dry", counterparty: "did:web:customer-x.example",
                  parent: [{ entry: id(2), quantity: 180 }] }));
  const found = check(es).map((f) => f.invariant);
  assert.ok(found.includes("attribute-conservation"), `got ${found.join(", ")}`);
  assert.ok(found.includes("allocation-bound"), "and the drawdown exceeds the holding it names");
});

test("relabelling uncertified copper is caught as conservation, not containment", () => {
  // The claim column bursting out of the material column is the story; the
  // check that catches it is attribute conservation, because the claim exceeds
  // what was ever held under that attribute. Containment is structural here:
  // an attributed entry is one of the material entries, so the attributed
  // total cannot exceed the material total by arithmetic.
  seq = 0;
  const es: Entry[] = [
    entry({ type: "period-open", attribute: [], rules: RULES, sumRootSchedule: "period-close" }),
    entry({ type: "inbound", attribute: [], quantity: 450, unit: "TNE", massBasis: "contained-dry" }),
    entry({ type: "allocation", attribute: [CERT], quantity: 180, unit: "TNE",
            massBasis: "contained-dry", counterparty: "did:web:customer-x.example",
            parent: [{ entry: id(2), quantity: 180 }] }),
  ];
  const found = check(es).map((f) => f.invariant);
  assert.ok(found.includes("attribute-conservation"),
    `180 t claimed certified against none ever held: ${found.join(", ")}`);
});

test("a mass share counted in something that is not a mass is a modelling error", () => {
  seq = 0;
  const es: Entry[] = [
    entry({ type: "period-open", attribute: [], rules: [
      { attribute: CERT, kind: "mass-share", direction: "benefit",
        custodyModel: "mass-balance", apportionment: "elective", unit: "MWH" },
    ], sumRootSchedule: "period-close" }),
    entry({ type: "inbound", attribute: [CERT], quantity: 2000, unit: "MWH" }),
  ];
  assert.ok(check(es).some((f) => f.invariant === "overlay-containment"));
});

test("a burden does not shrink with loss", () => {
  seq = 0;
  const es: Entry[] = [
    entry({ type: "period-open", attribute: [], rules: RULES, sumRootSchedule: "period-close" }),
    entry({ type: "inbound", attribute: [CARBON], quantity: 4270, unit: "TNE" }),
    entry({ type: "loss", attribute: [CARBON], quantity: 100, unit: "TNE", reason: "process-loss",
            parent: [{ entry: id(2), quantity: 100 }] }),
    entry({ type: "allocation", attribute: [CARBON], quantity: 4170, unit: "TNE",
            counterparty: "did:web:buyer.example", parent: [{ entry: id(2), quantity: 4170 }] }),
  ];
  const found = check(es).map((f) => f.detail);
  assert.ok(found.some((d) => d.includes("does not go to slag")),
    `writing carbon off is the error this catches: ${found.join(" | ")}`);
});

test("drawing on a terminal entry is refused", () => {
  const es = book();
  es.push(entry({ type: "allocation", attribute: [CERT], quantity: 1, unit: "TNE",
                  counterparty: "did:web:x.example", parent: [{ entry: id(4), quantity: 1 }] }));
  assert.ok(check(es).some((f) => f.invariant === "terminal-acquittal"));
});

test("an entry removed from the middle shows as a gap", () => {
  const es = book().filter((e) => e.sequence !== 5);
  assert.ok(check(es).some((f) => f.invariant === "append-only"));
});

test("structural refusals happen before anything is hashed", () => {
  assert.throws(() => validateEntry(entry({ type: "allocation", attribute: [], quantity: 1, unit: "TNE" })),
    /names a counterparty/);
  assert.throws(() => validateEntry(entry({ type: "loss", attribute: [], quantity: 1, unit: "TNE" })),
    /states why/);
  assert.throws(() => validateEntry(entry({ type: "inbound", attribute: [], quantity: -1, unit: "TNE" })),
    /negative quantity/);
  assert.throws(() => validateEntry(entry({ type: "period-open", attribute: [] })),
    /declares its rules/);
});
