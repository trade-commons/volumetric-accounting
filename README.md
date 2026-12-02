# volumetric-accounting

The append-only log behind facility-level material accounting: salted Merkle entries, logarithmic
inclusion and consistency proofs, and a sum-committing tree so a bound can be checked without
disclosure.

A library, not a service and not an application. It holds no state, opens no sockets and makes no
policy decisions. A facility node imports it; so does a witness that has to check a consistency
proof before countersigning.

```bash
pnpm install
pnpm test     # compiles, then runs against the worked example's own numbers
pnpm build
```

## What is here so far

| Module | What it does |
|---|---|
| `canonical` | JSON Canonicalisation Scheme, enough of it for entries, dependency free and strict |
| `hash` | SHA-256 with leaf and node domain separation, and the salted leaf hash |
| `log` | The log tree: inclusion proofs, consistency proofs, and the folds that verify them |
| `sumtree` | The quantity-carrying tree: leaf digests, derived per-rewrite nonces, and the fold that yields a total |
| `entry` | The entry model, the eleven types, the document bindings, and the structural checks that run before anything is hashed |
| `balance` | Material and per-attribute balances, and the invariants one book can be checked against alone |
| `crypto` | A signer and verifier interface, with Ed25519 over node's own crypto for tests and the sandbox |
| `head` | The signed head, countersignatures, and verification that reports forged proofs rather than ignoring them |
| `witness` | The one rule that makes witnessing worth anything, and a lazy witness to show what its absence costs |
| `register` | One facility's book and the ten operations that write to it, including period close |
| `receipt` | What travels with the goods, and the bundle a closed period produces |
| `audit` | The periodic audit as fifteen runnable checks over a whole register |

That is the library. What follows is the facility node that runs it.

## The audit pass

`audit` takes raw material rather than a live register, on purpose: an auditor is handed a copy, and
a copy can be malformed in ways a register would have refused to create. Sixteen checks over
structure, arithmetic, duplicates, provenance and time, every entry recomputed rather than a sample
tested.

Two of them are worth singling out, and two are scoped in ways worth saying out loud.

Idempotency on a shipment identifier holds per scope, since one movement writes a claimed line, an
unclaimed line and a burden in its own unit. And holdings undrawn at period close are reported for
benefit entitlement only: material still in the warehouse at quarter end is a going concern, and a
burden is not entitlement, so reporting either would make every real book fail.

**The trajectory check.** Walking the entries in order and tracking what was held at each one catches
a breach that was corrected before the close — a facility that allocated 250 tonnes against 100 and
then received 200 more has a lawful closing balance and was 150 short at entry three. No published
period figure can show that, and no counterparty can see it.

**Duplicate upstream references.** Two inbound entries drawing on one upstream allocation is one
delivery counted twice. The supplier cannot detect it, because an inclusion proof shows presence and
cannot establish a count, so the facility answers truthfully about the first and says nothing about
the second. It is an auditor's check and only an auditor's.

The last test in the suite asserts that a book which simply omits a transaction passes every check.
That is the honest result rather than a gap in the implementation, and it is why the conservation
audit exists.

## Receipts

`verifyReceipt` takes a receipt and a way to resolve keys, and nothing else. No network, no
cooperation from the issuer, and the issuer never learns it happened. It reports each check
separately rather than returning a boolean, because "this did not verify" is not an answer anybody
can act on: the leaf rebuilds or it does not, it folds to the head or it does not, the head's
signatures are valid or forged, and each sum path folds to its published root.

A receipt issued at the moment of sale carries no sum path, because the totals publish once per
balancing period. That is not a gap in the receipt; it is the design, and the bundle is where those
paths arrive.

A proof is only valid against the head it was made for, since siblings to the right cover regions
still filling. `proofFor` takes the tree size for that reason, and refuses to produce a proof for an
entry a head does not cover. The first version built proofs against the current tree whatever head
was passed in, which produces something that looks like a receipt and verifies against nothing.

## Measured, not asserted

Two figures in the design notes did not survive being measured, and the notes were corrected to match
the code rather than the other way round.

| | Claimed | Measured |
|---|---|---|
| The head a witness sees | about 100 bytes | 184 |
| A receipt | about a kilobyte | 2,185 for a minimal entry with one attribute and one sum path |

Both are pinned in tests, so if the shape changes the figure quoted in the notes has to change with
it. A period bundle of eight receipts restapled against a final head is about 18 KB.

## The operations

Open a period, issue, receive, allocate, divide, acquit, write off, expire, correct, close a period.

A register outlives its periods. `openPeriod` and `closePeriod` write entries into the same
long-lived log, because consistency proofs, the opening balance and any stock at all cross the
boundary, and a register scoped to one period breaks all three. Everything period-scoped is a window
over that log: a sum tree covers the allocations between one `period-open` and its `period-close`,
and nothing can be written at all while no period is open, since there would be no declared rules to
read it under.
Each appends exactly one entry and refuses what one book can refuse on its own.

The refusals are the interesting part. `allocate` draws against holdings and refuses when there are
none, which is the allocation bound rather than a rule this library invents: nothing ships until
there is a holding to draw it from. Drawing follows two rules in order. Least-attributed tier first,
so a sale carrying no claim consumes plain stock before it eats certified holdings, because drawing
certified material out under no attribute would destroy the certification for nothing. Then
proportionally within a tier, so holdings stay a set and no fusion is the easy path.

`closePeriod` publishes once: a sum root per attribute carrying its total, leaf count, the mapping
from each leaf to the log entry behind it and a salted digest per leaf; a list commitment carrying
counts and an evidence profile and naming no supplier; and a close entry stating what is held. Once,
because a total republished after every allocation could be differenced against the one before it,
which hands an observer the sales book one sale at a time.

## Witnessing

A witness signs at most one head per tree size, and only where that head provably extends the last
one it signed. Keeping that state is the entire service. `Witness` refuses equivocation with the two
conflicting statements attached, refuses a head that goes backwards, and refuses one that arrives
without a consistency proof.

`LazyWitness` is in the library deliberately. It signs whatever it is handed, which provides a
timestamp and no guarantee at all, and the test that puts the two side by side is the clearest
statement of what the rule buys: an honest witness signs one of two conflicting heads and refuses the
other, while a lazy one signs both and has guaranteed nothing.

Signing sits behind an interface because the toolkit signs through `vckit` in production and should
not reimplement primitives. Ed25519 over node's own crypto is included so the library can be tested
and the sandbox can run.

## Where a claim comes from

An allocation carrying a claim has to name the passport the claim comes from, and bind it by digest.
A quality is a statement about a product; a register that asserted one independently would be
duplicating the passport, and duplications diverge.

The attributed figure is then derived — `attributedQuantity(fraction, volume)` — so anybody holding
the passport and the event can recompute it. The register still materialises it, because a sum tree
has to sum something, but what it materialises is a derivation rather than a number only the facility
knows.

The digest is the whole of the binding. `checkDerivation` reports what a substituted passport looks
like: a digest that does not match the one the entry relied on, and a figure that no longer follows
from the fraction. The entry is a leaf under a witnessed head, so a substitution contradicts the
facility's own book rather than merely the buyer's copy.

`allocateDerived` writes two entries where the fraction is less than one: the claimed share, and the
rest of the volume with no attribute on it. Three hundred tonnes leaving the gate is three hundred
tonnes gone whatever share of it carries a claim, and an entry recording only the attributed part
would leave the facility appearing to hold stock it has shipped. The draw is tier-first, so the
claimed part comes out of certified holdings and the remainder out of uncertified, which is what mass
balance means here. `receiveDerived` is the mirror of it, and takes both upstream references so
neither of the buyer's lines reads as the same delivery counted twice.

`AttributeRule` carries `referenceCriteria` for the same reason in the other direction. A scheme says
how its own entitlement may be allocated and a facility operating under it has no latitude, so the
rule is cited rather than chosen and the declaration becomes a checkable claim about which rule
applies.

## What a single book can and cannot prove

`balance.check` returns findings rather than throwing, because an auditor wants every failure at once
where a node wants to refuse one operation. What it covers is everything checkable inside one
register with no reference outside it: the allocation bound, drawing on a terminal entry, the
stock-flow identity, attribute conservation, full apportionment of a burden, non-material isolation,
and gaps in the sequence.

Two of those are worth knowing precisely, because the obvious reading is wrong.

**Overlay containment is structural here, not a test.** An attributed entry is itself one of the
material entries, so the attributed total cannot exceed the material total by arithmetic. What the
check catches is a modelling error: a mass-share attribute denominated in something that is not a
mass, which means it is not a share of the material at all.

**Relabelling is caught as conservation.** Writing uncertified material out under a certified
attribute does not trip containment; it trips attribute conservation, because the claim then exceeds
what was ever held under that attribute.

What no single book can check is the facility bound, anything needing a counterparty's register, and
anything needing physical measurement. Those belong to the audit and to the assessor, and the library
does not pretend otherwise.

## Testing against the documents' own numbers

`test/whiteboard.test.ts` uses the figures from the worked smelter in the design notes: eight
certified sales folding to 870 against 882 that survived the furnace, a material balance of 1,350 in
against 1,311 allocated, 27 lost and 12 held, and a carbon pool of 4,270 over 1,323 tonnes giving an
intensity of 3.23. If the explanation and the code ever disagree, these fail.

One documented figure did not survive being measured. The notes said a witness receives "about a
hundred bytes"; the signed head statement is 184, most of it the register identifier and the hex
root. The test pins the number, and the documents were corrected to match rather than the other way
round.

`test/trees.test.ts` does what a worked example cannot, and walks every leaf of every tree size. That
exists because the first version of the fold consumed a bottom-up proof while descending from the
root, which is correct for the leftmost leaf and wrong for every other one — and every test at the
time happened to use the leftmost leaf.

## Decisions

**JSON Canonicalisation Scheme**, implemented here rather than depended on. It binds every receipt
ever issued and cannot be changed afterwards without invalidating them, so it is small enough to read
in full and refuses anything it cannot canonicalise unambiguously instead of guessing.

**RFC 6962 tree shape**, so a tree of any size is defined without padding. Padding is not free: a pad
is a leaf no holder will ever demand, and an unowned leaf is exactly where a negative quantity would
hide.

**Leaf and node domain separation**, so an interior node's hash can never be presented as a leaf's.

**Non-negative quantities, enforced at construction.** A negative leaf cancelling a sibling subtree is
the known attack on sum trees, and no holder can catch it because no holder sees a leaf it was not
given.

**Derived leaf nonces.** A sum tree is rebuilt whenever its root is republished, so the nonce for each
rewrite is derived from one secret issued in the receipt. A freshly drawn nonce would mean sending the
holder something on every rewrite, which is the delivery problem the design works to avoid.

**No runtime dependencies.**

Licensed Apache-2.0.
