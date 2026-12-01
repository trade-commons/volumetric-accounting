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
| `entry` | The entry model, the eleven types, and the structural checks that run before anything is hashed |
| `balance` | Material and per-attribute balances, and the invariants one book can be checked against alone |

Still to come, in the order the design sets out: the ten operations, the head and its witness
co-signatures, period open and close, and the audit pass.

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
