# `count/` — from the published record to the ordered list of candidates

```
./build.sh                            # 39 checks over record/'s record
./build.sh ../record/out/record 5     # a record, and the constituency's seats
```

**The outsider's path, and it had never been walked.** [`../tally/`](../tally/README.md) reproduces
the real 2022 Saeima result from CVK's published counts. [`../record/`](../record/README.md)
produces a record two independent verifiers accept. **Nothing took the second one's numbers to the
first.** [`../election/`](../election/README.md) does it for 2.1 ballots held in memory; this does
it for **the artifact an outsider can download**, which is the one the claim rests on.

**It reads `tally.json` and nothing else** — no key, no nonce, no ciphertext, **and no manifest**.
This said *"`tally.json` and `manifest.json`"* until 2026-11-19; `count/src` is one file and it has
never opened a manifest. The ordered list comes out of the tally alone.
Anybody holding the record gets the same answer.

**What that answer is, said exactly.** It is *these candidates hold the seats this arithmetic
awards, in this order* — not *these are the elected members*. **Who is elected is the commission's
declaration and not a function of the votes**: a mandate passes to the next person on the list when
the one a seat falls to already holds a position they go on holding, which turns on an ongoing state
of employment that is in no ballot, no record and no tally. The 5% margin's application and who
enters parliament are the commission's too. [`../docs/TERMS.md`](../docs/TERMS.md) separates the two
senses and README decision 32 is the decision. **This does not weaken the claim, it is the claim**:
because the ordering is published, a substitution is a *visible* difference between it and the
declared membership, which anyone holding the record can see and ask about. A system that published
only a winner would hide it.

## The arithmetic that joins them

| | from the record |
|---|---|
| `L` | the list's own decrypted tally |
| `n2` | `par` — voters of this list who marked the candidate |
| `n1` | `L − par − pret` — this list's ballots that left the slot alone |
| `n0` | `cast − n1 − n2` |

`n0` is where a *pret* mark and another list's ballot **become indistinguishable**, which is exactly
what [`../tally/`](../tally/README.md) says `weight0` means. And every candidate's three counts then
sum to the ballots cast — `ListTally.checkConsistency`, **the invariant an outsider re-runs with no
cryptography at all.**

## What is not in the record, and has to come from the law

**How many seats the constituency has.** *Saeimas vēlēšanu likums* apportions them before any vote
is cast, so it is an argument to this program and a published figure in a real election — never
something derived from the ballots.

## It also checks the floor, from the outside

**`DISCLOSURE.md` §4 from the other side.** The producer publishes the anonymity set size beside the
tally; an outsider can **recompute it from the record** and say whether the tally should have been
published at all. The floor is the outsider's own — a judgement about what secrecy is worth, not a
field in the record — and it is an argument here, defaulting to decision 27's 100.

**It fires on this repository's own record**, which is the honest demonstration:

```
BELOW THE FLOOR: this tally was drawn from 12 ballots against a floor of 100.
anonymity set 12, floor 100  -- BELOW, see above
```

A record generated for testing has twelve counted ballots, so the mechanism says what it is for:
**a set this small is indefensible, the tally should have been aggregated upward, and the electronic
channel should not have opened there.**

## The other four ballot shapes — question 63, built 2026-11-29

**Everything above is the OPEN-LIST grid, and its invocation is unchanged.** Four more shapes are
counted now, each declared on the command line and never inferred from the record
([`../docs/ELECTION-TYPES.md`](../docs/ELECTION-TYPES.md)):

```
Count <record> --shape=referendum                                      [--floor=N]
Count <record> --shape=plurality   --tie=nomination-order              [--floor=N]
Count <record> --shape=approval    --tie=... --elect=K --limit=L --ballots=N
Count <record> --shape=closed-list --seats=S --threshold=T --list-slots=L
```

| shape | what it reports | what it refuses to do |
|---|---|---|
| **referendum** | **every selection of every question**, in the order the manifest declares them, and the check that each question's selections sum to the SAME number, because every ballot carries every question | **say whether anything carried** — a participation floor is a fraction of a roll no record holds, and a digital channel cannot establish who did *not* vote — **and name which option means *deliberately blank*.** A question carries the options its operator declared (2026-12-11) and the blank is one of them; only the ballot's labels say which |
| **plurality** | every option's approvals, the declared blank **reported and never dropped**, and the one the arithmetic ranks first | **name anybody elected**, and **pick a tie rule** |
| **approval** | the same at K seats, with the marks and the ballots as separate numbers | the same, plus it **will not infer the ballot count** |
| **closed-list** | each list's ballots, its share, and the apportionment over them | **name which person takes a list's seat** — a closed list's order is the list's own declaration and is not in the record |

**EVERY PARAMETER IS REFUSED RATHER THAN DEFAULTED**, which is decision 61.1 applied four more
times: seats, threshold, list length, how many an approval contest elects, the ballot's own
selection limit, and **the tie rule**. A tie rule chosen after the vote is electoral law written by
whoever happened to run the counter, so `--tie=` is required even when no tie occurs — and the
output names it either way, because *a rule nobody can see is a rule nobody declared*. The only one
implemented is `nomination-order`, and a rule this program does not implement is a **refusal** and
not a warning: accepting the name of a rule and applying a different one would be the worst failure
available here, because the output would name the right rule.

### Two things the approval shape taught, and both are about what a tally can say

1. **An approval tally cannot give the ballot count.** A one-of-m contest's selections sum to the
   ballots that marked something; an approval contest's sum to the **marks**, and three marks on one
   ballot are indistinguishable from one mark on three. So `DISCLOSURE.md` §4's
   recomputation-from-the-outside needs a number from outside the tally for this shape — the
   record's `submitted_ballots` count or the log's tree size — and `--ballots=` is **required**
   rather than inferred. `build.sh` computes it as submitted minus spoiled, where the files are.
2. **`--elect` is not `--limit`.** The limit is how many options a VOTER may mark (the manifest's
   `votes_allowed`, which the ballot's own proof is bound to); `elect` is how many seats the contest
   fills, which appears nowhere in the record. They coincide in the sample set **by coincidence of
   the sample**, and the first version of this dispatcher used one as the other — which would have
   checked the wrong quantity on any real approval election.

## What this is not

- **It does not verify anything cryptographic.** `record/verify.sh` runs the two verifiers this
  project did not write, and `record/check.sh` checks the cross-list extension. This one does the
  arithmetic **after** those, on numbers they have already accepted.
- **It does not name the elected members**, and cannot. See above: the ordering is ours and
  publicly checkable, the declaration is CVK's.
- **The record is synthetic.** Its ballots are generated; the component that has met real data is
  `tally/`, against the 2022 result.
