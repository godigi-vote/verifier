# `tally/` — from published counts to the ordered list of candidates

```
./build.sh          # compiles and runs the tests; exit status is the result
```

**The deterministic public arithmetic of [`../docs/THE-BALLOT.md`](../docs/THE-BALLOT.md) §§2–4.**
Nothing here is cryptographic. It takes the numbers the homomorphic tally decrypts and publishes —
three per candidate and one per list — and produces candidate scores, the threshold test, seat
apportionment, and **the candidates the seats fall to, in the order the arithmetic ranks them**.
**It does not produce the elected members**: who is *elected* is CVK's declaration and not a
function of the votes — [`../docs/TERMS.md`](../docs/TERMS.md) separates the two senses, and
README decision 32 is the decision.

**Why it is a separate component.** `docs/OPEN-QUESTIONS.md` §32.9: the cryptography never needs to
know what a Latvian ballot means. It only has to yield `n0`, `n1`, `n2` per candidate and `L` per
list; **everything after that is computation anyone can re-run from the published record.** Keeping
it separate is what makes that claim true rather than rhetorical, and it is why this builds with a
JDK and nothing else.

Buildable today because it depends on none of the open questions — not the proof shape, not
question 33's cross-list constraint, not question 34's sizes, and not a device.

## What it implements, and where each rule comes from

| rule | source |
|---|---|
| `score(c) = n1 + 2·n2`, identical to the statute's `L + P − A` | Saeima Art. 39, municipal Art. 41(6) |
| **a candidate never scores below zero** — a "pret" cancels that ballot's own implicit vote | `THE-BALLOT.md` §2 |
| apportionment sees **ballot papers only** and never the marks | Saeima Art. 38(2)(1), §3 |
| **Sainte-Laguë with odd divisors** 1, 3, 5, 7 … | Art. 38(2)(2), §4 |
| quotients **capped at the list's candidate count** | same article |
| **5% threshold, national**, with **valid envelopes** as the denominator | Art. 38(1), §4 |
| **a tie at the cut goes to the list with more ballots nationwide**, then to the list registered first | Art. 38(2)(4), §11 |
| **candidates tying on score keep nomination order** | Art. 39, §11 |

**Comparisons are exact.** Quotients are never divided — `a/b` against `c/d` is compared as
`a·d` against `c·b`, with a `BigInteger` fallback on overflow. **A seat decided by a rounding error
would be indefensible**, and exactness costs nothing here.

## The three errors this found

`docs/OPEN-QUESTIONS.md` §33.4 claimed the list's own total could be derived from a candidate as
`n1 + n2`, making a separate list contest unnecessary. **That is wrong, and writing `ListTally` is
what found it.** For a candidate `c`, `n1 + n2` counts the list's ballots that did *not* strike `c`,
so `L = n1 + n2 + A(c)` — and `A(c)` is not recoverable, because `weight0` conflates *struck by a
voter of this list* with *voted for another list*.

**So the ballot does need its one-hot contest over the lists**, as §32.9 originally described.
Corrected there, and pinned by a test here.

**The second was in this code, and the real election found it on the first run.** `Election` held
one figure — "ballots in the election" — that every candidate's three counts had to sum to, and
checked every constituency against it. **That figure is a property of a constituency, not of the
election**: a ballot carries a selection for every slot it has, and the slots it has are the lists
standing where the voter votes. Rīga cast 294,095 valid papers and Vidzeme 258,710, so the check
threw on the second constituency. **Every test here had used a single constituency, so nothing in
the repository could have caught it.** The figure now lives on `Election.Constituency`.

**The third was a claim about the law, and it was wrong.** This file said equal quotients were left
to a commission majority. **Saeimas vēlēšanu likums Art. 38(2)(4) specifies the tie-break**: a tie at
the cut goes to the list with **more ballots in all of Latvia**, and failing that to the list
**registered first**. `Apportionment` kept input order, which is neither. It now carries the statute's
rule as a comparator, `ListTally` carries the registered list number, and `Election` passes the
nationwide totals down — because **the first limb is a national figure, so a constituency cannot
resolve its own tie.** Art. 39 likewise states the candidate tie-break, so the lower-slot rule is the
statute rather than a default. Read at first hand 2026-11-12; `../docs/THE-BALLOT.md` §11.

**The 2022 election does not exercise the apportionment tie-break** — no quotient tie falls at a cut
— so it is covered by a synthetic case only, and the mutation table says so. The registered-number
limb also rests on an assumption: that the list's number reflects registration order. **That is not
read from a source** and is recorded here as the one thing in this component taken on trust.

## Validated against the 14th Saeima, 1 October 2022

**`Sv2022Test` runs this package against a real published election**, which is the only check here
whose answer nobody in this repository produced. The inputs are CVK's own counts — ballot papers per
list, valid envelopes per constituency, and each candidate's `Atzīmes "+"` and `Svītrojumi` — and the
outputs are compared against CVK's published result. **135 checks**, 20 of them added 2026-11-29 with
question 51's answer.

| reproduced from the inputs alone | against |
|---|---|
| **1,829 candidate totals** | CVK's published `Balsis kopā` |
| the **seven admitted lists** | the lists CVK records as winning seats |
| **every list's seats in every constituency**, summing to 100 | CVK's published distribution, cross-checked against two of its own tables |
| **the 100 candidates the seats fall to** | CVK's `Ievēlēts` column, read as published |
| **all 1,829 places within a list** | CVK's `Vieta` column |

**What the fourth row compared, and what it does not prove.** The arithmetic's top-N per list was
set against CVK's `Ievēlēts` column and agreed in all 100 places. **That is the comparison; it is
not a demonstration that this component computes who is elected**, because a mandate can pass to
the next person on the list when the one a seat falls to already holds a position they go on
holding, and no ballot, record or tally contains that fact.

**SETTLED 2026-11-29 — the column is the pre-substitution ordering, so the fourth row validated the
arithmetic and nothing about the declaration.** CVK publishes the elected set a second time, as one
flat table at [`arhivs.cvk.lv/lv/14-saeima-ieveletie-deputati/`](https://arhivs.cvk.lv/lv/14-saeima-ieveletie-deputati/),
and it **matches these 100 exactly on constituency, name and vote count** — a second CVK publication
of the same fact, fetched and compared mechanically. It is never amended (*"saturs netiek
papildināts"*), and *Saeimas vēlēšanu likums* 41. pants makes the succession an event after the
result. **The Saeima's own record of who held a mandate** is committed beside the counts as
[`testdata/sv2022-mandates.tsv`](testdata/sv2022-mandates.tsv): **54 decisions, 34 people who are
not in CVK's 100**, across 25 of the 34 lists that won a seat — and **three seats passed over a
candidate with more votes**, which is the whole question answered in one measurement. Full sources
and figures: [`../docs/QUESTIONS-DECIDED.md`](../docs/QUESTIONS-DECIDED.md) §51.

**It is also the strongest evidence for publishing every count rather than the elected set**: all 34
substitutes and all three skipped candidates are **already in this data under their own name and
count**, because it carries all 1,829. Nothing in this package changed; what changed is what may be
said about it.

**The data is committed** as [`testdata/sv2022.tsv`](testdata/sv2022.tsv), with its source URLs and
column meanings in the file's own header. Nothing in it is computed here.

**The strongest thing the real election settles is the threshold's denominator.** Attīstībai/Par!
took 45,452 ballots against a 5% threshold of **45,701.1 valid envelopes** — 250 papers short. On
valid *ballot papers* the threshold is 45,182 and the list clears it. Reading the denominator the
other way **seats six Attīstībai/Par! candidates and takes the seat from six who hold one in the
published result**, named in the mutation run below. No case built from the statutory text could separate the two readings;
this one does.

**What the real election does NOT exercise: the cap at list length.** No list in 2022 was due more
seats than it had candidates, so removing the cap changes nothing in this result. The cap is covered
only by `TallyTest`'s synthetic case, and that is stated rather than papered over.

### The mutations, because a test that cannot fail is not evidence

Each was applied to the source, compiled and run against the 2022 record:

| mutation | result |
|---|---|
| odd divisors → d'Hondt's `1, 2, 3, …` | **2 failures** |
| threshold denominator → ballot papers | **3 failures**, naming the 6 seats that move |
| `score = n1 + 2·n2` → `n1 + n2` | **4 failures** |
| threshold applied per constituency, not nationally | **3 failures** |
| candidate tie-break: higher slot wins instead of lower | **1 failure**, 140 candidates misplaced |
| **cap at list length removed** | **0 failures** — the limit above |

And against the synthetic tie case, since 2022 has no tie at a cut:

| mutation | result |
|---|---|
| nationwide limb of Art. 38(2)(4) removed | **1 failure** |
| nationwide limb reversed | **2 failures** |
| registered-first limb reversed | **1 failure** |

### Two findings about the record itself

**A candidate's name is not a key, so this package no longer uses one.** Rīga list 9 nominated two
people both named *Andrejs Ivanovs*. One collision in 1,829 would be a curiosity, but **names of
that frequency are ordinary in Latvia**, so collisions have to be assumed rather than hoped against.
A candidate is now identified by the **slot** — their numbered place on the list, which is what the
ballot and the public manifest refer to — a repeated slot is rejected, and the name is display only.
`Election.Result.elected()` returns the tallies rather than names — **accidentally the right shape
with the wrong name**, and the name is kept deliberately: renaming a public method ripples through
four components for no behavioural gain, so the comment where it is declared says what it means and
the programs' output was corrected instead. **Those two candidates were the
only ones in 1,829 whose place this test previously had to skip; it now checks all of them.**

**141 candidates across 42 lists tie on score** with someone on their own list, and CVK's published
order puts the lower slot first in every one. The tie-break is therefore **stated as a comparator on
the slot** instead of relying on the sort's stability and the caller's input order. **This paragraph
used to call that evidence for a default rather than a rule read from law, and that was the third
error above**: *Saeimas vēlēšanu likums* Art. 39 states the candidate tie-break, so the 141 cases are
confirmation that this package reads the statute correctly — a stronger thing than a guess that
happens to agree.

## How the tests were checked

42 checks, `javac -Xlint:all` clean. The cases are built from the statutory text rather than from
this implementation's behaviour, **and two of them were rewritten because they passed against a
wrong implementation as well as a right one** — an odd-divisor case that gave the same seats under
d'Hondt, and a threshold case that passed whatever the denominator.

**Both were then proved to fail against deliberately broken versions:** swapping the odd divisors
for d'Hondt's, and removing the cap at list length. Each mutation produced two failures. **A test
that cannot fail is not evidence**, which is the same standard `log/` holds.

## Municipal councils need no separate code — established 2026-11-12

**This file used to list municipal elections under "what is not here". That was wrong**, and reading
*Pašvaldības domes vēlēšanu likums* Art. 41 at first hand settled it: the municipal procedure is the
Saeima's with the jurisdiction changed, and this package already computes it.

| municipal Art. 41 | Saeima equivalent |
|---|---|
| (2) under 5% of the votes cast **in that municipality**, and "par nodoto balsu kopskaitu … uzskatāms **derīgo vēlēšanu aplokšņu skaits**" | Art. 38(1), same **envelope** denominator |
| (3) divide by **1, 3, 5, 7 …** until the quotients equal the list's nominated candidates | Art. 38(2)(2), word for word |
| (4) a tie at the cut goes to the list with **more votes**; (5) then to the list **registered first** | Art. 38(2)(4), the same two limbs |
| (6) candidates rank by list votes **− "pret" + "par"** | Art. 39 |

**A municipal election is modelled as ONE constituency**, which makes `Election`'s national threshold
the per-municipality one *by construction*, and makes Art. 38(2)(4)'s "more votes in all of Latvia"
degenerate into Art. 41(4)'s "more votes" because there is nowhere else for votes to be.

**And the seats + 3 cap is a nomination rule, not an apportionment one.** The statute caps what a
list may *submit*; `Apportionment` caps quotients at the list's *actual* length, so it is right for
seats + 3 and seats + 5 alike without knowing which it is looking at.

`municipalElectionsNeedNoSeparateCode()` is the evidence rather than the feature. It is honest about
what it does not discriminate: the divisors (d'Hondt gives the same split) and the tie-break's two
limbs (the higher-voted list is also the lower-numbered one). **What it does prove is the
denominator** — mutating it to ballot papers admits a list at 4.9% and moves two seats.

## And against the 15th Saeima, 3 October 2026

**`Sv2026Test` runs this package against a second real published election** — 172 checks, and the
seats per constituency per list match CVK's allocation exactly.

**Why a second record is worth more than a longer first one.** One record can be reproduced by code
that is right for the wrong reason: fitted, by accident, to one election's shape. 2026 differs in
the ways that would expose that — **a different seat distribution** (Rīga 38 against 36, Latgale 12
against 13, Kurzeme 11 against 12), different parties, a different turnout, and it was counted under
the renamed *par* / *pret* marks.

**The data is [`testdata/sv2026.tsv`](testdata/sv2026.tsv)**, taken from the results snapshot
`https://www.cvk.lv/saeima-2026-rezultati` embeds, which carries `status="galigi"` — final — with
1,059 of 1,059 precincts counted.

### It confirms the denominator against CVK's own arithmetic

This README has recorded that the 5% threshold's denominator is **valid envelopes**, not valid
ballot papers, and that in 2022 the difference admitted a list at 4.9% and moved two seats.

**CVK's published 2026 percentages divide by 804,490 — the valid envelope count — to three decimal
places for every list.** The largest list's 283,892 ballots are published as 35.288%, and
`283,892 / 804,490 = 35.288%` while `283,892 / 793,846 = 35.76%`. **A second election agrees with
the reading.**

**And the limit of that confirmation is checked rather than glossed:** in 2026 the nearest excluded
list fails under *both* denominators, so this record confirms the arithmetic and **not** its seat
consequence. 2022 is still the record that shows the consequence.

## What is not here

- ~~**The 2026 Saeima result.**~~ **Added 2026-11-13** — see below. What is still missing from it is
  the candidate level: CVK's published snapshot carries per-list votes and seats and **no
  per-candidate counts**, so 2026 exercises the threshold and the apportionment while 2022 remains
  the only record that checks ranking and which candidates the seats fall to.
- ~~**Tie-breaking.**~~ **Both tie-breaks are implemented from the statute as of 2026-11-12**, and
  the claim that "the statutes leave genuine ties to a commission majority" was wrong — see the
  third error below. What a commission does decide by majority is whether an **unclear mark** counts,
  which is a paper-channel question this component never sees.
- **Invalid-ballot handling**, which is defined on the envelope and belongs upstream of this
  (`THE-BALLOT.md` §5).
- **The 2025 municipal results**, which would exercise the municipal path that only a synthetic test
  covers today. CVK publishes them at `https://www.cvk.lv/pasvaldibu-rezultati`, and unlike the
  Saeima pages **that one embeds no snapshot** — the figures arrive client-side — so adding it needs
  a different fetch rather than the same one again. Filed, not attempted.
