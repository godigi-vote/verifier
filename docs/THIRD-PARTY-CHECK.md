# A record someone else's software will check — the target

**Decided 2026-11-12, question 21, option (c).** *"I believe we will be able to revisit this
question, but at the moment lets have something that real 3rd party can check."* **The decision is
recorded as revisitable rather than closed**, and this document is the target it sets.

**Why this and not the newer specification.** Decision 5 orders the work **verifiable core → public
test run → survive an outside attempt**, and says only the third is the proof. The thing that makes
the first milestone mean anything is that **the checker is not ours**. At spec 2.x that is not
available: [`ELECTIONGUARD.md`](ELECTIONGUARD.md) §1.1 found both independent verifiers are 1.x.
**So the milestone targets the version that has them**, and §6 of this document states exactly what
that costs.

## 1. The checker

| | |
|---|---|
| **Aarhus University, Go** | <https://github.com/AU-HC/electionguard-verifier-go>, `master`, last pushed 2024-07-22. Bachelor project supervised by Diego F. Aranha; published at E-Vote-ID 2024 |
| how it runs | `go run main.go -p="path/to/election-record/"` — a CLI, with flags for multicore (`-c`), logging (`-v`) and a JSON report (`-o`) |
| what it demands | its README: "The election record **must follow the specification of ElectionGuard version `1.91.18`**" |
| **MITRE, Julia** | <https://github.com/mitre/ElectionGuardVerifier1X.jl>, spec 1.91 — the second, and the reason the claim is not about one group's software |

**The Aarhus repository ships a complete real election record** at
`data/nov_2023/election_record/`, which is what makes this target concrete rather than aspirational:
**the format is available as a worked example together with the software that accepts it.**

**Published scale, for expectations:** 1,341 ballots verified in 11.13 s on an i9-10850k and
**30.18 s on an ARM M1 MacBook Air** ([`ELECTIONGUARD.md`](ELECTIONGUARD.md) §5).

## 2. The record, from the shipped example

A directory of JSON files:

```
election_record/
  constants.json          the group: large_prime, small_prime, generator, cofactor
  context.json            the election context and public key
  manifest.json           contests, selections, ballot styles, geopolitical units
  coefficients.json       the guardians' Lagrange coefficients
  guardians/              one file per guardian (G1..G5 in the example)
  encryption_devices/     one file per device
  encrypted_tally.json    the homomorphic tally
  submitted_ballots/      one file per cast ballot, named by its code
  spoiled_ballots/        one file per challenged ballot, decrypted
```

**The group is the same one this project already chose:** `large_prime` 4096 bits, `small_prime` 256
bits. So decision 24 is unaffected by this milestone — **only the proof shapes and the serialization
differ, not the arithmetic.**

## 3. What a 1.91 selection is, measured from the record

A selection carries `ciphertext {pad, data}` and a `proof`:

| field | hex chars | bytes | what |
|---|---|---|---|
| `ciphertext.pad`, `.data` | 1024 each | 2 × 512 | the ElGamal pair |
| `proof_zero_pad`, `proof_zero_data`, `proof_one_pad`, `proof_one_data` | 1024 each | **4 × 512** | **the commitments, transmitted** |
| `challenge`, `proof_zero_challenge`, `proof_zero_response`, `proof_one_challenge`, `proof_one_response` | 64 each | 5 × 32 | the scalars |

**Two findings follow, and both are costs.**

**(1) A 1.91 selection is 0 or 1, and nothing else.** The proof has exactly two branches,
`proof_zero_*` and `proof_one_*`. **There is no option selection limit** — the manifest carries
`vote_variation` (`one_of_m`, `n_of_m`), `number_elected` and `votes_allowed`, all of which bound
*how many* selections, never *how large* one may be. So the `{0,1,2}` weight that
[`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §33.7 reduced to a single selection **goes back to two
selections here**.

**(2) A 1.91 selection proof transmits its commitments.** 2.x has the verifier recompute `a_j` and
`b_j`, so its proofs are scalars only; 1.91 sends four group elements per selection. **That is
2,048 bytes per selection that 2.x does not spend.**

**Per selection: 2 × 512 + 4 × 512 + 5 × 32 = 3,232 bytes**, against 1,216 for a 2.1 selection at
`R = 2`.

### 3.1 The contest proof, which is the one place 1.91 is already modern

A contest's proof is `{challenge, proofs, range_limit}`, where `proofs` is a list of
`[index, {challenge, response}]` — **scalars only, with the commitments recomputed**, and
`range_limit` is an arbitrary bound. Observed values in the example: `range_limit` 1, 2, 1, matching
each contest's `votes_allowed`.

**So contest-level range proofs with an arbitrary limit do exist at 1.91.** That matters for §5.

## 4. How a Latvian ballot maps onto 1.91

**Each candidate becomes a contest of two selections.** `par` and `pret`, with
`vote_variation: one_of_m` and `votes_allowed: 1`. **The limit of one is the "not both set"
constraint**, expressed in the format's own vocabulary rather than as an extension — and the counting
instruction's rule that both marks mean *unmarked* ([`THE-BALLOT.md`](THE-BALLOT.md) §10) is then a
client normalisation, as it is at 2.1.

**The tally this yields is exactly what [`../tally/`](../tally/) already consumes.** A `par` count and
a `pret` count per candidate, and the list's ballots from the list contest — `P(c)` and `A(c)` and
`L`, which is the statute's own decomposition. **No new arithmetic is needed downstream**, which is
the dividend of having kept `tally/` free of cryptography.

**The list choice becomes one `one_of_m` contest** over the lists standing in the constituency,
`votes_allowed: 1` — plus the declared blank of question 35 as one further selection in it.

## 5. What the third party will and will not check

**Will check:** the group parameters, the key ceremony, every selection's 0-or-1 proof, the
homomorphic aggregation, the decryption proofs and the challenged ballots — **the parts nobody
disputes, checked by software this project did not write.**

**This paragraph has been corrected twice and both corrections make it narrower.** It used to claim
*every contest's selection limit* and *the whole of ballot well-formedness*: **neither verifier checks
a vote limit** — `AU-HC/core/step6.go` declares the step unimplemented for 1.91 and MITRE has
`include("Vote_limits.jl")` commented out — which §7 below establishes and which this sentence went on
contradicting. **And "the key ceremony" means less than it sounds**, found 2026-11-17 while building
[`../election/guardians/`](../election/guardians/README.md): steps 2 and 3 check the guardians'
commitments, their Schnorr proofs, and that the election key is their product. That proves the key was
formed from five polynomials. **It can never prove that five hands held the shares** — the identical
bytes are produced by one party holding the whole secret — so no verifier's acceptance is evidence of
a threshold, and no claim may imply it is.

**Three further facts about step 9, read out of `core/step9.go` and recorded because they are nowhere
else here:** it **never reads a tally proof's published `pad` and `data`** — it recomputes both, so
two of the six published fields are carried by the format and checked by nobody; there is **no step
9.B** (the step is 9.A then 9.C, and there is no 1.91 document to read to find out what is missing);
and the published integer total is bound in **step 10, not step 9**. **And the per-guardian check that
would name a dishonest guardian is in neither verifier** — MITRE's partial-decryption checks sit in a
block marked *not used in 1.91 validation* and the Go verifier has none — so that capability exists in
our ceremony transcript and **dies at the record boundary.**

**Will not check: the cross-list constraint.** [`CROSS-LIST-PROOF.md`](CROSS-LIST-PROOF.md) §9
already concedes that no conformant verifier checks it, and at 1.91 it is worse than at 2.1: a proof
we add is a field the verifier does not read, so **there is not even a place to put it.** The
constraint is expressible — §3.1's contest range proof takes an arbitrary bound, which is what the
guard proof needs — but it would be checked only by us.

**So the claim this milestone earns, in the words it must be made in:** *an independent verifier,
written by someone else, confirms that our election record is internally consistent and correctly
tallied.* **Not** *"our election is verified"*, and **not** that the cross-list constraint holds.

## 6. What it costs, measured rather than estimated

| Rīga 2022 manifest, 19 lists × 41 slots | binary | serialized |
|---|---|---|
| at spec **1.91** | **4.93 MB** | **~15.0 MB** |
| at spec **2.1** ([§33.7](QUESTIONS-DECIDED.md)) | 0.92 MB | — |
| ratio | **5.3×** | |

> **CORRECTED 2026-11-12 by generating one.** A Rīga-sized record was produced and verified
> ([`../record/`](../record/) with `--lists=19 --slots=41`), and the two halves of the prediction came
> out very differently.
>
> | | predicted | measured |
> |---|---|---|
> | binary content | 4.93 MB | **4.94 MB** — right to 0.2% |
> | hex-JSON overhead | 3.03x | **2.49x** |
> | **serialized** | ~15.0 MB | **12.30 MB** |
>
> **The arithmetic was right and the overhead factor was not.** 3.03x was measured on the shipped
> example ballot, which has **five selections in three contests** — a shape where fixed per-ballot and
> per-contest JSON costs dominate. Across **1,578 selections** they amortise away, leaving 2.49x and
> **8,175 bytes per selection served**. **A ratio taken from an unrepresentative sample was the
> error, not the model**, which is worth remembering the next time one is measured from a single
> example.
>
> **And it verifies at that size.** The same ten substantive steps valid, step 1 invalid for the same
> hardcoded-hash reason, in **1 m 38.9 s** for 4,734 selections on this dev box — about 21 ms per
> selection, the same order as the 60.5 s the verifier takes over the College Park record.

**The serialized figure above used a measured overhead, not a guess** — the example ballot is 50,051
JSON bytes where its fields are 16,512 binary bytes, **3.03x**. See the correction: that ratio does
not survive contact with a large ballot.

**And the milestone does not need Rīga's manifest, which is the point.**

| a demonstration manifest | binary | serialized |
|---|---|---|
| 3 lists × 10 slots | 202 KB | ~0.60 MB |
| 5 lists × 15 slots | 496 KB | ~1.47 MB |

**A Latvian-shaped record at demonstration scale is a few hundred kilobytes per ballot**, which is
nothing. **The 5.3× only bites at national scale, and national scale is what question 21 says we
revisit.** So the cost of this decision is a cost the milestone does not pay.

## 7. Two wrinkles in the target, recorded because they will cost time

**The version the verifiers demand is not a published release.** The specification's releases are
0.85, 0.95, 1.0, 1.1, 2.0 and 2.1. **There is no 1.91.** Both independent verifiers require
"1.91.18", which lived in the repository's documentation rather than in the release list, so **the
normative text for the target version has to be located before a record can be built to it.** The
shipped example is the best available substitute and is not a specification.

**And the example record's manifest declares `"spec_version": "1.0"`** while the verifier demands
1.91.18. So the field is not the thing the verifier keys on, and **what the verifier actually accepts
has to be read out of its source rather than inferred from the data.**

## 7.1 RESULT, 2026-11-12: two independent verifiers, and one of them returns `true`

**Built and run.** [`../record/`](../record/) generates a Latvian-shaped 1.91 record and
`AU-HC/electionguard-verifier-go` @ `a532273` checks it. **The verifier was first run against its own
shipped record** — 1,341 ballots, 13 of 13 valid in 60.5 s — because *"the verifier works"* had to be
established before *"the verifier accepts ours"* could mean anything.

**On our record: steps 2, 3, 4, 5, 7, 8, 9, 10, 12 and 13 are VALID.** 896 selection encryptions with
valid disjunctive proofs, well-formed guardian and election keys, a tally that is the product of
exactly the **cast** ballots, correct decryptions, and **two challenged ballots published decrypted
and excluded from the tally** — decision 22's spoil-and-inspect, demonstrated rather than described.
**Nine steps carry counted evidence** — corrected 2026-11-17 by reading the verifier's own JSON:
steps 6 and 11 are no-ops it declines to implement for 1.91, and **step 7 reports `Checked: 0`**
because its counter increments only on a failure. It does scan every ballot, so the step is real and
contributes nothing counted. This paragraph said ten.

**Step 1 fails and the cause is demonstrated rather than asserted.** `core/step1.go` computes the
expected base hash from a **hardcoded manifest hash** — its own shipped election's — and hardcoded
`n = 5, k = 3`, and **never computes a manifest hash from a manifest at all**. Regenerating the
record with that constant substituted, changing nothing else, makes the verifier report **all 13
steps valid**. That record is deliberately wrong and exists only to isolate the cause.
**Consequence: this verifier cannot check any record but its own, at step 1.** Checks 1.A–1.E, the
spec version and the four group constants, do pass on the real record.

**And then the second verifier was run, which changes the claim.** MITRE's
`ElectionGuardVerifier1X.jl` @ `92f2e99` — Julia, by J. D. Ramsdell and M. D. Liskov, sharing no code
with the Go one — **returns `true` on our record.** Standard parameters, guardian keys, election key,
extended base hash, all 896 selection encryptions, confirmation codes, aggregation, decryptions,
tally-manifest agreement and both challenged ballots. **Every check it performs passes.** 21.2 s for
our 14 ballots; 87.8 s for the 1,341-ballot College Park record it was written for.

**So two independent implementations agree on steps 2, 3, 4, 5, 7, 8, 9, 10, 12 and 13**, and the one
disagreement is the Go verifier's own.

**THIS PARAGRAPH USED TO EXPLAIN THAT AWAY AND THE EXPLANATION WAS WRONG — corrected 2026-11-17 by
reading MITRE's source rather than inferring from its output.** It said MITRE's step 1 is "standard
parameters" with *no base-hash reconstruction at all*, so that a second implementation merely
*reached* step 1 and accepted. **`src/Params.jl` does reconstruct it** — `hash_p`, `hash_m` and
`hash_q` against `crypto_base_hash`, taking `manifest_hash`, `number_of_guardians` and `quorum` from
`context.json`; five checks, not four. **MITRE passes because it performs the check correctly, not
because it skips it**, which is *stronger* evidence that the Go step 1 failure is its own hardcoding
— and it is exactly suggested fix 2 in [`UPSTREAM-REPORT.md`](UPSTREAM-REPORT.md), now known to be
implemented and working in another verifier.

**§5 of this document needs one correction, now confirmed twice.** It said the third party would check
"every contest's selection limit". **Neither verifier does** — `AU-HC/core/step6.go` declares the step
unimplemented for 1.91, and MITRE has `include("Vote_limits.jl")` **commented out**. So the
`par`/`pret` "not both set" limit is declared in the manifest and **checked by nobody**. Because two
unrelated teams reached the same conclusion, **that is a property of 1.91 verification practice rather
than a gap in one program** — and it is a second gap beside the cross-list constraint, not the same
one.

**And §5's gap list was missing its sharpest member, found 2026-11-17 by running both verifiers over
the campus record and then reading both sources to find out why they agreed. NOBODY BINDS
`manifest.json` TO THE BASE HASH.** The Go verifier compares against a constant; MITRE reads
`manifest_hash` **out of `context.json`** and never recomputes it from the manifest. **So
`manifest.json` can be swapped for another of the same shape and both verifiers still pass.** The
only program anywhere that recomputes the manifest hash from the manifest is ours
(`record/ManifestHash`, which [`../roles/manifest/`](../roles/manifest/README.md) checks the served
bytes against), which means **the binding between the candidate list and the proofs is checked by
this project alone** — the one place where "an independent verifier confirms it" must not be said.

**Half of every published tally proof is also read by nobody.** Each carries `pad`, `data`,
`challenge` and `response`; `core/step9.go` reads the last two and recomputes the first two, and
MITRE's `Datatypes.jl` has no fields for them at all. Two of six published values per proof are
carried by the format and checked by no program.

## 7.2 RESULT, 2026-11-17: the campus record, and both verifiers accepting a record we know is wrong

**The record is twelve times the one §7.1 reports on** — 173 ballots, 51 contests, 106 selections
each, **18,338 selections** — and it is Latvian-shaped at campus scale rather than a demonstration of
three lists. [`../roles/verifier/`](../roles/verifier/README.md) is the role that runs this, as a
batch job with no port, no database and no privileged access.

| | verdict |
|---|---|
| **MITRE `ElectionGuardVerifier1X.jl`** @ `92f2e99` | **`true`** — 1,299 records checked, 0 failed, all three challenged ballots published decrypted and excluded |
| **Aarhus `electionguard-verifier-go`** @ `a532273` | **steps 2–13 VALID**, 58,145 invariants, 1 failed: step 1's `(1.I)` base hash, the hardcoding §7.1 isolated. 1.A–1.E pass |
| **ours** | the cross-list guard over all 173 ballots, and `count/` to ten named candidates with no key, nonce or ciphertext |

**67,289 checks over the campus record, 0 failing conclusions.** The run requires the Go step-1
failure to be **exactly** that one check and treats any other failure as a failure of the run;
nothing was worked around and no record was regenerated to make a verifier happy.

### The demonstration that matters more than the pass

**Both verifiers were then run over `record/out/campus-violating`, a record this project knows to be
wrong — and both accept it.** Go: step 1's same `(1.I)`, **steps 2 to 13 all VALID**, including step
5 over every selection. MITRE: every step printed, **`true`**. Ours:

```
FAIL: 7180E5CD…json list 2 (X.D) the challenge is the sum of the branches
```

**Nothing in either verifier's output distinguishes the wrong record from the honest one.** This is
§5's concession stopped being a concession and became a demonstration: a conformant verifier checks
everything in the record except the one step that makes a Latvian ballot correct, so **a ballot can
be cross-list invalid and pass every check two independent teams implemented.** It is the strongest
statement this project can make about the limits of third-party verification, and it is made with
their software and not with ours.

### The anonymity floor, seen failing as well as passing

The campus record is **the first in this project that clears the floor** — `anonymity set 170, floor
100 -- clears it` — and the same run prints the demonstration record's `anonymity set 12, floor 100
-- BELOW`. **A below-floor record does not fail the run**: the floor is a judgement about what
secrecy is worth, not a property of the arithmetic, so it is printed loudly and left to a human.

### The rate, reconfirmed by two unrelated implementations

| | wall | CPU per selection |
|---|---|---|
| Go, its own default on 4 cores | 102–131 s | **20.1–21.6 ms** |
| MITRE, single-threaded | 333–413 s | **18.2–18.9 ms** |

**§9's 20.9 ms/selection reproduces at four times the record size, bracketed by two implementations
that share no code.** Quote the **CPU** column: Go parallelises step 5 only above five ballots, so
its *wall* rate per selection falls to 5.6 ms purely because this record has 173 ballots and this box
has 4 cores — and the original 20.9 ms came from a 3-ballot record, where that rule degenerates to
one goroutine. **Single-threaded by accident, not by design**, which is worth knowing before anyone
plans capacity against a wall-clock figure. AMD EPYC-Rome, 4 cores — a dev-box fact, not a deployment
claim.

### Two things a real run found that reading could not

- **`record/verify.sh` could not verify the campus record at all.** It had the record path hardcoded,
  while `record/campus.sh` closes by telling the reader to run it — so following the instruction
  verified the 14-ballot demonstration record and would have printed a third-party verdict a reader
  attributes to the campus one. It takes the record as an argument now.
- **The Go verifier prints `Election is invalid` and exits 0**, on every record including its own.
  Anything reading `$?` would read invalid as a pass.

## 7.3 RESULT, 2026-11-20: both verifiers over a record carrying a NEW FIELD neither of them reads

**The question this run existed to settle.** Decisions 61 and 63.2 added a declared jurisdiction to
`manifest.json` (`geopolitical_units`, which was an empty array) and a per-jurisdiction `jurisdictions`
index to `tally.json`. **The index was made ADDITIVE on the argument that both verifiers drop an
unknown key silently** — AU-HC unmarshalling without `DisallowUnknownFields`, MITRE's loader reading
only the fields it names. **That argument was read out of their source and never executed.** This is
the execution.

**`record/campus.sh` regenerated, 173 ballots, carrying `constituency-Kampuss` and 51 contests indexed
under it. Then `record/verify.sh out/campus`, Go 1.27.4 and Julia 1.13.3,
`AU-HC @ a532273` and `MITRE @ 92f2e99`, both checkouts already fetched.**

| verifier | result |
|---|---|
| **MITRE** `ElectionGuardVerifier1X.jl` | **`true`** — a full pass, including steps 10, 12 and 13 over all three spoiled ballots |
| **AU-HC** `electionguard-verifier-go` | **12 `[VALID]`, 1 `[INVALID]`** — and the one is **step 1 and only step 1** |

**2 of 2 independent verifiers ran.**

### So the additive claim holds, and it is now a result rather than a reading

**Neither verifier noticed either new field.** A record with a populated `geopolitical_units` and a
`jurisdictions` key it has never heard of verified exactly as the record without them did. **Had the
contests been nested under jurisdictions instead — the shape decision 63.2 was tempted by — this run
is where that would have shown**, by breaking the only independent verification this project has.

### Step 1 is the defect already filed against AU-HC, not a regression

`[INVALID]: 1. Election parameters are correct` is **§6.1's finding and
[`UPSTREAM-REPORT.md`](UPSTREAM-REPORT.md)'s subject**: `core/step1.go` computes the expected base hash
from a **manifest hash hardcoded to its own shipped election** and never derives one from a manifest,
so it cannot check any record but its own at that step. §6.1 records that substituting that constant
makes **all thirteen** report valid.

**And today's work cannot have caused it**, which is worth stating rather than assuming:
`ManifestHash` was **deliberately not extended** (decision 61's instruction, departed from on 62.6's
grounds), so `manifest_hash` is byte-identical to before and the base-hash chain is unchanged.

**Steps 6 and 11 report `(Should not be implemented)`**, so 12 valid is **ten steps carrying counted
evidence plus two no-ops** — the same baseline §7.1 recorded, not an improvement on it.

### What this does NOT establish

**It is still our record.** `verify.sh`'s own header: the self-checks in `build.sh` *"are not evidence
at all: they share this project's authorship, which is the one property that disqualifies them."* This
run is evidence because these two programs are not ours — and it says nothing about whether the
*specification* we reconstructed is right, which is §7.6's different and stronger question.


## 8. The blocker, filed rather than worked around

**RESOLVED for Go, 2026-11-12.** Go 1.27.4 was installed user-local at `~/go-sdk` from the official
tarball, checksum verified against `go.dev/dl/?mode=json`. Nothing system-wide; reversible by
deleting one directory. The verifier builds and runs — see §7.1.

**RESOLVED for Julia too.** Julia 1.13.3 installed user-local at `~/julia-sdk`, checksum verified
against `julialang-s3.julialang.org/bin/versions.json`. MITRE's verifier builds and runs — and it did
exactly what was hoped: it confirmed the step 1 finding by reaching step 1 and accepting the record.
**`record/verify.sh` runs both, fetching each rather than vendoring it.**

**What does not need the toolchain:** this document, the manifest mapping of §4, and a generator that
emits the record format. **What does:** every claim that the record actually verifies — and no such
claim may be made from reading alone.

## 8.1 What this milestone does not prove

**Renumbered from §9 on 2026-11-17: this document had two sections numbered 9**, so every `§9`
reference in the repository was ambiguous. All three of them — [`STATUS.md`](STATUS.md),
[`THE-BALLOT.md`](THE-BALLOT.md) and `record/README.md` — mean the capacity section, so that one
keeps the number and this one moved.

- **It does not validate the 2.1 reasoning.** §33.7's size findings, `CROSS-LIST-PROOF.md` and
  §28.6's parameters are all 2.x. **A 1.91 record exercises none of them**, and nothing learned here
  transfers to the ballot this project intends to ship.
- **It does not address the voter's device**, which
  [`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) says is the open problem, and which no
  verifier of any version touches.
- **It is not decision 5's third milestone.** Surviving an outside attempt is the proof; this is the
  first milestone, and a working cryptographic stack is never to be reported as the proof
  (README decision 5).

## 9. What verification costs at scale — computed 2026-11-14 from the only rate we have

**Asked because clip B's audience will ask it, and because "anyone can verify" is true in a way that
needs splitting in two.**

**The measured rate.** The Aarhus Go verifier took **1 m 38.9 s over 4,734 selections** on the
Rīga-shaped record — **20.9 ms per selection**, single-threaded
([`STATUS.md`](STATUS.md) 2026-11-12). That is a dev-box figure: the ratios travel and the absolutes
do not, and nothing here is a deployment claim.

**Applied to a Rīga ballot of 1,578 selections, that is 33 seconds per ballot.** Verification is
**per ballot and embarrassingly parallel**, so the useful figure is CPU time rather than wall-clock:

**Read every figure below as an upper bound, not a measurement of Rīga — corrected 2026-11-17.**
1,578 selections is `19 × (36 + 5) × 2`, the **legal maximum**; CVK's published 2022 record, which
this repository holds as `tally/testdata/sv2022.tsv`, gives Rīga **649 candidates and 1,318
selections**. [`THE-BALLOT.md`](THE-BALLOT.md) §6 carries the correction and the reason the formula's
`+5` itself now needs re-reading. **So the tables here and in §10 are about 20% high.** They are not
rewritten, for a reason worth stating: a capacity table that is a **bound** is the right thing to
plan against, and the number it was quietly being read as — the actual cost of verifying Rīga — is
roughly four-fifths of each figure. The label was the error, not the arithmetic.

| | ballots | single-threaded | on 64 threads |
|---|---|---|---|
| Rīga, 10% electronic turnout | 25,000 | 9.5 days | **~3.6 hours** |
| Rīga, 30% | 75,000 | 28.6 days | ~10.7 hours |
| national, 10% (mean ~1,000 selections) | 150,000 | 36 days | **~14 hours** |
| national, 50% | 750,000 | 181 days | ~2.8 days |

**So full verification is an overnight job on one server, not an evening on a laptop.** That is
affordable for a newspaper, a university or a party, and it is *not* affordable for a curious
citizen — which matters, because "anyone can check the election" is doing two jobs in one sentence.

### 9.1 The two verifications, which cost four orders of magnitude apart

| the question | who answers it | what it costs |
|---|---|---|
| **is my ballot in the record?** | the voter, from their own receipt | **milliseconds** — a few dozen hashes against a signed tree head ([`LOG-SPEC.md`](LOG-SPEC.md) §7) |
| **is the whole count right?** | anyone willing to spend the CPU | **server-hours to server-days** |

**Both are real and only the first is universal.** A voter verifies their own participation
unaided; the tally is verified by institutions that choose to. **Say it that way**, because the
stronger phrasing invites the correct objection that most people will never run a verifier — and the
answer to that objection is the paper channel, not a claim about laptops.

### 9.2 Three consequences worth acting on

1. **Stage 1 publication matters more than it looked.** If verification is hours to days, a verifier
   who starts when the polls close reports after the result is already political. Publishing the
   encrypted ballots at the **close of the digital window** ([`ARCHITECTURE.md`](ARCHITECTURE.md)
   §8.3) gives them a head start that is measured in days.
2. **Retention is a verification constraint, not only a dispute one.** A record that must be
   available for days of verification cannot have a short deletion rule
   ([`LEGISLATIVE-GAPS.md`](LEGISLATIVE-GAPS.md) §7).
3. **A verifier should be invited, not awaited.** Measured verification rates in the literature are
   low — this project records ~4% and ~30% in two deployments — and at these costs nobody verifies a
   national record by accident.

## 10. A four-hour verification window — what it takes, computed 2026-11-14

**The target has a meaning because the paper count has one.** A nationwide manual count reaches
about 95% of votes in roughly ten hours. **A digital verification that finishes in about four hours
therefore lands inside a window the public already waits through**, and the verified digital result
can be reported alongside the paper one rather than days after it.

`bench/VerifyCapacity` computes this from the one measured rate, so it can be re-derived rather than
believed: `./bench/build.sh` prints it, and the window is an argument.

### 10.1 The figures

**Per ballot, under question 37's encoding:** Rīga 1,577 selections and 32.9 s; the seat-weighted
national mean **1,142 selections and 23.8 s**, single-threaded at the measured 20.9 ms per selection.

| electronic turnout | ballots | CPU-hours | cores for 4 h | 256-core servers |
|---|---|---|---|---|
| 5% | 75,000 | 497 | 156 | **0.6** |
| **10%** | **150,000** | **994** | **311** | **1.2** |
| 25% | 375,000 | 2,484 | 777 | 3.0 |
| 50% | 750,000 | 4,968 | 1,553 | 6.1 |
| 100% | 1,500,000 | 9,937 | 3,106 | 12.1 |

Cores are CPU-hours divided by the window and **derated to 80% scaling efficiency**; servers are
those cores on dual-socket 256-core machines.

**So the answer to "what hardware" is: one or two servers at a plausible first-election turnout, and
about six at half the electorate.** That is a rack, not a data centre, and verification is **per
ballot** — no coordination, no shared state, trivially shardable across machines or across
organisations.

**For comparison, the tally-side work is seconds:** the decryption proofs are a few exponentiations
for each of ~1,600 tally selections, and re-multiplying the ciphertexts is one modular
multiplication per ballot per selection — roughly two orders of magnitude below a proof check.

### 10.2 The lever that makes four hours a worst case

**Almost none of that work has to be inside the window.** Per-ballot well-formedness can be verified
from the **stage-1 publication**, at the close of the *digital* window —
[`ARCHITECTURE.md`](ARCHITECTURE.md) §8.3 — which is **days before in-person voting ends**. A
verifier who checks ballots as they arrive has, when the polls close, only the tally side left:
seconds.

**So the four-hour figure is the budget for a verifier who starts from nothing at the close of
polls**, and the published record is what lets anyone choose not to be that verifier. **This is the
strongest operational argument for stage-1 publication**, and it is stronger than the remedy
argument that originally justified it.

### 10.3 The binding constraint is bandwidth, not CPU

**The record has to reach the people verifying it**, and that is the figure that actually hurts. At
the weighted mean of 1.32 MB per ballot:

| turnout | record size | at 1 Gbit/s | at 10 Gbit/s |
|---|---|---|---|
| 10% | 193 GB | 0.4 h | 2 min |
| 50% | 967 GB | 2.1 h | 13 min |
| 100% | 1.9 TB | 4.3 h | 26 min |

**At full turnout a single 1 Gbit/s link consumes the entire four-hour window moving the record
once** — and independent verification means moving it several times. **Five independent verifiers at
half turnout is about 5 TB of egress.**

**Three consequences for whoever publishes:**

1. **Serve the record incrementally from the close of the digital window**, not as one archive at the
   end. Verifiers then fetch and check in parallel with the election itself.
2. **Mirrors, and permission to mirror.** A verifier should be able to take a copy from somebody
   other than the operator, which is also a tamper-evidence property and not only a bandwidth one.
3. **Publish per-constituency**, so a verifier can check one constituency without taking the
   country. Rīga alone at 10% is 55 GB and about 3.5 hours on 64 threads.

### 10.4 Before anyone buys hardware

**The rate is a dev-box rate and the model has four soft spots**, each of which should be measured
rather than assumed:

1. **The verifier is not tuned for throughput.** AU-HC's is a student project. Half the
   exponentiations in a range proof are fixed-base and precomputable, and each commitment is a
   product of two powers that a simultaneous exponentiation computes for roughly the cost of one —
   [`CROSS-LIST-PROOF.md`](CROSS-LIST-PROOF.md) §8. **A tuned verifier plausibly halves these
   numbers**, which is the cheapest hardware saving available and the least glamorous.
2. **80% scaling is optimistic-honest.** Bignum work is CPU-bound with a small working set, so it
   should scale nearly linearly, but memory bandwidth and the runtime's own behaviour at 256 threads
   are unmeasured here.
3. **This machine's CPU is unknown to the model.** A modern server core may be meaningfully faster
   or slower per clock than whatever produced 20.9 ms.
4. **1.91 versus 2.1.** The measured verifier reads a 1.91 record. The per-ballot shape differs
   between versions, and the extension's proofs are checked by a separate program.

**The honest instruction: measure the chosen verifier on one of the chosen machines, rescale this
table by the ratio, and keep the CPU-hours column as the quantity that travels.**

### 10.5 If LVRTC runs it, the state gets capacity and not independence

**LVRTC is the right organisation operationally and the wrong one for the claim**, and both halves
of that need saying.

**Right:** it is the state technology company, it has the hardware and the network to serve a
terabyte and to run a few hundred cores for an afternoon, and it already operates infrastructure at
election criticality.

**Wrong, and this is structural rather than a doubt about anyone:** LVRTC operates `eParaksts`, so it
is already a party to **enrolment** — the step [`THREAT-MODEL.md`](THREAT-MODEL.md) §9.3 identifies
as the barrier's real attack surface. If it also hosts the e-voting infrastructure and performs the
verification, then **the party that could have made an error is the party certifying that none
occurred.** That is precisely the arrangement the two independent verifiers exist to avoid, and it
is why `record/`'s claim is worded as *"software nobody here wrote"* rather than *"our verifier
returns true"*.

**So the useful shape is: LVRTC verifies, and is not the only one who does.** Its run is an
operational check and a capacity guarantee; the claim needs at least one verifier **not controlled
by the operator**. That is also what [`LEGISLATIVE-GAPS.md`](LEGISLATIVE-GAPS.md) §2 asks the Cabinet
regulation to require — and §10.3's mirrors are what make it possible for anyone else to try.

**One concrete suggestion, since the hardware question was asked in earnest:** the same rack that
verifies can serve the mirrors, and the cost of inviting three more verifiers is bandwidth rather
than cores. **It is the cheapest independence this project can buy.**

## 11. Three counts, and what to do when they differ — decided 2026-11-17

**Normative for the campus run and written to be the rule a production run would inherit.** Decision
33 settles it; this section is how it is carried out, and §7.2's measured runs are what it assumes.

### 11.1 What cannot be in dispute, and why that is the whole argument

**Every published total carries a decryption proof, and both independent verifiers check it** — the
Aarhus verifier's steps 9 and 10, 212 and 420 checks on the campus record; MITRE's the same two
steps. So **two correct implementations counting one record cannot disagree about a vote total.** If
they do, one of them **misread the record**, and the proof in the record identifies which — not a
vote, not a majority, not an average. **The record is the referee and it is already published.**

**What can legitimately differ is the arithmetic downstream of those totals**: `L + P − A`, the 5%
threshold, Sainte-Laguë, the ordering, and the tie-breaks. That is deterministic integer arithmetic
over proven numbers, so a difference there is a **bug** or a **genuine ambiguity in the counting
rules** — and [`THE-BALLOT.md`](THE-BALLOT.md) §11 established that **both tie-breaks are in the
statute**, so the law resolves the ambiguous cases rather than a procedure of ours.

### 11.2 So what is the comparison for? The tampered counter

**Karlis, 2026-11-17: "there cannot be disagreement by design. But we must not rule out the
tampered-verifier."** That is the case determinism does not cover, and it is the reason the stage
exists. **Agreement is a signal, not a mechanism.** A disagreement is evidence that a counter has been
tampered with or is broken, and the response to evidence is to publish it.

### 11.3 The rule

1. **All three counts must agree.** Ours, and the counts produced by parties who are not us.
2. **A disagreement halts the declaration.** No result is declared from a disputed count.
3. **The disagreement is published as a finding**, naming which implementations differ and **where** —
   which candidate, which list, which value each produced. A rebuttal written after an accusation
   reads as a rebuttal written after an accusation (question 27), and the same is true of a
   disagreement explained after a declaration.
4. **A re-count is a diagnosis and not a vote.** Re-running the same arithmetic over the same bytes
   returns the same answer, so a re-count means something has been identified and changed.
5. **The statute decides the ambiguous cases, and CVK decides what the statute does not** — decision
   32 already puts the declaration with the commission, and this gives it the evidence to decide on.

**Two rules were considered and rejected, and the reasons matter more than the rules:** a **2-of-3
quorum**, which ships a known defect undiagnosed while a dissent is outvoted; and **promoting the
middle value** when no quorum emerges, which would publish a number **no implementation computed and
no decryption proof covers** — an outsider re-running the record would get a different answer from the
declared result, which is the one thing this project exists to make impossible. A seat allocation has
no middle value at all.

### 11.4 What the comparison does not detect, stated because it is the limit

- **Two counters tampered the same way.** Agreement among implementations that share a defect is
  agreement, and nothing here sees it.
- **Anything at all while every counter is ours.** `tally/`, `count/` and `campus/src` cross-check
  each other and that has caught a real bug — but they share an author, which is the property that
  disqualifies a self-check (§7.1). Until a counter **we did not write** exists, this comparison
  belongs in the *checked only by us* column of §7.2's three-way verdict.
- **The candidate counters are candidates and not an agreement.** Karlis named three on 2026-11-17 —
  **LVRTC**, the government IT agency; **a university**, which he says would add a scientific side,
  and he notes two universities hold the computing power for it; and **an independent media
  organisation**. Nobody has agreed to run anything. Who operates which role is questions 38 and 39,
  and `roles/README.md` is explicit that naming a role is not naming an operator. **The capacity claim
  is unverified**; §9 and §10 are the measured figures it would be checked against, and they say a
  Rīga-sized constituency at 10% electronic turnout is 229 CPU-hours.
