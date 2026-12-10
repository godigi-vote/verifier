# `verifier/` — the `godigi.vote` verifier

**A third independent verifier for election records in the ElectionGuard 1.91 shape.**

**A THIRD VERIFIER AT 1.91, decision 58.5 — and the 2.1 product phase stays parked behind the full
1.91 release.** Karlis: *"lets focus that we are going to create a third verifier with the same
specification version that the 2 we are relying on at the moment."*

**The specification came first, and the first increment of the verifier now exists beside it:**

| | |
|---|---|
| [`SPEC-1.91.md`](SPEC-1.91.md) | **the 1.91 specification, written down** — still incomplete, and §7 names every gap, but **§7.1 now specifies all three proof constructions**, which was the largest one |
| [`src/`](src/) | **a working verifier that checks EVERY PROOF in the record and declines the rest by name — and does it on a FOREIGN record** |
| [`test/`](test/) | the self-test, and the conformance check against **somebody else's vectors** |
| [`spec/`](spec/README.md) | all four **official** documents, vendored at known hashes |

```sh
./build.sh                          # the cross-check against SPEC-1.91.md section 4, seconds
./build.sh ../record/out/campus     # and then verify that record
./build.sh ../record/out/campus --ours   # ...asserting it came from OUR generator
./check.sh                          # sections 2 and 3 against MITRE's vectors, one second
```

**It checks all three of SPEC-1.91 §7.1's proof constructions**, as of 2026-11-19 — and the result
that matters is not on our own record. **AU-HC's own `data/nov_2023` record passes 30 checks with 0
failures** — re-measured 2026-11-26, and it was 24 on 2026-11-19: 1,341 ballots, 15 Schnorr proofs,
the selection proofs, 15 tally decryptions and 32 spoiled-ballot decryptions. **Six are reported NOT
IMPLEMENTED and two of those are findings rather than gaps**: §3.5's manifest hash and §3.6's
commitment hash are **ours**, no 1.91 document defines either, and that record was built with another
scheme for both — which is the sharpest statement of §7 item 2 there is. A record this project did not produce, checked by a program written from
a specification this project reconstructed — **if §7.1 were wrong, that record would have failed.**

**What it verifies today**, re-measured **2026-11-26** against the same 173-ballot campus record —
170 cast, 3 spoiled, 18,338 selections, 51 contests, 106 tally selections: **38 checks, 0 failures,
4 not implemented**, run with `--ours`. **It was 24 checks on 2026-11-19**, and the figure is
re-measured here rather than left dated because this README presents it as what the program does
*today*. **No duration is quoted, which is the rule in the next sentence and was broken here for an
hour on 2026-11-26**: the program prints its own timing, and that is the only place a figure from a
loaded box belongs. **38 is also the count over the 14-ballot demonstration record** — it is
structural rather than per-ballot, which is why one number covers two records of very different
sizes. **The seconds are deliberately not quoted here
any more**: the figure moved when the primality test was added, the program prints its own
measurement of the part that costs anything, and a number measured on a loaded development box is a
guess wearing a number's authority:

1. **the group is the one §2 pins** — recomputed from the record's own `constants.json`, plus both
   identities, **so this component holds no 4096-bit literal at all**;
2. **`p` and `q` are prime**, Miller-Rabin to 2^-128 — §2 marked this `[UNVERIFIED]` and said a real
   verifier should test it, **because a composite `p` passes every other check here**: the pin is a
   hash of four strings, `p-1 == q*r` is arithmetic, and `g^q == 1 mod p` holds in plenty of rings
   that are not fields. The program prints what the test cost rather than claiming it is free;
3. **every ciphertext it checks is a valid residue** — bounded by default, total with `--all`;
4. **the two mechanisms that identify the cast set AGREE** — each ballot's own `state` field against
   which confirmation codes appear as a `name` under `spoiled_ballots/`. **Nothing specifies either**,
   and the two verifiers that exist use the directory while **never reading `state` at all**
   (`AU-HC/core/step8.go:14-32`, `MITRE/src/Ballot_aggregation.jl:67-79`). So a record whose two
   answers disagreed would be counted one way here and the other way by both of them, **and neither
   would say so** — their aggregation would fail against a cast-only tally with no diagnostic naming
   the key. **This is the property this verifier is uniquely placed to check**, and it costs one
   directory listing;
5. **the encrypted tally is the product of exactly the CAST ballots** — 106 tally selections
   recomputed, pure group multiplication, **no proof construction needed.** The strongest property in
   the record that can be checked without §7.1. **Both third-party verifiers check this too**, by the
   other key — a sentence that nearly went into the specification as its opposite.

**And it still prints NOT IMPLEMENTED lines**, ending with the sentence that matters: *a record that
passes this is not a verified record.* **But the reason keeps changing**: the proofs are no longer
among them, and **since 2026-11-24 neither is the manifest binding.** What remains is the key
ceremony and the unbounded ballots.

### The manifest binding — closed 2026-11-24, and it needed a clause before it needed code

**`SPEC-1.91.md` §3.3 ended with its own honest limit**: it derived `H_E` from `crypto_base_hash`,
and *"what `crypto_base_hash` is derived FROM is still unbound"*. **Four hashes stand in that gap and
no official document defines any of them** — so the increment was §3.4, §3.5 and §3.6 first, and
then four checks:

| clause | what is recomputed | on a foreign record |
|---|---|---|
| **§3.4** | `H_P`, `H_M` and `crypto_base_hash` — step 1's chain, **reduced mod `g`**, with `n` and `k` as counting integers | **a check, and it passes on AU-HC's own `data/nov_2023`** — the chain's shape is corroborated by a record this project did not produce |
| **§3.5** | `manifest_hash` as the hash of `manifest.json` | **a finding, not a failure.** That hash is **ours**; AU-HC's record uses another scheme, which is the sharpest statement of §7 item 2 there is |
| **§3.6** | `commitment_hash` from the guardians' published commitments, in `sequence_order` | the same, and for the same reason |
| **(10.B)–(10.E)** | every counted contest and selection against the manifest's declarations, **both directions** | **a check on any record**, because it compares two of the record's own files. It passes on AU-HC's too |

**What that buys on a record of ours**: the manifest, `constants.json`, the threshold shape and the
guardians' commitments all reach **every challenge in the record**, because `crypto_base_hash` feeds
`H_E` and `H_E` feeds every proof. **A manifest swapped for another of the same contest shape passes
both third-party verifiers and fails here.**

**What it does not buy, and §6.1 is unchanged**: a third party still binds **the manifest file** to
nothing. **Both of them reconstruct the chain** — `step1.go:27-31` and `MITRE/src/Params.jl:74-88`,
read at first hand while writing §3.4 — and **neither derives the manifest hash it feeds in**: AU-HC
compares a constant hardcoded to its own election (and `5` and `3` as literals, which is the other
reason its step 1 fails on our record), MITRE reads `context.manifest_hash`. **The one thing added
here is deriving it from `manifest.json`.** So this closes the gap **for us**, which is worth having
and is not the independence the project is buying.

**And it checks the cross-list proof**, which is our own extension and no part of 1.91 — a third
independent implementation of [`../docs/CROSS-LIST-PROOF.md`](../docs/CROSS-LIST-PROOF.md) §7,
compiled alone so it shares nothing with `crosslist/` or `record/`. **The test that matters is the
negative one**: it accepts the campus record's proofs and **fails the `campus-violating` twin at
`(X.D)` and nowhere else.** Writing it found a **defect in that document** — §5.2 specifies
HMAC-SHA-256 while the published proofs use §3's `|`-delimited SHA-256, so the document as written
describes a proof nobody produces. That is now §7a there.

**And it reads the manifest's jurisdictions**, which neither third-party verifier does — three checks
that the declared `geopolitical_units` and `tally.json`'s per-jurisdiction index agree with each other
and with every contest's own district. **A result set quietly omitting a constituency passes both of
them and fails here**; demonstrated against a tampered copy, which is the only way to know a check
works.

**And two things a third party checked and this did not, closed 2026-11-20** — AU-HC's step 7.C
(**duplicate confirmation codes**; the set was being built and never looked at) and MITRE's **13FG**
(the vote limit applied to **decrypted** spoiled ballots, which needs no range proof). Both proved
against tampered records rather than argued.

**Five of its checks are things NEITHER third-party verifier performs** — §7.1.6: both sets of
published commitments, and the three that tie a guardian's key to the coefficients somebody proved
possession of. **And they check things this does not**: the confirmation codes, the vote limits, and
MITRE's well-formedness of decrypted spoiled ballots. **Three partly overlapping sets of checks, not
one check run three times.**

## It computes a verification fact, reads one back, and signs nothing

**`Fact` produces the 250 bytes a signature would be over** — `docs/eu/VERIFICATION-FACT.md`, decision
62 — and **signs nothing**, because decision 62.5 made the signer an organisation holding a key and
this component holds none by design.

**The bytes are the useful half anyway.** A signature proves key custody; the **digests** are what
make a fact falsifiable, and an independent implementation must produce the same ones from the same
publication or nobody can check anybody's fact. **Demonstrated**: `Fact.contentAddress` and an
independent Python recompute agree on the published demonstration record.

**And `Facts` reads one back** — `eu/VERIFICATION-FACT.md` §4 and §5. It recomputes a fact's digests
against a publication, refuses one whose `tree_size` and `root_hash` are not one head's, and sorts two
facts into **AGREE**, **FINDINGS_DIFFER** or **DIFFERENT_PUBLICATION**. The last test runs **first**,
because a reader that announced *"the verifiers disagree"* when the truth was *"these are different
records"* would raise the more alarming conclusion and the wrong one. Shown on two real publications,
at tree sizes 14 and 173.

**Two facts with different software, different keys and different CHECK COUNTS still AGREE** — honest
verifiers check different things (§6.5), so a differing count is not a disagreement unless the
findings differ.

**It invents nothing.** The key hash, the software identity and the findings are required arguments
and it refuses without them — the same rule `count/` now follows for seats and thresholds, for the
same reason: *a program that defaults a parameter it does not own produces an artifact that says
something nobody meant.*

## It reads a record this project did not produce

**AU-HC's own `data/nov_2023` record — the College Park 2023 one, 1,341 ballots — passes all ten
checks**, including the encrypted tally being the product of exactly its 1,336 cast ballots. That is
the direction this file used to name as missing: *a verifier of ours that reads somebody else's
record.*

**It took one change to get there, and the change is the §7 item 2 finding.** That record writes the
ballot state as the **integer** `1`/`2`; ours writes the **strings** `"CAST"`/`"SPOILED"`. Same key,
different type, and **no document we can read says which is right.** Both are now accepted and **which
one was read is printed**, because a verifier that silently took either would be hiding the thing item
2 has to settle. A record may not mix them.

**And the old reader was guessing in the direction that loses a vote.** It was
`state.equals("CAST")` with everything else falling through to spoiled — so ElectionGuard's
`BallotBoxState` **UNKNOWN (0)**, or any typo, would have been excluded from the tally and counted as a
spoiled ballot, silently. Unrecognised values are now refused.

**It shares no code with anything that produces a record.** Its own JSON reader, its own group
arithmetic, its own hash — enforced rather than promised: `tools/isolation.py` declares
`verifier/src` and `verifier/test` with **no dependencies** and compiles them **alone**.

## The conformance check — §7 item 6, and what it is worth

**`./check.sh` checks §2 and §3 against five hash vectors this project did not write**, and §7.0
called it the cheapest thing on that list. **11 checks, 0 failures, about one second.**

**And one of the eleven is anchored to an official document rather than to a third party's file.**
§2.1: the record's own `p`, `q`, `g` reproduce **ElectionGuard 2.0's published `H_P` constant**
(`spec/EG_Spec_2_0.pdf` §3.1.2 p. 16) bit-for-bit, computed with 2.0's HMAC-SHA-256 and its
fixed-width encodings. **It is the only number in this project taken from an official specification
and checked by arithmetic rather than by reading its prose** — and confirming it resolved a
contradiction in 2.0 itself, where §5.5.1's table drops the `v` from the version string and only the
spelling with it reproduces the constant.

**Why it is a different and stronger test than `build.sh`'s.** §4's anchors were computed from
[`../record/src/lks/evote/record/Eg.java`](../record/src/lks/evote/record/Eg.java), so `build.sh`
shows that two of OUR implementations agree through this document. **Both could be wrong together**,
because the document was reconstructed by reading AU-HC's verifier. These vectors come from a third
place: the header of AU-HC's `test/hash_test.go` credits them to **MITRE**, citing
`MITRE-EG-CP-requirements.pdf`.

**Nothing is transcribed into this repository.** The expected digests are read out of the fetched
checkout at run time, for the reason [`../record/verify.sh`](../record/verify.sh) fetches the
verifiers rather than vendoring them, and for §2's own reason about re-typing long numbers. **The
parse validates itself** rather than trusting a line number: exactly ten hex literals, the first
three required to equal `p`, `q`, `g` as read from the election record beside them, or it refuses —
because a conformance check that silently matched zero vectors would be the worst outcome available.

**What it does NOT establish, first, because the first version of this section claimed it did.** It
does **not** take §4's anchors out of `[UNVERIFIED]` and it does **not** close §7 item 6. Every group
element in those five vectors has an **even, multiple-of-64 hex length**, so the odd-length branch is
never taken, `enc(0)` is never reached and no digest exceeds `q` — **a fixed-width encoding passes all
five**, and that is the one error §3.1 calls the riskiest in the project. **§4's anchors remain the
only thing that pins minimal hex against fixed-width.**

**What it does establish, and it is narrower and real:**

- **AU-HC's own `data/nov_2023` record hashes to §2's pin.** A record this project did not produce
  carries the parameters this document describes, so the pin is no longer a statement about our own
  record only.
- **The College Park chain reproduces**: `H_P -> H_M -> H_Q` lands on MITRE's expected
  `8F91FBD8...E41EDD`, and that number **is** the `crypto_base_hash` in AU-HC's record — so the
  vector and the record are not two readings of one file.
- **§3's `|` delimiter is not escaped, and that is now a tested property rather than a reading.**
  MITRE supplies `H(q; 1, 2, 3)` and `H(q; 1, "2|3")` with the **same** expected digest. An
  implementation that escaped the delimiter would be more prudent and would **fail** conformance, so
  the collision is asserted rather than noted.

**Five vectors are not a test suite**, and the proofs are §7 item 1, untouched by this. What is now
checked against a third party is **the construction that computes §4's anchors**, on the element types
those vectors reach; the anchor values themselves are still two of our own implementations agreeing.

**SUPERSEDED 2026-11-23 for the last clause only**: the anchor values are now reproduced by **AU-HC's
and MITRE's own hash functions** as well — `crosscheck/crosscheck.sh`, and the section below. What
this conformance check establishes is unchanged, and so is the reason: **five vectors are still not a
test suite.**

## And now we publish some — `VECTORS.md`, 2026-11-22

**That last sentence is why [`VECTORS.md`](VECTORS.md) exists.**
[`vectors/eg-1.91-vectors.json`](vectors/eg-1.91-vectors.json) is **26 cases and 31 checks** in a
declared format, `./vectors.sh` runs it in about a second on a JDK alone, and `VECTORS.md` is the
format plus the honest accounting of what passing it is worth.

**What it adds over the literals in `VerifierTest`** is that the cases are an artifact **somebody
else can run** — including the two cases SPEC §7 item 6 asked for and could not find published
anywhere, `enc(0)` inside a hash and an odd-length group element.

**And it is measured rather than argued.** A copy of `Hash.java` with `minimalHex` padded to 64
digits — the fixed-width encoding §3.1 says a reader of the official documents would write —
**passes AU-HC's five vectors at 11 checks, 0 failures, and fails this set at 14 of 31.** So the
reading in §4.1 is now an executed fact.

**Two things it does not do.** It does **not** take §4 out of `[OURS]` or `[UNVERIFIED]`: every value
in it was computed here and confirmed by the one other implementation here written from the document.
And it does not reach the proofs, which are §7.1 and the next increment.

**AMENDED 2026-11-23 — the first of those two is no longer true, and the sentence is left above
because the order is the record.** `crosscheck/crosscheck.sh` hands the same published file to
**AU-HC's `crypto.Hash` and MITRE's `eg_hash`** — software this project did not write — and **both
reproduce every value they can compute: 17 checks, 0 failures and 9 counted skips from each.** So
**§4 is `[OURS]` for provenance and `[BOTH]` for confirmation, `[UNVERIFIED]` is gone from it, and
SPEC §7 item 6 is closed** by a stronger route than it asked for, since *their vectors* still cannot
see the encoding while *their code* now has. **The proofs remain untouched**: §7.1, and still the next
increment. **The third case item 6 named
— a digest above `q` — is now proved unobtainable rather than merely missing**: `q` is `2^256 − 189`,
so the reduction cannot be exercised at these parameters by any vector anybody can produce, and
`VECTORS.md` §4 shows that with a case at a toy modulus.

## What it is for

**A third independent implementation of the verification side of ElectionGuard** — at **1.91** now,
and at 2.1 in the parked phase. This repository already stakes its strongest claim on verification by software it did not
write: [`../record/verify.sh`](../record/verify.sh) clones **MITRE's** verifier in Julia and
**Aarhus University's** in Go and runs both over the published record, and
[`../docs/THIRD-PARTY-CHECK.md`](../docs/THIRD-PARTY-CHECK.md) is where that result lives. Question
21 decided to implement the specification rather than adopt ElectionGuard's implementation, so the
record we publish is ours and the verdict on it is theirs.

**What is missing is the other direction: a verifier of ours that reads somebody else's record.**

- The artifact [`../record/`](../record/README.md) publishes is **1.91**, and the two third-party
  verifiers read 1.91. [`../crosslist/`](../crosslist/README.md) already implements the **2.1**
  arithmetic for the cross-list proof, and `crosslist/campus.sh` runs it at campus scale — so 2.1 is
  not new to this tree, it is partial.
- **2.1 is the version the specification's own index marks as recommended**, alongside 2.0.

## The specification, vendored

[`spec/EG_Spec_2_1.pdf`](spec/README.md) — **ElectionGuard Design Specification v2.1**.

**All four that exist are vendored**, because [`SPEC-1.91.md`](SPEC-1.91.md) §1.1 brackets 1.91
between them and that method needs every one of them at a known hash.

| file | version | pages | bytes | SHA-256 (first 16) |
|---|---|---|---|---|
| `spec/EG_spec_v1_0.pdf` | 1.0 | 38 | 566,027 | `c21a14095c4f1ff5` |
| `spec/EG_spec_v1_1.pdf` | 1.1 | 71 | 638,356 | `65dc8c48c69f059f` |
| [`spec/EG_Spec_2_0.pdf`](spec/README.md) | **2.0** | 89 | 781,626 | `826515343b7248e2` |
| [`spec/EG_Spec_2_1.pdf`](spec/README.md) | **2.1** | 110 | 813,495 | `a263ab3cd2cf28f0` |

Retrieved 2026-11-19 from `github.com/microsoft/electionguard/releases/download/<tag>/`, the links
`docs/spec/index.md` publishes. **Licence: MIT, Copyright (c) Microsoft Corporation** — the licence at
that repository's root covers *"the Software and associated documentation files"*.
[`../docs/THIRD-PARTY-INTERESTS.md`](../docs/THIRD-PARTY-INTERESTS.md) is where the obligations that
come with vendoring them are recorded, **including the one this project has not met.**

**0.95 and 0.85 are deliberately not vendored**: they are three and four versions below the target and
§1.1's bracket does not reach them. If a clause ever turns on them they can be fetched the same way.

**The hashes are here so that a reader can tell whether the documents this code was written against
are the ones they are holding.** A specification that changes under an implementation is the failure
this table exists to make visible, and it is the same discipline §9's test anchors apply to the
primitives.

**It is vendored rather than linked** because Karlis asked for the spec to sit beside the product,
and because a verifier whose normative reference is a URL is a verifier that stops being checkable
the day the URL moves — which this repository has already watched happen once, since the path in
`docs/spec` is not where the file lives.

## Why the 1.91 document has to be written before the 1.91 verifier

**`../record/README.md` says it of `Eg.java` — the group, the hash and the three proof
constructions:** *"transcribed from the verifier's source because there is no 1.91 specification to
read."* The official specification index lists **2.1, 2.0, 1.1, 1.0, 0.95 and 0.85. 1.91 is not on
it.** The two third-party verifiers target spec 1.91 and 1.91.18.

**So a 1.91 verifier of ours cannot be written from a document until we write one.** Transcribed from
the same two verifier sources our own implementation was, it would be **a third program with a common
ancestor** — and where there is no document, two implementations cannot disagree *about the
document*, which is what independent verification actually is.

**[`SPEC-1.91.md`](SPEC-1.91.md) is therefore the first deliverable, not a by-product**, and it
carries the honest cost of its own method in §0: a specification reconstructed from implementations
**can be wrong in the same way all of them are**, and where they agree it cannot tell a correct
reading from a shared mistake. The places they **disagree** are the valuable part, and §6 is that
list.

**What must not be claimed meanwhile:** that our 1.91 record is verified *against a specification*.
It is verified by **two independent programs**, which is a different claim and in some ways a
stronger one, and [`../docs/THIRD-PARTY-CHECK.md`](../docs/THIRD-PARTY-CHECK.md) is where it is made.

## What has to be decided when this starts

**None of this is settled and none of it should be guessed:**

1. **What it verifies — a record of ours, or any 2.1 record.** These are different programs. A
   verifier of our own record shares our reading of the spec, and that is exactly the thing
   independence is supposed to break; a verifier of *any* 2.1 record is a larger job and the one
   worth having.
2. **What it does about 1.91.** The record this project publishes today is 1.91. A 2.1 verifier
   cannot read it, so either the record moves to 2.1 — which `../record/README.md` prices at 12.3 MB
   a ballot against 1.83 MB, a reason to want it — or this verifier has nothing of ours to read and
   is tested against somebody else's record, which has to be obtained.
3. **How its independence is kept.** Question 43 forbids a second implementation of a proof in this
   repository. A verifier is *entirely* a second implementation, which is the point of it — so the
   rule it has to be written against is that it shares **no code** with `../crosslist/`, the way
   `MerkleVerifier` shares none with `MerkleTree`. That is a build-script constraint and
   `../tools/isolation.py` is where it gets asserted.
4. **Which of the specification's verification steps are in scope**, listed by the spec's own
   numbering, with the ones that are out of scope named rather than omitted.

**Until this unparks, the directory stays as it is.** The specification being here is worth
something on its own: every `§`-reference in this tree to ElectionGuard 2.1 now has a document behind
it at a known hash.

**And "phase" here means a phase of the DEVELOPMENT PROJECT** — the same kind of thing as the campus
run's phases 1 to 3, and **nothing to do with the election's working phases**, which are the ones a
service refuses to cross. [`../docs/TERMS.md`](../docs/TERMS.md) keeps the two apart.

---

*ElectionGuard is a trademark of Microsoft Corporation. This project is not affiliated with,
endorsed by, or supported by Microsoft. `NOTICE` carries this statement for every copy of the
work, and `docs/TRADEMARKS.md` §2 is the rule it follows.*
