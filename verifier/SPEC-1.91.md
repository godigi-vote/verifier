# `godigi.vote` verifier specification, edition 1

**The verification duties for an election record in the ElectionGuard 1.91 shape** — and it exists
because that version has none of its own. **`1.91` names what this document TARGETS, never which
edition of it you are reading**: §1.1 establishes that 1.91 is MITRE's *verifier* version against
the 1.0 specification.

**Started 2026-11-19 for decision 58.5. INCOMPLETE, and §7 says exactly what is missing.**

**This document exists because the version does not have one.** The official releases are **2.1, 2.0,
1.1, 1.0, 0.95 and 0.85** — checked against the repository's release list on 2026-11-19 — and **there
is no 1.91.** Both independent verifiers this project relies on demand spec **1.91** and **1.91.18**,
a version that lived in documentation rather than in a release.

So the normative text for the version our record is built to **does not exist**, and
[`../docs/THIRD-PARTY-CHECK.md`](../docs/THIRD-PARTY-CHECK.md) §7 puts the consequence bluntly: *the
verifier is the specification here, which is exactly backwards and is a cost of the version.*

**This is the attempt to stop it being backwards.** It is reconstructed from the two independent
verifiers and from this project's own implementation, and **every clause names where it came from**,
because a specification without provenance is just a third opinion.

## 0. The warning that governs the whole document

**A specification reconstructed from implementations can be wrong in the same way all of them are.**
Where the sources agree, this document cannot tell a correct reading from a shared mistake — and that
is not a hypothetical: §6 lists places where the two verifiers **disagree with each other**, and
those are the only places where the disagreement is visible at all.

**So this document does not make our record more verified.** The independence that counts stays with
MITRE's and Aarhus' verifiers accepting it. What this buys is that **a third implementation can be
written from a document rather than from somebody's source** — which is the difference between a
third implementation and a third *reading*, and it is decision 58.5's whole argument.

## 1. Provenance, and how to read a clause

Every clause carries one of these:

| tag | meaning |
|---|---|
| **[GO]** | read out of `AU-HC/electionguard-verifier-go`, with the file named |
| **[JULIA]** | read out of `mitre/ElectionGuardVerifier1X.jl`, with the file named |
| **[OURS]** | this project's implementation, which is **not authority** — it is recorded so a reader can see what we built and disagree with it |
| **[BOTH]** | both verifiers, agreeing |
| **[DIVERGENT]** | the verifiers do not agree. **§6.** |
| **[2.0]** / **[1.1]** / **[1.0]** | read out of that **official specification document**, vendored in [`spec/`](spec/README.md) at a known hash. **This is the strongest tag in the document** |
| **[UNVERIFIED]** | stated here and checked against nothing. A reader should treat it as a question |

**A clause with no tag is a mistake in this document.**

## 1.1 Bracketing 1.91 between the documents that DO exist — 2026-11-19

**1.91 has no document, but the versions around it do.** All four official specifications are
vendored in [`spec/`](spec/README.md), and the method is to test each clause against them rather than to
assume: **where an official document matches what the verifiers implement, that clause has
documentary provenance and stops depending on somebody's source.**

**Done by searching the extracted text of all four PDFs for our own transcribed values.** The result
splits cleanly and was not what the previous version of this document assumed:

| clause | 1.0 | 1.1 | 2.0 | 2.1 | conclusion |
|---|---|---|---|---|---|
| `q` | ✔ | ✔ | ✔ | ✔ | **unchanged across every version** |
| `g` | ✘ | ✘ | **✔** | ✔ | **1.91's generator is 2.x's, not 1.x's** |
| the hash | ✘ | ✘ | ✘ | ✘ | **in no document at all — §3.1** |

**AND THE HYBRID IS SHARPER THAN THAT, 2026-11-19.** Reading 2.0 against `Eg.java` shows the
selection proof's **structure is 2.0's exactly**: `Eg.java:308-311` hashes
`(Q, "21", H_E, K, α, β, a_0, b_0, a_1, b_1)` and 2.0 eq. (28) hashes
`H(H_E; 0x21, K, α, β, a_0, b_0, a_1, b_1)` — **same tag value, same operand order, same role for
`H_E`.** The differences are that 1.91 passes `H_E` as an ordinary hashed operand where 2.0 uses it as
the **HMAC key**, and writes the tag as the ASCII string `"21"` where 2.0 writes the byte `0x21`. So
the inheritance is clause-level: **the 2.x structures with the 1.x hash primitive and no key
boundary**, rather than a vague mixture.

**One correction to how this section puts it.** "2.0 replaced hashing with HMAC entirely" is right
about `H`, but 2.0 has **two different HMAC roles** and only one is the random oracle: `H` itself
(§5.2), and genuinely keyed HMAC as a KDF in the share-encryption and contest-data paths (eqs. 16-17
p. 23 and eq. 52 p. 32, SP 800-108r1 counter mode). A reader substituting SHA-256 for HMAC everywhere
would break the second kind. **The substitution rule for a proof challenge is exactly: replace
`HMAC-SHA-256(B_0, B_1)` with `SHA-256(B_0 ‖ B_1)` and change nothing else** — inputs, order,
fixed widths and domain tag all stay.

**So 1.91 is a HYBRID: the 2.x group with the 1.x implementations' hash convention.** That is exactly
why no single document specifies it, and it is a better answer than *"there is no 1.91 document"*: the
group is documented, the hash is not, and now we know which is which rather than treating the whole
version as undocumented.

**AND NOW WE KNOW WHAT "1.91" IS, which is better than knowing it is undocumented — 2026-11-19,
from MITRE's own source and docs.** It is **a verifier version, not a specification version**:

- `MITRE/src/Record_version.jl:16-28` holds `const version = "1.0"` and accepts records whose
  `manifest.spec_version == "1.0"`; anything else only **warns** and carries on.
- `MITRE/docs/src/development.md:89-90`: *"The `check` function implements what is described in the
  version **1.0** ElectionGuard Specification."*
- `MITRE/docs/src/index.md:15-18` offers "version 1.91" and its link points at **an election record**
  — College Park, Maryland 2023 — **not at a specification.**
- `MITRE/README.md:1`: *"MITRE ElectionGuard Verifier 1.91"*.

**So "1.91" names MITRE's verifier, whose target is the 1.0 specification plus the College Park
record.** This is why the search for a 1.91 document found nothing: **there was never a document to
find.** It also means [`spec/EG_spec_v1_0.pdf`](spec/README.md) is the nearest thing to a
normative text for the steps, and §6.3's observation that neither verifier keys on the manifest's
declared version is the behaviour that lets a "1.91" record declare `1.0` and be checked anyway.

**And it means the bracket is not clean, so no clause may be inherited wholesale.** 2.0 replaced
hashing with HMAC throughout, which changes every challenge computation built on it — so *2.0's group
applies* does not license *2.0's proofs apply*. Each clause is tested on its own, which is what the
tags are for.

## 2. The group

**[BOTH] and [2.0], all three agreeing — the documentary half was established 2026-11-19 and the
second implementation on 2026-11-26.** Transcribed in
[`../record/src/lks/evote/record/Eg.java`](../record/src/lks/evote/record/Eg.java) from
`AU-HC/core/correct_election_constants.go`, **and the same `g` and `q` appear in
[`spec/EG_Spec_2_0.pdf`](spec/README.md)** — so this section no longer rests on a verifier's
source.

**AND MITRE HARDCODES THE SAME FOUR, which upgrades the tag from `[GO]`.**
`MITRE/src/Standard_constants.jl:19-23` carries them as decimal literals — generated, its own header
says, *"from ../data/constants.json by the Make_constants.jl script"* — and `Params.jl:41-68`
compares a record's `constants.json` against them as items **B, C, D and E**. **All four are
identical to ours, compared as integers rather than as strings** (2026-11-26): `p` at 4096 bits, `q`
at 256, `r` at 3841 and `g` at 4094. **The two verifiers were written in different languages from
different sources and pin the same parameter set**, which is as much as a section about four
constants can be worth — and it is `q = 2^256 − 189` in both, the fact §4 needs to prove its
reduction unreachable.

**The evidence, so a reader can repeat it**: the last 24 hex digits of `q` appear in all four official
documents; the first and last 24 hex digits of `g` appear in **2.0 and 2.1 and in neither 1.0 nor
1.1**. A generator is the parameter that most distinguishes a group's version, and ours is 2.x's.

| | |
|---|---|
| `p` | a **4096-bit** prime |
| `q` | a **256-bit** prime |
| `r` | the cofactor, `(p − 1) / q` |
| `g` | the generator, **4094 bits** |

**Two identities a reader must check before trusting anything else**, and both hold in our
transcription:

```
p − 1 == q · r          → true
g^q mod p == 1          → true
```

**An element is a valid residue iff** `0 ≤ x < p` and `x^q mod p == 1`. **[GO]**

**The exact values are not reproduced here, and are PINNED BY A HASH instead** — added 2026-11-19.
They are 4096, 256, 3841 and 4094 bits long, and **a specification that invites a reader to re-type
them is a specification that invites a transcription error.** A hash is short, and getting it wrong is
visible.

**The pin.** Take the four values as the **uppercase hex strings** a record's `constants.json` carries
them as, concatenate them in the order **`large_prime`, `small_prime`, `cofactor`, `generator`** with
**no separator** — 3,074 hex characters in total — and take SHA-256 of that UTF-8 string:

```
14DC75506AC200B8A93BE482950755BE93BBD59BD68860D7A2A6663460900BBB
```

| field | hex characters |
|---|---|
| `large_prime` (`p`) | 1024 |
| `small_prime` (`q`) | 64 |
| `cofactor` (`r`) | 962 |
| `generator` (`g`) | 1024 |

**So a verifier does not need these digits in its source at all.** It reads them from the record it is
checking, **recomputes this hash and compares**, and separately checks the two identities above — and
`verifier/`'s `Group` does exactly that, which is why that component holds no 4096-bit literal.

**What the pin does NOT establish**, and it matters: it says *these are the parameters this document
describes*, not *these parameters are sound*. The identities are the soundness check.

**The primality of `p` and `q` was [UNVERIFIED] here and is now TESTED — 2026-11-19,
[`Group.requirePrimes`](src/lks/evote/verifier/Group.java).** Two things have to be said about what
that is worth, because the first version of the check claimed more:

- **It is a check on THIS DOCUMENT, not on a record.** The pin is SHA-256 over the exact hex strings,
  so it admits **exactly one parameter set**: a record carrying a composite `p` is refused at the pin
  and never reaches the primality test. What is now established is that **the numbers §2 pins are
  prime** — which §2 asserted and nothing had tested. A verifier claiming it caught a composite
  modulus in a record would be stating a falsehood.
- **The strength is BPSW, not a probability.** `BigInteger.isProbablePrime` **clamps its round count
  by bit length**: a 4096-bit candidate gets **two** Miller-Rabin rounds plus one Lucas-Lehmer
  whatever certainty is passed, and certainty 2 and certainty 1024 cost the same. Against an
  **adversarially chosen** composite two random-base rounds bound nothing better than 2^-4, and the
  Lucas step has no proven bound at all. Against a **fixed** number it is overwhelming evidence — and
  the pin is what makes these numbers fixed before the test runs. **Certainty 0 or negative returns
  `true` without testing anything**, so that is refused rather than accepted.

### 2.1 These parameters reproduce 2.0's OWN PUBLISHED H_P — the first number here anchored to an official document **[2.0]**

**Computed and confirmed 2026-11-19.** 2.0 §3.1.2 p. 16 publishes a constant:

> `H_P = 0x2B3B025E50E09C119CBA7E9448ACD1CABC9447EF39BF06327D81C665CDD86296`

with `H_P = H(ver; 0x00, p, q, g)`, where `H` is **HMAC-SHA-256** keyed on the first argument (§5.2
p. 58 eq. 105), elements mod `p` encode as **fixed 512 bytes** big-endian and elements mod `q` as
**fixed 32 bytes** (§5.1 pp. 56-58). Taking `p`, `q`, `g` **out of a record's own `constants.json`**
and computing `HMAC-SHA-256(ver, 0x00 ‖ b(p,512) ‖ b(q,32) ‖ b(g,512))` **reproduces that constant
bit-for-bit**, with `len(B_1) = 1057` exactly as 2.0's §5.5.1 table states.

**Why this is stronger than §2's pin.** The pin is our own SHA-256 over four strings we chose, in an
order we chose: it says *these are the parameters this document describes*. This says **these are the
parameters ElectionGuard 2.0 published**, measured against a number printed in the official PDF. It
is the first statement in this document checked against an official document's own arithmetic rather
than against its prose.

**And it resolves a contradiction in 2.0 while doing so.** 2.0 gives `ver` two different ways:
§3.1.2 p. 16 and Verification 1.F say `ver = 0x76322E302E30 ‖ b(0,27)` — `"v2.0.0"` plus 27 zeros,
which is **33** bytes though the text says 32 — while the §5.5.1 table p. 60 writes
`0x322E302E30 ‖ b(0,27)`, **dropping the leading `0x76`** (the `v`), which is 32 bytes but a different
string. Tested against the published `H_P`:

| reading | result |
|---|---|
| `"v2.0.0"` + 26 zeros (32 bytes) | **matches** |
| `"v2.0.0"` + 27 zeros (33 bytes) | **matches** — HMAC zero-pads keys shorter than 64 bytes, so the extra zero is inert |
| `"2.0.0"` + 27 zeros (32 bytes) | `0xBAD5EEBF…` — **does not match** |

**So the `0x76` is correct and the §5.5.1 table is a typo**, and the 32-vs-33-byte discrepancy is a
second typo that happens not to matter. Recorded as resolved rather than as two readings.

**This check is EXECUTABLE and is now in [`check.sh`](check.sh)** — which is the point. §4.1 notes
that reading an implementation is evidence about the authority but nothing executes it; this is
evidence about an official document that *does* execute, and it is the only one of that kind here.

**What it does NOT establish:** it uses 2.0's HMAC and 2.0's fixed-width encodings, so it says
nothing about §3's hash. It anchors **the parameters**, not the construction.

## 3. The hash

**[BOTH]** as of 2026-11-19 — `AU-HC/crypto/hash.go` and `MITRE/src/Hash.jl`, read at source.
Upgraded from **[GO]**: this clause was reconstructed from one verifier and has now been checked
against the other, which §7 item 4 said a reconstruction requires. This is the clause most likely to
be got wrong, and
`Eg.java`'s own comment says why: **getting it wrong is the single easiest way to produce a record
that verifies nowhere.**

```
H(modulus; a₁, …, aₙ) = SHA-256( "|" + enc(a₁) + "|" + … + "|" + enc(aₙ) + "|" )  mod  modulus
```

- the digest is read as a **big-endian unsigned** integer, then reduced **mod the first argument**;
- the separator `|` appears **before every element and once after the last**;
- the bytes hashed are the **UTF-8** of that string.

**`enc` depends on the element's TYPE, and this is the trap:**

| type | encoding |
|---|---|
| a group element / integer modulo | **minimal uppercase hex**, left-padded with one `0` only if the hex has odd length |
| a small counting integer | its **decimal** string |
| a string | its own bytes |

**Minimal, not fixed-width.** `1` is `"01"`, `255` is `"FF"`, `256` is `"0100"`, `4095` is `"0FFF"`.
**A 4096-bit field width would be wrong**, and so would a width of 64 hex digits.

**And the same number encodes two ways depending on which type it is.** §4's anchors pin it: the
integer `1` as a counting integer hashes to one value, and as a group element to another.

**MINIMAL-NOT-FIXED-WIDTH IS NOW CONFIRMED FROM BOTH SOURCES, AND BY DIFFERENT ROUTES** — 2026-11-19,
which matters because it is the one thing §4's anchors exist to pin and the one thing the available
test vectors cannot see (§4.1):

- `MITRE/src/Hash.jl:85-91` — `Printf.@sprintf("%02X", x)` then `if isodd(length(str)); str = "0" *
  str; end`. **`%02X` is a MINIMUM width of 2, not a fixed width.**
- `AU-HC/crypto/hash.go:65-72` — `bigInt.Text(16)`, odd length prepends `"0"`, uppercased.

**Both agree with this clause exactly on the two cases that distinguish the conventions**: an
odd-length hex such as `0x123` becomes `"0123"` in all three implementations, and **0 becomes `"00"`**
in all three. A fixed-width encoding is therefore **excluded by the two authorities**, not merely
unlikely. MITRE also uses **SHA-256 and not HMAC** (`Hash.jl:35-51`), and reduces mod the modulus
passed in, which is `q` at every call site — so the reduction and the modulus argument are confirmed
too.

### 3.2 Three things this clause does NOT cover, found by reading MITRE — 2026-11-19 **[DIVERGENT]**

**The flat form above is not sufficient to reproduce every hash in a record.** These are gaps in §3,
not in MITRE, and each one is a place a verifier built from this document alone would fail:

1. **The separator is not always first.** §3 is written as though a domain-separator string leads the
   element list, which `"21"` (selection proofs) and `"30"` (step 9C) do. But
   `MITRE/src/Extended_base_hash.jl:20-24` computes `H(q; crypto_base_hash, "12", K,
   commitment_hash)` — **separator SECOND.** So the position is per-hash and must be specified per
   hash, which this document does not do. **CLOSED FOR THIS HASH, 2026-11-24 — §3.3**, confirmed
   from AU-HC's `step4.go:21` as well and recomputed by our own verifier over two records. **It
   remains open as a general property**: this document specifies the position for three hashes now
   and says nothing about any hash it has not written down.
2. **Step 9C is a left-fold CHAIN, not one flat hash.** `MITRE/src/Tally_decryptions.jl:157-167`
   starts `hash = eg_hash(q, "30")` and then folds `hash = eg_hash(q, hash, x)` over `Qbar, K, A, B,
   a, b, M` **one at a time**. The flat form is present in that file and **commented out**
   (`:168-177`), i.e. MITRE changed it deliberately for 1.91 data. **§3's flat form will not
   reproduce 9C**, and anything built from §3 alone will fail that step.
3. **The Schnorr challenge carries no separator and no `Qbar`.**
   `MITRE/src/Guardian_pubkey.jl:56-62` computes `c == H(q; K, h)` — just the two group elements —
   while the selection proof's challenge is `H(q; "21", Qbar, k, alpha, beta, a0, b0, a1, b1)`. So
   **the inputs to the challenge differ per proof type** in a way §3 does not describe.
4. **Nested sequences are hashed recursively**, not flattened into the delimiter stream: a non-scalar
   iterable is hashed and its *result* inserted as a hex digit string (`MITRE/src/Hash.jl:69`). The
   code's own comment calls this inferior (`:71-80`). §3 says nothing about composite elements.

### 3.3 The extended base hash, and the ONE hash whose separator is not first **[BOTH]** — written 2026-11-24

**This clause exists because §3.2 item 1 raised it as an open finding and nothing closed it for five
days.** The finding was that *"the separator is not always first… so the position is per-hash and
must be specified per hash, which this document does not do."* **For this hash it can be, because
both verifiers agree and the operands are all published:**

```
H_E = H(q; crypto_base_hash, "12", K, commitment_hash)
```

| # | value | type |
|---|---|---|
| 1 | `crypto_base_hash` | group element |
| 2 | **`"12"`** | **string — and it is SECOND, not first** |
| 3 | `K`, the election public key | group element |
| 4 | `commitment_hash` | group element |

**Sources, read at first hand**: `AU-HC/core/step4.go:21` —
`crypto.Hash(&q, baseHash, "12", electionPublicKey, commitmentHash)`, check **(4.B)** *"The extended
base hash is not computed correctly"* — and `MITRE/src/Extended_base_hash.jl:20-24`, the same four
operands in the same order. **Confirmed by a third implementation on 2026-11-24**: `Verify.java`
recomputes it and it matches on our own record **and on AU-HC's own `data/nov_2023`**, a record this
project did not produce.

**Why the position matters more than it looks.** Every other separator in this document leads its
list — `"21"` in §7.1.2, `"30"` in §7.1.3's fold. **An implementer who factored the separator out as
"the first operand" would produce the wrong `H_E` while being right everywhere else**, and because
`H_E` is an input to every selection proof's challenge, **every proof in the record would then fail
for a reason that has nothing to do with the proofs.**

**And the honest limit of this clause**: it derives `H_E` from `crypto_base_hash`, and **what
`crypto_base_hash` is derived FROM is still unbound** — §6.1, the manifest is bound to nothing. **So
this closes the last link of the chain and not the first**, and §7 items 8 and 9 stay open.

**AMENDED LATER THE SAME DAY — §3.4, §3.5 and §3.6 write the rest of the chain**, so the sentence
above is history rather than the state: **`manifest.json` is bound now**, by one implementation. What
the amendment does **not** change is §6.1 or §7 item 9: a third party still binds **the manifest
file** to nothing, because AU-HC's step 1 compares a hardcoded constant and MITRE reads
`context.manifest_hash` and never recomputes it. **Both of them do reconstruct the chain**, which is
§3.4 and is not what item 9 is about.

### 3.4 The parameter and base hash chain, which is the rest of it **[BOTH]** — written 2026-11-24

**Three hashes stand between the group parameters and `crypto_base_hash`, and BOTH verifiers compute
all three.** Nothing in any official document defines them (§3.1). **The first draft of this clause
said `[GO]` and was wrong within the hour**, because it inherited `record/README.md`'s claim that
*"MITRE has no base-hash reconstruction at all"* — a sentence `THIRD-PARTY-CHECK.md` had already
corrected on 2026-11-17 and that `record/README.md` went on carrying. **Read at first hand instead:**

- **`AU-HC/core/step1.go:27-31`** — `hashP := crypto.Hash(&g, ver, "00", &p, &q, &g)`, then `hashM`
  over a **hardcoded** `2388DAE2…` constant, then `hashQ := crypto.Hash(&g, hashP, "02", 5, 3, hashM)`
  with **`5` and `3` as literals**, and check **(1.I)** *"Base hash has not been computed
  correctly."*;
- **`MITRE/src/Params.jl:74-88`** — `hash_p = eg_hash(q, ver, "00", er_const.p, q, er_const.g)`,
  `hash_m = eg_hash(q, hash_p, "01", manifest_hash)`, `hash_q = eg_hash(q, hash_p, "02",
  er_ctx.number_of_guardians, er_ctx.quorum, hash_m)`, and item **(I)** *"Election base hash is not
  correct."*

**So the operand order, the separators and even the `VER` constant are `[BOTH]`** — two independent
implementations, in two languages, hashing the same five things in the same order. **What differs is
three things, and only one of them is interesting:**

| | AU-HC | MITRE |
|---|---|---|
| **the modulus** | **`g`** | **`q`** |
| the manifest hash | a **hardcoded constant** | `context.manifest_hash` |
| `n` and `k` | the **literals 5 and 3** | `context`'s own fields |

**The modulus divergence cannot be observed at 1.91's parameters, by anybody, ever** — which is
§4's own finding applied here: a SHA-256 digest is 256 bits, `q` is `2^256 − 189`, and `g` is 4096
bits. So `mod g` is **always** a no-op and `mod q` is a no-op except with probability about
`189/2^256`. **The two verifiers therefore agree on every record that will ever exist while
disagreeing about the arithmetic**, and the first draft of this clause said *"a verifier that fixed
it would reject every record in existence"* — which is false: MITRE "fixed" it and accepts the same
records. `Verify.java` uses `g`, and the choice is free.

**The other two rows are what §6.1 is about**, and they are why AU-HC's step 1 fails on our record
while MITRE's passes: AU-HC is checking its own election's manifest hash **and its own threshold
shape** against ours. **Neither of them computes a manifest hash from a manifest** — §3.5 — so item
9 stands for both.

```
H_P = H(g;  VER, "00", p, q, g)
H_M = H(g;  H_P, "01", manifest_hash)
crypto_base_hash = H(g;  H_P, "02", n, k, H_M)
H_E              = H(q;  crypto_base_hash, "12", K, commitment_hash)      [§3.3]
```

| where | value | type | note |
|---|---|---|---|
| all three | **the modulus is `g`, not `q`** | | **this is as strange as it looks** and it is what step 1 does. §3's reduction is `mod modulus`, and here the modulus is the generator. Reproduced rather than corrected: a verifier that "fixed" it would reject every record in existence |
| `H_P` | `VER` | group element | **`0x76322E3000…00`** — the ASCII bytes `v2.0` right-padded with zeros to 32 bytes, **in a 1.91 verifier**. §6.3 is the clause about that mismatch; the constant is used as published |
| `H_P` | `p`, `q`, `g` | group elements | §2's parameters, in that order, after the separator |
| `H_M` | `manifest_hash` | group element | **the one operand neither verifier derives** — one hardcodes it, the other reads it. §3.5 is what it should be the hash of |
| base | `n`, `k` | **counting integers** | the guardian count and the quorum, decimal-encoded per §3, from `context.json`'s `number_of_guardians` and `quorum`. They are **inside the base hash**, so a record of a different threshold shape is a different election |

**What a verifier gets for implementing this, and it is the whole value**: `manifest.json`,
`constants.json` and `context.json`'s `number_of_guardians` and `quorum` become **bound to every
proof in the record**, because `crypto_base_hash` feeds `H_E` and `H_E` feeds every challenge. A
manifest swapped for another of the same contest shape stops verifying. **§7 item 9 is exactly this
gap in the two third-party verifiers**, and it stays open there.

**AND CORROBORATED ON A RECORD THIS PROJECT DID NOT PRODUCE, which is more than reading two sources
buys.**
`Verify.java` recomputes this chain over **AU-HC's own `data/nov_2023`** and reproduces its
`crypto_base_hash` exactly — from that record's published `manifest_hash`, its `constants.json` and
its `number_of_guardians` and `quorum`. So the shape above is not merely what their source code
reads like: it is what their own shipped record was built with. **§3.5 and §3.6 are the opposite
case and were measured the same way**: both FAIL on that record, because its manifest and commitment
hashes are another scheme's. That is the sharpest available statement of §7 item 2 — *two 1.91
records, two incompatible manifest-hash constructions, and no document defining either.*

**So a verifier must degrade rather than fail there**, and `Verify.java` does: §3.4 is a check on
any record, while §3.5 and §3.6 report a **finding** when they disagree, naming both readings — a
foreign producer's scheme, or a manifest substituted after the base hash was computed. **From inside
a record the two cannot be told apart**, because no 1.91 record says which manifest-hash scheme
produced it.

**WHOEVER RUNS THE VERIFIER OFTEN KNOWS, THOUGH, so the ambiguity is theirs to resolve and not the
record's**: `Verify --ours` asserts that the record came from this project's generator and turns both
findings into failures. It can only make the program stricter — there is no flag that turns a failure
into a pass, which is the one direction an option like this must never have. A stranger verifying a
record they were handed should not pass it; `election/guardians/join.sh` and `check.sh`'s own
suggested invocation do.

**One consequence worth stating before somebody meets it as a bug:** a record generated with
`record/Generate --mimic-verifier` **fails this check, deliberately.** That flag substitutes step
1's hardcoded manifest hash to demonstrate that the verifier's rejection is its hardcoding and
nothing else, and `record/README.md` says such a record *"is deliberately wrong and must never be
presented as a passing result."* A check that it fails is the check working.

### 3.5 The manifest hash — **[OURS]**, and no document anywhere defines one

**1.91 has no manifest hash.** §6.1: `core/step1.go` carries one as a constant and **never computes
one from a manifest**; MITRE computes none. §7 item 2 is that gap. So this operand is **this
project's own choice**, it is specified here because a hash nobody specified cannot be checked by a
second implementation, and it is `record/ManifestHash.of`:

```
manifest_hash = H(q;  "manifest", spec_version,
                      then for each contest IN PUBLISHED ORDER:
                          contest.object_id, |selections|, selection.object_id ...)
```

| # | value | type |
|---|---|---|
| 1 | **`"manifest"`** | string — and here the separator **leads**, per §3.2 item 1 |
| 2 | `spec_version` | string, the manifest's own field |
| 3… | per contest: its `object_id` | string |
| | then its selection **count** | **counting integer** |
| | then each `ballot_selections[].object_id` | string, in published order |

**The modulus is `q` here and `g` in §3.4's chain**, which is an inconsistency inside one chain and
is recorded rather than tidied: the chain's modulus is step 1's and this hash's is ours, and
changing either moves every existing record's base hash.

**Order is part of what a manifest says** — a selection's `sequence_order` is its place on the ballot
— so a reordered manifest is a different manifest and hashes differently.

**WHAT IT DOES NOT COVER**, and `docs/MANIFEST-SPEC.md` §4 and §7 carry the argument: `name`, the
dates, `type` and `geopolitical_units` are **outside** it, because it hashes a derived tuple with no
JSON canonicalisation. Those fields are committed by the content address of the manifest's **bytes**
(`VERIFICATION-FACT.md` §3.0), not by this. **So this clause binds the election's STRUCTURE to the
record's proofs and does not bind its description.**

### 3.6 The commitment hash — **[OURS]**, the last unbound operand of `H_E`

```
commitment_hash = H(q;  "commitments",
                        every guardian's every coefficient commitment,
                        in guardian order and then coefficient order)
```

**Guardian order is `sequence_order` and not the filename.** The record names the files
`guardian_G<l>.json` and a sorted listing agrees with the sequence for nine guardians and disagrees
at ten, which is the kind of thing that works until it does not.

**Why it matters that this one is checkable.** §3.3 binds `H_E` to `commitment_hash` as a published
*number*; this binds that number to **the commitments somebody proved possession of** (§7.1.1,
§7.1.1.1). With §3.4, §3.5 and this clause, every operand of every challenge in the record is
derived from a published file rather than read from one — **which is the property §7 items 8 and 9
say no third-party verifier has.**


### 3.1 Why this clause has no documentary provenance, and it is not for want of looking

**Checked against all four official documents on 2026-11-19. None of them defines this
construction.**

- **1.1 defines `H()` as plain SHA-256** over *"data d in form of a bit string of arbitrary length"*,
  and separately defines `HMAC( , )`. **It does not specify a `|` delimiter, a type-dependent
  encoding, or a reduction mod the first argument.** The `|` characters in 1.1 that sit near a hash
  are **byte-string concatenation inside HMAC and KDF constructions** — a different thing from a
  literal separator in a hashed string.
- **2.0 and 2.1 replaced hashing with `HMAC( , )` — HMAC-SHA-256 — throughout.** So the 2.x documents
  cannot specify our hash either: they specify a different primitive.
- **1.0** likewise.

**So the `"|"`-delimited, type-dependent, mod-reduced construction is an implementation convention of
the 1.x family** — the one the reference implementation and both verifiers share — **and it is in no
specification.** It stays **[GO]**, and §4's anchors are the only pinned statement of it anywhere.

**This is the single most important finding in the document.** It is why 1.91 cannot be specified by
citing a release, and it is why a third verifier written from 2.0 would reject every proof in our
record: it would compute every challenge with HMAC.

## 4. Test anchors

**[OURS], computed 2026-11-19 from `Eg.java`, and this is the weakest section in the document —
§4.1.**

**AND [BOTH] AS OF 2026-11-23, which is what §7 item 6 existed for.** Both third-party
implementations — AU-HC's `crypto.Hash` and MITRE's `eg_hash` — **reproduce every value in this
section**, run over the published vector file by
[`crosscheck/crosscheck.sh`](crosscheck/crosscheck.sh). **§4.3 is the run and what it does not
establish.** The `[OURS]` above still stands as provenance: **the values are ours; what is no longer
ours is the confirmation.** `[UNVERIFIED]` is removed from this section. An implementer should be able to check their primitives before trusting anything else, which
is the discipline [`../docs/LOG-SPEC.md`](../docs/LOG-SPEC.md) §9 applies to the log.

**The encoding:**

| input | `enc` |
|---|---|
| `0` | `00` |
| `1` | `01` |
| `255` | `FF` |
| `256` | `0100` |
| `4095` | `0FFF` |

**The hash, reduced mod `q`:**

| input | `H(q; …)` |
|---|---|
| the empty string | `565D240F5343E625AE579A4D45A770F1F02C6368B5ED4D06DA4FBE6F47C28866` |
| `"abc"` | `6698EBE04F9AEDDDB293A67840A08DCAE0A70F900C19A83D076B8DC2E6EE7C01` |
| the counting integer `1` | `7B75AA6E56F7F0879C2BDCF312ACBA854EEACD8110E8CEFDB9C9BADD5DBA9903` |
| the group element `1` | `59EE7D7870783E711A9207A3F70BDFCA8D7F0E007BB444ABE3E2D28AEFDEDD34` |
| `"a"`, counting `1`, element `1` | `C9C48CBB71F0FAB7EF4176E4E56849E00BC86942571458504D097BA902BEDB93` |

**The fourth and third rows are the point.** Same number, different type, **different hash** — `"1"`
against `"01"`. An implementation that normalises both to one encoding passes every test it writes
itself and verifies nowhere.

### 4.1 What pins these, and a correction made while writing this

**These anchors are OURS, and as of 2026-11-19 TWO OF OUR IMPLEMENTATIONS AGREE ON THEM THROUGH THIS
DOCUMENT.** They were computed from `record/Eg.java`, and
[`src/lks/evote/verifier/Hash.java`](src/lks/evote/verifier/Hash.java) — **written from §3 and
sharing no code with `Eg.java`, which `tools/isolation.py` enforces by compiling `verifier/src`
alone** — reproduces all five. `verifier/build.sh` asserts it.

**That is the first time anything in this project has agreed with anything else *through a
specification* rather than by sharing a file**, and it is what §0 said a third implementation was
for: if §3 were wrong, these two would have disagreed.

**They are still [UNVERIFIED] against either third-party verifier's own vectors**, which is a
different and stronger check and remains §7 item 6. **AND THAT SENTENCE IS NOW ONLY ABOUT THEIR
VECTORS — 2026-11-23, §4.3**: their own five values still cannot see the encoding, and **their
implementations have since reproduced every value in §4.** The tag on this section is `[OURS]` and
`[BOTH]`. **2026-11-19 narrowed the gap and did not close
it**, and the reason is worth recording because it is the strongest argument for keeping these
anchors at all.

**AND THEN THE SAME DAY, THE ENCODING WAS PINNED ANYWAY — BY READING BOTH VERIFIERS INSTEAD OF
TESTING AGAINST THEM.** §3 now carries the two citations: `MITRE/src/Hash.jl:85-91` and
`AU-HC/crypto/hash.go:65-72` both produce **minimal** hex, zero-padded to even length, agreeing with
this document on the odd-length case and on 0. **So the fixed-width hypothesis is dead**, which is
what these anchors were guarding against.

**That is a different kind of evidence and it is worth being exact about which.** Reading the
implementations is evidence about **the authority** — they are what a record is actually checked by —
and it is stronger than a vector in that respect. It is weaker in another: **nothing executes it**, so
it cannot regress-test our own code, and a misreading of Julia or Go stays undetected. **The anchors
remain the only EXECUTABLE pin** on the encoding, which is why they stay.

[`verifier/check.sh`](check.sh) now checks §2 and §3 against **five hash vectors read out of AU-HC's
`test/hash_test.go`**, whose header attributes them to MITRE. All five reproduce. **But they cannot
see the error §3.1 calls the riskiest one.** Every group element appearing in them — `ver`, `p`, `q`,
`g`, `H_P`, `H_M`, the manifest hash — has an **even, multiple-of-64 hex length**. So `minimalHex`'s
odd-length branch is never taken, `enc(0)` is never reached, and no digest exceeds `q`, so the
reduction is never exercised either. **A fixed-width encoding — exactly what §3.1 says a reader of the
official documents would write — passes all five.**

**So §4's anchors are the only thing in existence that pins minimal hex against fixed-width**, which
is what they were for. What the five vectors do establish is narrower and real: the `|` delimiter, the
split between a counting integer's decimal string and a group element's hex (`H(q; 12)` would fail if
`12` were encoded as `0C`), and chaining a digest back in as an element.

**And `Eg.java` claimed otherwise until 2026-11-19.** Its comment said the hash was *"pinned by a test
against the verifier's own published test vector"* — **there is no such test.** `record/test/` holds
one file and it is `CampusAgreement`, and nothing in the repository calls `Eg.hash` from a test.
**The comment is corrected and says what actually pins it**: AU-HC's verifier **accepts a record built
with this hash** (`THIRD-PARTY-CHECK.md` §7.1, ten of thirteen steps carrying counted evidence), which
is stronger than a vector in one way — every proof in the record depends on the hash — and weaker in
another: **it needs the network and minutes, so nothing cheap fails when this changes.**

**Amended 2026-11-19: something cheap now fails, for part of it.**
[`verifier/check.sh`](check.sh) is about a second, needs no network and no toolchain but a JDK, and
breaks if the delimiter, the type split or the chaining changes. It does **not** break if the hex
encoding changes from minimal to fixed-width — see §4.1 — so the end-to-end acceptance is still the
only thing covering that, and §4's anchors are still the only thing pinning it.

**The first job of the verifier this document is for**: recompute these from the specification and
disagree where it does.

### 4.2 These anchors are now a FILE, and what that did and did not buy — 2026-11-22

**[`VECTORS.md`](VECTORS.md) is the format and the accounting;
[`vectors/eg-1.91-vectors.json`](vectors/eg-1.91-vectors.json) is the artifact; `./vectors.sh` runs
it in about a second on a JDK alone.** §4's five rows and §3's `enc` table are in it unchanged,
**with nineteen more cases** — three of them §3.3's, added 2026-11-24, and the reason it exists rather than more literals in `VerifierTest` is
that **a literal in our test suite is not something anybody else can run.**

**What it buys, measured rather than argued.** A copy of `Hash.java` altered in one place —
`minimalHex` padded to 64 digits, which §3.1 says is what a reader of the official documents would
write — **passes AU-HC's five vectors at 11 checks and 0 failures, and fails this set at 14 of 31.**
**So §4.1's reading that the five cannot tell minimal hex from fixed-width is now an executed fact.**

**What it does not buy: it does not change this section's tag.** Every value in the file was computed
by this project and confirmed by the one other implementation here that was written from this
document, which is §4.1's method and not independence. **§7 item 6's remaining half is that nobody
else has run it** — `VECTORS.md` §5.1.

**Two properties of §3 the file states and this document does not.** The `|` delimiter **is not
escaped**, so one element containing it and two elements either side hash identically; and **`enc` is
not injective across types** — the group element `18`, the counting integer `12` and the string `"12"`
all encode to `12` and hash alike. **§4's famous pair shows one number hashing two ways; the second of
these is the other direction**, and it means the type is carried by the encoding alone and never
tagged.

### 4.3 Both third-party implementations reproduce these values — 2026-11-23

**17 checks, 0 failures, 9 skipped, from each of them, in under two seconds.**

| implementation | result |
|---|---|
| **AU-HC `crypto.Hash`**, Go, from the fetched checkout | **17 checks, 0 failures, 9 skipped** |
| **MITRE `eg_hash`**, Julia, from the fetched checkout | **17 checks, 0 failures, 9 skipped** |

**What this establishes that §4.1 could not.** Reading their source was *"evidence about the
authority"* and **nothing executed it**; their own five vectors *"cannot see the error §3.1 calls the
riskiest one"*. **Now their code has executed over inputs that do**: `enc(0)` inside a hash, an
odd-length group element, the interior zero of `0100`, the **three-type collision** where element
`18`, counting `12` and string `"12"` hash alike, and the **two-type distinction** where counting `1`
and element `1` must not. **A fixed-width implementation fails fourteen of thirty-one of these
checks, and it passes all five of the vectors AU-HC's own test file carries.**

**What it does NOT establish, unchanged**: their **published vectors** still cannot distinguish
minimal hex from fixed-width. **This is their implementation, not their vectors** — which is why §7
item 6's literal wording stays unsatisfiable and why this is the stronger route rather than the one it
asked for.

**Nine cases neither of them computes, named rather than skipped quietly**: the six `enc` cases,
whose encoders (`crypto.hashBigInt`, `eg_hash_bigint!`) are **internal to both** and are exercised
indirectly and completely by the hash cases; the `digest` case and the `parameters` pin, which are
**not hash functions of theirs**; and `reduction-invisible-at-q`, which names the `digest` case. **Both
harnesses print all nine with the reason**, because a skip that is not counted is a pass that was
never earned.

**Verified by breaking it, three ways**: a single flipped expected value makes **both** disagree and
each print **its own** computed digest; a file in which the counting integer and the group element
were normalised to one type makes **both** fail `types-differ`; and a missing toolchain **exits 2**
with *"NOTHING WAS CHECKED"* rather than passing. **Neither harnesses copies their code** — each calls
their function, both repositories are MIT-licensed and credited in
[`../NOTICE`](../NOTICE), and they are read from a fetched checkout rather than vendored.

## 5. The verification steps **[BOTH]** — rewritten against MITRE 2026-11-24

**§7 item 4's objection was that this section came from one implementation**, and it did: it was
`[GO]`, from `THIRD-PARTY-CHECK.md` §7.1's run. **Both verifiers' sources are now read at first hand
and the step list is the same thirteen**, which is itself the finding — *neither of them got that
list from a document, because there is no 1.91 document.*

**MITRE HAS NO STEP LIST FILE**, and that is worth knowing before looking for one. The step number is
a literal argument to `answer(...)` inside each module; the item letters are bit flags `A..K`
(`Answers.jl:146-176`) printed as number-then-letters, which is where output like `9CD.` and `13FG.`
comes from (`Answers.jl:75-81`); and **a spoiled-ballot step is derived by adding three** —
`STEP_DELTA = 3` (`Answers.jl:178-179`), so tally step 9 becomes 12 and step 10 becomes 13. **The
de-facto list is the body of `verify`**, `ElectionGuardVerifier1X.jl:105-136`.

| step | AU-HC, in Go | MITRE, in Julia | agreement |
|---|---|---|---|
| **1** | `step1.go:9-32`, items (1.A)–(1.E) and **(1.I)** the base hash. **Hardcoded**: the manifest hash constant, and `5` and `3` as literals | `Params.jl:32-96`, items B, C, D, E and **(I)** the base hash, every operand **from `context.json`** | **the chain, not the operands** — §3.4 |
| **2** | guardian Schnorr proofs | `Guardian_pubkey.jl:26-73`, items A, B, D | real in both |
| **3** | the election key as the product | `Election_pubkey.jl:19-45`, items A, B | real in both |
| **4** | the extended base hash | `Extended_base_hash.jl:19-39`, item B | real in both — §3.3 |
| **5** | selection encryptions | `Selection_encryptions.jl:29-146`, items D, E, F, separator `"21"` | real in both — §7.1.2 |
| **6** | **a no-op it declines for 1.91** | **the file does not exist.** `include("Vote_limits.jl")` and the call are both commented out, labelled *"Not used in 1.91 validatino"* `[sic]` — `ElectionGuardVerifier1X.jl:58-59, 115` | **both decline, by different mechanisms** — §6.2 |
| **7** | `step7.go:8-26`: **duplicate codes only**, and the check is added **only when a duplicate is found**, which is why the counter reads `Checked: 0` | `Duplicate_conf_codes.jl:23-47`: duplicate codes only, and the item letter **`"C"` is a hardcoded string** rather than a flag | **both check the same half of step 7** |
| **8** | ballot aggregation | `Ballot_aggregation.jl:28-60`, items A, B | real in both |
| **9** | tally decryptions | `Tally_decryptions.jl:24-66`, items A and C, separator `"30"` fold | real in both — §7.1.3, and §6.7 is the `p`/`q` bound inside it |
| **10** | tally against the manifest | `Contest_selections.jl:19-128`, items A–E, including `value == K^tally` | real in both |
| **11** | **a no-op it declines for 1.91** | **four files do not exist** — partial decryptions, substitute decryptions, coefficients, missing tally share, all inside a block comment headed *"Not used in 1.91 validation"* (`ElectionGuardVerifier1X.jl:67-81, 121-129`) | **both decline** |
| **12** | spoiled-ballot decryptions | `Tally_decryptions.jl:69-119`, **step 9 + `STEP_DELTA`** | real in both |
| **13** | spoiled ballots | **TWO sources, both printing `13`**: `Contest_selections.jl` reused at step 10 + delta, and `Well_formed_spoiled_ballots.jl:26-73` items **F and G** | **MITRE checks more here** — §6.5, §6.8 |

### 5.1 What the two-source reading added, beyond confirming the list

**Three things, and the first is the one that changes a clause elsewhere.**

**NEITHER VERIFIER COMPUTES A CONFIRMATION CODE.** Step 7 is *duplicate detection* in both, and
nothing in either reads a ballot's `crypto_hash` in a verification path. So a record whose
confirmation codes were never derived from its ballots passes step 7 in both — **and ours computes
them (since 2026-11-20), which is the fifth item of §7.1.6's list rather than a sixth.** AU-HC's own
source has the label slip to go with it: `step7.go:17`'s comment says *"No duplicate confirmation
codes (6.B)"* above a check string reading `(7.C)`.

**MITRE CANNOT SEE A BALLOT'S `state` FIELD AT ALL**, which corroborates §7.2.1 more strongly than
reading its aggregation did. `Submitted_ballot` has exactly three fields — `object_id`, `code`,
`contests` (`Datatypes.jl:182-186`) — so the field is not merely unread, it is **not in the data
model**. Spoiled is `code ∈ keys(spoiled_ballots)` (`Ballot_aggregation.jl:76`), the directory keyed
by each spoiled file's `name` (`Loader.jl:290-299`), and a spoiled ballot contributes the **identity
ciphertext** to the tally rather than being skipped. §7.2.1's *"the directory is normative"* is
therefore not a reading of one verifier's preference: one of the two **has no alternative**.

**AND THE VERSION CHECK IS A CHECK IN ONE AND A PRINTOUT IN THE OTHER** — §6.3's clause gains its
second half. AU-HC fails `(1.A)` when `manifest.spec_version != "1.0"` (`step1.go:20`). MITRE's
`Record_version.jl:19-28` expects the same `"1.0"`, but it **returns a `Bool` that `Loader.jl:313`
discards** and produces **no `Answer`**, so it cannot make `verified` false — it prints *"Record
loading errors are likely."* and continues. **A record declaring any other version is refused by one
and merely remarked upon by the other.**

### 5.2 What this section still does not establish

**The item letters are not a shared vocabulary.** MITRE's step 13 letters come from reusing step
10's code, and the mapping to the specification's own step-13 letters exists **only in its
documentation** (`docs/src/results.md:62-70`), not in the code. **So a clause citing "13.D" must say
whose 13.D it means**, and this document cites file and line for exactly that reason.

**And one thing in MITRE's source is a defect rather than a divergence**, found by reading and
drafted in `docs/UPSTREAM-REPORT.md` §B.3: `Well_formed_spoiled_ballots.jl:67` indexes
`contests[contest.object_id]` **unguarded**, so a spoiled ballot naming a contest the manifest does
not declare **throws** instead of failing a check.

## 6. Where the verifiers disagree, which is the most valuable part of this document

**These are the only places a reconstruction can tell a correct reading from a shared mistake.**

### 6.1 Step 1 is unusable on any record but its own **[GO]**

`core/step1.go` computes the expected base hash from a **hardcoded manifest hash** — its own shipped
election's — and hardcoded `n = 5, k = 3`, and **never computes a manifest hash from a manifest at
all.** Regenerating our record with that constant substituted, changing nothing else, makes the
verifier report **all thirteen steps valid**.

**Consequence**: that verifier cannot check any record but its own at step 1, and **the step is
therefore not evidence about a manifest hash in either direction.** A specification cannot be derived
from it.

### 6.2 Vote limits: declined by one, commented out in the other **[DIVERGENT]**

**2.0 cannot be cited to settle this, and it is worth saying what 2.0 does instead — 2026-11-19.** In
2.0 the limit check is **not optional**: it is Verification 6 (§3.3.8 p. 34) with a full **range
proof** behind it, because 2.0 dropped the placeholder-option trick of 1.1 and earlier (§3.3.3 p. 27:
*"The current version … allows the total number of selected options to lie in a range between 0 and
the selection limit"*). It proves each selection in `0..R` and the contest aggregate in `0..L`.

**So 2.0 settles only that 2.0 requires one, by a mechanism 1.91 does not have.** It says nothing
about whether a 1.91 record must carry a limit proof — and §6.5 records where MITRE put the content
instead.

`AU-HC/core/step6.go` says *"Should not be implemented for spec 1.91"*. MITRE's has `Vote_limits.jl`
**commented out**.

**READ AGAIN AT SOURCE 2026-11-24, and it is stronger than "commented out":** in MITRE the file
**does not exist in `src/` at all**, and both the `include` and the call are commented, the include
labelled *"Adherence to vote limits (Not used in 1.91 validatino)"* `[sic]`
(`ElectionGuardVerifier1X.jl:58-59` and `:115`). So no step-6 answer is ever produced — it does not
no-op, it is absent from the list. **The same block comment removes step 11's four files**
(`:67-81`), headed *"Not used in 1.91 validation"*.

**So neither checks vote limits at 1.91, and they say so differently** — one as a no-op decision
about the version, one by deleting the code. **Two implementations declining the same two steps for
the same stated reason is the closest thing to a statement about 1.91's CONTENT that exists**, and it
is still not a document: it tells us what the only two verifiers do and not what a conformant record
must carry. **A reconstruction must not turn two silences into a
clause.** Whether 1.91 *requires* a vote-limit check is a question this document cannot answer, and it
is marked **[UNVERIFIED]** rather than resolved.

#### 6.2.1 AND A REAL 1.91-ERA RECORD CARRIES ONE — found 2026-11-27, and it is evidence neither silence gave

**AU-HC's own `data/nov_2023` record — the College Park 2023 one this verifier already reads — has a
FILLED contest proof**, in the same three fields our record publishes:

```json
"proof": { "challenge": "58D08F33…", "proofs": [[0, {"challenge": "BACABFA7…", "response": "87EA06F2…"}]], "range_limit": 1 }
```

**Two facts come out of that file and neither is a clause.** `proofs` is an array of **index-tagged
pairs**, `[index, {challenge, response}]`, and the **entry count equals `range_limit`** — one entry
for a contest with `votes_allowed: 1`, two for one with 2. So a producer of that era filled this
field, which is worth more than two verifiers declining to check it: **the field is not hypothetical,
and its shape is observable.**

**What it is still NOT evidence about: the construction.** That record's *selection* proofs are
1.0-era — `proof_zero_*`/`proof_one_*` with pads — so what it demonstrates is the ENVELOPE a real
producer writes, not 1.91's arithmetic for the aggregate.

#### 6.2.2 What we publish, the divergence, and why it is a question for them **[OURS]**

**QUESTION 64, decided 2026-11-26 and built 2026-11-27: we fill the field.** Not because a verifier
will check it — neither will — but because **a ballot that does not carry it is not well-formed under
our own reading.** `record/CrossList`'s range proof under separator `"91"`, over the contest's
`ciphertext_accumulation`, with the bound taken from `range_limit` and checked against the manifest's
`votes_allowed`. Scalars only: no commitment reaches the wire, because a verifier that read a
published commitment instead of recomputing it would be checking the prover against itself.

**THE ENVELOPE IS THEIRS AND THE COUNT IS OURS, which is a deliberate divergence** — Karlis,
2026-11-27, choosing it over adapting the construction. We write `[index, {challenge, response}]`
because that is the shape a reader parses. We write **R+1 entries where that record has R**, because
this range proof has a branch per value in `[0, R]` and that is what the construction produces.

**Adapting the count would mean guessing at semantics nobody can verify.** No verifier in existence
implements this step for 1.91, so a wrong fold of the top branch would be invisible — and it would be
**our** arithmetic reported as conformance. **So the divergence is recorded here instead, and it is a
question for AU-HC rather than an answer from us**: what does an entry of that array mean in a record
whose count is R? `UPSTREAM-REPORT.md` is where it goes.

**What checks it, and what that is worth.** `record/SelfCheck` step 6 verifies every proof as the
record is written (6,849 self-checks over the default record — 4,677 before the proof existed and
6,415 before the limit became per contest on 2026-11-29) and exercises the
separator negatively — the same proof is **refused** under `"90"` and refused for another contest's
index, which is the only property that makes two separators worth having. `verifier/Verify` checks it
independently over a record it did not produce, recomputing the accumulation from the ballot's own
selections, and **refuses an empty `proofs` array in any record**: our own, from before today, and
anybody else's. That refusal is a finding to report, not a bug of ours.

### 6.3 The manifest's declared version is not what either keys on **[BOTH]**

The shipped example record's manifest declares `"spec_version": "1.0"` while the verifier demands
1.91.18. **So the field is not the thing the verifier keys on**, and what a verifier accepts has to be
read out of its source rather than inferred from data.

## 6.4 The two sign conventions, and this is the highest-risk clause in the project **[BOTH]**

**Recorded in `Eg.java` and nowhere else until 2026-11-19.** Of the Schnorr proof, against the
selection and decryption proofs:

> *"with `publicKey = g^secret` the response is `u + c·secret`, which is the **OPPOSITE SIGN** to the
> selection and decryption proofs below. The verifier **mixes the two conventions** and this file
> follows it rather than tidying it, because the verifier is the authority here."*

**So `AU-HC/core/step2.go` checks `g^response == commitment · publicKey^challenge`** — the `u + c·s`
form — **while the selection and decryption proofs use `u − c·s`.** Two conventions in one verifier,
and a record is accepted by it only if it matches **each one in the right place.**

**Why this is the most dangerous unwritten clause here.** It is invisible from the outside: both
conventions are standard, both are correct in isolation, and a third implementation that picked one
consistently — **which is what a careful implementer would do** — would reject every record this
project produces, or produce records the existing verifiers reject. **There is no way to discover it
except by reading the source or by failing.**

**SETTLED AGAINST 2.0, 2026-11-19, from [`spec/EG_Spec_2_0.pdf`](spec/README.md) — and the
answer is one-sided.** **2.0 uses `v = u − c·x` in ALL FIVE of its proof constructions and mixes
nothing** (Verifications 2, 5, 9, 11, 12 and 14; every verification equation has the form
`commitment = g^v · public^c`). So:

| proof | 1.91 | 2.0 | |
|---|---|---|---|
| Schnorr / guardian key | `v = u + c·s` | `v = u − c·a` (p. 22 eq. 12, Verification 2.1 p. 23) | **DIVERGES** |
| selection encryption | `v = u − c·ξ` | `v_j = u_j − c_j·ξ` (p. 31 eq. 48, Verification 5.1 p. 32) | agrees |
| decryption | `v = u − c·s` | `v = u − c·s` (p. 40 eq. 73/76, Verification 9.2) | agrees |

**So exactly ONE of the three diverges, and it is the Schnorr proof.** The divergence is real and not
an artefact of which side of the equation the terms are written on — checked in a toy group
(`p=23, q=11, g=2`), where the two forms are not reconcilable by rearrangement.

### 6.4.1 But the sign is NECESSARY AND NOWHERE NEAR SUFFICIENT, and this is the part that was missing

**Three further differences each independently break a 2.0-derived verifier against a 1.91 record.**
If this clause is to be the one an implementer trusts, it has to say so:

1. **1.91's Schnorr challenge is not bound to anything, and that is a WEAKNESS rather than a
   formatting difference.** `Eg.java:220` computes `challenge = hash(Q, publicKey, commitment)` — **no
   base hash, no domain tag, no guardian index, no coefficient index.** 2.0 computes
   `H(H_P; 0x10, i, j, K_{i,j}, h_{i,j})` (p. 22 eq. 12). Consequence: **1.91's Schnorr proof is not
   bound to a guardian or to a coefficient position**, so the same `(c, v, K)` triple is valid
   wherever that `K` appears. A 2.0-derived verifier rejects 1.91's Schnorr proofs for **four**
   reasons at once, and fixing the sign alone would not make them interoperate.
2. **1.91's decryption challenge is an ITERATED HASH CHAIN; 2.0's is one call.**
   `Ceremony.java:188-195` folds one operand at a time — `h = H(q,"30")`, then `h = H(q, h, H_E)`,
   then `K`, `α`, `β`, `a`, `b`, `M` — **eight sequential hashes.** 2.0 eq. (71) is a single
   `H(H_E; 0x30, K, A, B, a, b, M)`. **This was recorded nowhere in this document and it is a bigger
   interoperability gap than the sign**, because an implementer reading 2.0 and writing one call
   produces a different `c` even with the right primitive and the right sign. It is the same shape
   MITRE's step 9C uses (§3.2 item 2), found independently from the other side — so the fold is
   **1.91's actual convention**, confirmed by our producer and a third-party verifier agreeing.
3. **1.91 reduces the challenge mod `q`; 2.0 does not.** 2.0 §5.4 p. 60: *"hash function outputs …
   are not reduced modulo q by default … Each hash function output, such as a challenge value c …
   remains a byte array of length 32."* Hence 2.0's Verification 5.B bounds `c_j < 2^256`, not
   `c_j ∈ Z_q`. `Eg.hash` ends in `.mod(Q)`, so **every 1.91 challenge is already in `Z_q`.**

**And one difference that does NOT break the published proof but does break the protocol.** 2.0
weights the **challenge** by the Lagrange coefficient (`c_i = c·w_i`, eqs. 70/72/76, with commitments
and responses accumulated unweighted); 1.91 weights the **commitment and the response**
(`Ceremony.java:182, 201-203`). Both land on `a = g^u` and `v = u − c·s`, so the published `(c, v)`
verifies identically — **but the per-guardian intermediates differ, so 2.0's per-share checks
(74)–(75) do not transfer**, and anyone implementing the quorum protocol from 2.0 produces
non-matching guardian contributions.

### 6.4.2 What this leaves open

**Whether 1.91 requires a Schnorr proof per polynomial COEFFICIENT, as 2.0 does.** 2.0 demands `k` of
them per guardian — p. 22, *"for each `K_{i,j}` with `0 ≤ j < k`"*, and Verification 2 *"for each
`j ∈ Z_k`"*. `Eg.schnorr(secret, nonce)` is generic and `AU-HC/core/step2.go` was not read on this
point. **[UNVERIFIED]**, and it is a question about what a record must CONTAIN, so it belongs with §7
item 2 as much as here.

**Nothing in this repository tests it independently.** It holds because `Eg.java` follows the verifier
and the verifier accepts our record.

**CONFIRMED FROM THE SECOND VERIFIER'S SOURCE, 2026-11-19 — and this was the reading that mattered
most.** §7 item 4's objection was that everything here came from one implementation. For this clause
it is now discharged: **MITRE's Julia mixes the conventions the same way**, with
`mulpowmod(a,x,b,p) = (a · x^b) mod p` (`MITRE/src/Utils.jl:23-25`) as the shared helper:

| proof | MITRE's verification equation | convention |
|---|---|---|
| Schnorr / guardian key | `g^v == h · K^c` — `Guardian_pubkey.jl:65-68` | **`u + c·s`** |
| selection encryption (disjunctive) | `a0 = g^{v0}·α^{c0}`, recomputed and hashed — `Selection_encryptions.jl:129-145` | **`u − c·s`** |
| tally and spoiled-ballot decryption | `a = g^v·K^c`, `b = A^v·m^c`, recomputed — `Tally_decryptions.jl:149-154` | **`u − c·s`** |

**Two independent verifiers, written in different languages by different authors, implement the same
mixed convention.** That is as strong as this clause can get without a specification, and it moves the
risk: the danger is no longer *"we may have misread one verifier"* but *"1.91 really is like this, and
a careful third implementation really will be wrong."*

**One structural difference worth an implementer's attention**, visible only by reading both: for the
selection and decryption proofs **MITRE RECOMPUTES the commitments and compares only the challenge
sum** — the stored `proof.pad`/`proof.data` are loaded (`MITRE/src/Loader.jl:241-245`) and then
**never used in any equation**, and AU-HC does not compare them either. The Schnorr proof is the
exception: it uses the **stored** commitment `h`. So "the commitment matches" is not a property either
verifier checks for two of the three proofs — see §6.6.

### 6.5 MITRE checks well-formedness of SPOILED ballots and AU-HC does not **[DIVERGENT]**

**Found 2026-11-19 by reading MITRE, and it is the one structural item this document's divergence
list was missing.** `MITRE/src/Well_formed_spoiled_ballots.jl:48-73` — step 13FG — requires each
spoiled selection's **decrypted** tally to be in `{0,1}` and each contest's sum to be at most
`votes_allowed`.

**That is where MITRE put the content it dropped from step 6.** §6.2 records that vote limits are
declined by one verifier and commented out in the other; the fuller picture is that **MITRE applies
the limit to decrypted spoiled ballots instead**, so the property is not absent from the pair, it is
in a different place. AU-HC has no named equivalent.

**And MITRE's step inventory is shorter than AU-HC's in several other places** (`MITRE/src/
ElectionGuardVerifier1X.jl:110-134` against `AU-HC/core/verify_strategy.go:25-61`): it runs **7C only**
and prints *"6A. Correctness of confirmation codes was not checked."*, and step 11, the partial and
substitute decryptions, the coefficients and the missing-tally-share checks are **commented out as
"Not used in 1.91 validation"**. So `THIRD-PARTY-CHECK.md`'s "two independent verifiers admit the
record" is two different and partly non-overlapping sets of checks, not one check run twice.

**BOTH OF THESE ARE NOW CHECKED HERE, 2026-11-20 — and that is the point of §6 existing.** A
divergence list nothing acts on is decoration. **MITRE's 13FG** — every decrypted spoiled selection
`0` or `1`, and no spoiled contest over its `votes_allowed` — and **AU-HC's step 7.C**, no duplicate
confirmation codes, were both absent from
[`src/lks/evote/verifier/Verify.java`](src/lks/evote/verifier/Verify.java).

**The confirmation-code one is the quietest kind of omission**: the program was already collecting
every ballot's `code` into a set and **never looking at its size.** A duplicate code means two ballots
a voter cannot tell apart by receipt, and decision 56's whole mechanism is a voter checking that their
own receipt is in the record.

**And `votes_allowed` was read ZERO TIMES here until now** — the only parameter in the manifest either
third-party verifier consults (§7 item 2), unread by the third.

**Both proved against tampered records rather than argued**: a spoiled selection with a decrypted
tally of `2`, and two cast ballots sharing a confirmation code. **Each tamper failed its own check and
only its own**, which is what distinguishes two independent checks from one written twice.

**What remains divergent in this section**: MITRE's shorter inventory — 7C only, step 11 and the
partial and substitute decryptions commented out — which is a fact about MITRE and not a gap here.

### 6.6 Neither verifier checks that a proof's STORED commitment is the one the maths implies **[BOTH]**

**For the selection and decryption proofs, both verifiers recompute the commitment from the response
and the challenge and then test only the challenge equation.** The stored `proof.pad` / `proof.data`
are parsed (`MITRE/src/Datatypes.jl:107-113`, `MITRE/src/Loader.jl:241-245`) and never appear in an
equation; AU-HC does the same. The Schnorr proof is the exception and uses the stored commitment.

**This is not a defect in either, and it is worth writing down because of what it means for us.** The
challenge binds the commitment through the hash, so a wrong stored value cannot make a bad proof
verify. But **a record could carry a stored commitment inconsistent with its own proof and be
accepted by both verifiers**, which means "accepted by two independent verifiers" does not establish
that every published field is meaningful. A verifier of ours **could** check it, cheaply, and it would
be checking something nobody else does.

### 6.7 MITRE bounds a proof response against `p`, where its own comment says `q` **[DIVERGENT]**

`MITRE/src/Tally_decryptions.jl:136-140`: the comment says the response "is in Z_q" and the code calls
`within(sel.proof.response, c.p)` — **the bound is `p`, not `q`.** Almost certainly a slip.

**The consequence for this document is narrow and specific: do not cite MITRE as the authority for a
response bound.** Where this document states bounds on proof responses, AU-HC is the source, and a
third implementation that enforced `q` would be stricter than MITRE rather than wrong. **Unreported
upstream** — `docs/UPSTREAM-REPORT.md` is the drafted-and-unsent report to these projects and this
belongs in it.

### 6.8 A SPOILED ballot's selection proofs: AU-HC checks them and MITRE does not **[DIVERGENT]** — measured 2026-11-24

**Found by experiment rather than by reading, which is why it is here and not in §6.5.**
`verifier/crosscheck/record/` builds a record whose **first spoiled ballot** has one selection
proof's two branch challenges exchanged — `c_0` and `c_1` swapped, so their **sum is unchanged** — and
runs both verifiers over it:

| | the same tampered spoiled ballot |
|---|---|
| **AU-HC** | **step 5 flips to INVALID.** Its selection-encryption step walks every *submitted* ballot, and a spoiled ballot is still submitted |
| **MITRE** | **`validate()` returns `true`.** It accepts the record |

**The same perturbation on a CAST ballot is rejected by both**, which is what makes this a statement
about the spoiled set and not about §7.1.2.

**It is the mirror image of §6.5 and the pair is worth holding together.** There, MITRE checks the
**well-formedness of decrypted** spoiled ballots and AU-HC has no equivalent step. Here, AU-HC checks
**the encryption proofs** of spoiled ballots and MITRE does not. **So each verifier covers half of a
spoiled ballot and neither covers both** — and a record whose spoiled ballot carries an invalid
selection proof is accepted by MITRE while one whose decrypted selections are malformed is accepted
by AU-HC.

**What this document takes from it**: where a clause concerns a spoiled ballot's **proofs**, AU-HC is
the authority and MITRE must not be cited for it. **Unreported upstream** —
[`../docs/UPSTREAM-REPORT.md`](../docs/UPSTREAM-REPORT.md) is the drafted-and-unsent report and this
belongs in it, beside §6.7's bound.

**And one claim of OURS was wrong in the same run.** `Verify.java` printed that the published count
against the published encoded value — `value == K^tally` — is a check *"MITRE checks, AU-HC does
not"*. **AU-HC checks it at `step10.go:65`, check (10.A)**, `T.Compare(v.powP(&k, t))`, labelled *"The
tally value is incorrectly computed"*. **Corrected in the code and in its printed output**, because a
wrong statement about somebody else's software in our own verifier's output is the worst place for
one.

## 7. What is not in this document yet

**Named rather than omitted, because a specification with quiet gaps is worse than a short one.**

### 7.0 Readiness: can a verifier be built from this? — assessed 2026-11-19

**PARTLY YES, as of 2026-11-19 — and [`../verifier/`](README.md) is the first increment, which
verifies five properties and declines the rest by name.** This assessment is kept and updated rather
than replaced, because the shape of the gap is what sets the order of the work.

A verifier has to do four things and this document specifies **three and a half as of 2026-11-19**,
and **a program here now does three and a half of them** — it specified two and a half this morning,
and §7.1 both closed the gap and got built the same day. **The half that is missing is the record
format, §7 item 2**, and the half of THAT which matters is the manifest: **no THIRD-PARTY verifier
binds it** (§6.1), so neither of them checks a record's own statement of what the election was —
**and this sentence said "no verifier anywhere" until 2026-11-26**, which §3.4, §3.5 and §7.1.6
item 9 have since made false of ours:

| what a verifier must do | specified here? |
|---|---|
| **read the record** — 11 top-level files and directories: `manifest.json`, `context.json`, `constants.json`, `coefficients.json`, `encrypted_tally.json`, `tally.json`, `guardians/`, `encryption_devices/`, `submitted_ballots/`, `spoiled_ballots/`, `cross_list_proofs/` | **partly.** `constants.json`, `context.json`, `submitted_ballots/` and `encrypted_tally.json` are read by a working reader; the rest is still §7.2 |
| **work in the group** — membership, the two identities, the arithmetic | **yes** — §2, with documentary provenance |
| **compute the hash** exactly | **yes** — §3, anchors in §4, and §3.1 on why it has no document |
| **check the proofs** — Schnorr, the disjunctive selection proof, the accumulation, threshold decryption | **YES, AND BUILT, 2026-11-19 — §7.1**, all three constructions plus the accumulation, specified and then implemented in [`src/lks/evote/verifier/Proofs.java`](src/lks/evote/verifier/Proofs.java). **24 checks, 0 failures on our record AND on AU-HC's own 1,341-ballot record** |

**That sentence used to read "a verifier that cannot check a single proof", and it is kept here
because the shape of the gap set the order of the work.** As of 2026-11-19 it checks every proof in
the record. What it verified before the proofs existed, and still verifies:, which is more than "a skeleton" and much less than a verifier:

1. **the group is the one §2 pins**, by recomputing §2's hash over the record's own
   `constants.json`, plus both identities — **so the verifier holds no 4096-bit literal at all**;
2. **§2's own `p` and `q` are prime**, which §2 asserted and nothing tested. **This one is a property
   of this document rather than of the record** — the pin admits one parameter set, so a composite
   never reaches the test — and §2 says exactly what it is worth;
3. **every ciphertext it checks is a valid residue** — bounded by default, total with `--all`,
   because two 4096-bit modexps a selection over 18,338 selections is minutes and **a verifier
   nobody runs is worse than a slow one**;
4. **the two mechanisms identifying the cast set agree** — each ballot's `state` field against
   `spoiled_ballots/` membership. Item 2 of §7 has why: **nothing specifies either**, and the only two
   implementations that exist use the one we do not;
5. **the encrypted tally is the product of exactly the CAST ballots** — pure group multiplication,
   no proof construction needed, and **the strongest thing in the record that can be checked without
   §7.1.** Both third-party verifiers check this too, by that **different mechanism**.

**Measured 2026-11-19 against `record/out/campus`: 173 ballots, 170 cast, 3 spoiled, 18,338
selections, 106 tally selections recomputed, 10 checks, 0 failures — and THE SAME TEN over AU-HC's
own 1,341-ballot `data/nov_2023` record, which this project did not produce.** **The seconds are not recorded
here any more**: the figure moved when the primality test was added, the program prints its own
measurement of the part that costs anything, and a number taken on a loaded development box is a
guess wearing a number's authority.

**And it prints five NOT IMPLEMENTED lines, each one a thing it does not claim** — ending with the
sentence that matters: *a record that passes this is not a verified record.*

**AMENDED 2026-11-26, because this is a dated assessment and the figures in it have all moved.** The
counts are now **38 checks over `record/out/campus`** and **30 over AU-HC's `data/nov_2023`**, with
**four** NOT IMPLEMENTED lines on ours — so *"THE SAME TEN over AU-HC's own record"* is specifically
no longer true: **one number no longer covers both records**, and the reason is §3.5 and §3.6, which
are OURS and which that record was not built with. **The assessment above is kept as of its date**
rather than rewritten; `verifier/README.md` is where the current figures live, and §7.1.6 item 9 is
where the difference between the two records is explained.

**And §6.4 changes the order.** The recommendation is **not** to start coding and discover the proofs
clause by clause — because the thing most likely to be got wrong is the thing **a careful implementer
would get wrong by being careful**: picking one sign convention. **Write §7.1 first, with §6.4's
divergence settled against 2.0.** **THAT CONDITION IS MET as of 2026-11-19 — see item 7 — so §7.1 is
the next thing to write, and §6.4.1 says what it has to contain beyond the arithmetic.**

**One thing was worth building before any of it**, because it is cheap and it tests *this document*
rather than our code: a **conformance harness for §2 and §3**, cross-checked against a third party's
own test vectors. **BUILT 2026-11-19** — [`check.sh`](check.sh), ten checks in about a second.

**AND IT DID NOT TAKE §4 OUT OF `[UNVERIFIED]`, which this paragraph predicted it would** — *what
eventually did, on 2026-11-23, was running their hash FUNCTIONS over our file rather than reading
their vectors: §4.3.* **The
prediction was wrong for a reason nobody could have known without building it: the five available
vectors contain **no odd-length group element and no value exceeding `q`**, so they cannot distinguish
the minimal-hex encoding from the fixed-width one, and that distinction is the whole purpose of §4's
anchors (§4.1 has the demonstration). **Item 6 below is therefore still open**, and what would close
it is vectors that exercise `enc(0)`, an odd-length element, or a digest above `q` — which may not
exist, in which case item 6 is **not achievable as written** and §4's anchors stay the pin.

1. **The three proof constructions in full. WRITTEN 2026-11-19 — see [§7.1](#71-the-three-proof-constructions--written-2026-11-19).**
   All three are now specified from our implementation cross-checked against both verifiers, and
   tagged accordingly: Schnorr, the selection proof, the threshold decryption and the accumulation.
   **The largest gap in this document is closed**, and what writing it found is in §7.1.0 (two of the
   three have no verification equation at all), §7.1.1.1 (nothing binds a guardian's key to the
   coefficients it proved) and §7.1.6 (seven things a record carries that no verifier checks).

   **What remains of this item**: the clauses are written from two implementations and 2.0, not from a
   1.91 document, because there is none — §1.1. They are as good as this document's method allows and
   no better. Below, for the record, is what was blocking it until today: §7.0's condition was *"write §7.1 first, with §6.4's divergence settled against
   2.0"*, and item 7 settled it. What a writer of §7.1 now has that they did not have before: 2.0's
   exact formulas and verification equations for all three, the per-proof sign convention, the
   per-proof challenge inputs, the substitution rule, and **four recorded places where 1.91 is not
   2.0** (§6.4.1's three plus the Lagrange placement).

   **And §6.4.1 changes what §7.1 has to say.** A clause that gave only the response formula would
   leave an implementer with three remaining ways to be wrong — the unbound Schnorr challenge, the
   decryption fold chain, and the mod-`q` reduction. **Each proof's clause has to specify its
   challenge inputs in order, not just its arithmetic.**

   One thing to settle while writing it, from §6.4.2: **whether a 1.91 record carries a Schnorr proof
   per polynomial coefficient**, as 2.0 requires, or only for `K_i`.
2. **The record format**: which files, which fields, what is required. `../record/README.md` describes
   what we write **[OURS]**; the verifiers' deserialisers are the authority
   (`AU-HC/deserialize`, `AU-HC/schema`). **The MANIFEST half is now written down separately** —
   [`../docs/MANIFEST-SPEC.md`](../docs/MANIFEST-SPEC.md), 2026-11-20, decision 61 — which does not
   close this item: it specifies what we publish and **cannot** make either verifier bind it (§6.1).

   **And the first real reading of a foreign record, 2026-11-19, found a divergence with teeth.**
   Pointing our `Verify` at AU-HC's own `data/nov_2023` record gets through §2 and reads all 1,341
   ballots, then **stops**: its `state` field is the integer `1` (cast) or `2` (spoiled), and ours is
   the string `"CAST"` or `"SPOILED"`. Same key, different type, and **nothing in any document we can
   read says which is right.**

   **Worse, neither third-party verifier reads `state` at all.** Both decide spoiled-ness by
   **set membership**: `spoiled_ballots/*.json`'s `name` against the submitted ballot's `code`
   (`AU-HC/core/step8.go:14-32`, `MITRE/src/Ballot_aggregation.jl:67-79`). Both skip those from the
   aggregation; neither would notice a `state` field that **contradicted** the directory, and neither
   constrains its type — AU-HC unmarshals without `DisallowUnknownFields`, so our string is dropped
   silently.

   **AND THE MANIFEST IS READ ALMOST NOT AT ALL, measured 2026-11-19.** `AU-HC/schema/manifest.go`
   declares **five** fields — `election_scope_id`, `spec_version`, `start_date`, `end_date`,
   `contests` — and per contest only `object_id`, `votes_allowed` and each selection's `object_id`.
   MITRE reads the same plus nothing. **`votes_allowed` is the only PARAMETER in the manifest that
   either verifier consults**, in the two selection-limit checks (`step13.go:65`,
   `Well_formed_spoiled_ballots.jl:67-68`).

   **So `type`, `vote_variation`, `number_elected`, `name` and `electoral_district_id` are read by
   nobody**, and `geopolitical_units`, `parties`, `candidates` and `ballot_styles` are emitted as
   empty arrays by our own generator (`record/Generate.java:697-700`). Combined with §6.1 — neither
   verifier binds `manifest.json` to the base hash — **a manifest can be swapped for another of the
   same contest shape and both verifiers still pass.** `docs/UPSTREAM-REPORT.md` has it as a reported
   defect.

   **And our own `manifest_hash` does not close it.** `record/ManifestHash.java:76-96` hashes a
   DERIVED TUPLE — the spec version, then each contest's id, selection count and selection ids in
   order — **with no JSON canonicalisation at all**, and says why: *"there is nothing to conform to,
   and what this binds is ours to choose."* So every other manifest field is outside the base-hash
   chain, covered only by a separate `sha256` over the served bytes. **An election parameter today is
   read by nobody and committed by nothing** — which is `docs/OPEN-QUESTIONS.md` question 61.

   **So two mechanisms identify the cast set and only one is specified anywhere.** Ours uses `state`;
   the only two implementations that exist use the directory key. On our campus record they agree —
   all three `spoiled_ballots` `name`s are the submitted `code`s, and that set is exactly the
   non-`CAST` set, **checked 2026-11-19**. A record where they disagreed would be read differently by
   us and by them, **and no third-party verifier would report anything**: the aggregation would simply
   fail against a cast-only tally with no diagnostic naming the key. **That is a property our verifier
   is uniquely placed to check, and it CHECKS IT as of 2026-11-19**: both encodings of `state` are
   accepted, **which one was read is printed**, an unrecognised value is **refused** rather than
   counted as spoiled, and the two mechanisms must name the same set. A record may not encode the
   state both ways.

   **THE CLAUSE IS NOW WRITTEN — §7.2, 2026-11-21.** The cast set is determined by the
   **directory**, `state` is advisory, and the encoding question is answered in §7.2.5. What this
   item kept open for two days was not the tolerance but the sentence, and §7.2.6 records why the
   other answer was refused. **What remains of this item** is the rest of the record format — which
   files are required at all — and that is §7.0's eleven-item table, still marked *partly*.

   **And the old reader was guessing in the direction that loses a vote**: `state.equals("CAST")`
   with everything else falling through to spoiled, so ElectionGuard's `BallotBoxState` **UNKNOWN (0)**
   would have been silently excluded from the tally and counted as a spoiled ballot.
3. **The key ceremony and threshold decryption** — `n`, `k`, the share arithmetic. **The decryption
   PROOF is now §7.1.3**, including where 1.91 applies the Lagrange weight and that `s` is never
   formed. **What remains is the ceremony itself**: how shares are distributed and encrypted between
   guardians, which is where 2.0's genuinely-keyed HMAC lives (§1.1) and which no record publishes.
4. **MITRE's verifier read at source. DONE 2026-11-19** — and it was the highest-yield reading this
   document has had. What it settled: **§6.4's mixed sign conventions are confirmed** from a second
   independent implementation; **§3's minimal-hex encoding is confirmed** from both, including the
   odd-length case and 0, which no available test vector can reach; **§1.1 now knows what "1.91" is**
   (MITRE's verifier version against the 1.0 specification plus the College Park record, not a
   document); and it added **§3.2** (four things §3 does not cover, one of which — step 9C's fold
   chain — means anything built from §3 alone fails that step), **§6.5** (MITRE's spoiled-ballot
   well-formedness), **§6.6** (neither verifier checks a stored commitment) and **§6.7** (MITRE's
   bound slip).

   **WHAT REMAINS OF THIS ITEM, AUDITED RATHER THAN ESTIMATED — 2026-11-26.** Every section of
   this document was counted for citations of each verifier, and the answer is smaller than the
   sentence that used to sit here. The clauses now carrying both are §2, §3, §3.3, §3.4, §5 (with
   file and line per step, both sides), §6.4, §7.1.1, §7.1.2, §7.1.3, §7.1.4, §7.1.5, §7.2.1,
   §7.2.2 and §7.2.3. **What is single-source is single-source for a reason, in every remaining
   case**: §6.1 is *about* AU-HC's step 1, §6.2's and §6.7's findings are each about one
   implementation, §7.1's and §7.2's intros carry no equations, and §4.2 is about our own vector
   file. **So the objection this item raised is answered** — what is left is not a missing tag but
   the ordinary duty to cite both when a new clause is written.

   **The tags were upgraded in this order**: §3 and §6.4 on 2026-11-19, **§5 rewritten from both on
   2026-11-24**, **§3.4 written from both the same day** — which corrected a claim this project had
   carried for a week, that MITRE performs no base-hash reconstruction (`Params.jl:74-88`) — and
   **§2 and §7.2.2 on 2026-11-26**, where MITRE turned out to hold the stronger evidence for both:
   the same four group constants, compared as integers, and a data model with **no `state` field at
   all.**

   **What §5's rewrite added rather than confirmed**: neither verifier computes a confirmation code
   (step 7 is duplicate detection in both); MITRE's data model **has no `state` field at all**, which
   makes §7.2.1 a fact about one implementation's capabilities rather than its preference; the
   version check is a failing check in one and a discarded return value in the other; and both
   decline steps 6 and 11 by **different** mechanisms — a no-op against a deleted file. §5.1 and §5.2
   carry it, with file and line for each.
5. **The proof constructions read against [`spec/EG_Spec_2_0.pdf`](spec/README.md). DONE
   2026-11-19** — §6.4 now carries the comparison for all three constructions, §6.4.1 the three
   differences that matter more than the sign, §1.1 the substitution rule
   (`HMAC-SHA-256(B_0, B_1)` → `SHA-256(B_0 ‖ B_1)`, nothing else changing) and the warning that 2.0
   has **two** HMAC roles. §2.1 came out of the same reading. **What remains: writing the clauses
   themselves, which is item 1.**
6. **Cross-checking §4's anchors against both verifiers' own vectors.** **Partly done 2026-11-19 and
   the rest may be impossible**: [`check.sh`](check.sh) checks §2 and §3 against the five vectors
   AU-HC's test file carries, but **not one of §4's anchors**, and the five cannot tell minimal hex
   from fixed-width (§4.1). Closing this needs a vector exercising `enc(0)`, an odd-length group
   element, or a digest above `q`. **If no such published vector exists, this item cannot be done as
   written** and should be replaced by MITRE's source read at first hand — item 4.

   **AMENDED 2026-11-22. Two of the three cases now exist and the third is PROVED UNOBTAINABLE** —
   [`VECTORS.md`](VECTORS.md), and §4.2 below. `enc(0)` inside a hash and an odd-length group element
   are cases `h-element-0` and `h-element-291` of
   [`vectors/eg-1.91-vectors.json`](vectors/eg-1.91-vectors.json). **A digest above `q` is not a
   missing vector but an impossible one**: `q` is `2^256 − 189`, so a SHA-256 digest reaches or
   exceeds it with probability `189/2^256 ≈ 1.6 × 10^-75`, on the order of `2^248` trials.
   **So at these parameters an implementation that omits the reduction entirely agrees with every
   vector anybody can obtain**, and `VECTORS.md` §4 makes that executable with a case at a toy
   modulus, which is the only place §3's reduction can be reached. **What remains of this item is
   unchanged in kind and smaller**: nobody outside this project has run an implementation against
   §4's values — `VECTORS.md` §5.1. **§4 stays [OURS] and [UNVERIFIED].**

   **CORRECTED 2026-11-22, hours later**: this item first said *"this machine has no Go or Julia
   toolchain to do it with"*, which was **false** — both are installed off the default `PATH` and
   `roles/verifier/run.sh` has held their paths all along. **So the remaining half is an increment
   this project can perform itself**, not one that waits for a reader.

   **CLOSED 2026-11-23, BY A DIFFERENT AND STRONGER ROUTE THAN IT ASKED FOR — §4.3.** Both
   verifiers' **hash functions** were run over the published vector file: **17 checks, 0 failures and
   9 counted skips from each.** *Their own vectors* still cannot distinguish minimal hex from
   fixed-width, so **the item as literally written — §4's anchors against their vectors — remains
   unsatisfiable, and that is a property of those five values rather than of this document.** What
   was available instead is better: their code over our inputs. **§4 is now [OURS] and [BOTH], and
   `[UNVERIFIED]` is gone from it.**
7. **§6.4's sign conventions compared against 2.0. DONE 2026-11-19** — 2.0 uses `u − c·x`
   throughout and mixes nothing, so **1.91's Schnorr proof alone diverges**. The finding that matters
   more is §6.4.1: the sign is necessary and nowhere near sufficient.

## 7.1 The three proof constructions — WRITTEN AND IMPLEMENTED 2026-11-19

**AND THE IMPLEMENTATION IS THE EVIDENCE THAT THESE CLAUSES ARE RIGHT.**
[`src/lks/evote/verifier/Proofs.java`](src/lks/evote/verifier/Proofs.java) was written from the
clauses below, shares no code with `record/`, and verifies **every proof in AU-HC's own
`data/nov_2023` record** — 1,341 ballots, 15 Schnorr proofs, the selection proofs, 15 tally
decryptions and 32 spoiled-ballot decryptions, **0 failures.** A record this project did not produce,
checked by a program written from a document this project reconstructed. **If any clause below were
wrong, that record would have failed it**, which is what §0 said a third implementation was for.

**AND SINCE 2026-11-24 THESE CLAUSES HAVE VECTORS** —
[`vectors/eg-1.91-proof-vectors.json`](vectors/eg-1.91-proof-vectors.json), `godigi.vote/proofs/1`,
**twelve cases run by `./vectors.sh`**: one valid proof per construction, and nine rejections of which
**three are the mistakes the clauses below predict** rather than tampering — 2.0's sign on the Schnorr
response, 2.0's single-call challenge where §7.1.3 folds eight times, and `c_0`/`c_1` exchanged so
that **their sum still matches.** [`VECTORS.md`](VECTORS.md) §9 is the format and the accounting.
**Their tag is `[OURS]` and `[UNVERIFIED]`**: unlike §4's anchors, these cannot be handed to the two
third-party implementations, because **both verifiers' proof checks are embedded in record
verification and cannot be pointed at a transcript** — §9.4.

**SO THE VECTORS BECAME RECORDS, 2026-11-24.** `verifier/crosscheck/record/` builds seven copies of a
14-ballot record with **one field changed each** and runs **both verifiers** over every one.
**Seven of seven predictions held**, §7.1.6 item 1 and §7.1.5 became measurements rather than
readings, **§6.8 was written from the run**, and one claim of ours about AU-HC turned out false and
is corrected. `VECTORS.md` §9.5 is the table.

**The label is kept though this is no longer a gap**, because the whole document and several comments
in the code refer to "§7.1". §7 lists it as item 1 and that item now points here.

### 7.1.0 "Verification equation" is the wrong frame for two of the three, and getting this wrong would describe a check nobody performs

**For the selection proof and the decryption proof, 1.91 HAS NO STANDALONE VERIFICATION EQUATION.**
Both verifiers **recompute the commitments** from `(c, v)` and then compare **only the challenge
hash**:

- `AU-HC/core/step5.go:60` checks `v.addQ(&c0,&c1).Compare(expectedChallenge)` **and nothing else**;
- `AU-HC/core/step9.go:42` checks `selection.Proof.Challenge.Compare(hash)` **and nothing else**;
- MITRE does the same (`Selection_encryptions.jl:145`, `Tally_decryptions.jl:157-167`).

**The algebra is enforced THROUGH the hash preimage**: the recomputed commitments are what gets
hashed, so a wrong response changes the digest. **Only the Schnorr proof has an equation checked in
its own right** (`step2.go:33`, item 2.C).

**So a clause of the form "the verifier checks `a = g^v · α^c`" would be false for two of the three.**
The honest form is: *the verifier computes `a` from `(v, c)` by this formula and requires the
challenge to hash to the published value.* The clauses below are written that way.

**And the consequence, which §6.6 states and this sharpens: the published commitments are never
read.** `a0, b0, a1, b1` in a selection proof and `a, b` in a decryption proof are parsed by both
verifiers and used in **no** equation. A record may carry commitments inconsistent with its own proofs
and be accepted by both. `record/src/lks/evote/record/SelfCheck.java:113` checks them anyway and says
so in its own comment — **[OURS ONLY]**.

### 7.1.1 Schnorr, proof of possession of a coefficient **[BOTH]**

**Generation** — `Eg.java:217-223`:

```
publicKey  = g^secret mod p
commitment = g^nonce  mod p
challenge  = H(q; publicKey, commitment)
response   = (nonce + challenge · secret) mod q
```

**The response uses the PLUS convention**, which §6.4 and §6.4.1 exist for: this is the one of the
three that diverges from 2.0, and three further things diverge with it.

**Challenge inputs, in order and by type** — and the list is the whole clause, because 2.0's is
longer:

| # | value | type |
|---|---|---|
| 1 | `publicKey` (`K_{i,j}`) | group element |
| 2 | `commitment` (`h_{i,j}`) | group element |

**Nothing else. No base hash, no `H_E`, no domain-separation tag, no guardian index `i`, no
coefficient index `j`.** 2.0 computes `H(H_P; 0x10, i, j, K_{i,j}, h_{i,j})`.

**Verification** — `AU-HC/core/step2.go:22-27`, confirmed by
`MITRE/src/Guardian_pubkey.jl:57-67`:

```
g^response           == commitment · publicKey^challenge   (mod p)
challenge            == H(q; publicKey, commitment)
```

**A proof is required PER POLYNOMIAL COEFFICIENT — `k` of them per guardian.** This answers §6.4.2.
`Ceremony.java:74-78` generates one for each of the `quorum` coefficients, `Generate.java:715-723`
publishes them as an array, and both verifiers iterate every element
(`step2.go:19`, `Guardian_pubkey.jl:46`). So 1.91 agrees with 2.0 here.

#### 7.1.1.1 But NOTHING BINDS THE SET, at either end, in either verifier **[DIVERGENT from 2.0]**

**This is the most serious finding in writing this section.** Neither verifier checks:

- that the number of proofs equals `k` — **an array of ONE would pass step 2**;
- that `CoefficientsCommitments[j]` equals `CoefficientsProofs[j].PublicKey`. The field exists
  (`AU-HC/schema/guardian.go:8`) and **AU-HC never reads it**;
- that the guardian's published `key` is `CoefficientsProofs[0].PublicKey`. Step 3 only **multiplies
  the `key` fields** together and residue-checks the product (`step3.go:18-23`,
  `MITRE/src/Election_pubkey.jl:33`).

**So the chain *proof → commitment → guardian key → `K`* is unverified at BOTH ends.** A record can
carry a guardian key with no demonstrated relationship to the coefficients it published proofs for,
and both verifiers accept it. **We close it on the write side only** — `Generate.java:728` emits
`coeffs.get(0).publicKey` as the `key` and `:716` emits the same value as the commitment — which is a
property of our generator, not of the format. **[OURS ONLY]**, and a verifier of ours could check it.

### 7.1.2 The selection encryption proof, disjunctive over {0,1} **[BOTH]**

**Generation** — `Eg.java:275-312`. The true branch commits honestly and the false branch is
simulated from a chosen challenge. **Responses use the MINUS convention**:
`response = (u − challenge · nonce) mod q` (`Eg.java:291`, `:303`).

**Challenge inputs, in order and by type** — nine terms, `AU-HC/core/step5.go:55` and
`Eg.java:310-311` agreeing exactly:

| # | value | type |
|---|---|---|
| 1 | `"21"` | **string** — the ASCII characters, not the byte `0x21` |
| 2 | `H_E`, the extended base hash | group element |
| 3 | `K`, the election public key | group element |
| 4 | `α`, the ciphertext pad | group element |
| 5 | `β`, the ciphertext data | group element |
| 6-9 | `a_0, b_0, a_1, b_1`, the commitments | group elements |

**No indices and no counting integers anywhere.** Note item 2: 1.91 passes `H_E` as an **ordinary
hashed operand** where 2.0 uses it as the HMAC **key** — §1.1 has why that matters.

**Verification.** The verifier recomputes, then compares the challenge sum
(`step5.go:50-60`, `MITRE/src/Selection_encryptions.jl:129-145`):

```
a_0 = g^{v_0} · α^{c_0}          b_0 = K^{v_0}   · β^{c_0}
a_1 = g^{v_1} · α^{c_1}          b_1 = K^{w_1}   · β^{c_1},  where w_1 = (v_1 − c_1) mod q
require  (c_0 + c_1) mod q  ==  H(q; "21", H_E, K, α, β, a_0, b_0, a_1, b_1)
```

**`b_1`'s exponent is `v_1 − c_1` and `b_0`'s is `v_0`. The asymmetry is the clause** — it is what
encodes "this ciphertext is of 1 on the one branch", and an implementation that made the two branches
symmetric would be wrong in a way that still looks tidy. Both verifiers reproduce it; so does our
generator, in both directions (`Eg.java:287` and `:300`).

### 7.1.3 Threshold decryption **[BOTH]**

**Generation** — `Ceremony.java:178-204`, with Lagrange-at-zero weights `w_l` computed mod `q`
(`:142-157`).

**1.91 applies the weight to the COMMITMENT and the RESPONSE**, where 2.0 applies it to the
challenge (§6.4.1):

```
a = Π_l ( g^{u_l} )^{w_l}            b = Π_l ( α^{u_l} )^{w_l}
M = Π_l ( α^{s_l} )^{w_l}
v = Σ_l  w_l · ( u_l − c · s_l )  mod q
```

**so `v = U − c·s` — the MINUS convention — and `s` is never formed anywhere.**

**The challenge is an EIGHT-STEP FOLD, not one call.** `Ceremony.java:188-195`, token-for-token
identical to `AU-HC/core/step9.go:33-40` and `step12.go:41-48`, and the same shape MITRE uses
(§3.2 item 2):

```
h = H(q; "30")
h = H(q; h, H_E)    h = H(q; h, K)    h = H(q; h, α)    h = H(q; h, β)
h = H(q; h, a)      h = H(q; h, b)    h = H(q; h, M)
```

**Each step hashes exactly two operands: the previous digest and one group element.** `"30"` is a
string; everything folded after it is a group element; **there is no counting integer in the chain.**
2.0 eq. (71) is a single `H(H_E; 0x30, K, A, B, a, b, M)` — see §6.4.1 item 2.

**Verification** — `step9.go:30-32`, `MITRE/src/Tally_decryptions.jl:149-167`:

```
M = β · T^{-1} mod p            -- DERIVED, never read from the record
a = g^{v} · K^{c} mod p
b = α^{v} · M^{c} mod p
require  c == the fold above, recomputed over these a, b, M
```

**`M` is derived from the published `β` and the published plaintext `T`**, so the record's own combined
share is not what is checked. Ours checks it (`SelfCheck.java:165`) — **[OURS ONLY]**.

### 7.1.4 The accumulation has NO proof, and both verifiers agree **[BOTH]**

`AU-HC/core/step8.go:25-38` is a bare product over the non-spoiled ballots and **imports no crypto
package at all**; `MITRE/src/Ballot_aggregation.jl` contains no hash call and no proof token.

```
A = Π_j α_j mod p            B = Π_j β_j mod p        over the CAST ballots
```

**So "the tally is the product of the cast ballots" is recomputation, not a NIZK**, which is why
[`src/lks/evote/verifier/Verify.java`](src/lks/evote/verifier/Verify.java) can check it without any of
this section. 2.0's Verification 8 is the same shape. **And both verifiers select the cast set by
`spoiled_ballots/` name against the ballot's `code`, never by a state field** — §7 item 2.

### 7.1.5 Bounds, and here the two verifiers DISAGREE **[DIVERGENT]**

`AU-HC/core/arithmatic.go:24-32` has `isInRange(a) = 0 ≤ a < q` and
`isValidResidue(a) = 0 ≤ a < p ∧ a^q ≡ 1`. What is actually enforced:

| proof | bounded | **NOT bounded** |
|---|---|---|
| Schnorr | `publicKey` is a residue (2.A); `response` in `Z_q` (2.B) | **the challenge, and the commitment — not even residue-checked** |
| selection | `α, β` residues; `c_0, v_0, c_1, v_1` all in `Z_q` | — |
| decryption | `response` in `Z_q` | **the challenge, `a`, `b`, `M`, `T`** |

**A normative clause should adopt `0 ≤ v < q`**, which AU-HC enforces and our arithmetic gives by
construction (`Eg.addQ/subQ/mulQ`, `Eg.java:101-111`; `SelfCheck.java:224-226` uses the same rule).

**Two single-verifier facts that must not be stated as 1.91's rule:**

- **MITRE bounds the decryption response against `p`, not `q`** — `Tally_decryptions.jl:139`, with the
  comment above it reading `# v is in Z_q`. §6.7; **the comment and the code disagree** and this
  belongs in `UPSTREAM-REPORT.md`.
- **MITRE enforces no response bound on Schnorr at all** (`Guardian_pubkey.jl:51-53`), so AU-HC's 2.B
  is a **single-verifier** requirement.

### 7.1.6 What a 1.91 record carries that NOBODY verifies

**Collected because it is the most useful thing this section produced**, and because each line is
something a verifier of ours could check and be alone in checking:

1. **a selection proof's published commitments** `a_0, b_0, a_1, b_1` — recomputed, never read;
2. **a decryption proof's published commitments** `a, b`, and the **combined share** `M` — derived
   instead;

   **ITEM 1 IS NOW MEASURED AGAINST BOTH THIRD PARTIES — 2026-11-24.** A record whose published
   `a_0` is multiplied by `g`, and nothing else touched, is **accepted by AU-HC and by MITRE and
   refused by ours** — the only one of the three that refuses it:
   `verifier/crosscheck/record/`, and `VECTORS.md` §9.5. **So "neither verifier reads a published
   selection commitment" is no longer a reading of their source, and neither is "a verifier of ours
   could check it".**

   **ITEMS 1 AND 2 ARE ALSO EXECUTABLE IN OUR OWN SUITE — 2026-11-24.**
   `selection-stored-b1-symmetric` in the proof vectors carries a **stored** `b_1` in the symmetric
   form, and it is declared `rejected_by_us_only`: **a conforming reader accepts that record and ours
   refuses it.** `ProofCheck` asserts **both** halves, so the case fails if either stops being true.
   It is the first clause in this document whose *divergence* is tested rather than described.

3. **the number of Schnorr proofs** against `k`;
4. **`CoefficientsCommitments[j]` against `CoefficientsProofs[j].PublicKey`** — the field is parsed
   and never used;
5. **the guardian's `key` against its own first coefficient proof** (§7.1.1.1);
6. **the challenge's range** in the Schnorr and decryption proofs;
7. **the ballot `state` field**, by either verifier — §7 item 2;
8. **every manifest parameter except `votes_allowed`** — `type`, `vote_variation`, `number_elected`,
   `name`, `electoral_district_id`, and the four array fields our generator leaves empty. Neither
   verifier declares them and `manifest_hash` does not bind them (§7 item 2);
9. **`manifest.json` against the base hash at all** — §6.1, and therefore **a manifest is swappable
   for another of the same contest shape**. **CHECKED HERE as of 2026-11-24**, by §3.4 and §3.5:
   the chain from the group parameters through the manifest hash to `crypto_base_hash` is
   recomputed, so the manifest reaches every challenge in the record. **Two limits, both measured
   rather than argued**: the manifest hash it binds is **ours** (§3.5 — no 1.91 text defines one),
   so on a record this project did not produce the check reports a finding rather than a failure;
   and **the record's contests and selections against the manifest's** — AU-HC's (10.B) to (10.E) —
   is the other half, checked here since the same day, in both directions and on any record;
10. **the jurisdictions** — neither verifier reads `geopolitical_units`: AU-HC's schema does not
    declare it and MITRE's loader does not name it. **CHECKED HERE as of 2026-11-19**, against the
    per-jurisdiction index decision 63.2 added to `tally.json`: every indexed jurisdiction declared,
    every declared one present, each contest under exactly one, and the index agreeing with each
    contest's own `electoral_district_id`. **A result set that quietly omitted a constituency passes
    both of them and fails here.**

11. **whether our own cross-list extension is published AT ALL where it applies** — added
    2026-11-29 with question 63's sample sets, and it is the only item on this list that is not
    about 1.91's own fields. **The rule is an "if and only if"**: `cross_list_proofs/` is present
    exactly where the manifest declares candidate blocks (`contest-cand-*`). Neither direction was
    checked here before — this program SKIPPED the section whenever the directory was absent, which
    is right for a foreign record and wrong for one of ours, because a **guard proof over a manifest
    with no blocks proves `0 ∈ [0, 0]`**: a proof of nothing, published as though it were something.
    **Both halves are executable**, in [`../verifier/shapes.sh`](../verifier/shapes.sh): a plurality
    record with a `cross_list_proofs/` added and an open-list record with its own removed are both
    refused, while the four sample shapes pass at 42 checks. `record/check.sh`'s **(X.F)** is the
    same rule in the standalone checker, and **what makes the rule checkable without knowing the
    election type is that `ManifestHash` binds every contest id in order** — so "this record has
    candidate blocks" is an attested fact about the record rather than a claim about the ballot.

**Items 3, 4 and 5 are the ones with teeth**, because together they mean the guardian keys that
compose `K` are not demonstrably the keys anybody proved possession of. **Items 8 and 9 are the
widest**: between them, the document that defines what the election WAS is the least-bound artifact in
the record.

**AMENDED 2026-11-24.** Items 3, 4, 5, 9 and 10 are checked by the verifier in `verifier/src`, and
item 9's teeth are the reason the paragraph above is left standing rather than rewritten: **the
sentence is still true of the two verifiers whose independence is what the project is buying**, and
a check of ours closes a gap for us and for nobody else. §6.1 is unchanged, and
`docs/UPSTREAM-REPORT.md` — drafted, unsent — is the only thing that could change it there.

**AND TWO THINGS A THIRD PARTY CHECKED AND THIS PROGRAM DID NOT, closed 2026-11-20**: AU-HC's **step
7.C** and MITRE's **13FG** — §6.5. They were never on the list below, because this list is *things
nobody checks*; those were things **somebody else** checked and we did not, which is a worse place to
be and a different list.

**ITEMS 1 THROUGH 7 ARE NOW CHECKED HERE, 2026-11-19**, and that is this verifier's whole claim to be
worth running beside two better-established ones:

- **1 and 2**, the published commitments, are compared against the recomputed ones — **free**, because
  the recomputation has already happened for the challenge;
- **3, 4 and 5** are three separate checks over `guardians/`, closing the chain *proof → commitment →
  key → K*;
- **6**, the challenge ranges, is enforced **transitively rather than by a separate test**: `Hash`
  reduces mod `q` and the proof requires the stored challenge to EQUAL the recomputed one, so a
  challenge outside `Z_q` cannot pass. Worth stating because a reader looking for the range check will
  not find one;
- **7**, the ballot `state` field, is checked against `spoiled_ballots/` membership — **and §7.2
  now says which of the two is normative**: the membership decides, the field is advisory, and the
  comparison this item performs is a defect report rather than a tie-break.

**Items 8 and 9 remain.** **AMENDED 2026-11-21**: the clause they were waiting on has been written in
two halves — the manifest half as [`../docs/MANIFEST-SPEC.md`](../docs/MANIFEST-SPEC.md) (2026-11-20,
decision 61) and the cast-set and encoding half as §7.2 — **and neither makes these two items
implementable**, because §6.1 stands: **neither third-party verifier binds `manifest.json` to the base
hash at all**, so there is nothing for 8 and 9 to check against that any record is obliged to carry.
**The blocker was never only the missing sentence**, which is worth recording because the first
version of this line implied it was.

## 7.2 The cast set, and which mechanism is normative — WRITTEN 2026-11-21

**§7 item 2 asked for one sentence: which encoding a 1.91 record carries, and whether the directory
or the field is normative. This section is the answer, and §7.2.6 is why.**

**It is a DECISION recorded as one and not a citation.** §1.1 established that no 1.91 document
exists, and §6.3 that the declared `spec_version` is not what either verifier keys on. **So neither
candidate could be settled by reading anything**, and a document that pretended otherwise would be
inventing authority rather than reconstructing it — which §0 forbids.

### 7.2.1 The directory is normative **[BOTH]**

**A submitted ballot is SPOILED if and only if some file in `spoiled_ballots/` carries a `name` equal
to that ballot's `code`. Otherwise it is CAST.**

**This is what the only two independent implementations do**, and they do it identically:
`AU-HC/core/step8.go:14-32` and `MITRE/src/Ballot_aggregation.jl:67-79`. Both skip the spoiled set
from the aggregation and **neither reads `state` at all.**

### 7.2.2 `state` is ADVISORY, and a contradiction is a defect in the record **[BOTH]**

A conforming reader:

- **MUST NOT** determine cast-ness from the `state` field;
- **MAY** read it as a cross-check;
- **MUST** report a `state` that contradicts the directory **as a defect in the record**, naming the
  ballot — not silently prefer either mechanism.

**And no type is specified for it, because none can be.** AU-HC's own `data/nov_2023` record carries
the integers `1` and `2`; ours carries the strings `"CAST"` and `"SPOILED"`; **no document chooses,
and making the field normative would require choosing** — §7.2.6. A reader that accepts both and
compares is therefore the honest behaviour, which is what `Verify.java` already does **[OURS]**.

**This is the one check in this document that only our implementation performs**, and it costs a
single directory listing. Neither third-party verifier would notice the contradiction; AU-HC
unmarshals without `DisallowUnknownFields`, so a string `state` is dropped in silence.

**AND MITRE CANNOT NOTICE IT AT ALL, which is stronger than "does not" and was read at source on
2026-11-26.** `MITRE/src/Datatypes.jl:182-186` declares `Submitted_ballot` with exactly three fields
— `object_id`, `code`, `contests` — and `Loader.jl:200-205` reads exactly those. **The field is not
unread; it is not in the data model.** So the directory is this clause's mechanism **because one of
the two implementations has no alternative**, which is a firmer footing than a preference inferred
from how the other one aggregates: `Ballot_aggregation.jl:76` tests `code ∈ keys(spoiled_ballots)`
and a spoiled ballot contributes the **identity ciphertext** rather than being skipped.

### 7.2.3 The key is the `name` field, not the filename **[BOTH]**

**Filenames are not normative.** Both verifiers, and ours, match on the `name` field **inside** each
spoiled ballot's JSON. Our generator happens to name each file after the same code
(`record/Generate.java:650-654, 851`), and **nothing may rely on that**: a conforming record may name
its files anything.

### 7.2.4 An absent or empty `spoiled_ballots/` asserts that every submitted ballot was cast — **DECIDED HERE (no source)**

Neither verifier states this and neither has to: both iterate a set that may be empty.

**The cost has to be said out loud, because the directory being normative puts it here.** A record
with no `spoiled_ballots/` is **indistinguishable from a record whose spoiled directory was lost**.
The cast set is then a statement about the record *as published*, and the only thing that binds it is
the publisher's content addressing — [`../docs/VERIFICATION-FACT.md`](../docs/VERIFICATION-FACT.md)
§3's digests per named part, which is decision 62.6. **Without that, a directory is a weaker
commitment than a field inside a signed object**, and that is the honest trade this clause makes.

### 7.2.5 The encoding, which is two questions and not one

1. **In JSON, a record carries group elements and digests as UPPERCASE HEX** — never base64, never
   decimal. **[BOTH]**, from both shipped records and from §2's pin, which takes the constants as
   *"the uppercase hex strings a record's `constants.json` carries them as"*.
2. **A reader MUST be width-agnostic.** Both shipped records use fixed widths — 512 bytes for `p`,
   `g`, `pad`, `data` and public keys, 32 for scalars and digests — and a writer **SHOULD** match
   them, which `Eg.hexWide` does. **But a reader that assumes a width will break on a conforming
   record**, so width is a producer's convention and not a format rule.
3. **HASHING IS §3's MINIMAL FORM AND THE TWO MUST NOT BE CONFUSED.** `record/README.md` calls this
   *"the subtlest trap here"*: the same number is hashed minimal-width and parsed at any width. §3
   governs the hash; this clause governs the JSON; **a implementation that uses one rule for both
   produces a record no verifier accepts.**

### 7.2.6 Why the field was refused, which is the part worth keeping

**Making `state` normative would make both existing verifiers non-conforming readers.** They never
read it, so a record that relied on the field alone would be **misread by both with no diagnostic
naming the key** — and this project's only independent verification is those two programs.

**That is the same cost question 63.1 already refused to pay** when it declined a results format that
would demand type-aware verifiers: *"a format demanding type-aware results excludes the only
independent verification this project has."* The reasoning transfers exactly.

**And it would require inventing a type.** Integer or string — nothing to cite, and §0's method is
reconstruction. **A specification reconstructed from implementations follows the implementations
where they agree**, and here they agree completely.

**What the refusal costs us is honest and small:** our own `state` field becomes advisory rather than
authoritative, and the cross-check of §7.2.2 is the only thing that makes it useful. We keep writing
it, because a reader that compares two mechanisms can report a disagreement that neither verifier
can see.

### 7.2.7 What this clause does NOT settle

- **ElectionGuard's `BallotBoxState` UNKNOWN (0)** has no agreed meaning here. `Verify.java` refuses
  it; nothing says it may not appear.
- **Whether the eleven-item layout is normative at all** — which files a record must contain. That is
  §7.0's table and it remains *partly* specified; this clause settles only how the cast set is read
  from the layout that exists.
- **The type of `state`**, deliberately, per §7.2.2.
- **This clause is reversible.** It is a decision and not a finding, nothing outside this repository
  depends on it yet, and **the moment to dispute it is before the specification is published** —
  [`../docs/THE-OBJECTIVE.md`](../docs/THE-OBJECTIVE.md) objective one.

## 8. What this document must never be used to claim

- **Not that our record conforms to a specification.** It is accepted by **two independent
  programs**; that is the claim, and [`../docs/WHAT-WE-VOUCH-FOR.md`](../docs/WHAT-WE-VOUCH-FOR.md) §4
  states it.
- **Not that a verifier written from this document is independent of us.** It would share this
  reading. Independence stays where it is.
- **Not that 1.91 is a standard.** It is a version two verifiers demand and no release provides, and
  the whole reason this file exists is that absence.

---

*ElectionGuard is a trademark of Microsoft Corporation. This project is not affiliated with,
endorsed by, or supported by Microsoft. `NOTICE` carries this statement for every copy of the
work, and `docs/TRADEMARKS.md` §2 is the rule it follows.*
