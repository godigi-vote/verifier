# The cross-list constraint — specification of an ElectionGuard extension

**Version 0.3.0, 2026-11-13.** §2's candidate weight is now a **derived** ciphertext rather than an
encrypted one, because question 37 was decided in favour of publishing the three counts per
candidate; §4's argument is unchanged and §8's figures are re-measured. *(0.2.0, 2026-11-13;
0.1.0, 2026-11-12.)* **Implemented in
[`../crosslist/`](../crosslist/README.md), and implementing it corrected two things**: §5.2 did not
exist, so no second implementation could reproduce a challenge; and §8's exponentiation count was
half the real one. The construction itself survived unchanged, and §4.1's soundness condition turned
out to be load-bearing in a way that can be demonstrated rather than argued — see §8.1.

This document is normative, and it exists for the same reason
[`LOG-SPEC.md`](LOG-SPEC.md) does — [`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §26.2 item 1: **a
specification complete enough that someone else can implement a verifier from it without asking
us.** If an implementation and this document disagree, **this document is wrong and must be
corrected**; a verifier written from it is the point.

**It specifies one step that ElectionGuard 2.1 deliberately does not.** §3.3.9 of the specification
says that properties of this kind "might [require] conjunctions or disjunctions of certain membership
set proofs" and that "**these proofs are not described in detail in this specification**". So this is
an **extension**, not an interpretation, and §7 states exactly what that costs.

## 1. The property, and why the election is wrong without it

**A Latvian voter may mark only candidates on the list they voted for.** On paper the constraint is
physical: the voter holds one list's ballot paper. Digitally the ballot carries an encrypted
selection for **every slot on every list** — it has to, because a ballot carrying ciphertexts only
for the chosen list would announce that list by its shape ([`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md)
§33.1).

**So nothing in the ciphertext stops a client marking a list its voter did not choose.** The harm is
specific rather than theoretical: `score(c) = L + P(c) − A(c)` ([`THE-BALLOT.md`](THE-BALLOT.md) §2),
and `L` belongs to the candidate's own list. **A cross-list mark therefore reorders a party's
internal ranking without having voted for that party** — influence over who takes a seat without
supporting the list that won it.

**This specification makes that violation publicly detectable without decrypting anything.**

## 2. Notation, taken from ElectionGuard 2.1

`p`, `q`, `g` and the election public key `K` are as in §3.1 of the specification. All arithmetic is
modulo `p` unless stated. `Z^r_p` is the set of `x` with `0 ≤ x < p` and `x^q mod p = 1`.

A selection encryption of value `σ` under nonce `ξ` is, per §3.3.1:

```
(α, β) = ( g^ξ mod p , K^(ξ + σ) mod p )
```

For a constituency's manifest, fix a list `ℓ` with:

| symbol | meaning | public? |
|---|---|---|
| `n` | the number of candidate slots on list `ℓ` | **yes**, from the manifest |
| `L_ℓ` | those slots | **yes** |
| `(α*, β*)`, `ξ*`, `σ*` | list `ℓ`'s one-hot **list selection**, `σ* ∈ {0,1}` | ciphertext yes, `σ*` no |
| `(α_λ, β_λ)`, `ξ_λ`, `σ_λ` | the **derived** weight of slot `λ ∈ L_ℓ`, `σ_λ ∈ {0,1,2}` | derivable by anyone, `σ_λ` no |

**The weight is not encrypted directly — amended 2026-11-13 by question 37.** A slot carries two
one-bit selections, `U_λ` (unmarked) and `P_λ` (par), with *pret* being neither, and

```
(α_λ, β_λ) = (α^U_λ · (α^P_λ)^2 ,  β^U_λ · (β^P_λ)^2)      ξ_λ = ξ^U_λ + 2·ξ^P_λ
σ_λ = U_λ + 2·P_λ
```

so the weight ciphertext is formed homomorphically by whoever is checking. **The ranges §4 needs are
proven and are in fact stronger than before:** `U_λ` and `P_λ` are each proven in `{0,1}` by §3.3.7
with `R = 1`, and **their homomorphic sum is proven in `{0,1}` as well**, which forbids `σ_λ = 3`
and is [`THE-BALLOT.md`](THE-BALLOT.md) §10's "both marks mean unmarked" rule expressed as
arithmetic. `σ_λ ∈ {0,1,2}` then holds **by construction** rather than by a proof of its own.

**Both ranges are therefore established before this specification starts**, as they were in 0.1.0:
`R = 1` for the list selection, and the three `R = 1` proofs above for a candidate. **This
specification depends on them having been verified** (Verification 6) and adds nothing to them.

## 3. The guard ciphertext

For each list `ℓ`, a verifier forms

```
A = (α*)^(2n) · ( Π_{λ∈L_ℓ} α_λ )^(-1)   mod p
B = (β*)^(2n) · ( Π_{λ∈L_ℓ} β_λ )^(-1)   mod p
```

Inverses are in the order-`q` subgroup, so `x^(-1) = x^(q-1) mod p`, which avoids modular division
exactly as §3.3.6 does for `β/K`.

Because the encryption is homomorphic, `(A, B)` is itself a well-formed selection encryption:

```
A = g^ζ,   B = K^(ζ + u)
ζ = ( 2n·ξ* − Σ_λ ξ_λ ) mod q          the guard nonce
u = ( 2n·σ* − Σ_λ σ_λ ) mod q          the guard value
```

**The prover knows `ζ`**, because it is a fixed public combination of nonces it generated — the same
observation §3.3.8 relies on for the contest limit proof, where "all that is required is the
aggregate nonce".

## 4. Why a range proof on the guard is the constraint

Write `s = Σ_λ σ_λ`, so `0 ≤ s ≤ 2n` as an integer, by the per-slot proofs.

| case | `u` | in `[0, 2n]`? |
|---|---|---|
| `σ* = 1` (list chosen) | `2n − s` | **yes** — `s ≤ 2n` |
| `σ* = 0`, `s = 0` (untouched) | `0` | **yes** |
| `σ* = 0`, `s > 0` (**the violation**) | `q − s` | **no** — see §4.1 |

**So a proof that `u ∈ {0, 1, …, 2n}` admits exactly the legitimate ballots and rejects exactly the
violation.**

**And it constrains each slot, not merely their sum.** `σ* = 0` forces `s = 0`, and every `σ_λ` is
already proven to lie in `{0,1,2}` and so to be non-negative. **A sum of non-negative integers is
zero only if every term is zero**, so no individual slot on an unchosen list can carry a mark.

### 4.1 The soundness condition, stated because it is the whole argument

`q − s` lies outside `[0, 2n]` **iff** `q − s > 2n`, and since `s ≤ 2n` it suffices that

```
4n < q
```

With `q = 2^256 − 189` and `n` at most a few hundred slots, this holds by about 74 orders of
magnitude. **A conforming implementation must nevertheless check it against the manifest**, because
the property is stated over the integers and the arithmetic is modular, and a parameter set with a
small `q` would void this entire document.

### 4.2 Corollary: it already enforces the declared blank's constraint

**Question 35's declared blank needs no separate rule.** A ballot that names no list has `σ* = 0` for
**every** list, so §4 forces `s_ℓ = 0` for every `ℓ`, so every candidate weight on the ballot is
zero. **That is exactly the clause [`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md) §35.3 said would have to
join question 33's constraint set, and this proof subsumes it** — the guard proofs all pass with
`u = 0`, which is in range.

**So the declared blank costs nothing here.** It costs one selection in the one-hot list contest, or
one null-vote indicator field (§3.3.9), and no additional constraint machinery at all.

### 4.3 What it does not give

**It does not prove that the chosen list's marks are the ones the voter intended.** That is
[`THREAT-MODEL.md`](THREAT-MODEL.md) TA-1 and is outside any ballot proof;
[`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md) §27.3 says what is done instead.

**It does not reveal which list was chosen**, and must not. See §6.

## 5. The proof

The proof is the **disjunctive Chaum–Pedersen range proof of §3.3.7**, applied to `(A, B)` with
nonce `ζ`, value `u` and bound `R = 2n`. **Nothing new is invented here**; the construction is the
specification's and only its input and domain separator differ.

The prover, knowing `u`:

1. for every `j` with `0 ≤ j ≤ 2n` and `j ≠ u`, choose `c_j, v_j ∈ Z_q` at random and set
   `a_j = g^(v_j) · A^(c_j)`, `b_j = K^(w_j) · B^(c_j)` with `w_j = (v_j − j·c_j) mod q`;
2. choose `t ∈ Z_q` at random and set `a_u = g^t`, `b_u = K^t`;
3. compute the challenge, where `ind_c(ℓ)` is list `ℓ`'s contest index in the manifest:

```
c = H_q( H_I ; 0x90, ind_c(ℓ), A, B, a_0, b_0, a_1, b_1, …, a_2n, b_2n )
```

4. set `c_u = ( c − Σ_{j≠u} c_j ) mod q` and `v_u = ( t − c_u·ζ ) mod q`.

**The proof is `(c_0, …, c_2n, v_0, …, v_2n)`** — `2(2n+1)` elements of `Z_q` and **no group
elements**, because the verifier recomputes every `a_j` and `b_j`. This is the same shape
Verification 6 has for a selection.

### 5.1 The domain separator

**`0x90`.** ElectionGuard 2.1 §5.5 assigns `0x00`–`0x02`, `0x10`–`0x14`, `0x1F`, `0x20`–`0x2B`,
`0x30`–`0x33`, `0x40`–`0x45`, `0xFE` and `0xFF`. **`0x90` collides with none of them**, and the
assigned values cluster low, so it is unlikely to be taken by a later version. **An implementation
must re-check this against §5.5 of whatever specification version it targets** — a collision here
would let a proof of one kind be replayed as a proof of another, which is what domain separation
exists to prevent.

**THE `9x` FAMILY IS OURS, AND IT HAS A SECOND MEMBER SINCE 2026-11-27**: `"90"` this guard, `"91"`
the **contest selection-limit proof** (question 64, `../verifier/SPEC-1.91.md` §6.2.2). 1.91's own
separators are `1x`, `2x` and `3x` — `"21"` its selection proof, `"30"` its decryption fold, `"12"`
the extended base hash — so a future clause of theirs cannot collide with ours, which is the property
a separator choice has to survive.

**And the two are one implementation, not two.** `record/CrossList.prove` and `verify` were already
generic over `(k, H_E, index, ciphertext, nonce, value, bound)`; the separator was the only
cross-list-specific thing in them, so it became a parameter and the existing entry points delegate
with `"90"` **so the guard's published bytes cannot move**. `THE-CAMPUS-RUN.md` §2.1 forbids two
implementations of one proof, and that is how the rule is kept while adding a second use. **The one
property that makes two separators worth having is exercised negatively**: `SelfCheck` (6.E, 6.F)
requires a limit proof to be REFUSED under `"90"` and refused for another contest's index.

**It is the two characters and never the byte `0x91`** — §7a's trap restated, and the reason this
section's heading says `0x90` while every published proof hashes `"90"`.

### 5.2 The byte encoding — added 2026-11-13, and CORRECTED 2026-11-29: there are TWO, and this section used to specify only one

**The formula in §5 says nothing about how its inputs become bytes, and a verifier written from
version 0.1.0 could not have reproduced a single challenge.** That is a direct failure of §1's
promise, found by writing the implementation.

**AND THE 2026-11-13 ANSWER WAS HALF OF ONE**, which §7a found by implementing §7 from this document
and having it reject every real proof. **One construction, two serialisations, and which one applies
is decided by WHICH ARTIFACT the proof lives in:**

| | §5.2.1 — the 2.1-shaped encoding | §5.2.2 — the 1.91 record's encoding |
|---|---|---|
| **hash** | HMAC-SHA-256 keyed by `H_I`, over fixed-width fields | plain SHA-256 over a `\|`-delimited transcript of minimal uppercase hex, reduced mod `q` |
| **implemented in** | [`../crosslist/`](../crosslist/README.md) — `Hash.java`, the standalone 2.1-style component | [`../record/`](../record/README.md) — `CrossList.java`, and [`../web_client/src/range.js`](../web_client/src/range.js) since 2026-11-29 |
| **anchored by** | §11's toy-group [`../crosslist/anchors.txt`](../crosslist/anchors.txt) | `web_client/testdata/java-range-vectors.json`, in the REAL group, emitted by `record/.../RangeVectors.java` |
| **used by every published `cross_list_proofs/` file** | no | **yes** |

**So an implementer reading this document must first answer which artifact they are reading or
writing**, and `record/README.md` says why the record is the way it is in one line: *"only the
challenge hash and the serialisation are 1.91's."* The arithmetic of §5 is 2.1's in both.

#### 5.2.1 The 2.1-shaped encoding — `crosslist/`'s, and §11's anchors

| input | encoding |
|---|---|
| the domain separator | **one** byte |
| a contest index `ind_c(ℓ)` | **four** bytes, big-endian |
| an element of `Z^r_p` (`A`, `B`, `a_j`, `b_j`) | **512** bytes, big-endian, zero-padded |
| an element of `Z_q` | **32** bytes, big-endian, zero-padded |

and

```
H(key ; parts) = HMAC-SHA-256( key, parts concatenated in the order written )
H_q(…)         = that 32-byte value read as a big-endian integer, reduced mod q
```

with `H_I` as the key. **The widths are fixed by the parameter set and do not shrink for a smaller
group**, so the anchors of §11 — which use a toy group — exercise the same encoding a real ballot
does.

**One provenance caveat, kept rather than hidden:** ElectionGuard 2.x builds its hashes on
HMAC-SHA-256 keyed by a context hash, and that is the shape above, but the 2.1 specification text is
not held in this repository and the exact key argument has not been checked against it at first
hand. **An implementation targeting 2.1 must do that** — the same hedge §5.1 applies to the domain
separator.

#### 5.2.2 The 1.91 record's encoding — what every published proof actually uses

**This is the one to implement if you are reading or writing a `cross_list_proofs/` file**, and it is
`verifier/SPEC-1.91.md` §3's construction:

```
c = H_q( "90", H_E, K, ind_c(ℓ), A, B, a_0, b_0, …, a_2n, b_2n )

H_q(parts) = SHA-256( "|" + part_1 + "|" + part_2 + … + "|" )  mod q
```

- **every part is MINIMAL-WIDTH UPPERCASE HEX** of the value as an integer, with an even digit count
  — not the fixed 512 and 32 bytes of §5.2.1. `verifier/SPEC-1.91.md` §3 is the authority, and
  `Eg.hex` against `Eg.hexWide` is the pair of methods that keeps the two apart;
- **the part list is LONGER than §5.2.1's**, carrying `H_E` (the extended base hash) and `K` (the
  election key) before the index. A reader who omits them computes a different challenge for every
  ballot;
- **`ind_c(ℓ)` hashes as a GROUP ELEMENT and not as a counting integer** — minimal hex, so index 0
  is `"00"` and index 10 is `"0A"`. §3's two encodings for one number, in the one place it is
  easiest to get wrong: a counting integer would encode `"0"` and `"10"` and silently produce a
  different digest. **This is the trap that cost 2026-11-19's session an afternoon**, and the trap a
  JavaScript implementation hits again from the other side — `web_client/src/range.js` has to pass
  the index as a `BigInt` because `eg.hash` encodes a JavaScript number as decimal digits;
- **`"90"` is the two ASCII characters**, not the byte `0x90`, matching how `"21"` and `"30"` are
  written in 1.91's own proofs;
- **and the separator is `"91"` for a contest's selection-limit proof** — the same construction in
  the other position (question 64). A proof made under one separator must not verify under the
  other, and both implementations assert it in both directions.

**THE ANCHOR IS A REAL-GROUP VECTOR AND NOT A TOY ONE** — new 2026-11-29:
`web_client/testdata/java-range-vectors.json` carries the guard proof and the limit proof at `R = 1`
and `R = 3` in the 4096-bit group, every challenge and response, emitted by
`record/src/lks/evote/record/RangeVectors.java` from named seeds and **self-verified before it is
printed.** Two independent implementations reproduce it scalar for scalar, in Java and in
JavaScript, which is a stronger statement about this section than the section can make about
itself.

## 6. The privacy requirement, which constrains the implementation

**Every published quantity in §3 and §5 must depend only on public data and on the ballot as a
whole — never on which list was chosen.**

- `R = 2n` depends on `n`, which is in the manifest. **The proof's size differs between lists and
  that is harmless**, because the sizes are predictable from public data alone.
- **A guard proof must be produced for every list on the ballot**, with the same construction, in
  the same order. Producing one only for the chosen list, or a cheaper "encrypts zero" proof for the
  others, **identifies the chosen list from the proof structure with no decryption at all** —
  [`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §33.2.
- The total submission size must therefore be **identical for every voter in a constituency**, which
  is [`THREAT-MODEL.md`](THREAT-MODEL.md) TA-7's constant-size requirement reaching inside the
  ballot.

## 7. What a conforming verifier must do

**A THIRD INDEPENDENT IMPLEMENTATION OF THIS SECTION EXISTS AS OF 2026-11-19** —
[`../verifier/src/lks/evote/verifier/CrossList.java`](../verifier/src/lks/evote/verifier/CrossList.java),
written from this document and compiled alone, so it shares no code with
[`../crosslist/`](../crosslist/README.md) or [`../record/`](../record/README.md). It recomputes the
guard from each ballot rather than reading it from the proof — **which the published proof makes
unavoidable rather than merely good practice, since it carries no group elements at all.**

**The test that matters is the negative one.** Over `record/out/campus` it accepts 30 list proofs
across 6 ballots; over the `campus-violating` twin it **FAILS, at `(X.D)` on `ballot-1` list 2, and
nowhere else** — which is what [`../record/README.md`](../record/README.md) says that twin must do.
**A verifier that accepted both would have proved nothing**, and the first version of this one did
exactly that for a reason worth recording: it checked only the first two ballots and the violation is
on the second-but-one.

### 7a. §5.2's hash is NOT the hash the published proofs use — **[DEFECT, RESOLVED 2026-11-29 in §5.2]**

**Found 2026-11-19 by implementing §7 from this document and having it reject every real proof.**

**RESOLVED by splitting §5.2 rather than by choosing between the two encodings**, because both are
real and both are implemented here: §5.2.1 is `crosslist/`'s HMAC form, which §11's anchors use, and
§5.2.2 is the 1.91 record's transcript form, which **every published proof** uses. §7's (X.4) now
names which applies where, and §5.2.2 carries the longer part list, the minimal-hex rule and the
index trap. **§5.2 may be implemented from again.** What follows is the finding as it was written,
kept because the traps are the useful part and because a reader of §5.2.2 should see what it cost to
learn them.

**§5.2 specifies HMAC-SHA-256 with fixed-width 512- and 32-byte big-endian encodings**, because the
arithmetic here is ElectionGuard 2.1's. **The published `cross_list_proofs/` do not use it.** They use
`verifier/SPEC-1.91.md` §3's construction — `|`-delimited, minimal uppercase hex, plain SHA-256,
reduced mod `q` — and **the part list is longer than the one §7's `(X.4)` states**, carrying `H_E` and
`K`:

```
c = H(q; "90", H_E, K, listIndex, A, B, a_0, b_0, ..., a_2n, b_2n)
```

`record/README.md` says why in one line: *"only the challenge hash and the serialisation are
1.91's."* **So this document's §5.2 describes a proof nobody produces**, and an implementer following
it would compute a different challenge for every ballot in the record.

**Two further traps the implementation hit, both worth a clause:**

- **`listIndex` hashes as a GROUP ELEMENT, not as a counting integer** — minimal hex, so index 0 is
  `"00"` and index 10 is `"0A"`. §3's two encodings for one number, in the one place it is easiest to
  get wrong: a counting integer would encode `"0"` and `"10"` and silently produce a different digest.
- **`"90"` is the two ASCII characters**, not the byte `0x90`, matching how `"21"` and `"30"` are
  written in 1.91's own proofs.

~~**This section is the fix for §5.2's reader, not for §5.2.** Reconciling the document with the
record is work this entry does not do, and until it is done **§5.2 must not be implemented from.**~~
**DONE 2026-11-29**, and the reconciliation turned out not to be a choice: the document was
describing one of two encodings as though it were the only one.

For **each list `ℓ`** on **each cast ballot**, given the manifest's `n` and `ind_c(ℓ)`, the ballot's
`(α*, β*)` and `(α_λ, β_λ)` for `λ ∈ L_ℓ`, and the proof `(c_0…c_2n, v_0…v_2n)`:

- **(X.0)** confirm `4n < q` for this parameter set and manifest (§4.1);
- **(X.1)** form `A` and `B` as in §3;
- **(X.2)** compute `a_j = (g^(v_j) · A^(c_j)) mod p` for all `0 ≤ j ≤ 2n`;
- **(X.3)** compute `b_j = (K^(w_j) · B^(c_j)) mod p`, `w_j = (v_j − j·c_j) mod q`, for all `j`;
- **(X.4)** compute `c` **under the encoding the artifact uses** (§5.2): for a published
  `cross_list_proofs/` file that is §5.2.2's
  `c = H_q("90", H_E, K, ind_c(ℓ), A, B, a_0, b_0, …, a_2n, b_2n)`; for `crosslist/`'s 2.1-shaped
  artifacts it is §5.2.1's `c = H_q(H_I ; 0x90, ind_c(ℓ), A, B, a_0, b_0, …, a_2n, b_2n)`;
- **(X.A)** confirm `A` and `B` are in `Z^r_p`;
- **(X.B)** confirm every `c_j` is in `Z_q`;
- **(X.C)** confirm every `v_j` is in `Z_q`;
- **(X.D)** confirm `c = (c_0 + c_1 + ⋯ + c_2n) mod q`;
- **(X.E)** confirm a guard proof is present for **every** list in the manifest, not only some.

**(X.E) is not a formality.** A missing guard proof is indistinguishable from an unconstrained list,
and an implementation that skips absent proofs silently restores the attack this document exists to
prevent.

**These checks are meaningless on their own.** They presuppose Verifications 6 and 7 of the
specification, because §4's argument rests on `σ* ∈ {0,1}` and `σ_λ ∈ {0,1,2}` having been proven.
**A verifier that runs this section without those is checking nothing.**

## 8. The cost — derived in 0.1.0, measured in 0.2.0, and half of it was wrong

`bench/` derives these from the rules above. [`../crosslist/`](../crosslist/README.md) now produces
the proof at that exact shape and counts, which is the first time anything checked the derivation.

| Rīga 2022, 19 lists × 41 slots | derived | **measured** |
|---|---|---|
| scalars added | 3,154 | **3,154** |
| bytes added | 0.096 MB | **0.096 MB** |
| as a share of the ballot | +10.4% | **+10.4%** |
| **exponentiations added** | 3,154 | **6,346** |
| the whole ballot | 9,504 | **15,846** |

**Re-measured 2026-11-13 under question 37's encoding**, which doubles the per-candidate part of the
ballot and leaves the guard proofs untouched: the ballot is **1.83 MB** and **25,194**
exponentiations, so the guard proofs are now **+5.3% of bytes** and **+34% of the arithmetic**. The
proofs this document specifies did not change; **what they are a percentage of did.**

**The bytes were exactly right and the arithmetic was half the truth.** A simulated branch's
commitment is a product of two powers — `a_j = g^(v_j)·A^(c_j)` — and costs **two** exponentiations;
only the real branch's `a_u = g^t` costs one. So a selection with limit `R` costs **`4R + 4`** to
produce and `4(R+1)` to verify, not `2R + 4`.

**And the consolation this section used to offer does not hold.** It said every exponentiation here
has base `g` or `K`, so Note 3.5's precomputed tables apply to all of them. **Half of them have base
`A` or `B`** — per-ballot values — so precomputation reaches half the work. *(A simultaneous
exponentiation, Straus or Shamir, computes such a product for roughly the cost of one. That is the
right answer here and neither document assumed it.)*

**This cost is linear in the block it guards and that is not optimal.** A sub-linear proof of
non-negativity needs bit-decomposition, which 2.1 does not define either. **"Affordable" is the
claim; "efficient" is not.**

### 8.2 And in the 1.91 record, where the proof now lives, it costs 1.65%

Measured 2026-11-13 at 19 × 41 in [`../record/`](../record/README.md): **12,900,100 bytes of ballot
and 213,045 bytes of guard proofs per ballot, as served.**

**Both tables are right and the denominators differ.** §8's +10.4% is against a **2.1** ballot,
where proofs are scalars only and the ballot is 0.92 MB. **1.91's selection proofs carry four group
elements each**, so the same ballot is 12.3 MB and the same proof is a sixth of the relative cost.
**The extension is cheapest in the artifact that independent verifiers accept**, which is where
question 33 put it.

### 8.1 §4.1's condition is load-bearing, and it can be shown rather than argued

In a group where `4n < q` fails, a cross-list ballot **passes every other check in §7**. The
implementation builds exactly that: a toy group with `q = 37`, `n = 10`, an unchosen list with every
slot at the maximum, so `s = 20` and `u = q − s = 17`, which is inside `[0, 2n] = [0, 20]`. The
violation is then honestly provable and only **(X.0)** refuses it.

**So (X.0) is not a parameter sanity check, it is the step that makes §4 true at all.**

## 9. What this specification concedes

**A verifier conforming to ElectionGuard 2.1 and nothing else will check every part of the record
except §7.** That is the price of §3.3.9 declining to define conjunctions of membership proofs, and
it cannot be avoided by choosing differently — there is no conformant construction to retreat to.
The conformant alternative is to drop the proof and validate after decryption, which makes ballot
validity checkable only by someone who can read ballots
([`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §33, option (b)).

**So the honest claim is narrow and should be made in these words:** the record is verifiable by any
third party using a standard ElectionGuard verifier, **plus one documented extra step specified
here**, and a third party who declines the extra step still verifies everything else.

## 10. What this specification does not yet cover

- **Municipal elections**, where the cap is seats + 3 rather than + 5, changing `n` but nothing else.
- **A second implementation.** There is now one, and §11 exists so that there can be another. One
  implementation plus its own anchors is still one team's reading of this document.
- **A conformant home for the proof.** §9's concession is unchanged and is the real limit: a
  conformant verifier checks everything in the record **except this step**, because the proofs sit in
  a sidecar directory no verification step opens.

  **AMENDED 2026-11-27 BY QUESTION 65, AND IT CHANGES THE SIGNATURE AND NOT THE CONFORMANCE.** The
  transparency log's leaf now carries the proof **inside the bytes the voter signed**:
  `ballotField = framed(ballot) [|| framed(cross-list proof)]`, one part when the ballot format
  carries its own proof and two when it cannot ([`LOG-SPEC.md`](LOG-SPEC.md) §7). **What that fixes
  is not conformance but coverage**: until then the proof travelled only in `cross_list_proofs/`,
  **under no signature at all**, so a ballot could be re-paired with another ballot's proof after
  publication without changing any root — which is the exact defect question 36 fixed for the
  credential and left open here. `record/check`'s (X.D) catches the substitution by the challenge's
  binding; the leaf now catches it by the hash.

  **The sidecar directory STAYS and is derived rather than authoritative.** `verifier/Verify` and
  `roles/publisher` both read `cross_list_proofs/`, and a reader holding the record without the log
  must still be able to check the extension. On a disagreement between the two, **the leaf is right**:
  it is what the voter signed.

  **And no third-party verifier is any closer to checking it.** A conformant verifier does not open a
  log leaf either, so §9's concession is untouched: this remains the one step only our own code
  takes. **What this bullet used to say beyond that was
  wrong, and it was wrong in four places at once** — it said the record
  [`../record/`](../record/README.md) produces "is 1.91 and **cannot carry this**", and that the
  correct ballot and the checked record "are two different artifacts". **It has carried it since
  2026-11-13**, and `record/README.md` and §8.2 of this document had been saying so. The premise
  behind the error was that 1.91 encrypts as `(g^ξ, g^σ·K^ξ)` while this proof needs
  `(g^ξ, K^(ξ+σ))`: `record/Eg.encrypt` **is** `(g^ξ, K^(ξ+σ))`, the same form §2 writes and the form
  `core/step5.go` recomputes. `(g^ξ, g^σ·K^ξ)` is ElectionGuard **1.0**'s shape. The same wrong
  premise was corrected in `crosslist/Elgamal.java` on 2026-11-13 — where it is recorded as having
  "cost this project a conclusion" — and the correction reached neither this bullet nor
  `election/src/Guardians.java` until 2026-11-17, when building the campus record made all four
  copies visible at once. **The lesson is the one this repository keeps relearning: a premise
  corrected in one file is not corrected.**

- **Ragged lists — lists of different lengths — are unhandled everywhere, and no document said so
  until 2026-11-17.** §2 reads `n` from the manifest **per list**, but every implementation takes one
  number for all of them: `record/Generate --slots=` is a single value, `CrossListCheck` takes the
  guard bound from the **first** list and requires the rest to match, and `crosslist/` takes one
  `slots`. Latvia's real ballots are ragged — Rīga's 2022 lists run from 10 candidates to 39 — so
  **a per-list bound is needed before any of this is deployable**, and the campus manifest's uniform
  5 × 10 is what has been hiding it. It is now **refused loudly** rather than computed wrongly:
  `crosslist/campus.sh` and `Campus.read` reject a ragged manifest instead of taking the first list's
  bound for all of them.

**Closed in 0.2.0:** test anchors (§11) and the absence of an implementation — `crosslist/` is one,
and writing it is what found §5.2 and §8.

## 11. Test anchors

**[`../crosslist/anchors.txt`](../crosslist/anchors.txt)**, regenerated by
`java -cp out lks.evote.crosslist.Anchors`. The group is a toy one, small enough to print and large
enough to satisfy §4.1 at `n = 3`:

```
p  917519      q  65537      r  14      g  16384
K  597461      H_I  0000…4c56 (32 bytes, the integer 0x4C56)
n  3   lists 2   bound 2n = 6
```

The file carries two blocks, and the second matters as much as the first:

| block | what a verifier must return |
|---|---|
| list 0 chosen with weights `[0, 2, 1]`, list 1 untouched | **valid** |
| list 0 chosen, **one mark on list 1**, guard on list 1 claiming 0 | **invalid, at (X.D)** |

**A vector made only of valid cases is passed by a verifier that accepts everything**, which is why
the rejection case is published beside the acceptance case.

Each block gives, per list, the selection and slot ciphertexts, the derived `(A, B)`, the proof
scalars `c_j` and `v_j`, and **the expected `H_q` output** — so an implementation whose hash
disagrees sees the mismatch directly instead of inferring it from a failed check. The vector is
self-contained for §7's guard checks, because the verifier recomputes every `a_j` and `b_j` from the
published scalars. The selection proofs §2 presupposes are the specification's own and are not
re-anchored here.

**AND A SECOND ANCHOR, IN THE REAL GROUP — added 2026-11-29.**
`web_client/testdata/java-range-vectors.json` carries the guard proof over a four-selection list
block and the contest selection-limit proof at **R = 1 and R = 3**, in the 4096-bit group, under
§5.2.2's encoding — which is the one every published proof uses and the one §11's toy anchors do
NOT. It is emitted by `record/src/lks/evote/record/RangeVectors.java` from named seeds, **verified
before it is printed**, and reproduced scalar for scalar by a second implementation in another
language ([`../web_client/src/range.js`](../web_client/src/range.js)). **So this section now anchors
both encodings**: the toy group for §5.2.1, the real group for §5.2.2.

**Reproducing the prover**, which only an implementation that wants to generate its own vectors
needs: nonces are `SHA-256(seed_utf8 ‖ i_big_endian_4) mod q` for `i = 0, 1, 2, …`, seed
`"evote.lks cross-list anchors v1"`, and the first value drawn is the election secret with
`K = g^secret`.

---

*ElectionGuard is a trademark of Microsoft Corporation. This project is not affiliated with,
endorsed by, or supported by Microsoft. `NOTICE` carries this statement for every copy of the
work, and `docs/TRADEMARKS.md` §2 is the rule it follows.*
