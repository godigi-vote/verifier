# What could actually be adopted

**Researched 2026-11-10.** The cryptographic design is in [`PRIOR-ART.md`](PRIOR-ART.md) §2.1; this
is the engineering reality of building on it. **Two findings decide the question and neither was
expected.**

## 1. The two findings that matter

**1.1 No independent verifier accepts an ElectionGuard 2.x record.** Two genuinely independent
verifiers exist — MITRE's in Julia (<https://github.com/mitre/ElectionGuardVerifier1X.jl>, spec
1.91) and Aarhus University's in Go (<https://github.com/AU-HC/electionguard-verifier-go>, requires
spec 1.91.18, published at E-Vote-ID 2024) — and **both are 1.x**. The project's own reasoning said
the prize of adopting is that *the checker is not ours*
([the adopt/implement framing, question 21](QUESTIONS-DECIDED.md)). **At 2.x that prize is not
available today.**

**1.2 There is no production-ready 2.x implementation in any language.** The only EG 2.1.0
implementation is `microsoft/electionguard-rust`, whose own README says **"Project status:
INCOMPLETE, EXPERIMENTAL"**, with zero releases and last substantive commit 2025-05-20.

## 2. Status of each implementation

The GitHub organisation moved: `microsoft/electionguard*` now redirects to
`Election-Tech-Initiative/*`. **Everything below is MIT.**

| repo | language | spec | state |
|---|---|---|---|
| `electionguard-rust` | Rust | **2.1.0** | "INCOMPLETE, EXPERIMENTAL", no releases, no JVM binding |
| **`votingworks/electionguard-kotlin-multiplatform`** | **Kotlin** | **2.0.0** | full workflow incl. a §6 verifier; `2.0.4-SNAPSHOT`, **no release, not on Maven Central**, last commit 2024-02-18 |
| `JohnLCaron/egk-ec` | Kotlin/JVM | 2.0 on **elliptic curves** | "experimental… **not part of the ElectionGuard specification**" |
| `electionguard-core2` | C++ (+.NET/TS) | badge says **1.1.0** | "pre-release… **should not be used for production**"; **no Java binding** despite the README; shipped artifacts are 1.91 |
| `electionguard-python` | Python | **0.95.0** | PyPI stops at 1.4.0 (2022) |
| `electionguard-cpp`, `-c`, `-dotnet` | — | 1.x | last releases 2022; two marked no longer maintained |

**No officially blessed implementation exists** — the Rust README disclaims endorsement
("Independent projects are independent").

## 3. The record format is specified but not stable

The 2.1.0 design spec is dated **2024-08-12** (release v2.1, 2024-08-15). But the official
serialisation document shipped with it is **version 0.0.1**, marked compatible with EG **2.0** with
the "Recommended" column blank. **Formal JSON Schemas exist only for 0.95.0, 1.0.0-preview-1 and
1.91** — there is no 2.0/2.1 schema in the official repository. A newer draft lives only in the Rust
repo, headed "Version 0.0.1 – 2024-07-30" with inline `TBD`s.

`egk-ec` uses its own "provisional" serialisation; the VotingWorks Kotlin repo says it is "waiting
for the 2.0 JSON serialization specification" and is "still mostly using the 1.9 serialization".

**So two implementations of "2.x" would not read each other's records today.**

## 4. Governance

ElectionGuard transferred from Microsoft in **July 2023** to the **Election Technology Initiative**,
facilitated by The Turnout and the Council of State Governments; Microsoft retains funding and
Microsoft Research contributions, and **Josh Benaloh remains principal technical advisor and owns
the specification** *(from announcement summaries; the posts themselves were not fetched)*. ETI is
active — its advisory council first convened 2026-04-28. But **the specification work stayed with
Microsoft Research**, and ETI's listed deployments stop at 2023.

## 5. Performance, and the number nobody has

**There is no published benchmark of ElectionGuard ballot encryption measured on an Android or iOS
device, at any group size.** Searched the repositories, USENIX Security 2024, MERGE and E-Vote-ID
2024. Explicitly none found.

Build targets exist without artifacts: `electionguard-cpp` and `core2` have `build-android`
recipes, but releases ship only `.dll`/`.dylib`/`.so` — **no AAR**. One real iOS deployment exists
(a 2020 caucus-leadership voting app on managed iPhones) and **neither the announcement nor the
USENIX paper says whether encryption ran on-device, nor gives a timing**.

The best same-group figures, from a primary source read directly — `egk-ec-mixnet`'s
`docs/mixnet_maths.pdf` §3, JVM `BigInteger` post-warmup, p=4096/q=256:

| machine | per accelerated exponentiation | per exponentiation |
|---|---|---|
| Xeon E5-1650 v3 @3.5GHz | 0.628 ms | 2.050 ms |
| Xeon E5-2680 v3 @2.5GHz | 0.764 ms | 2.301 ms |
| i7-4712HQ laptop | 0.846 ms | 2.783 ms |

A ballot of 7 contests × 4 selections is ~35 encryptions, each needing at least two exponentiations
for its range proof. **Nobody publishes milliseconds-per-ballot for the 4096-bit group, and
extrapolating these figures to a phone is exactly the trap this project has a rule against.** It
must be measured on real hardware — which this box does not have, so **question 8's missing device
now blocks an architectural decision and not only a usability check.**

For scale on the verification side (Aarhus, E-Vote-ID 2024): the College Park record, 1341 ballots
at spec 1.91.18, verified in 11.13 s on an i9-10850k and **30.18 s on an ARM M1 MacBook Air**.

### 5.1 Group-size ratios, measured 2026-11-11 — ratios only

**Measured on the dev box with JVM `BigInteger`, 256-bit exponents matching `q`. The absolute
figures are a property of this machine and must not be quoted as deployment numbers; the ratios are
a property of the arithmetic and travel.** The 4096-bit plain figure came out at 2.07 ms against the
2.05–2.30 ms the literature reports for Xeons, which is the only reason to believe the rest.

| p bits | plain `modPow`, vs 4096 |
|---|---|
| 2048 | **3.53× faster** |
| 3072 | **1.84× faster** |

**And the finding that matters: fixed-base precomputation at 4096 bits gave 1.79× in a naive
8-bit-window implementation written for this measurement**, using `multiply().mod()` per window.
The literature does it properly — Montgomery form throughout — and reports **5.1×, 7.4× and 8.6×**
for 8-, 13- and 16-bit windows, plus 2.5× from HACL\* Montgomery arithmetic (USENIX Security 2024,
§5 above). **So 1.79× is a floor, not the achievable figure.**

**AND THAT 1.79× WAS RE-MEASURED AT 1.59× ON 2026-11-26**, same approach, different day and a
rebuilt harness — which is what a figure from one run on one loaded box is worth. **Both numbers are
left here on purpose**, because the pair is the caveat: a ratio quoted to three significant figures
from a single run is not that precise.

**AND THE COINCIDENCE IS WORTH NAMING BEFORE IT MISLEADS SOMEBODY**: `bench/README.md` now says the
Montgomery form is **"1.79× faster than the implementation this README used to call a floor"**, which
is `2.85 / 1.59` and is **a different quantity from the 1.79× above**. One is *fixed-base against
plain `modPow`*; the other is *Montgomery fixed-base against `multiply().mod()` fixed-base*. Two
unrelated ratios landing on the same three digits is exactly the sort of thing a reader carries into
the wrong sentence.

**HALF THE GAP WAS CLOSED BY IMPLEMENTING IT — 2026-11-26.** `bench/GroupBench` now times the same
8-bit window with the table and the accumulator **in Montgomery form**, which replaces the division
per window with two multiplications and two shifts: **2.85× against plain `modPow` at 4096 bits**,
where the `multiply().mod()` version gets 1.59× on the same machine in the same run. **The remaining
gap to 5.1× is the limb-level arithmetic** — the literature's multiplications are over machine words
and these are `BigInteger`'s — which is a different piece of work and would be a third
implementation of modular arithmetic in this repository. **Both implementations are checked against
`BigInteger.modPow` before being timed**, because a benchmark is where a fast and wrong one would
pass unnoticed.

**Which inverts the trade.** A properly implemented fixed-base exponentiation at **4096 bits** is
likely to beat a plain `modPow` at **2048 bits** — the 3.53× from halving the modulus is inside the
range the literature attributes to precomputation alone. **The speed is available without weakening
the group**, and `g` is fixed and known in advance for every ballot, which is exactly the case
fixed-base tables exist for.

**And the fast path is off-spec.** The 2.1.0 specification mentions elliptic curves exactly once, to
rule them out: *"ElectionGuard uses integers to instantiate the encryption rather than elliptic
curves in order to make construction of election verifiers as simple as possible without requiring
special tools and dependencies."* So `egk-ec` — where MERGE reports a 35-encryption ballot in
**about 20 ms** — is non-conformant, and no verifier will accept its records. **That is the real
trade: conformant and slow, or fast and unverifiable by anyone else.**

### 5.2 The group parameters, established 2026-11-11 — and one correction

**The specification fixes exactly one group and makes a verifier check it.** §3.1: "The specific
values for a **4096-bit prime p** and a **256-bit prime q**… define all standard baseline
parameters". Note 3.1 gives the reason, and it is not a security argument:

> "Allowing alternate non-standard parameters would force election verifiers to recognize and check
> that parameters are correctly generated… **For this reason, this version of ElectionGuard fixes
> the parameters as above.**"

**§6.2.1 Verification 1 makes that binding:** a verifier "must verify… that it uses the standard
baseline parameters, **which may be hardcoded**", checking p, q and g for equality against §3.1.1.
**All three independent verifiers do exactly that** — MITRE's Julia one, Aarhus's Go one
(`"(1.B) Large prime is not correct."`), and the Kotlin one
(`"1.B The large prime is not equal to p defined in Section 3.1.1"`).

**The 3072-bit group is real spec text and is nonetheless unusable.** The appendix gives "Reduced
Parameters—Using a 3072-Bit Prime" as "an **alternative**… the smaller prime offers faster
arithmetic… **This comes at the cost of a somewhat lower security level**", and the VotingWorks and
`egk-ec` Kotlin implementations both carry it as `ProductionMode.Mode3072`. But:

- **no verifier in existence accepts such a record** — including `egk-ec`'s own, so that
  implementation can *encrypt* in `Mode3072` and then fail to verify its own output
- the official serialisation draft fixes p-sized values at "4096 bits / 1024 hex digits" with a
  hex-digit-count regex, so **a 3072-bit p fails schema validation before any cryptographic check**
- it changes `l_p` from 512 to 384 bytes, so **every hash in the record differs** — it is not an
  arithmetic swap
- and `egk-ec`'s lead implementer treats a group change as off-spec, exactly as with the elliptic
  curves

**So 3072 means shipping something ElectionGuard-shaped but not ElectionGuard-verifiable, and
forking every third-party verifier.** Question 28's reserve option is closed.

**The correction, and it matters for how the decision is argued.** NIST SP 800-57 Part 1 Rev. 5
Table 2 puts 128-bit FFC security at **L = 3072, N = 256**, and **L = 4096 appears nowhere in the
document** — the next row above 3072 is 7680. **With q = 256 the group sits at NIST's 128-bit row
either way**, so 4096 buys margin on `p` and **not a higher security level**. An earlier version of
this project's reasoning implied otherwise.

**And the specification offers no security rationale for the size at all.** A grep of all 110 pages
finds no bit-security figure, no 112/128-bit discussion, no longevity argument, no mention of
quantum, and no SP 800-57 citation. **The only stated justification for fixing 4096 is verifier
simplicity.** The long-term argument is made by an ElectionGuard author *elsewhere* — Haines,
Pereira & Teague's Swiss Post audit §4.1: "Given the importance of **long-term security** for votes,
we would recommend to adopt the extended security level. By comparison, ElectionGuard adopted
|p| = 4096 bits."

### 5.3 Revised 2026-11-11: the ballot is 45× bigger than the example

§5's reasoning used ElectionGuard's own 7×4 ballot — 35 selections, ~70 exponentiations.

**The real figure is sourced rather than estimated** ([`THE-BALLOT.md`](THE-BALLOT.md) §6). A
cryptographic ballot must encrypt **every candidate slot on every list**, because revealing which
list was marked would reveal the vote, so the size is
`(lists in the constituency) × (seats + 5)`. Rīga in 2022 — 19 lists, 36 seats — is **779 slots**,
each needing **two** binary selections because the mark is three-valued (weight 0, 1 or 2 against
the list-vote baseline), plus 19 for the one-hot list choice: **1,577 selections, ~3,154
exponentiations.**

On the dev box — **ratios travel, absolutes do not** — that is **6,079 ms** with plain `modPow` and
**1,192 ms** at the literature's 5.1× fixed-base figure, on a desktop-class CPU.

### 5.4 Corrected 2026-11-12 from the specification itself: 798 selections and 6,350 exponentiations

**The 2.1 specification was read at first hand** ([`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §33.7) and
§5.3's two inputs were both wrong, in opposite directions.

**Selections: 798, not 1,577.** A candidate's three-valued weight is **one** selection with an
**option selection limit** of `R = 2`, not two binary selections — 2.1 has range proofs over
`{0,…,R}` specifically to support cumulative, score, STAR and Borda voting (§3.3.5). The "two
binary selections with a proof they are not both set" construction is unnecessary.

**Exponentiations: 6,350, not 3,154.** §5.3 counted "at least two" per selection. The specification
gives `2R + 4` — two for the ciphertext, `2(R+1)` for the range proof's commitments — so **8** per
candidate and **6** per list selection. **The ballot got smaller in selections and more expensive in
arithmetic at the same time.** On the dev box, and with the same caveat that ratios travel and
absolutes do not: **12,948 ms** plain, **2,539 ms** at the literature's 5.1×.

**Corrected again 2026-11-13, and in the same direction: 9,500, not 6,350.** A running
implementation of these proofs ([`../crosslist/`](../crosslist/README.md)) counts every modular
exponentiation, and `2R + 4` undercounts because **a simulated branch's commitment is a product of
two powers** — `a_j = g^(v_j)·α^(c_j)` costs two exponentiations, and only the real branch's
`a_u = g^t` costs one. The figure is **`4R + 4` per selection to produce** and `4(R+1)` to verify, so
Rīga 2022 is `779×12 + 19×8 =` **9,500**, and **15,846 with the cross-list proofs**. *(A simultaneous
exponentiation would compute each product for about the cost of one; whether 2.1's own figure assumes
that cannot be checked here, because its text is not in this repository.)* **The number nobody has
measured on a phone has therefore grown by 50% twice, and question 8 matters more each time.**

**And §5's own framing improves, because the specification answers it.** Note 3.5: every
exponentiation in a ballot has base `g` or `K`, so precomputed tables in Montgomery form apply to all
6,350 of them, and the specification claims the technique "can reduce the time to encrypt a ballot by
**an order of magnitude or more**" — above the 5.1×–8.6× this project had from the literature.
**That paragraph is itself narrowed by the correction above:** in the range proofs, half the
exponentiations have base `α` or `β`, which are per-ballot values, so the technique reaches half of
them. **§5's conclusion is unchanged and sharper: nobody has published this on a phone, and the
missing device still blocks an architectural decision.** What has changed is that the figure to beat is twice as
large and the sanctioned mitigation is stronger.

**So §28's conclusion stands and its margin is gone.** Precomputing while the voter reads
(question 28.3) is now load-bearing rather than a nicety — a voter choosing among 780 candidates
spends long enough reading to cover a great deal of arithmetic, but it has to be scheduled
deliberately. **And question 8's missing device now blocks a parameter rather than a check.**

## 6. The blind signature has to be written

**No maintained JVM blind-signature library was found**, and the threshold primitives are absent
too. Maven Central returns zero results for `electionguard`, `verificatum`, `cryptoprimitives`,
`elgamal` and `pedersen`. Bouncy Castle has `ElGamalEngine` (plain multiplicative — **no additive
mode, no proofs**) and a `threshold` package that is **Shamir over GF(2⁸)**, i.e. byte-splitting,
useless for sharing an exponent in ℤ_q. No Pedersen DKG, no threshold decryption, no
Chaum–Pedersen helpers, no blind signatures. Google Tink has none of it.

**So decision 13 is code this project writes**, whatever happens with the tally.

## 7. Alternatives

| thing | licence | fit |
|---|---|---|
| **Belenios** (INRIA) | **AGPL-3.0-or-later** (+OpenSSL exemption) | active (3.3.0, 2026-07-02), OCaml, **no JVM or Android path**; AGPL would reach linked code |
| **Verificatum** | **MIT** (`gmpmee` is LGPL-3.0) | **Java**, genuinely battle-tested — Estonia, Swiss Post pilots, VotingWorks; but a **mixnet CLI built from source**, not a library, and not on Maven Central |
| **Swiss Post `crypto-primitives`** | **Apache-2.0** | **Java/Maven**, actively tagged (2026-10-21). **Worth a serious look.** Caveat **withdrawn 2026-11-20**: the `NOTICE.md` "E-Voting Community Program Material" clause was fetched and read, and it **restricts nothing** — [`THIRD-PARTY-INTERESTS.md`](THIRD-PARTY-INTERESTS.md) §2 holds what was checked. `LICENSE.md` is unmodified Apache-2.0. |
| Swiss Post **e-voting system** | **inspection-only** | may be examined and compiled for non-commercial purposes, and explicitly not reused in other software |

## 8. What this means for the decision

1. **Adopting the specification is still right; adopting an implementation is nearly impossible.**
   The only credible JVM candidate is `votingworks/electionguard-kotlin-multiplatform` — MIT, pure
   Kotlin, `java.math.BigInteger` with Montgomery arithmetic, **no JNI and no native dependencies**,
   key ceremony plus encryption plus threshold decryption plus a verifier, with the crypto in
   `commonMain` so it is Android-portable in principle at `minSdk 28`. Against it: spec 2.0 not 2.1,
   a snapshot version with no release, absent from Maven Central, last commit February 2024, and
   one-to-two-person authorship. **It would be vendored, not depended on.**
2. **The third-party-verifier argument has to be re-planned, not assumed.** Either target **1.91**,
   where two independent verifiers exist but the spec is old; or target **2.1** and accept that the
   first verifier is ours while contributing one back; or treat independent verification as a
   milestone with a lead time rather than a property that arrives with the library.
   **ANSWERED 2026-11-19 by decision 58: the third, sequenced into the second.** Ship the 1.91
   system relying on the two verifiers that exist — which is all that exists — and then build 2.1
   as a product for others, at which point a record, a document and a verifier can all be 2.1.
   **The fact that forced the order is §4's: there is no 1.91 specification to read**, so a 1.91
   verifier of ours would be transcribed from the same sources our implementation was, adding a
   third implementation and not a third reading.
3. **Measure before committing.** A 4096-bit conformant ballot on a mid-range Android phone is an
   unmeasured quantity and the architecture depends on it. This promotes getting a device from a
   convenience to a prerequisite.
4. **Write the blind signature regardless** (§6). Swiss Post's Apache-2.0 `crypto-primitives` is the
   most promising JVM starting point and its licence question needs answering first.

## 6. The vendoring candidate, read at source 2026-11-12

**`votingworks/electionguard-kotlin-multiplatform` was inspected rather than described** — the three
things question 21 option (b) would have to provide, and it provides all three. Read from `main` at
commit date 2024-02-18.

**(1) The general range proof, with an arbitrary bound.**
`egklib/src/commonMain/kotlin/electionguard/core/ChaumPedersen.kt`:

```kotlin
data class ChaumPedersenRangeProofKnownNonce(
    val proofs: List<ChaumPedersenProof>, // limit + 1
...
// Prove that (α, β) is an encryption of an integer in the range 0..limit.
fun ElGamalCiphertext.makeChaumPedersen(..., limit: Int, // R or L ...)
```

and `verify` rejects a proof whose `proofs.size != limit + 1`. **So Latvia's `{0,1,2}` weight is
expressible as one selection with `limit = 2` with no patch at all** — which is what
[`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §33.7 needs, and it was the live risk in option (b): an
implementation that only did the `R = 1` case would have forced the two-bit encoding and the ballot
ten times the size.

**(2) Both parameter sets.** `Primes4096.kt` **and** `Primes3072.kt`, so §28.6's in-spec reduced
parameters are available without writing them.

**(3) Fixed-base acceleration, which is §28.3's lever, already built.** `PowRadix.kt`, credited to a
design by Olivier Pereira, with memory tiers and the speedups its own comments claim:

| option | memory, per base | claimed |
|---|---|---|
| `NO_ACCELERATION` | — | for environments under a megabyte of RAM |
| `LOW_MEMORY_USE` | **4.8 MB** | "2x or more" |
| `HIGH_MEMORY_USE` | ~48 MB | "4x or more" |
| `EXTREME_MEMORY_USE` | ~500 MB | "6x or more" |

**Two bases need accelerating, `g` and `K`**, so double those figures. **This is the first
implementation-level answer this project has for question 28's headroom**, and it is more useful than
the literature's 5.1×–8.6× because it names the memory price: on a `minSdk 28` phone,
`LOW_MEMORY_USE` at ~9.6 MB for both bases is unremarkable and `HIGH_MEMORY_USE` at ~96 MB is a real
decision. **The claimed 2×–6× sits below the specification's own "order of magnitude or more", so the
spec's claim should not be leaned on without measuring this code.**

**What it still does not give, and these are the costs of option (b).**

- **Spec 2.0, not 2.1.** Its README cites the 2.0.0 specification. The 2.1 change list moves the
  challenge inputs to the selection encryption identifier hash `H_I`, changes domain separator bytes,
  adds the contest and option indices, adds a separate ballot data key `K̂`, and adds Note 3.4.
  **[`CROSS-LIST-PROOF.md`](CROSS-LIST-PROOF.md) is written to 2.1 conventions**, so against this
  code its §5 challenge computation would have to be restated — which §5.1 of that document already
  requires an implementation to check.
- **Serialization is not 2.0.** Its README says it is "waiting for the 2.0 JSON serialization
  specification" and ships `JsonSerializationSpec1.9.md`. §4 of this document already recorded that
  gap; it is unchanged.
- **Unmaintained since 2024-02-18**, not on Maven Central, small authorship. Vendoring rather than
  depending remains the only sane form.

**And the thing worth stating plainly: `CROSS-LIST-PROOF.md` needs no new cryptography on top of
this code.** The guard ciphertext is two products and an inverse, and the proof is
`makeChaumPedersen(limit = 2n)` on it. **That is the strongest evidence so far that the extension is
as small as it claims to be.**
