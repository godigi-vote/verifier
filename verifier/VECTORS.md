# `VECTORS.md` — the `godigi.vote` conformance vector set for 1.91, its format, and what passing it is worth

**Normative, 2026-11-22, for objective one of this project's objective document**, which is not part
of the published tree and is therefore quoted here rather than linked.

**It describes [`vectors/eg-1.91-vectors.json`](vectors/eg-1.91-vectors.json), 26 cases and 31
checks**, and the program that reads it,
[`test/lks/evote/verifier/VectorCheck.java`](test/lks/evote/verifier/VectorCheck.java), run by
[`vectors.sh`](vectors.sh).

**The authority is [`SPEC-1.91.md`](SPEC-1.91.md) §§2–4, not this document and not the file.** If the
file disagrees with §3, **the file is wrong**; if §3 disagrees with the two implementations that
produced the file, that is the finding §0 of the specification exists to make possible. **This
document is the format and the honest accounting. The file is data.**

**Tag: [OURS] for provenance, and [BOTH] for confirmation since 2026-11-23.** `SPEC-1.91.md` §1 says
*"a clause with no tag is a mistake in this document"*, and the same rule is applied here: **every
value in the file was computed by this project**, and **both third-party implementations now reproduce
every value they can compute** — §5.1, `crosscheck/`. **`[UNVERIFIED]`, which this line carried until
2026-11-23, is gone.** §5 is what that does and does not allow anybody to say, and **none of it
changed.**


## 0. Why this exists, and the sentence it exists to stop being true

**The objective document** §1, on what *done* means for the specification:

> today the verifier **consumes** AU-HC's five hash vectors and **publishes none.** Publishing a
> conformance vector set is what turns a document into a product

and [`README.md`](README.md)'s own verdict on what is currently checked: **"Five vectors are not a
test suite."**

**Two things were already true and neither is a vector set.** `SPEC-1.91.md` §4's anchors are
**literals in `VerifierTest.java`** — the right place for them, because recomputing them with a hash
written from §3 is what tells the specification apart from the implementation that produced it — but
a literal in our test suite **is not an artifact anybody else can run.** And
[`check.sh`](check.sh) reads five hash vectors **out of AU-HC's fetched checkout**, which is somebody
else's file, read and credited rather than copied.

**What is new here is a file in a declared format**, with the three cases `SPEC-1.91.md` §7 item 6
asked for and could not find published anywhere, **and an executed demonstration that the available
third-party vectors cannot see the error this project considers its riskiest** — §3.


## 1. The format, normatively

**One JSON object. UTF-8. No comments, no trailing commas** — the reader in `Json.java` refuses them
and so should any other.

| field | meaning |
|---|---|
| `format` | **`godigi.vote/vectors/1`**. A reader that does not recognise it **must refuse the file**, not guess which fields it still understands |
| `document` | the document the cases are clauses of |
| `normative` | this file |
| `produced` | the date the values were computed |
| `tag` | the specification's own tag vocabulary, applied to the set |
| `what_this_is_not` | §5, carried **inside** the artifact, so it travels when the file is copied out of this repository |
| `agreed_by` | the implementations that agree on these values, and §2 is the rule they satisfy |
| `moduli` | **named** moduli as hex. `q` is §2's; `toy-251` is §4 of this document |
| `parameters` | §2's `p`, `q`, `r`, `g` as hex, so the file is self-contained and needs no record |
| `values` | the one encoding convention a reader needs: **an element's and a counting integer's `value` is a DECIMAL string**, because giving an element in hex would pre-encode the thing under test |
| `cases` | the array, **in order**: a relation may only name cases that appear before it |

**Every case has `id`, `clause` and `kind`.** `id` is stable and is what a relation and a failure
report name; `clause` is the section of `SPEC-1.91.md` the case pins; `note` and `why` are prose for
a human and carry no normative weight.

### 1.1 The six kinds

| kind | fields | what a reader does |
|---|---|---|
| `enc` | `value` (decimal), `expect` | compute §3's `enc` and compare **as a string**. The shape *is* the claim: `00`, `0100`, `0123` |
| `hash` | `modulus` (a name from `moduli`), `parts`, `expect` | compute §3's `H` and compare **as an integer**, so a 64-character output and a minimal one are the same answer |
| `digest` | `bytes`, `expect` | SHA-256 of those bytes as UTF-8, read big-endian unsigned, **not reduced**. It exists for §4 |
| `same` | `cases`, `why` | the named cases' **computed** values must be equal |
| `distinct` | `cases`, `why` | they must differ |
| `parameters` | `expect` | SHA-256 of `enc(p) + enc(q) + enc(r) + enc(g)` concatenated as one ASCII string, uppercase, no separators, compared as a string |

**A `part` is `{"type": …, "value": …}` with the three types §3 defines** — `element`, `counting`,
`string` — and **nothing else. A fourth type is a failure, not a part to skip.**

### 1.2 A relation is over what the reader COMPUTED, never over `expect`

**This is the one subtle rule and it is deliberate.** `same` and `distinct` compare the values the
reader's own implementation produced, not the values in the file. **Comparing the expectations would
make the assertion vacuous** — the file obviously agrees with itself — while comparing computed values
catches the implementation that normalises its inputs: it can pass `h-counting-1` and `h-element-1`
only if it keeps them apart, and `types-differ` is what says so.

### 1.3 What a reader must refuse

**Refusing is not optional, because a check that skips silently reports "ok" over nothing.** That is
the failure [`check.sh`](check.sh)'s own comment calls the worst outcome available to it, and it is
why each of these is a **failure** in `VectorCheck.java` rather than a case passed over:

1. a `format` the reader does not implement;
2. a `kind` it does not know;
3. a `modulus` name not declared in `moduli`;
4. an element `type` outside §3's three;
5. a relation naming a case that has not been computed yet.

**Each of the five was verified by constructing it**, and each reports which case and why.


### 1.4 THE FORMAT IDENTIFIERS ARE DOMAIN-ROOTED — renamed 2026-12-09, before any publication

**They were `lks-evote-vectors/1` and `lks-evote-proofs/1` until 2026-12-09.** Nothing had been
published, so **no reader anywhere had ever consumed the old strings** — which is the only reason this
was a rename and not a version bump. **§8 item 5's rule is untouched:** a second `format` *version*
happens only when something forces it, and a rename before first publication forces nothing.

**Why a domain and not a project name.** A format identifier is the most permanent string this
project emits: a reader that does not recognise it must refuse the file, so it can never be corrected
in place. `docs/TRADEMARKS.md` §1 keeps the internal identifier (`evote.lks`, `lks.evote`) separate
from the external names precisely so the internal one can stay still — **and an identifier that
outsiders must match is an external name, whatever directory it lives in.** Rooting it at a domain
follows the convention in this corner of the field (`sigsum.org/v1/tree-leaf`, and the witness
formats at `c2sp.org/tlog-cosignature`) and ties the format to **something that can be owned and
handed over**, rather than to a company that stays behind if the work is ever handed to somebody else.

**IT IS NOT A URL AND IS NOT REQUIRED TO RESOLVE.** Nothing fetches it, and a conforming reader must
compare it as an opaque string. A reader that dereferences a `format` value is doing something this
document does not ask for.

**And the cost of rooting it at a domain, stated because it is real:** if the domain lapses, somebody
else can publish at that name and appear authoritative. **So the domain is part of the format** — it
must be kept registered, and it must appear in any list of what transfers with this work.

**WHO HOLDS IT, since a reader deciding whether to implement this format is entitled to ask.**
`godigi.vote` is registered to **SIA LK Solutions** — **the same legal person that holds the copyright
in this work** (`NOTICE`). **So the name and the work do not come apart**, and whatever happens to
either happens to both. That is the whole reason the identifier was rooted at a domain rather than at
a project directory or a company's trading name. That is a
cheaper obligation than a string nobody can tie to an owner, but it is not a free one.

## 2. How a value gets into the set

**The rule: two implementations that share no code must agree on it THROUGH the document.** This is
`SPEC-1.91.md` §4.1's method, applied to every case rather than to five anchors:

- **`record/src/lks/evote/record/Eg.java`** computed every value here. It is the implementation that
  produces this project's records.
- **`src/lks/evote/verifier/Hash.java`** recomputed every one of them. It was **written from §3** and
  shares no code with `Eg.java`. In the development repository a dependency checker enforces that by
  **compiling `verifier/src` alone, with no declared dependencies**; from the published tree the same
  property is one line, and **a reader should run it rather than take this paragraph's word**:

        grep -h '^import' verifier/src/lks/evote/verifier/*.java | grep -v '^import java\.'

  **It prints nothing.** Every import in this verifier is a JDK one: no dependency, and nothing from
  `lks.evote` outside its own package.

**31 checks, 0 failures.** That is two implementations agreeing through a document, which `§4.1` calls
*"the only kind of agreement worth anything"* — **and it is still agreement between two of ours.** §5.

**And since 2026-11-23, two that are not ours** — §5.1 and `crosscheck/`. The rule above is unchanged:
**a value still enters the set only by two independent implementations agreeing through the
document**, and what the third-party run adds is **confirmation after the fact**, not a route in. **A
value their code rejected would be a finding about §3, not a vector to adjust.**

### 2.1 `web_client/testdata/` is NOT this set, and its agreement would not count

[`../web_client/README.md`](../web_client/README.md) says the JavaScript **mirrors `Eg.java` operation
for operation and inherits its provenance**. So it is cross-*language*, not a second reading of the
document, and **adding it as a third `agreed_by` would inflate the evidence rather than add any.**
Its two JSON files remain what they are: **internal fixtures that keep a mirror honest**, in a
different and simpler shape, consumed by `web_client/test/run.js` and by nothing else.

### 2.2 No generator is published, and that is a decision

**The file was emitted by a throwaway program compiled against `record/src` and then confirmed by the
runner.** The program is not in the repository, and shipping one would invite exactly the wrong
habit: **regenerating the file from an implementation instead of recomputing it from §3.** The runner
already recomputes every value on every run, so **the reproducibility that matters is available to a
reader who has only the document** — which is the reader the specification is written for.


## 3. What the set pins that the vectors available to us cannot

**This is the part worth publishing, and it is measured rather than argued.** A copy of this
project's own `Hash.java` was altered in one place — `minimalHex` left-padded to **64 hex digits**,
which `SPEC-1.91.md` §3.1 says is exactly what a reader of the official 1.1/2.0 documents would write
— and both checks were run against it:

| the altered, fixed-width implementation | result |
|---|---|
| against **AU-HC's five hash vectors** (`check.sh`, their file, credited to MITRE) | **11 checks, 0 failures, 5 of 5 vectors checked — IT PASSES** |
| against **this set** (`vectors.sh`) | **31 checks, 14 failures** |

**So §4.1's reading is now an executed fact rather than a reading.** The fourteen it fails are every
`enc` case, `h-element-1`, `h-mixed`, `h-element-0`, `h-element-291`, `h-element-256`, `h-element-18`,
`types-collide`, and the parameter file's own `r` — **and the five vectors cannot see any of it**,
because every group element in them has an even, multiple-of-64 hex length.

**The three cases §7 item 6 named, now present:**

| case | what it reaches |
|---|---|
| `h-element-0` | **`enc(0)` inside a hash.** Zero is `00` — two digits, not none and not sixty-four |
| `h-element-291` | **an odd-length group element.** `123` hashes as `0123`, which is the padding branch no available vector takes |
| `h-element-256` | **minimal is not stripped**: `0100`, so an implementation that trimmed interior zeros fails here and nowhere else |

### 3.1 Two properties of §3 that are not in §3, and one of them is new

**The delimiter is not escaped.** `h-string-b-pipe-c` and `h-string-b-c` — one string element
containing `|`, and two elements either side of it — **hash identically**, and the set asserts that as
an equality. [`README.md`](README.md) records it as a property tested through MITRE's own vectors;
here it is pinned with our own inputs, so **no third party's values are copied to state it.** An
implementation that escaped the delimiter would be *more prudent* and would **disagree with both
verifiers.**

**And `enc` is not injective across types, which §3 does not say.** The group element `18`, the
counting integer `12` and the string `"12"` **all encode to `12` and all hash to the same digest** —
`types-collide` asserts it. §4's well-known pair shows **one number hashing two ways**; this is the
other direction, and it means **the type is carried by the encoding alone and is never tagged.**
Wherever two encodings coincide the types are indistinguishable, and a reader designing a new hash
input cannot rely on the type to separate it from another.

**Both are stated as equalities on purpose.** They are properties of the thing we are describing, so
an implementer who "fixes" either one leaves the specification — and finding that out from a vector is
cheaper than finding it out from a rejected record.


## 4. The reduction cannot be exercised at 1.91's parameters — by anybody, ever

**`SPEC-1.91.md` §7 item 6 asks for a vector exercising `enc(0)`, an odd-length group element, or a
digest above `q`**, and says that if no such published vector exists the item *"cannot be done as
written"*. **Two of the three are now in the set — §3. The third is not missing; it is unobtainable,
and the arithmetic says so:**

```
q      = FFFF…FF43  =  2^256 − 189
2^256 − q = 189
P(a SHA-256 digest ≥ q) = 189 / 2^256  ≈  1.63 × 10^-75
```

**So a vector whose digest the reduction changes, at modulus `q`, requires hitting a 189-value target
in 2^256** — on the order of **2^248 trial inputs**. Nobody will publish one, and the reason is not
that nobody got round to it.

**The consequence is the finding, and it is about evidence rather than correctness: at 1.91's
parameters, an implementation that omits `mod q` entirely agrees with every vector anybody can
obtain.** The set makes that **executable** rather than asserted, with two cases a reader can run:

- **`h-toy-abc-unreduced`** — SHA-256 of `|abc|`, unreduced — **equals what `h-string-abc` expects at
  modulus `q`**, and `reduction-invisible-at-q` asserts that equality. The reduction did nothing.
- **`h-toy-abc`** — the **same input at modulus 251** — is `98`. **That is the only case in the set in
  which `mod` changes anything.**

**251 is not an ElectionGuard parameter and the file says so.** It is the modulus **argument** of §3's
`H`, which §3 defines as *"reduced mod the first argument"*, so a small modulus is a legitimate call
and the only way the clause's code path can be reached. **A reader who rejects `toy-251` as "not
1.91" is right about the parameter and wrong about the clause** — and they will have shipped the one
branch that no 1.91-parameter vector can test.

**What this does NOT say**, because the distinction is the whole value of it:

- **it does not say the reduction is wrong, or droppable.** `MITRE/src/Hash.jl` and
  `AU-HC/crypto/hash.go` both reduce, which §3 records from source; the clause is **right**, and
  removing it would be a divergence from both authorities for no gain;
- **it does not say the reduction is unreachable in a record.** It says no *vector* reaches it at
  these parameters. A record is checked at these parameters, so the same follows there;
- **it does not close §7 item 6.** It replaces one of item 6's three options with a proof that that
  option is unavailable, and delivers the other two. **The item's own remedy — "then publish that
  finding, which is itself worth more than silence", objective one's own wording — is what this
  section is.**


## 5. What passing this set is NOT

**This section is normative and it travels inside the file.** The claims rules it applies are
[`../docs/WHAT-WE-VOUCH-FOR.md`](../docs/WHAT-WE-VOUCH-FOR.md) §4, decision 58.3, `SPEC-1.91.md` §8
and [`../docs/TRADEMARKS.md`](../docs/TRADEMARKS.md) §§2 and 6.

**It is not conformance, and "conformance vector set" is a name for the shape of the artifact and not
a claim about what passing it establishes.** Specifically:

- **Not that an implementation conforms to ElectionGuard 1.91.** There is **no 1.91 specification**
  published by anyone; `SPEC-1.91.md` is this project's **reconstruction**, and §0 of it says a
  reconstruction *"can be wrong in the same way all of them are"*;
- **Not that 1.91 is a standard**, and not that this set is a standard's test suite;
- **Not certified, not approved, not official, not audited, not validated** — and **no passive
  construction implying that a third party acted**, because none has. `TRADEMARKS.md` §6 lists those
  shapes as forbidden outright;
- **Not that our own record is more verified** because this file exists. A set we wrote, checked by an
  implementation we wrote, **adds no independence to our own record** — decision 58.3;
- **Not that an implementation which passes will verify a real record.** The set covers §§2–4: the
  parameters, the encoding and the hash. **The proofs are §7.1 and have no vectors here**, the record
  format is §7.2, and the verification steps are §5 of the specification.

**What may be said, and is checkable by anybody with a JDK:** *this file states the encoding and hash
clauses of a specification we wrote for a version that has none, 26 cases in a declared format; an
implementation can check itself against it in a second, and a fixed-width implementation — which
passes the five hash vectors currently available from a third party — fails fourteen of its
thirty-one checks.*

### 5.1 The open half, named rather than left out

**DONE 2026-11-23, and this section is kept in the order it happened because the order is the
point.** It first said no third-party implementation had been run against this file and that
`SPEC-1.91.md` §4 therefore stayed `[UNVERIFIED]`. **Both have now been run** —
[`crosscheck/crosscheck.sh`](crosscheck/crosscheck.sh), **17 checks, 0 failures and 9 counted skips
from each of AU-HC's `crypto.Hash` and MITRE's `eg_hash`** — so **§4 is now `[OURS]` for provenance
and `[BOTH]` for confirmation, and `[UNVERIFIED]` is gone from it.** `SPEC-1.91.md` §4.3 is the run;
the file itself carries the result in its `tag` and `reproduced_by` fields, so it travels when the
file is copied.

**What that is worth, exactly, because it is easy to overclaim:** their **code** reproduced **our
values** over inputs their **own vectors** never reach. It is not their vectors agreeing with ours,
it is not an endorsement, and **nobody outside this project has read the format or run it
themselves** — which is a different open item and is still open. §5 above is unchanged in every
particular: **still not conformance, still not certification, still no third party acting.**

**CORRECTED the same day, 2026-11-22, and the correction matters more than the original sentence.**
This section first said the machine had *"no Go and no Julia toolchain"*, so the check could not be
performed here. **That was false.** Both are installed and
`roles/verifier/run.sh` — a script in the working repository, not in this tree — has held their paths
all along:
`$HOME/go-sdk/bin/go` (go1.27.4) and `$HOME/julia-sdk/bin/julia` (1.13.3). **They are simply not on
the default `PATH`**, and `which go julia` returning nothing was taken for an absence instead of
being checked against the script that uses them every run.

**So this is an increment nobody is blocked on, rather than something only a reader could do.** Both
third-party hash functions take exactly §3's three element types — `crypto.Hash(q, a ...interface{})`
dispatches `int`, `string` and `schema.BigInt` and **panics on a fourth**; `eg_hash(q, x, xs...)`
dispatches `Integer`, `AbstractString` and `BigInt` — so each can be pointed at **this file** rather
than at a bespoke test. **Until that is done and its result is recorded here, the sentence above
stands as written.**

**Nor has anybody outside this project read the format.** Precedent for saying so:
[`../docs/IDENTITY-REQUEST-SPEC.md`](../docs/IDENTITY-REQUEST-SPEC.md) §9, which records of its own
component that *"no conformance vectors are published by us for this document"* and that the suite is
self-referential. **This file reduces that for the specification. It does not end it.**


## 6. What is deliberately NOT in the set

| left out | why |
|---|---|
| **`H` with no elements at all** | §3 says the separator appears *"before every element and once after the last"*, which **does not settle `n = 0`** — our implementations hash the single byte `\|`, and that is a reading, not a clause. **Publishing it as a vector would make our reading look like the document's.** It is recorded here as a gap in §3 instead |
| **AU-HC's and MITRE's five hash vectors** | **not copied.** They are MIT-licensed and could be, with notice — but `check.sh` reads them **out of the fetched checkout** on purpose, and the repository's practice is fetch-and-credit. Nothing in this file is anybody else's value, so **no third-party attribution travels with it** |
| **proof vectors** — Schnorr, the disjunctive proof, threshold decryption | §7.1 of the specification. `web_client/testdata/java-proof-vectors.json` holds disjunctive-proof fixtures, but §2.1 above is why they are not evidence. **This is the next increment and the biggest one** |
| **record-level fixtures** | a record is not a vector. `verifier/build.sh <record>` is how a record is checked, and `../record/verify.sh` is how third parties check ours |
| **anything derived from the vendored specification PDFs** | they carry **no licence statement at all**, which is why they are not in the published tree either. §2.1 of the specification cites 2.0's *published* `H_P` as an anchor, which is a documented value and a different thing from re-publishing their text |


## 7. Running it

    ./vectors.sh                      # BOTH files in this repository
    ./vectors.sh /path/to/other.json  # one file, in either format

**Exit status: `0`** checked and agreed, **`1`** a real disagreement, **`2`** not run — the same three
`check.sh` uses, and for the same reason: `../check.sh` reports a zero exit as *"ok"*, so **a file
that could not be read must not exit zero.**

**It needs a JDK and nothing else.** No record, no network, no database, no Go and no Julia. About a
second warm.

**The cross-check needs more and says so when it cannot run**: `./crosscheck/crosscheck.sh` wants the
two fetched checkouts and the two toolchains — paths and env names shared with
`roles/verifier/run.sh` — and **exits 2 with "NOTHING WAS CHECKED"** when any of the five
prerequisites is absent, rather than passing. **It is not a step of `../check.sh`**: the sweep's
prerequisite is a JDK and Node, and making it depend on a Go and a Julia toolchain would be a
different kind of commitment. It is run deliberately, like everything else that needs somebody
else's software.

**On a disagreement it says which case, what it expected and what the implementation computed, and
then one sentence it means literally**: either the file is wrong or §3 is, and **running it again does
not decide which.**


## 9. The proof vectors — `godigi.vote/proofs/1`, added 2026-11-24

**[`vectors/eg-1.91-proof-vectors.json`](vectors/eg-1.91-proof-vectors.json): twelve cases over
`SPEC-1.91.md` §7.1's three constructions**, read by
[`test/lks/evote/verifier/ProofCheck.java`](test/lks/evote/verifier/ProofCheck.java) and run by
`./vectors.sh` beside the hash file.

### 9.1 A NEW FORMAT NAME, NOT A VERSION BUMP — and §8 item 5 is why

**§8 item 5 said a second format version should exist only when something forces it, and that a
reader refusing an unknown format is better served by a new name than by fields that mean two
things.** Proof cases force exactly that: **adding kinds to `godigi.vote/vectors/1` would make a
conforming reader of that format wrong**, because §1.3 requires it to **fail** on a kind it does not
know. So the proofs are a **different format**, `godigi.vote/proofs/1`, and **each reader refuses the
other file by its format string.** `vectors.sh` dispatches on the format rather than on the filename.

### 9.2 The cases, and the three that are the point

| clause | valid | rejected |
|---|---|---|
| **§7.1.1 Schnorr** | 1 | 3 |
| **§7.1.2 the disjunctive selection proof** | 2 | 2 + **1 divergent** |
| **§7.1.3 threshold decryption** | 1 | 2 |

**Three rejections are not tampering but the mistakes §7.1 predicts**, which is what makes them worth
publishing:

- **`schnorr-minus-convention`** — the response computed as `u − c·s`, **2.0's sign**. §6.4: an
  implementer who picked one convention consistently, *which is what care looks like*, produces this
  and rejects every record this project makes;
- **`decryption-flat-challenge`** — the challenge as **one** call over all eight operands, which is
  2.0 eq. (71), instead of §7.1.3's **eight-step fold**. §6.4.1 item 2 says this is what a reader of
  2.0 writes **with the right sign and the right primitive**;
- **`selection-challenges-swapped`** — `c0` and `c1` exchanged, so **their sum is unchanged**: a
  reader that compared the sum against the hash **without recomputing each branch's commitments**
  accepts it.

**And the valid cases catch the fourth mistake by themselves**: `b1`'s exponent is `v1 − c1` where
`b0`'s is `v0`, so **a symmetric implementation refuses both valid selection proofs** — the error §7.1.2
calls *"wrong in a way that still looks tidy"*.

### 9.3 Three verdicts, because two readers are modelled

| verdict | meaning |
|---|---|
| `valid` | every conforming reader accepts it, and so does ours |
| `rejected` | every conforming reader refuses it |
| `rejected_by_us_only` | **both third-party verifiers accept it and ours refuses** |
| `rejected_by_bound_only` | **every equation holds and only §7.1.5's `Z_q` bound objects** — added 2026-11-24 |

**That third verdict is the one worth having.** §7.1.0 found that *"verification equation" is the
wrong frame for two of the three*: both verifiers **recompute** the commitments from `(c, v)` and
compare only the challenge hash, so **a stored commitment is never read** — §7.1.6 items 1 and 2.
`selection-stored-b1-symmetric` replaces the **stored** `b1` with the symmetric form, and **a
conforming reader accepts the record while ours refuses it.** `ProofCheck` asserts **both halves of
that**, so the case fails if a conforming reader ever starts refusing it *or* if our own extra check
stops running. **Verified by relabelling it `rejected`, which fails with "a conforming reader
ACCEPTED it".**

**The fourth verdict was worth inventing once two measured cases needed it, and not before.** On
2026-11-23 there was one candidate — a response outside `Z_q` — and §9.4 recorded the gap rather than
inventing a verdict for a single case. **The record experiment of §9.5 then measured the split**:
AU-HC refuses such a record at step 9, MITRE accepts it. `decryption-response-plus-q` now carries
`rejected_by_bound_only`, and `ProofCheck` asserts **both halves** — that the construction itself
verifies, so an ordinary rejection cannot wear the verdict, and that a scalar really is outside the
range, so the verdict cannot be vacuous. **Verified by breaking both halves.**

**The §6.8 divergence has no vector and cannot have one**: a spoiled ballot is a property of a
*record*, not of a transcript. It lives in §9.5's experiment, and the honest note is that this format
cannot express it.

**A derived case** carries `derived_from` and `override`: every field of the base, then the
perturbation, **and nothing else differs** — which is what makes the override the whole content of the
case. The base must appear first.

### 9.4 What these do NOT have, and it is the honest gap

**No third-party implementation has been run against them, and this time that is not something an
afternoon fixes.** §5.1's cross-check works because a hash function takes operands and returns a
digest. **Both verifiers' proof checks are embedded in record verification** — `step5.go` walks a
record's contests, `Selection_encryptions.jl` maps over its ballots — so **neither can be pointed at a
loose transcript.** Reaching them means building a record-shaped fixture their loaders accept, which
is a larger piece of work and is now the honest next increment.

**So the tag on this file is `[OURS]` and `[UNVERIFIED]`**, exactly as the hash file's was before
2026-11-23, and it says so in its own `tag` field. **What it does have is two implementations
agreeing through §7.1**: `Eg.java` and `Ceremony.java` generated every value, and `Proofs.java` —
written from §7.1, sharing no code, compiled alone — accepts and refuses them as declared.

### 9.5 The record fixture — 2026-11-24, and §9.4's "larger piece of work" was an afternoon

**The way in was the one §9.4 named**: if their proof checks only accept a record, then the vectors
become records. [`crosscheck/record/make-variants.py`](crosscheck/record/make-variants.py) copies the
14-ballot record and changes **exactly one field** in each copy — the file's own bytes, with the
occurrence count asserted — and
[`crosscheck/record/crosscheck-record.py`](crosscheck/record/crosscheck-record.py) runs **both
verifiers** over the base and all seven.

**Every variant carries a prediction this repository had already written, which is what makes it an
experiment rather than a demonstration.** Seven of seven now hold:

| variant | AU-HC | MITRE | ours | the clause that predicted it |
|---|---|---|---|---|
| a Schnorr response + 1 | **rejects** (step 2) | **rejects** | rejects | §7.1.1's equation |
| a Schnorr commitment × g | **rejects** (step 2) | **rejects** | rejects | §7.1.1's equation and challenge |
| `c_0`/`c_1` swapped on a **cast** ballot | **rejects** (step 5) | **rejects** | rejects | §7.1.2, recomputed per branch |
| a **published** `a_0` × g | **accepts** | **accepts** | **rejects** | **§7.1.6 item 1: neither of theirs reads it** |
| a decryption response + `q` | **rejects** (step 9) | **accepts** | rejects | **§7.1.5 and §6.7: the `Z_q` bound** |
| `c_0`/`c_1` swapped on a **spoiled** ballot | **rejects** (step 5) | **accepts** | rejects | **§6.8, written FROM this run** |
| `tally` + 1 with `value` left alone | **rejects** (step 10) | **rejects** | rejects | `step10.go:65` (10.A) and `Contest_selections.jl:107` |

**Caught, out of seven: AU-HC 6, MITRE 4, ours 7** — and the base record passes all three, ours at
**33 checks, 0 failures**.

**THE SEVEN WERE CHOSEN BY US, FROM OUR OWN CLAUSES, AND THAT IS THE LIMIT OF THE SCORE.** Every
variant exists because something in `SPEC-1.91.md` predicted it, so the experiment measures the
clauses rather than ranking the verifiers. **A seven-case set built by MITRE from MITRE's reading
would have a different shape, and nothing here says how we would do on it.** Two things that would
appear in theirs and are absent from ours: **the extended base hash's derivation**, which AU-HC's
step 4 and MITRE's step 4 both recompute and ours only confirms is present, and **every tally
contest and selection id appearing in the manifest**, AU-HC's (10.B)–(10.E) and MITRE's step 10,
where ours checks only the jurisdiction index. **OURS COUNTING HIGHEST IS WORTH LESS THAN IT LOOKS, and §0 is why**: it is
written from a specification **this project reconstructed**, so where that reconstruction is wrong it
is wrong in the same direction. **The independence stays theirs.** What the column does establish is
narrower and real: the two rows where a third party accepts are the two §7.1.6 says only we check,
**and we do check them** — that is now measured rather than asserted. Our verifier is run with
`--all`, because its bounded defaults — residues over the first 8 ballots, selection proofs over the
first 2 — are the right trade for a 1,341-ballot record and the wrong one for an experiment whose
content is one altered field.

**Rows four and five are §7.1.6 item 1 and §7.1.5 stopping being readings of somebody's source and
becoming measurements.** A published selection commitment really is ignored by both, and the `Z_q`
bound really does divide them.

**Row six is new and is now §6.8**: AU-HC's selection-encryption step covers a **spoiled** ballot's
proofs and MITRE's does not — **the mirror image of §6.5**, where MITRE checks the well-formedness of
decrypted spoiled ballots and AU-HC has no equivalent. **Each covers half of a spoiled ballot and
neither covers both.** It had no prediction when it was built, because nothing in the specification
said; the run is where the clause came from.

**Row seven corrected a claim of ours rather than theirs.** The prediction was *accept*/reject, taken
from our own verifier's printed sentence that AU-HC does not check `value == K^tally`. **It does, at
`step10.go:65`.** The sentence is fixed in the code and in the output, and the prediction now cites
their source instead of ours.

**What this still does NOT do.** It exercises their proof checks **through a record**, which is the
only interface they offer — so it says what each verifier accepts and refuses, and it does **not**
make the proof-vector file itself something either of them has read. **The file's tag stays `[OURS]`
and `[UNVERIFIED]`**; what is now measured is the **behaviour the file's verdicts describe.** And two
of our own harness bugs had to be found first: AU-HC logs its per-step verdicts to **stderr**, and
`sorted()[0]` over the ballots picks a **spoiled** one — the first matrix was an empty parse reported
as six accepts.


**One case deliberately absent.** §7.1.5's bound is `[DIVERGENT]`: **AU-HC refuses a response outside
`Z_q` and MITRE does not**, so a vector with `response + q` would need a **fourth** verdict —
accepted by one third party and refused by the other. **Inventing a verdict for a single case is
worse than recording the gap**, so it is recorded here instead.

## 8. What would make this set stronger, in the order it is worth doing

1. ~~**Run both third-party hash functions against it.**~~ **DONE 2026-11-23** —
   `crosscheck/crosscheck.sh`, 17 checks and 0 failures from each, `SPEC-1.91.md` §4.3. It was the
   cheapest and by far the largest increase in what the set is worth, and it cost an afternoon and
   two files of about sixty lines. **What is still undone is the half nobody here can do: somebody
   outside this project reading the format and running it.**
2. ~~**Proof vectors for §7.1.**~~ **DONE 2026-11-24 — §9**, twelve cases over the three
   constructions, including three that are rejected for exactly the reasons §7.1 says an implementer
   gets them wrong and one that **both third-party verifiers accept and ours refuses**;
2a. ~~**Reach their proof checks through a record-shaped fixture.**~~ **DONE 2026-11-24 — §9.5**,
   seven variants over both verifiers, two clauses turned into measurements and one new divergence
   (§6.8) found;
3. ~~**A vector that exercises a hash whose separator is not first.**~~ **DONE 2026-11-24.** The
   blocker was that the document did not specify the position per hash; **`SPEC-1.91.md` §3.3 now
   does**, for `H_E`, from both verifiers' source and confirmed by a third implementation over two
   records. The vectors are `h-separator-second`, `h-separator-first` and the `distinct` relation
   **`separator-position-matters`** between them — **and both third-party hash functions reproduce
   them**, 20 checks each;
4. **The step-9C chain** of §3.2 item 2, for the same reason and with the same prerequisite;
5. **A second `format` version only when something forces it.** `godigi.vote/vectors/1` is deliberately
   small, and a reader that refuses an unknown format is better served by a new name than by fields
   that mean two things.

---

*ElectionGuard is a trademark of Microsoft Corporation. This project is not affiliated with,
endorsed by, or supported by Microsoft. `NOTICE` carries this statement for every copy of the
work, and `docs/TRADEMARKS.md` §2 is the rule it follows.*
