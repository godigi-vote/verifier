# `web_client/` — the voting client's cryptographic core, and the measurement nobody has taken

**The design is [`../docs/THE-WEB-CLIENT.md`](../docs/THE-WEB-CLIENT.md), and as of 2026-11-30 it is
the DECIDED design** — question 60 chose this client as the one that casts, and Solution A is parked.
This directory was **what could be built before the decisions in it were taken**, which is no longer
what it is: those decisions are taken, so what is below is the floor of the client this project is
now building. It holds: the arithmetic a browser would have to perform,
checked against the Java that produces the records the verifiers read, plus a page that times it on a
handset.

**STATUS: NOT A CLIENT**, and the list of what is absent was corrected on 2026-11-26 because two
items on it had been built eleven lines below: it read *"no ballot interface, no submission, no
credential issuance, no receipt check and no identity flow"*. **The submission's framing and the
receipt's three checks exist** (`src/receipt.js`) and so does **the credential's blinding**
(`src/blind.js`). **AND THE BALLOT INTERFACE CAME OFF THAT LIST ON 2026-11-30**:
[`src/ballot.js`](src/ballot.js) turns a manifest and a voter's marks into an encrypted contest with
its proofs, and [`ballot.html`](ballot.html) is a page that marks one. What is absent is now **no
identity flow and nothing that SENDS a submission anywhere**. **Question 65 is no longer on that list either**: it was decided 2026-11-26 and built
2026-11-27, so `submission()` writes the **versioned** leaf with the cross-list proof inside the
**ballot field** — one part when the ballot carries its own proof, two when it cannot — and the
vectors pin both forms against the Java. What is here is the floor everything else stands on.

| path | what it is |
|---|---|
| `src/group.js` | the 4096-bit group, **extracted mechanically** from `record/src/.../Eg.java` |
| `src/eg.js` | `hex`, `hexWide`, the §3 hash, ElGamal `encrypt`, `accumulate`, `isValidResidue` |
| `src/rand.js` | `Eg.Rand`'s sequence reproduced exactly, **including Java's signed `toByteArray`**, plus `randomQ` for a real nonce |
| `src/proofs.js` | the **zero-or-one proof** a ballot needs, and `verifySelection`, the client's check on its own work |
| `src/range.js` | the **range proof under both separators** — the cross-list guard (`"90"`) and a contest's selection limit (`"91"`), mirroring `record/src/.../CrossList.java`. **Built 2026-11-29**, question 64's browser half |
| `src/blind.js` | RFC 9474 blinding, mirroring `BlindSignature.java` and `Pss.java`; the platform verifies |
| `src/receipt.js` | the submission's framing, the confirmation hash, and the three proofs a client checks |
| `src/record191.js` | **the 1.91 ballot JSON, written** — the bytes question 65 says a leaf carries, byte for byte against `record/Generate`. **Built 2026-12-01** |
| `test/run.js` | **246 checks against vectors the Java emitted.** `node test/run.js`, a few seconds |
| `testdata/java-vectors.json` | arithmetic and encoding vectors |
| `testdata/java-proof-vectors.json` | the deterministic sequence and both proofs, field by field |
| `testdata/java-ballot-vectors.json` | **one ballot's inputs and the exact bytes `record/Generate` wrote from them** — emitted by `--vectors`, never edited by hand |
| `bench.js` | the same operations timed under Node. **Not a phone number** |
| `index.html` | the same operations timed **in a browser, on the device a voter would use** |

**No dependencies, and `package.json` declares none** — native `BigInt` and WebCrypto only, so it
runs in a browser and under Node with nothing installed. `tools/isolation.py` asserts the same of
every Java component, and a ballot-forming client is the last place to take a dependency.

## What the cross-check is for

**A client that encrypts correctly by its own lights and disagrees with `record/` by one encoding rule
produces ballots no verifier will accept** — and the disagreement would surface at the end of a staged
election rather than here. So every vector in `testdata/` was emitted by `lks.evote.record.Eg` and is
recomputed by the JavaScript.

**And the second trap is a Java detail, not a cryptographic one**: `BigInteger.toByteArray()` is
SIGNED, so a 256-bit state whose top bit is set hashes as 33 bytes with a leading zero. An
implementation that hashes the minimal 32 agrees with Java about half the time and produces a
different proof the rest — `testdata/java-proof-vectors.json`'s `rand_1` begins `D2`, so the case is
exercised by the next value rather than left to luck.

**The pair that matters most is `H(Q, 1n)` against `H(Q, int 1)`**: the same number, encoded as `01`
and as `1`, which must hash *differently*. An implementation that normalised its inputs would pass
every other check and fail this one. `Eg.java`'s own comment names it, and
[`../verifier/SPEC-1.91.md`](../verifier/SPEC-1.91.md) §4 is where the anchors live.

**AND THIS IS NOT A THIRD IMPLEMENTATION.** It mirrors `Eg.java` deliberately, operation for
operation, so it shares that file's reading and its provenance — `Eg.java` was itself transcribed from
AU-HC's verifier because no 1.91 specification existed to read.
[`../verifier/`](../verifier/README.md) is the independent one, written from the document.

### Regenerating the vectors

`testdata/java-vectors.json` was produced by a small program compiled against `record/src`, which
printed `Eg`'s own outputs as hex. To regenerate it, write a `main` that calls `Eg.hex`, `Eg.hash`,
`Eg.encrypt`, `Eg.accumulate` and `Eg.isValidResidue` on the inputs the test names, compile it with
`javac -sourcepath record/src`, and redirect its output here. **If a regenerated file differs, the
Java changed and this client has to follow** — that is the whole point of keeping them side by side.

**`testdata/java-range-vectors.json` is NOT regenerated by hand**, which is the difference: it has a
committed emitter, `record/src/lks/evote/record/RangeVectors.java`, run as
`java -cp out lks.evote.record.RangeVectors > ../web_client/testdata/java-range-vectors.json`. It
asserts its own proofs verify before printing them, so a vector that does not verify is never
written. **The other three files predate that habit** and the paragraphs below describe how they
were made.

**`testdata/java-log-vectors.json` the same way, against `log/src`**: a `main` that appends seven
short strings to a `MerkleTree`, prints the leaf hashes, the root, `rootAt(4)`, an inclusion path, a
consistency proof and a range frontier, and **frames one submission by hand in
`Admission.canonical()`'s shape**. **The submission vectors were re-emitted on 2026-11-27 for
question 65 by a main that CALLS the real `Admission.Submission.canonical()`** rather than framing by
hand -- what is pinned is that code and not the emitter's reading of it, which the hand-framed
fixture could not have given. It emits both forms, one part and two, and the Merkle vectors above it
are unchanged because their leaves are seven ASCII strings and do not depend on the framing. It verifies all three of its own proofs before printing, so a
wrong fixture cannot be emitted quietly. **The hex in that file is lowercase**, which is the log's
own rule and the opposite of every other file here.

**`testdata/java-blind-vectors.json` the same way, against `credential/src`, and two details of it
are load-bearing:**

- **the emitter calls the real `blind`, `signBlinded` and `unblind`** rather than reimplementing
  RSABSSA, so what is pinned is that code and not the emitter's reading of it;
- **and it does not reach into the session for the blinding factor.** `Session.rInverse` is private
  on purpose — nothing outside the device should see it — so the emitter asks
  `BlindSignature.consistentBlindingFactor`, the method that exists to show such a factor exists for
  **every** pair, for the one consistent with the transcript it just produced. For an honest
  transcript that is the `r` the session drew, which is why the JavaScript can reproduce `blinded`
  from it.

**The salt in the file was recovered from the encoding the way a verifier recovers it** (RFC 8017
§9.1.2: unmask `DB` with `MGF1(H)` and take its last 32 bytes), so a wrong reading of that step shows
up as the JavaScript's re-encoding not matching — which is the first check in that section.

**The key is a 3072-bit test key drawn from a fixed SHA-256 counter stream**, so regeneration is
reproducible on the same JDK. **No private exponent is in the file**, and the file says so in its
first field; nothing in the vectors depends on the key being that particular one.

**Neither emitter is kept in the repository, and that follows an existing decision rather than
laziness** — [`../verifier/VECTORS.md`](../verifier/VECTORS.md) §2.2: shipping a generator invites
regenerating a fixture from an implementation instead of checking it. The instructions above are what
is kept, and they are kept at the level of detail that lets the program be written again.

## The measurement, and why it matters more than the code

**Question 8 has blocked questions 8, 30 and 31 for want of an Android device to side-load onto**, and
[`../docs/ELECTIONGUARD.md`](../docs/ELECTIONGUARD.md) §5 records that nobody anywhere has published
the on-device figure.

**A browser needs no app, no side-loading and no provisioning.** `index.html` opened on any handset
produces the number, in about ten seconds, from the same source file the client would use.

**Measured here under Node 18 on the development box: 7.8 ms per 4096-bit modular exponentiation,
14.5 ms per encrypted selection, 42.9 ms per zero-or-one proof — so about 1.8 s for a 34-selection
ballot's ciphertexts AND their proofs.**

**AND THE CREDENTIAL, measured 2026-11-26 and it is not the expensive half**: **1.3 ms** for the PSS
encoding and **4.1 ms** for the whole device side of RFC 9474 — the encoding plus `r^e mod n` with
`e = 65537`, which is about seventeen squarings of a 3072-bit number. **The exponentiation by `d` is
the ISSUER's cost and is deliberately not on this page**: WebCrypto exposes no raw RSA to perform it,
and a page that timed it would be measuring the wrong party. Same caveat as every figure here — an
engine and a machine, not a handset. That is **evidence about an engine and a machine and NOT about a phone** —
[`../docs/FUNDING.md`](../docs/FUNDING.md) records why this project refuses dev-box numbers dressed as
deployment numbers. It is also a **floor**: the zero-or-one proof per selection, the contest limit
proof, the cross-list range proof and the RFC 9474 blinding each cost more exponentiations than the
ciphertext.

## What is missing, in the order it blocks things

1. ~~The disjunctive (zero-or-one) proof~~ **DONE 2026-11-22**, matching the Java field for field
   for both messages, with `verifySelection` as the client's own check. ~~**The contest
   selection-limit proof is still missing**, and without it a ballot is not well-formed.~~ **DONE
   2026-11-29** — [`src/range.js`](src/range.js), question 64's browser half, and with it the
   cross-list guard, because they are **one construction under two separators**. Cross-checked the
   same way as everything else here: `testdata/java-range-vectors.json` is emitted by
   `record/src/.../RangeVectors.java` from named seeds, and the JavaScript reproduces **every
   challenge and every response scalar for scalar** — at limit 1 AND at limit 3, the second because
   question 63's approval shape is the first ballot whose limit is not 1, so a client that hardcoded
   two branches would pass every earlier vector and fail that one. **31 new checks**, including the
   negatives that make the separators worth having: a limit proof refused under the cross-list
   separator, refused at another contest index, refused with one response moved by one, refused
   against a smaller bound, and a value outside the range refused rather than clamped.
2. ~~**RFC 9474 blinding and unblinding**, so the browser can obtain a credential.~~ **DONE
   2026-11-26** — [`src/blind.js`](src/blind.js), mirroring
   `credential/src/lks/evote/credential/BlindSignature.java` and `Pss.java` operation for operation,
   **cross-checked the same way**: `testdata/java-blind-vectors.json` came out of a real
   blind/sign/unblind run of that Java and the JavaScript reproduces the encoding, the blinded value
   and the unblinded signature **byte for byte**.

   **AND THE SIGNATURE IS VERIFIED BY THE PLATFORM'S OWN RSA-PSS**, through WebCrypto — which is the
   Java's own discipline (`BlindSignature.verify` calls `java.security.Signature`) carried to the
   browser. **A mistake in the encoding cannot agree with itself**: two implementations neither of
   which is ours accept the credential this file assembles. Four negative cases are exercised — a
   flipped message bit, a flipped signature bit, the wrong blinding factor, and a non-invertible one.

   **What is still missing around it**: nothing sends the blinded value anywhere. The issuer's wire
   format is `credential/`'s, and **what would carry it is the transport — §"What is missing NOW"
   below.** *(That sentence used to point at "items 3 and 5 below"; item 3 is done and item 5 never
   existed after the list was renumbered, which is the kind of pointer a reader follows once.)*
3. **The fixed-width JSON writer** — and **HALF OF THIS LANDED 2026-11-26**, which is worth
   splitting because the two halves are blocked on different things.

   **BUILT: everything around the ballot.** [`src/receipt.js`](src/receipt.js) frames a submission
   exactly as `Admission.Submission.canonical()` does — `ballot || credential public key ||
   blind_sig || cred_sig`, each length-prefixed, question 36 — computes the confirmation hash
   (`H(0x00 ‖ leaf)`, RFC 6962), and **verifies the three proofs a client has to check**: the
   inclusion path an acknowledgement carries, the **range proof decision 56 says a voter's client
   actually runs** (a chunk of leaf hashes and the frontier around it, with no path for the leaf it
   cares about, because asking for one would name that leaf), and a consistency proof between two
   heads. Mirrored from `log/src`'s `Hashing` and `MerkleVerifier`, checked against a **seven**-leaf
   tree the Java built — seven and not eight, so every proof walks the ragged side an
   implementation assuming a balanced tree gets right by luck.

   **AND THE TRAP IS NOT §3's TWO ENCODINGS HERE, IT IS A THIRD:** the log's `POST /submit` accepts
   `/^[0-9a-f]+$/` and **refuses uppercase with a 400**, while every hex in the record and in
   `eg.js` is uppercase. `payloadHex` is the lowercase one, and the test asserts both that it is
   lowercase and that `eg.hex` is not.

   ~~**STILL MISSING: what goes IN the ballot field — question 65.**~~ **DECIDED 2026-11-26, and
   this paragraph said *decided nowhere* until 2026-12-01.** Question 65 chose **`record/`'s 1.91
   ballot JSON byte for byte**, with the cross-list proof as a **second framed part under the same
   framing rule** and a **single leading version byte `0x01`** —
   [`../docs/QUESTIONS-DECIDED.md`](../docs/QUESTIONS-DECIDED.md) §65.1. Both encodings still exist
   for the stated reasons (`election/Serialize`'s canonical bytes are what the one end-to-end run
   logs, **because the 1.91 ballot cannot hold a cross-list proof**), and **what the leaf carries is
   now the verifier's one.** The framing is built against it and `testdata/java-log-vectors.json` was
   re-emitted for it.

   ~~**SO WHAT IS LEFT HERE IS A WRITER AND NOT A DECISION**~~ — **BUILT 2026-12-01:**
   [`src/record191.js`](src/record191.js), checked **byte for byte** against bytes
   `record/Generate` wrote. See the section at the end of this file.
### What is missing NOW — restated 2026-12-04, because the list above is three items and all three are DONE

**Every item above is struck through, which made this section read as though nothing were left.**
What is left is not cryptography and not a format: **it is the wire and the surface.** The honest
one-line summary is still this file's own: *nothing sends anything anywhere.*

1. **The endpoint list, fetched and its signature checked** — question 41, and it is first because
   every other request needs an address this client did not invent:
   [`../docs/ENDPOINT-LIST-SPEC.md`](../docs/ENDPOINT-LIST-SPEC.md), `endpoints/`.
2. **The manifest fetch** — the parameters, the window and the candidates from `roles/manifest`,
   whose shapes question 63 settled ([`../docs/ELECTION-TYPES.md`](../docs/ELECTION-TYPES.md) §5).
3. **Authentication — and since 2026-12-05 the OTHER SIDE EXISTS, so what is missing is this one.**
   `eParaksts` is not integrated and the stand-in is `epic.lks`, **revived 2026-12-04**
   ([`../docs/THE-IDENTITY-APP.md`](../docs/THE-IDENTITY-APP.md) §7): it enrols a code already on the
   roll, signs *this code authenticated, for this election*, and `roles/identity` verifies that
   signature under a key it was provisioned with
   ([`../docs/THE-ENROLMENT-SYNC.md`](../docs/THE-ENROLMENT-SYNC.md) §7b).

   **WHAT THAT MEANS FOR THIS CLIENT, and it is a narrowing rather than a new item:** the leg is no
   longer *send a code the voter typed*. **A PAGE CANNOT PRODUCE AN ASSERTION** — the key that signs
   one is the identity app's, which is the whole point of a device-bound credential — so what this
   client needs is a way to **ask the app for one and relay it**, which is **question 48**'s shape
   (how a request binds to a device) and is not built either. An instance configured for `epic`
   refuses a bare code **403**, deliberately, so there is no half-step available here.
   **Question 76** still decides what authorises an enrolment.
4. **The issuance leg over the wire**: the blinded value to the issuer and the unblinded credential
   back, which `src/blind.js` can already compute and nothing posts.
5. **`POST /submit` and the receipt check**: `src/receipt.js` already verifies an inclusion path, a
   chunked range proof and a consistency proof — **nothing fetches one.**
6. **The page itself**, and it is the part with no cross-check available: every file here is
   validated against Java vectors, and a GUI is validated by somebody using it.
7. **The frozen versioned bundle whose hash is published and logged** — question 67, which is what
   makes *what the browser ran* a checkable claim rather than a promise.

**What that order buys**: items 1 and 2 are read-only and can be exercised against the deployed
services the rehearsal already starts, so they are testable before any identity exists.

## The ballot — `src/ballot.js`, added 2026-11-30

**A manifest and a voter's marks in; an encrypted contest with its proofs out.** It is the last piece
of arithmetic between this core and a client that could cast, and it is deliberately narrow: it does
not send, does not frame a submission (`src/receipt.js` does), does not compute a confirmation value
and **does not invent a serialisation** — what the `ballot` bytes are was decided as question 65 and
belongs to `record/`.

| | |
|---|---|
| `contests(manifest)` | the contests in **`sequence_order`**, with their selections in theirs. File order must not decide it: a client's contest index has to agree with a verifier's |
| `refusal(contest, marks)` | why this set of marks is not castable, or null. **The client refuses rather than truncates** — silently dropping a mark would cast a ballot the voter did not choose |
| `encryptContest(...)` | a ciphertext and a zero-or-one proof per selection, plus the contest's **selection-limit proof** over its own accumulation |
| `selfVerify(...)` | the client re-verifying its own work |
| `parameters(context)` | the election key and extended base hash **as BigInts** |

**THE SELECTION LIMIT IS PER CONTEST AND COMES FROM THE MANIFEST.** Question 63: the approval shape's
limit is 3 where the referendum's is 1, so one election-wide constant would be wrong for any record
carrying both — and **a contest declaring no `votes_allowed` is refused rather than defaulted**,
because a limit this module guessed is a limit no verifier could check against the manifest.

**A BLANK CONTEST IS VALID**, decision 35, and it needs no exception: the range proof covers
`[0, limit]`, so nothing marked is in range by construction.

**THE NONCES COME BACK AND MUST NOT BE CAST.** They are returned because a spoil-and-inspect
challenge needs them and because the limit proof is taken under their sum. **A nonce in the record
would decrypt a vote.**

**WHAT `selfVerify` IS AND IS NOT.** It catches **a bug in this code, not an adversary** — question
30.1: a check that runs inside the thing it is checking is worth having against accidental corruption
and worth nothing against a hostile client, which would report success either way. **Two shapes had
to be got right for it to mean anything**: `verifySelection` returns the *list* of what is wrong and
`verifyLimit` returns a *boolean*, and conflating them produces a self-check that always passes —
caught here before it was written down, and both failure paths now have a test that bends a
ciphertext and a response.

**Exercised against the real sample parameter sets** — 4096-bit keys from each set's own
`context.json`, every contest marked to its limit, **0 proof failures** in all four:

| shape | contests | selections | limits | encrypted and proved |
|---|---|---|---|---|
| referendum | 4 | 12 | 1,1,1,1 | 917 ms |
| approval | 1 | 8 | 3 | 579 ms |
| closed-list | 1 | 4 | 1 | 266 ms |
| plurality | 1 | 8 | 1 | 608 ms |

**THOSE ARE NODE ON A DEVELOPMENT BOX AND ARE NOT DEPLOYMENT NUMBERS**, which is the same caveat
every figure in this directory carries: the measurement that matters is a handset's, `index.html` is
what takes it, and no published figure exists for a phone.

**`ballot.html` sends nothing.** No network request except fetching the parameter set you point it
at, no identity, no credential, no submission — and it says so on the page rather than in a comment.

4. ~~**Credential custody** — the passkey question of `THE-WEB-CLIENT.md` §4, which is a decision
   before it is code.~~ **DECIDED 2026-11-30** by question 60: a **device-bound passkey**, with
   **backup-eligible credentials refused by their backup flags**. It is code now rather than a
   decision, and it is the top of this list.
5. **Everything a voter sees.** No ballot, no confirmation, no receipt, no revocation link.
6. **Serving it needs TLS.** `crypto.subtle` is undefined outside a secure context, so the page cannot
   hash at all over plain http. `web/harden.sh` prints the certbot command for the same reason.


## The 1.91 writer — `src/record191.js`, added 2026-12-01

**The bytes a leaf carries.** Question 65 decided that a submission's first framed part is
`record/`'s `submitted_ballots/<code>.json` **byte for byte**, because that file is what the two
third-party verifiers parse. `ballot.js` made the arithmetic and `receipt.js` framed the submission;
nothing turned the first into the second's `ballot` bytes, and this is that step.

| | |
|---|---|
| `ballotJson(...)` | the whole ballot as the string the leaf carries |
| `crossListJson(...)` | the **second** framed part, which a 1.91 ballot cannot hold |
| `confirmationCode(...)` | `H_q("code", H_E, pad, data, …)` over every ciphertext, in ballot order |
| `contestsFrom(...)` | `ballot.js`'s vocabulary in this file's — the one place the two meet |
| `bytes(...)` | UTF-8, for `receipt.js`'s `submission` |

**WHY BYTE EQUALITY AND NOT "THE SAME OBJECT".** A field in another order, a hex width, a missing
space after an index — each produces a valid-looking JSON object with a **different leaf hash**, and
a voter's receipt would then name a ballot the record does not contain. So
[`testdata/java-ballot-vectors.json`](testdata/java-ballot-vectors.json) is emitted by
**`record/Generate --vectors`** and carries the inputs it was given **plus the strings it wrote**;
the test feeds those inputs to this writer and compares. **There is no second specification and
nothing in that file is maintained by hand** — if the generator's writer moves, the vector is
re-emitted and this file follows.

**It was perturbed to prove the check bites**: deleting the one space in `[0, {…}]` fails the byte
comparison and the test prints the offset of the first difference, which is the only readable way to
diff fifty thousand characters.

**WHAT IT REFUSES RATHER THAN DEFAULTS**, because each default would answer a question by accident:
a ballot with no `object_id`, `style_id`, `state` or `timestamp`; a `state` outside `CAST`/`SPOILED`;
two contests at one `sequence_order` (the limit proof is bound to it); a limit proof without a branch
per value in `[0, R]`; a hash passed as a **hex string** where a `BigInt` belongs; a cross-list proof
over no lists, since an absent proof is **one** ballot-field part and never an empty second one.

### Two of those fields were QUESTION 70 — raised by this refusal and DECIDED 2026-12-01

**The `object_id` is the confirmation code and the `timestamp` is one constant per election.** Omit
`objectId` and this file writes the code — already unique by step 7's check and already the name of
the file the record publishes — and a caller passes one only to **reproduce a record whose generator
assigned its own**, which is what `java-ballot-vectors.json` is and why it is not simply forced. **An
empty one is still refused**, because a caller that passed one meant to pass something.

**`castingTimestamp(window)` is the only sanctioned source of the time**, reading the sealed window's
`casting_opens_at`. **THE UNIT IS THE TRAP**: the window is stored in **milliseconds** (*"because
that is what a service compares a clock against"*) and the 1.91 field is **seconds**, so the
conversion lives in one named function rather than at each call site. Neither third-party verifier
reads the field — MITRE's submitted-ballot model has three fields — **so the unit is a declaration
this project makes**, which is exactly why it must be written down once.

**The fact that made the question answerable is about the log and not about privacy policy: the order
is already public.** A leaf index is monotone and published, so a per-ballot clock protects no
sequence that was ever secret; what it adds is a wall-clock join to anything that observed the voter.
[`../docs/DISCLOSURE.md`](../docs/DISCLOSURE.md) §2 now says that in those terms, and
[`../docs/THE-DATA.md`](../docs/THE-DATA.md) §4a records that the claim is **mechanised** here rather
than promised — a client cannot stamp its own clock by omitting the field, because omission is a
refusal.

### THE BUG IT FOUND, and it would have been silent

**`ballot.js`'s `encryptBallot` bound every contest's selection-limit proof to the contest's
POSITION, where the record publishes its `sequence_order`.** The proof hashes that index
(`docs/CROSS-LIST-PROOF.md` §5), so the first contest's proof was taken under `0` while the record
says `sequence_order: 1`. **The client's own self-check passed, because it verified with the same
wrong number** — the disagreement would have appeared only in a third party recomputing the
challenge from the published record, where **every contest's limit proof would have been refused**.
For a manifest whose sequence orders are not `1..n` it is not even a constant offset.

**Corrected 2026-12-01**: `contests()` carries each contest's and selection's `sequence_order` and
**refuses a manifest that omits one** — it used to fall back to `0` for sorting, which was harmless
until the number became what a proof is bound to — and `encryptBallot` passes it as the index. Two
assertions pin it: the proof verifies under the manifest's number and **does not** verify under the
position.

### ~~What this still does not make~~ — BUILT THE SAME DAY: the cross-list guard

**`ballot.js` now calls the `"90"` construction**, so **an open-list ballot can be fully formed in a
page**: `listBlocks`, `proveCrossLists` and `verifyCrossLists`, with the second framed part written by
`crossListJson` above. The section below is what it does and what it refuses.

## The cross-list guard in the browser — added 2026-12-01

**The one step ElectionGuard declines to define**
([`../docs/CROSS-LIST-PROOF.md`](../docs/CROSS-LIST-PROOF.md)), and without it a Latvian-shaped ballot
is not well formed under our own reading: **every proof the specification does define accepts a ballot
whose candidate marks lie on a list the voter did not vote for.**

| | |
|---|---|
| `listBlocks(manifest)` | the blocks, read out of the `object_id`s the way `CrossListCheck` reads them from a published record |
| `proveCrossLists(…)` | one proof per block, `{bound, lists}`, ready for `crossListJson` |
| `verifyCrossLists(…)` | the same proofs **from the ciphertexts alone**, which is a checker's work rather than the prover's |

**THE DIVERGENCE FROM THE GENERATOR IS DELIBERATE AND IT IS ONE LINE.** Where
`record/Generate.proveCrossList` claims `0` for an out-of-range value — which is how
`--cross-list-violation` produces a wrong record on purpose — **this refuses.** A client that claimed
`0` would prove something false about marks the voter made, and the voter is the only party who can
resolve it: the same stance as `refusal`. **A declared blank still proves**, at `u = 0`.

**It also refuses** a block with no list selection to guard it against (the guard is built from that
one ciphertext), blocks of **different sizes** (the record publishes **one** `bound` beside the list
array, so unequal blocks could not be read back), a block of zero, and a bound that breaks `(X.0)`'s
soundness condition `4n < q`.

### How it is checked, and why the nonces are not in the vector

**`java-ballot-vectors.json` carries the Java's real cross-list proof and NOT the nonces it was taken
under**, because a vectors file holding them would hold the means to decrypt that ballot. So the proof
is not reproduced here — **it is verified here, from the ciphertexts alone**, which is exactly what
`CrossListCheck` does over a published record. **If this client assembled the block differently, took
the index from somewhere else, or built the guard the other way round, the Java's own proof would not
verify.** Nothing else in the suite pins the *assembly*.

**Three perturbations prove the checks bite**: shifting the list index by one fails three of them; one
ciphertext of the block moved by `G` fails the verification; and **the same proof verifies with the
block reversed**, which is the claim `listBlocks` makes when it sorts by `sequence_order` where the
Java reads file order — the guard is a product and the value a sum, so order cannot matter, and if it
did the two readers would disagree on every open-list ballot.

**AND THE ELECTION KEY WAS MISSING FROM THE VECTOR AT FIRST**, which is what a vectors file is for:
the guard's challenge hashes `K` and nothing else in that file carried it, so the first run verified
under the wrong key and failed. `--vectors` now emits it.

**`ballot.html` builds it too** when the manifest has blocks, and **says so when it does not** — none
of the four sample parameter sets is open-list, so pointing the page at one leaves the row reading *no
list blocks in this manifest* rather than leaving a reader to assume a proof was built.
