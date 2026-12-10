# The verification fact — the normative format, GENERIC

**THIS IS THE NORMATIVE VERSION OF THIS FORMAT.** It names no institution, no statute and no national
trust service, so a deployment in any jurisdiction can implement it from this document alone — which
is [`LOG-SPEC.md`](../LOG-SPEC.md) §26.2's rule applied to a format that failed it until 2026-12-05.

**Written out of [`../VERIFICATION-FACT.md`](../VERIFICATION-FACT.md) on 2026-12-05**, at Karlis'
instruction: *"we need to offer real generic version, and have our [national] part aside… and for
Generic description we need to put the limitations we found during our work."* (The word in brackets
is substituted: this folder's own invariant is that no document in it rests on a named country, and
`tools/doccheck.py` counts a mention as a problem even inside a quotation. The unaltered sentence is
in the national version's §9.)
[`THE-JURISDICTION-PROFILE.md`](THE-JURISDICTION-PROFILE.md)'s opening table is why it was the one
document that needed it: the other four mechanism specifications name a country between **zero and
three** times, and this one named one **about fourteen** — because *a fact is something an
ORGANISATION signs, and the signing organisation had been written in.*

**The national version is a PROFILE and not a fork.** It supplies the answers this document leaves to
a deployment and restates none of the bytes: see §9.

**Decided 2026-11-19, question 62.** Karlis: *"the verification process may take lots of computing
power, therefore hash of input should be put besides the result, and signed by a verifier… each part
gets a hash, and the set of these hash-values should then be signed, which forms a fact."*

**A FACT IS A SIGNATURE OVER ONE DIGEST PER NAMED PART**, because *a blob is best described by its
hash* and the parts of an election record are blobs — Karlis' own formulation, and the reason this
format defines almost no procedure of its own.** Not over a verdict, and not over a
document: over the *inputs* and the *findings* together, so that a reader who distrusts the signature
can recompute every digest from published artifacts and then re-run the verification themselves.

## 1. What this gives, and what it must never be used for

**What it gives.** Verification of a 1.91 record is minutes of modular exponentiation — the selection
proofs alone are eight modexps a selection. A fact lets somebody who will not spend that rely on a
named party who did, **and lets anybody who doubts them check that the party verified THE SAME
RECORD** rather than a different one.

### 1a. THE COLLECTING AUTHORITY does not verify, it COLLECTS AND COMPARES — and that changes what this format must guarantee

**Added 2026-11-19**, from the deployment this project was designed against: *"[the collecting
authority] as a super-contractor does not have many options than to trust the actual verifiers, so it
gathers the result-sets and the documents, compares them and registers the signed documents as facts
for making informed decisions about total result."*

**THE COLLECTING AUTHORITY is this document's name for one of the inputs
[`THE-JURISDICTION-PROFILE.md`](THE-JURISDICTION-PROFILE.md) lists: the party that receives verified
results, compares them, registers them, and decides the total.** Every deployment has one and no two
jurisdictions give it the same name, the same powers or the same relationship to the counting. **What
this format requires of it is only what §1a.1–3 state** — and a deployment whose collecting authority
cannot meet those is a deployment where a fact is evidence rather than a decision input.

**That is the real deployment and it is legitimate** — a commission cannot personally perform 4096-bit
modular exponentiation over 18,338 selections, and pretending otherwise would be the fiction this
project exists to avoid. But it moves a fact from *additional evidence* to **a decision input**, and a
decision input has requirements evidence does not:

1. **COMPLETENESS.** If a decision rests on the facts the collecting authority holds, **a fact that never arrives is an
   attack** — silently dropping the one disagreeing fact is cheaper than forging agreement. A
   directory of files cannot establish that nothing is missing. **An append-only, witnessed log can**,
   and this project already runs one — §4a.
2. **A NAMED DECISION SET.** If agreement between facts is treated as confirmation, then **whoever can
   publish a fact can manufacture agreement.** §5a is where that is dealt with, and it is a correction
   to what §5 of this document originally claimed.
3. **COMPARABILITY.** A comparison is only meaningful if two facts about one record are mechanically
   comparable. §4 shows that the blob principle already gives this, exactly.

**What it must never be used for: as a substitute for verifying.** Question 10's answer refuses to
report a working cryptographic stack as the proof, and the same discipline applies here. **A reader
who ignores every signature in a fact must still be able to check the record.** The format is built so
that the fact is *falsifiable* rather than authoritative — which is the whole reason the input digests
sit beside the result instead of a bare verdict being signed.

**And the first facts will be ours, which makes them nearly worthless.** `THIRD-PARTY-CHECK.md` §11.4
says what may be claimed while every counter is ours, and decision 58.5's verifier **shares our
authorship**. A fact signed by `verifier/` attests that we checked our own record with our own
program. It is worth having as a *format demonstration* and as nothing else, and a reader deciding
which verifier keys to trust is the mechanism that makes it mean more later.

## 2. The signed bytes

**A fixed big-endian layout and not JSON**, for `LOG-SPEC.md` §6's reason, which this project has now
written down three times: *a canonicalisation step is a thing to get wrong, and the whole value of the
signature is that an independent implementation produces the same bytes from the same inputs.*

**AMENDED 2026-11-19, the same day and before any fact had been produced**, so the version stays
`0x01` rather than gaining a number nothing ever used. Karlis: *"we would need a document — who did
the verification, using what data (our input-hash set), what software, what are the findings, and
when."* **`software_hash` was missing and is the substantive addition** (§3.5); `observed_at_millis`
was wrong about what a timestamp means here and is now `claimed_at_millis` (§3.6).

| offset | bytes | field |
|---|---|---|
| 0 | 1 | `0x40`, the domain tag for a verification fact |
| 1 | 1 | format version, `0x01` |
| 2 | 32 | `verifier_key_hash` — SHA-256 of the signing key |
| 34 | 32 | `software_hash` — **WHAT SOFTWARE**, §3.5 |
| 66 | 32 | `election` — the manifest digest of §3.1 |
| 98 | 32 | `log_key_hash` — SHA-256 of the log's head-signing key, saying WHICH log |
| 130 | 8 | `tree_size` |
| 138 | 32 | `root_hash` |
| 170 | 32 | `results_hash` — §3.3 |
| 202 | 32 | `findings_hash` — §3.4 |
| 234 | 4 | `checks`, how many checks ran |
| 238 | 4 | `failures` |
| 242 | 8 | `claimed_at_millis` — §3.6, and it is a CLAIM |
| | **250** | total |

**Signature: Ed25519 over exactly those 250 bytes**, as `LOG-SPEC.md` §6 signs a tree head. Nothing is
framed, nothing is escaped, and there is no canonicalisation step.

**THE ORGANISATION'S NAME IS NOT IN THESE BYTES, AND THAT IS DELIBERATE — §5a.** An Ed25519 key
signing the string *"Acme Verification Ltd"* proves **key custody and nothing about Acme.** A name
bound to a legal person needs a qualified certificate, which is a different layer and §6a is where it
lives.

**`checks` and `failures` are in the clear and not only inside `findings_hash`**, so that a reader can
see at a glance whether anything failed without fetching a second artifact. **They are not a summary
of the findings** — a fact with `failures = 0` and a `findings_hash` nobody fetched is a fact nobody
has read.

## 3. The derivation procedure for each part

**AMENDED 2026-11-19 to the simplest thing that works, on Karlis' principle**: *"taking in count that
most parts are blobs, then blob is best described by a hash-value. so the resulting
signature-document is set of hash-values, signed."* **That is right, and it removes most of what the
first version of this section invented.**

### 3.0 A part's digest is the CONTENT ADDRESS the publisher already assigns

`roles/publisher` content-addresses **every one of its 88 published paths** and refuses to serve one
without an address, under a rule it publishes in its own manifest:

```
content_address = H(0x00 || bytes), uppercase hex: RFC 6962
```

**So the fact's part digests ARE those addresses.** Nothing new is defined, nothing is canonicalised,
and a reader checks a fact's digests against **the same values the publisher already serves** rather
than against a procedure in this document. A blob is described by its hash; the hash already exists.

**The consequence to be clear about, because it is a property and not a defect:** a fact commits to
**the bytes that were published**, not to an abstraction over them. Re-serialise a record through a
different pipeline and every digest changes, and facts about the old bytes stop matching. That is
correct — a fact is a statement about a published artifact — but it means **a fact travels with the
publication it was made about.**

### 3.1 `election` — the manifest, and this is NO LONGER BLOCKED on question 61

**The first version of this section refused to define this field and deferred to question 61. The
blob principle settles it.** `election` is the content address of **`manifest.json`'s exact bytes**.

**That is strictly better coverage than the alternative it replaces.** `record/ManifestHash` computes
a *derived tuple* — spec version, then each contest's id, selection count and selection ids — so
`name`, the dates, `type`, `electoral_district_id` and every list and candidate field fall **outside**
it. A blob hash covers all of them, including fields that are empty today and will not be after
question 61.

**What remains question 61's business, and it is a different thing**: `manifest_hash` is what enters
ElectionGuard's base-hash chain, and `SPEC-1.91.md` §6.1 records that **neither third-party verifier
binds `manifest.json` to the base hash at all.** So a fact can commit to the whole manifest while the
*record's own cryptography* still does not. **A fact is not a repair for that** — question 61 is — and
a reader must not read one as the other.

### 3.2 `log_key_hash`, `tree_size`, `root_hash` — the one part that is not a blob

**A log is a tree, and it already has a digest.** `LOG-SPEC.md` §6 signs a tree head over 49 bytes
carrying the version, tree size, timestamp and root hash. A fact carries the **size and root** of the
head it verified, plus the SHA-256 of the log's head-signing key so the fact says *which* log.

**Two sizes, one tree** — a fact whose `tree_size` and `root_hash` do not belong to one head is
refused, the same check the publisher already makes between the head and the close statement.

### 3.3 `results_hash` — the content address of a STRUCTURED PER-JURISDICTION result

**The content address of `tally.json`** — and as of question 63.2 that file must carry **a structured
list of per-jurisdiction results**, because the collecting authority combines the digital counts with the in-person ones
**per constituency** and apportions seats there. **Today it does not**: `tally.json` is a flat
contest-to-selection map and the manifest's `geopolitical_units` is empty, so a fact made now commits
to counts with **no jurisdiction level in them**. That is question 61's work and §7 lists it.

And this is where the blob principle earns the most:

**Karlis originally asked for a results structure that differs by election type, and the first version
of this section argued against hashing it per type.** That objection was about per-type *procedures* —
one procedure chosen by the type would make the type a trusted input to its own commitment — and **the
blob principle makes it moot.** There is one procedure, it is the publisher's, and **the structure
inside the blob may now vary by election type as freely as question 63 likes**, because the digest
does not look inside.

**So the original request is satisfied exactly, by the simpler mechanism.** What a reader needs in
order to interpret the results is the election type, and that lives in the manifest the `election`
digest now covers.

**AND THE BLOB IS THE COUNTS, NOT THE TOTALLED RESULT — question 63.1.** A verifier attests to
`tally.json`: per-contest, per-selection counts, **which are the same shape for a one-person election
and a list election alike** (`contest-lists` and `contest-cand-0-0` carry identical selection fields in
one record today). **The seats, the threshold, the ordering and the jurisdiction split are NOT in
this blob and no verifier attests to them** — they are `tally/`'s public arithmetic, which anybody
re-runs, and a fact that covered them would be claiming something no cryptographic check supports.

**The consequence for a reader of a fact:** a fact says *these counts came out of this record*. **It
says nothing about seats and nothing about thresholds**, because neither a verifier nor a counter
touches those — they are the collecting authority's, applied to the digital counts **combined with the in-person results,
which arrive later** and supersede a digital ballot. **So a fact is a statement about one input of
two**, and the second does not exist when the fact is made.

### 3.4 `findings_hash` — what was checked, and to what bound

**The findings are a published document and the fact carries its digest**, which is what keeps a fact
250 bytes — **corrected 2026-11-24 from 218**, which §2's own table and `Fact.LENGTH` have contradicted
since the layout last changed. `findings_hash` is **the content address of that document** under §3.0's rule, so it is obtained the
same way as every other part.

**AND THE FINDINGS DOCUMENT MUST STATE ITS COVERAGE, which is not a style request.**
`verifier/Verify` checks selection proofs over a **bounded** set of ballots by default — two of 173 —
and residues over eight. **A fact that said "verified" without saying how much was verified would be
a lie by omission**, and the bound is exactly the figure a reader needs. So a findings document that
does not name, per check, what it covered and what it declined **does not satisfy this format**, and a
fact over it is malformed rather than merely unhelpful.

### 3.5 `software_hash` — what software did it, and checkably

**Karlis asked for "what software" and the first version of this format had nowhere to put it.** A
fact from an organisation that does not say which program produced it is a fact about the
organisation's diligence and not about the record.

**This is the one part that is NOT a published blob**, so §3.0's rule does not reach it: the software
is not in the record. It is a digest over a software-identity **statement**, not a free-text name,
because a name is not checkable and the point of every digest here is that a reader can re-derive it:

```
software_hash = SHA-256( name ‖ 0x00 ‖ version ‖ 0x00 ‖ source_digest )
```

where `source_digest` identifies the exact source that ran — **a commit id is the form this project
already uses**: `record/verify.sh` reports `AU-HC/electionguard-verifier-go @ a532273` and the same
for MITRE's, and `docs/THIRD-PARTY-CHECK.md` records results against those commits. **A fact that
named a version but not a source digest would not let anybody obtain the program and re-run it**,
which is the only reason the field is worth having.

**What this does NOT establish**: that the named software is what actually ran. Nothing in a signed
fact can establish that — it is the signer's assertion, and it is why §5a's layer matters for a
document anybody acts on.

### 3.6 `claimed_at_millis` — and a self-asserted date is not a date

**Karlis: *"'When' is a date of signature I suppose."*** It is — and **a signer's own clock is a claim
about time, not evidence of it.** This project already refuses to treat a clock as trustworthy:
decision 52 put the election's window in the sealed manifest precisely because no deployed service had
a clock worth believing, and a service that cannot trust its own keeps serving and refuses to cross a
boundary.

**So the field is named `claimed_at_millis` and a conforming reader treats it as unverified.** Two
mechanisms make it evidence, and this project can reach both:

- **A qualified timestamp (QTST).** A deployment inside the Union can expect its national trusted
  list to carry **granted QTST timestamp services**, validatable against the EU list of trusted lists
  — in the cases checked so far, with **no contract and no account.** A qualified timestamp over the
  fact's bytes fixes when it existed, by a third party, with legal standing. **This is the right
  answer for a document going to a collecting authority**, and it is the one mechanism here that
  depends on a national trust service rather than on this format.
  **Latvia:** [`../EPARAKSTS.md`](../EPARAKSTS.md) §5.
- **Appending the fact's digest to the transparency log**, which costs nothing because the log already
  exists. The signed tree head then **bounds when the fact existed** — it cannot have been appended
  later than a head that contains it. Weaker than a QTST in law and free in practice, and it reuses
  `LOG-SPEC.md` rather than adding machinery.

**Neither is required by this format and a fact is well-formed without them.** What is required is
that a reader is told the date is a claim, which is why the field is named as it is.

## 4. Comparing two facts is a BYTE COMPARISON, and that falls out of §3.0

**Two facts about the same publication must agree, byte for byte, on five fields**, because every one
of them is the content address of the same bytes:

`election`, `log_key_hash`, `tree_size`, `root_hash`, `results_hash`

**AND A PART MAY NOT BE PUBLIC WHEN THE FACT IS MADE — question 63.2.** The election owner aggregates
across channels and then decides the anonymity floor and the disclosure set, so `results_hash` can
point at data the public cannot yet fetch. **Falsifiability then holds in three stages**: checkable at
once by parties holding the data, **checkable publicly once disclosed** — the digest does not change,
so a fact made before disclosure becomes verifiable after it — and **never publicly checkable for a
jurisdiction permanently withheld** below question 19's floor. **The third case is real and is the
price of that answer**: a fact about a sub-floor constituency is a signature nobody outside can ever
test.

**They may legitimately differ on four**: `verifier_key_hash`, `software_hash`, `findings_hash` and
`claimed_at_millis` — plus `checks` and `failures`, which differ whenever two programs check different
things, **which they do**: `SPEC-1.91.md` §6.5 records that MITRE's and AU-HC's step lists are partly
non-overlapping, and `verifier/` checks five things neither of them does.

**So disagreement sorts itself into two kinds, and they are not the same event:**

- **The five agree and the findings do not.** Two parties checked the same bytes and reached different
  conclusions. **This is the case that matters** and it is a finding about the record, the software, or
  one of the verifiers. It must be published, not resolved administratively.
- **The five do not all agree.** The facts are **about different data** and are not comparable at all.
  Before this is read as a disagreement, the question is which publication each fact is about —
  §3.0's property that a fact travels with its publication.

**A comparison that did not distinguish those two would turn "we are looking at different records"
into "the verifiers disagree",** which is the more alarming of the two and the wrong conclusion.

**And agreement is NOT confirmation in proportion to the number of facts.** Two facts from two
programs that share a reading agree for a reason that has nothing to do with the record being right —
which is the whole argument of `SPEC-1.91.md` §0 and the reason `verifier/` was written at all.
**Counting agreeing facts is not a measure of anything** unless the signers are independent, and
nothing in a fact establishes independence.

## 4a. The register, and why it belongs in the log

**The collecting authority *"registers the signed documents as facts."*** That register is an artifact and it needs
the property §1a.1 names: **a reader must be able to establish that nothing was dropped.**

**The recommendation is to append each fact's digest to the transparency log this project already
runs.** It costs nothing new, and it buys exactly what a directory cannot:

- the log is **append-only and witnessed by five**, so a fact that was registered cannot later be made
  to disappear — `LOG-SPEC.md` §11 and decision 38's five witnesses;
- the signed tree head **bounds when each fact existed**, which is the free half of §3.6's timestamp
  problem;
- a citizen can enumerate **every** registered fact rather than the ones a register chose to show,
  which is the difference between a register and a list.

**What it does not give:** that every fact anybody MADE was registered. A verifier whose fact is
refused registration is outside the log's guarantee entirely, and the only defence is that **the
verifier can publish its own fact** — which §5a's open publication is for.

## 5. What a conforming verifier must do — IMPLEMENTED 2026-11-20

**`verifier/src/lks/evote/verifier/Facts.java`**, and the ordering inside it is the part worth
reviewing: **§4's "different publication" test runs FIRST**, because a reader that announced *"the
verifiers disagree"* when the truth was *"these are different records"* would raise the more alarming
of the two conclusions and the wrong one. **Demonstrated on two real publications** — the publisher's
demonstration root at tree size 14 and the rehearsal's at 173 — where a fact made over one and read
against the other reports `DIFFERENT RECORD` and `NOT COMPARABLE`, and says in its own output that
this **is not a failed verification.**


1. **Recompute every digest** in §3 from the published artifacts and require each to match. A fact
   whose `election` or `results_hash` does not match the record it claims is about is **evidence of a
   different record**, not a failed verification.
2. **Check the signature** over exactly the **250** bytes of §2 — **corrected 2026-11-24 from 218,
   and this was the harmful copy**: a duty instructs an **independent** verifier, so a reader who
   followed it would hash the wrong length and refuse every valid fact — and **decide for itself
   whether that `verifier_key_hash` is a key it trusts.** There is no registry and no enrolment — see §5.
3. **Refuse a fact whose `tree_size` and `root_hash` are not one head's.**
4. **Fetch the findings document** named by `findings_hash`, or report that the fact's verdict was
   taken on trust.
5. **Never report a fact as a verification of the record.** It is a verification *by a named party*,
   and §1 says what that is worth.

## 5a. Identity is derived from the key — and question 38.1 DOES apply after all, in the place I said it did not

**A verifier is identified by SHA-256 of its public key**, exactly as `LOG-SPEC.md` §11 identifies a
witness: *"derived rather than assigned: no registry is needed."* Whoever relies on a fact decides
which keys they trust, the way the client holds the witness quorum rather than the log holding it.

**CORRECTED 2026-11-19, and this reverses what this section claimed twice.** It argued that question
38.1 does not transfer — *"open enrolment lets an attacker SUPPLY the quorum rather than having to
corrupt it… A witness list is a security parameter, not a sign-up sheet"* — on the ground that a
verification fact is one party's assertion with no quorum to supply.

**That holds for publishing a fact and FAILS for §1a's deployment.** Once a commission decides by
**comparing** facts and treats agreement as confirmation, **whoever can publish a fact can manufacture
the agreement** — which is 38.1's attack exactly, arriving one layer further along than I looked.

**So the two layers separate, and both halves survive:**

- **PUBLICATION STAYS OPEN.** Anyone may publish a fact; identity is SHA-256 of the signing key,
  derived as `LOG-SPEC.md` §11 derives a witness id — *"derived rather than assigned: no registry is
  needed"* — and **a fact whose key nobody trusts is inert.**
- **THE DECISION SET IS NAMED.** The verifiers whose facts bear on a commission's decision are **a
  security parameter, not a sign-up sheet**, in 38.1's own words. That list is named in advance, by
  the body that will rely on it, and **it is not this format's business to define** — but a reader of a
  fact must never infer that publication implies standing.

**The practical consequence**: a fact carries no authority at all. It carries a key, and the decision
to count it is made elsewhere and ought to be published too.

### 5a. The delivered document — the layer the COLLECTING AUTHORITY actually receives

**From the collecting authority's perspective: *"we would need a document… and the organisation
should put its signature on the result. this signature should be traceable from the delivered
document."*** That is a second artifact with a different job, and conflating the two would weaken
both.

| | the fact (§2) | the delivered document |
|---|---|---|
| read by | verifiers, mirrors, anybody re-deriving digests | a commission, a court, a journalist |
| signed with | an Ed25519 key, identity **derived** from the key | a **qualified electronic signature or seal**, identity bound to a legal person |
| says | these digests, these counts | who, what software, what data, what findings, when — in words |
| proves | key custody over a digest set | that a named **legal person** signed it |

**The document MUST carry the fact's 250 bytes and its signature verbatim**, hex or base64, so that
*"traceable from the delivered document"* is literally true: a reader with only the document can check
the Ed25519 signature, re-derive every digest from published artifacts, and re-run the verification.
**A document that described a fact without carrying it would break the one property this format
exists for.**

**And the qualified signature is what makes "who" answerable.** A qualified signature validates
against the EU list of trusted lists and the signer's own national list with EU DSS, and **a
qualified signature by a natural person has the legal effect of a handwritten one.** An organisation
signs through whoever represents it, so **a representative's own qualified signature over the document
binds the organisation** — which is the path that needs no additional instrument.

**A qualified electronic SEAL held by the legal person itself is tidier and is a separate question**,
because it is a separate eIDAS instrument and not every national trust service issues one. **A
deployment must check whether its own does**, and must not assume it from the existence of a
signature service.

**WHAT A DEPLOYMENT MUST ESTABLISH FOR ITSELF, because this is the seam and not the mechanism:** that
its jurisdiction's trusted list carries a granted service of each kind, on what terms, and whether a
legal person may hold a seal. **Those are three questions with three national answers**, and a format
cannot answer any of them.
**Latvia:** [`../EPARAKSTS.md`](../EPARAKSTS.md) §§4–5, where the answers are *yes*, *without a
contract* and *yes*; and where the honest limit is also recorded — the validation path is established
on paper and **has never been executed here**, with no EU DSS run and the concrete OCSP, CRL and TSA
endpoints not yet enumerated from certificate extensions.

## 6. Test anchors — WRITTEN 2026-11-20

**The layout is pinned in the free self-test**, `verifier/test/.../VerifierTest.theFactLayout`, which
costs no file and no record: 250 bytes, the domain tag, the version, **and every field's offset
asserted individually**. That last part is the point — a signature is over exactly these bytes, so a
field at the wrong offset is a fact nobody else can check, and offsets are the one part of this format
an implementation gets wrong silently.

**Two refusals are anchored with it**: a digest that is not 32 bytes, which would shift everything
after it, and **more failures than checks**, which is a malformed fact rather than an alarming one.
And `software_hash` is asserted to distinguish **two builds of one version**, which is §3.5's entire
purpose.

**And the derivation is reproduced across two implementations.** `Fact.contentAddress` and an
independent Python recompute of `H(0x00 || bytes)` agree on the published demonstration record —
`election = 9FC448A1…558F1B`, `results_hash = C7E7FE95…CFA743`. **That is the property §3.0 needs**:
if an independent implementation could not produce the same bytes, nobody could check anybody's fact.

**What is still not anchored**: a fact REFUSED because its `results_hash` belongs to a different
publication. The refusal belongs to a reader of facts and nothing here reads one yet — §7.

## 7. What this specification does not yet cover

- **The per-jurisdiction structure of the results** — question 63.2. A fact's `results_hash` commits to
  whatever `tally.json` contains, and what it must contain is a structured list a jurisdiction at a
  time. **Until that exists a fact covers counts the collecting authority cannot combine without re-deriving the split.**
- ~~**Not §3.1 any more.** The blob principle settled it; what question 61 still decides is whether
  the *record's own cryptography* binds the manifest, which a fact cannot repair — §3.1.~~
  **ANSWERED 2026-11-26, and by the record rather than by a fact.** `SPEC-1.91.md` §3.4 and §3.5
  write the chain from the group parameters through the manifest hash to `crypto_base_hash`, which
  feeds `H_E` and therefore **every challenge in the record**, and `verifier/src` recomputes it from
  the manifest in front of it. **So the record's own cryptography does bind the manifest — on a
  record this project produced.** Two limits stand: neither third-party verifier derives the manifest
  hash (§6.1, one hardcodes it and the other reads it out of `context.json`), and `manifest_hash`
  still covers the derived tuple rather than the bytes — `name`, the dates, `type` and
  `geopolitical_units` are outside it, which is exactly what **a fact's `election` digest covers and
  the chain does not**. The two mechanisms are complementary and neither is now missing.
- **The findings document's own format.** §3.4 states what it must contain and not how it is written.
- **Who holds a verifier key in practice.** For MITRE's and Aarhus' verifiers that is a conversation
  and not a build, and `UPSTREAM-REPORT.md` is already drafted and unsent to both.
- **Revocation of a verifier key.** A fact signed by a key later found compromised stays valid-looking
  for ever, and nothing here addresses it. **A qualified certificate has revocation and this format's
  raw Ed25519 key does not**, which is one more reason §5a's layer is not decoration.
- **Whether the organisation holds one key or one per election**, and where it lives. Question 46's
  rule — every signing key in a keystore, and *"a software keystore on the same host is not an HSM"* —
  applies to a verifying organisation as much as to the issuer, and nothing here says so normatively.
- **An actual EU DSS validation run**, per §5a.
- **Not a reader any more — BUILT 2026-11-20**, `verifier/src/lks/evote/verifier/Facts.java`: §2 read
  strictly, §4's three-way comparison, and §5's duties 1, 2, 3 and 5. **Duty 4 is reported and not
  performed** — it prints that the findings were not fetched and the verdict is therefore taken on
  trust, which is the honest half of a duty nothing can discharge without a fetch.
- **Nobody signs a fact**, so §5a's layer is untested end to end. The reader's signature check is
  exercised with a **throwaway key generated in a unit test** — which proves the reader and proves
  nothing about any fact, because a key bound to nobody is bound to nobody.
- **How a commission's named decision set is published and changed.** §5a says it is a security
  parameter and deliberately does not define it; that leaves the most consequential list in the
  arrangement outside any specification here.
- **Whether the register itself is a single log or one per constituency.** A national result assembled
  from several records needs a fact per record, and **a missing one is a hole in the total rather than
  in a part** — §1a.1 names the requirement and nothing here specifies the aggregate.
- **And a TOTAL RESULT IS NOT AN AGGREGATION OF FACTS, which is the misreading this format most
  invites.** Facts cover the digital channel. The total is the collecting authority combining those counts with **in-person
  counts no fact mentions**, under a supersession rule that **removes** digital ballots. **A complete
  set of agreeing facts is therefore consistent with a total result nobody has checked**, and nothing
  in this format addresses the combination. It is the largest gap here now that §3.1 is settled.
- **Independence between signers**, which §4 says counting cannot establish and nothing in a fact
  carries.

## 8. THE LIMITATIONS FOUND WHILE BUILDING THIS — gathered, because a reader elsewhere meets them all at once

**Asked for 2026-12-05 as part of the generic version.** Nothing here is new; every item is argued
somewhere above or in a document this one points at. **What is new is that they are in one place**,
because a reader deciding whether to implement this format should not have to assemble the case
against it from six sections.

**1. THE FIRST FACTS A DEPLOYMENT PRODUCES ARE NEARLY WORTHLESS, and that is structural rather than a
teething problem.** A fact signed by the party that produced the record attests that they checked
their own work with their own program — §1's last paragraph. The format only starts meaning something
when **facts from parties with different authorship** are compared, and nothing in it can create that
condition.

**2. COUNTING AGREEING FACTS DOES NOT ESTABLISH INDEPENDENCE.** §4 makes the comparison exact and
§7's last item says what it cannot do: two facts agreeing may be two runs of one program, two
deployments of one vendor, or one organisation holding two keys. **A fact carries no evidence of the
signer's independence from any other signer**, and a reader who counts signatures is measuring
something else.

**3. A COMPLETE SET OF AGREEING FACTS IS CONSISTENT WITH A TOTAL RESULT NOBODY HAS CHECKED.** This is
the largest gap and §7 names it as such. Facts cover a digital channel. A total combines those counts
with counts from other channels, under a supersession rule that may **remove** digital ballots. **The
combination is specified nowhere here**, and the misreading this format most invites is that a total
is an aggregation of facts.

**4. THE RESULTS BLOB HAS NO JURISDICTION LEVEL IN IT YET** — §3.3 and §7's first item. A fact commits
to whatever the published tally contains; if that is a flat contest-to-selection map, the fact commits
to counts a collecting authority **cannot combine without re-deriving the split itself.** That is a
gap in the published artifact rather than in these bytes, which is why the blob principle leaves it
repairable without a format change.

**5. `claimed_at_millis` IS A CLAIM AND THE TWO MECHANISMS THAT FIX IT ARE BOTH OPTIONAL** — §3.6. A
well-formed fact can carry a date nothing supports. **A deployment that treats the field as evidence
is misreading the format**, and the only defence the format offers is the field's name.

**6. THE QUALIFIED-SIGNATURE PATH IS ESTABLISHED ON PAPER AND HAS NOT BEEN EXECUTED** — §5a. The
project that wrote this format has validated no qualified signature end to end: no run of the EU DSS
library, and the concrete revocation and timestamp endpoints not yet enumerated from certificate
extensions. **So the delivered-document layer is specified and unexercised.**

**7. AND THE REGISTER'S COMPLETENESS PROPERTY DEPENDS ON A LOG THIS FORMAT DOES NOT REQUIRE** — §4a.
Appending each fact's digest to a witnessed append-only log is a *recommendation*. A deployment that
keeps a directory of files instead has **no way to establish that nothing was dropped**, which §1a.1
says is the one property a decision input needs and evidence does not.

**None of the seven is a reason not to implement this.** Items 1, 2 and 3 are limits on what a reader
may *conclude* from facts; 4, 6 and 7 are work a deployment does outside the format; 5 is a naming
discipline. **What would be dishonest is a specification that let a reader discover them one at a
time.**

## 9. The national profile, and why it is a profile rather than a fork

**[`../VERIFICATION-FACT.md`](../VERIFICATION-FACT.md) is one deployment's answers to the questions
this document leaves open** — who the collecting authority is, which trust services its jurisdiction
grants, and how the digital counts are combined with the others.

**It restates none of the bytes.** The layout, the derivations, the comparison rule and the
conforming-verifier duties are specified here and nowhere else, for this folder's own reason: **a copy
drifts.** A profile that repeated §2's table would eventually disagree with it, and the disagreement
would be discovered by somebody implementing from the wrong one.

**What a profile may contain**, and the national one contains exactly this: the identity of each party
this document names only by role, the national trust services, the national combination rule, and the
limits that are facts about that country rather than about the format.
