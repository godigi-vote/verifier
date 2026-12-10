# Who may see what

**Settled 2026-11-10 (question 19).** The instruction was: *data is reachable, but reachable only to
specified parties* — each voter gets their own `vote_id` and may overrule their ballot until the
doors close; the list of voters who applied is seen by **election commission specialists only, in
one separate system**; the list of votes is seen by the commission and cannot be traced back to a
voter.

**The tiering instinct is right, and applying it to the wrong column would destroy the project's
own goal.** This document separates the two columns so that cannot happen by accident.

## 1. The conflict, named before it is resolved

**End-to-end verifiability means *anyone* can check the tally from the published record.** If the
record of votes is visible only to the election commission, then the guarantee a voter has is "the
commission looked and says it is fine" — which is precisely the sentence this project exists to
defeat: *"'trust me' is not evidence"* ([`THE-OBJECTION.md`](THE-OBJECTION.md) §2.2).

Restricting the evidence would also collapse four of the five rows in
[`THREAT-MODEL.md`](THREAT-MODEL.md) §4 — software independence, voter-verifiable ballots,
contestability and auditing all require a record someone outside can read — and it would make
decision 5's first milestone unachievable, because a verifiable core nobody may verify is not one.

**The resolution is that restriction and secrecy apply to different things.** Publishing an
encrypted ballot discloses nothing, because it is encrypted. Publishing a proof discloses nothing,
because that is what a zero-knowledge proof is for. **What must be restricted is the
identity-bearing register of who applied — and that is exactly what the instruction said to
restrict.** So nothing in the instruction is lost; only its scope is pinned down.

## 2. The tiers

### Public — to anyone, with no account and no permission

- the election parameters, the public key, and the guardian set with its threshold
- **every encrypted ballot**, with its well-formedness proof
- **the ORDER the ballots were logged in, and NOT the time any one of them was formed** — question
  70, 2026-12-01. A leaf index is monotone and published, so the sequence is public and checkable;
  the ballot's own `timestamp` field is **one constant per election** (the sealed window's
  `casting_opens_at`), so it carries nothing about one voter. **A real per-ballot instant would be a
  wall-clock join** to anything that observed the voter — a station queue, a network log — and the
  count needs none. **Neither third-party verifier reads that field at all**: MITRE's submitted-ballot
  model has three fields, `object_id`, `code` and `contests`
- the set of credentials that cast a ballot — random values (decision 12), so this is a list of
  nothing in particular
- **the tally and its decryption proof**
- **the anonymity set size for every published tally** (§4)
- **the number of credentials issued, nationally.** One number, leaking nothing, and **the only
  thing that makes stuffing by the *issuer* visible** — an excess shows against the ballots cast and
  against the register's count of who authenticated
  ([`THREAT-MODEL.md`](THREAT-MODEL.md) §9.4). **Not per jurisdiction**: question 19's floor applies,
  because a count of three in a *pagasts* is an identifier.

  **THAT NUMBER DID NOT SURVIVE A RESTART UNTIL 2026-11-17, which was a hole in exactly the claim
  this bullet makes** — found by implementing question 46 and writing a check that asserted the wrong
  thing. The issuer's published count and its spent-voucher set were **in the daemon's memory**, so a
  restart did not merely permit a double-spend: it made the double-spend **invisible in the number
  this bullet relies on to detect it.** The keystore fixed the *key*; the count is derived state and
  needed a tier that could hold it.

  **CLOSED THE SAME DAY by building the issuer's web tier** ([`../roles/issuer/`](../roles/issuer/README.md),
  port 8083, database `evote_issuer`): Postgres holds the spent-voucher set and the cumulative count,
  both are replayed into the daemon at the web tier's start, and the service **exits rather than
  serves** if its table and the daemon disagree. The check stages a restart of *both* tiers and the
  two assertions that used to record the failure now require the fix — the spent voucher is still
  refused, and the published figure is the sum across restarts rather than the session's. **One
  failure window is left and the direction was chosen deliberately**: the spend is committed before
  the signature exists, so a process dying in between burns a voucher and **over-reports by one**,
  which shows against the ballots cast. The other order would lose the record of a credential already
  in a voter's hands — a double-spend invisible in this number, which is the failure the tier exists
  to remove.
- the verifier's source code, and the published record in a form it can consume
- **any disagreement between the independent counts** — which implementations differed, and where:
  which candidate, which list, and the value each produced. **Decision 33, 2026-11-17.** It is public
  for the reason question 27 gives about the twenty-sessions attack: evidence produced when accused
  reads as a rebuttal, and a disagreement explained after a declaration reads the same way. **A
  disagreement halts the declaration**, so this is published *instead of* a result and not beside
  one — and it names no voter, because a count names no voter

**Why this is safe:** none of it is readable as a vote, and all of it is necessary to check the
result. **Why it is required:** without it the system has no evidence, only assurances.

### Election commission only — in a separate system

- **the list of persons who applied and were issued a credential.** Identity-bearing, and the only
  identity-bearing dataset in the design.
- the ETVR participation marks, which are the register's data and not this project's to publish

**This is the instruction's "one separate system", and it is correct.** The separation is also what
makes [`THREAT-MODEL.md`](THREAT-MODEL.md) §7.4 true: the component keyed by entitlement holds no
credential, and the component keyed by credential holds no identity. **Neither holds both halves,
and that is a deployment property that has to be checked rather than intended.**

### Held under custody — revised 2026-11-10, and **empty in the built chain as of 2026-11-14**

**A fact about the code, recorded here because it bears on this tier and is not a decision to
reverse on its own.** Nothing in the implemented chain holds a voter↔ballot link, and no component
needs one. [`../credential/`](../credential/README.md)'s register holds three things — the people,
the set of `personas kods` served, and the set who voted in person — and **no credential and no
ballot**; the issuer blind-signs and retains nothing; the in-person override works by the voter
revoking their own credential (question 20's Reading 1). **So there is nothing to place under
custody, and the three office-holders of question 24 would convene over an empty set.**

**That does not settle question 24**, which was decided deliberately and for reasons outside the
cryptography — a link under institutional custody was accepted as the price of an override that
does not depend on the voter cooperating. **What it says is that the artifact is currently stronger
than the decision**, and that the gap should be closed in one direction or the other rather than
left to be discovered: either the decision is revisited against what was built, or the built chain
is missing a mechanism the decision requires.



**This tier previously read "held by nobody, by construction" and it no longer can.** Question 24
was decided in favour of a link that exists under institutional custody, with three authoritative
office-holders responsible for secrecy and the police holding the secret part
([`THREAT-MODEL.md`](THREAT-MODEL.md) TA-10, TA-11).

- **the voter↔ballot link** — **exists**, assembled only through the custodial process
- **the voter↔credential link** — the issuer still blind-signs a value it never sees (decision 13),
  so *the issuer* cannot reconstruct it. **This is now defence in depth rather than a guarantee**:
  it raises the cost of assembling the link without removing the possibility.

**What this costs against the statutory model.** The earlier version of this document claimed to be
stronger than *Vietējo pašvaldību referendumu likums* Art. 20(6), which separates ballot from
identity only **after** the count ([`THE-REGISTER.md`](THE-REGISTER.md) §3). **That claim is
withdrawn.** The design is now the same kind of thing as the statute — a retained link with rules
about who may use it — differing in degree rather than in kind: the link is split across isolated
systems and its use is procedural rather than incidental to counting.

### Held in MEMORY by the identity role, and it is new — 2026-12-05, question 78

**This tier did not exist in this document until 2026-12-05, and the reason to add it is that
decision 11's wording changed.** That decision says the identity role **retains nothing about who
authenticated, not even a log line**, and it is quoted in that form in
[`THE-DPO-LETTER.md`](THE-DPO-LETTER.md). After question 78 the honest wording is:

> **it retains nothing about WHO — a set of numbers it minted, in memory, for the length of a
> challenge's life.**

**What is held, exactly.** `roles/identity`'s signing daemon mints a 32-byte random **challenge** on
request and keeps it until it is spent or expires — at most two minutes, at most 4,096 outstanding,
**in process memory and in no database and no file.** Presenting an assertion spends it, which is
what makes an intercepted assertion worthless rather than merely stale.

**WHY THIS IS NOT A RECORD ABOUT A PERSON, and the distinction is the whole of why the answer was
acceptable:**

- **A challenge is invented by that process, not derived from anybody.** It comes from a
  cryptographically secure random source, it is never joined to an identity code, and **it is
  fetched before anybody has been identified at all** — the endpoint takes no credential because
  there is nothing yet to authenticate.
- **So nothing in that set would tell a reader who authenticated, how many people did, or whether
  any particular person did.** An outstanding challenge means somebody *asked for one*.
- **AND THE ALTERNATIVE WOULD HAVE BEEN A RECORD ABOUT A PERSON.** Question 78's option (b) was a
  spent set of **assertion hashes**, which are derived from identity codes — a membership test over
  identity codes, which is exactly what decision 11 exists to prevent — and it would have bought
  protection against replay and **not** against relay. The two were priced as costing the same
  retention and they do not.

**What is still true unchanged, and is the part a check can see:** that process writes **no log
line** per request. Its output is measured before and after an authentication and must not have
grown by a byte, across minting and spending as well as signing
([`../roles/identity/check.sh`](../roles/identity/check.sh)).

**And what is NOT claimed.** This is a stand-in identity provider we operate
([`THREAT-MODEL.md`](THREAT-MODEL.md) TA-5.1), so the retention story above is a property of **our**
component and says nothing about what a qualified provider would hold in its place.

### Withheld or aggregated by policy

- **per-jurisdiction tallies whose anonymity set falls below the published floor** (§4)

## 3. A voter overruling their own ballot

The instruction that a voter may overrule their ballot until the doors close is **compatible with
unlinkability, and it composes with decision 13 rather than fighting it**: the credential is what
identifies the ballot, the voter holds the credential, and the tally takes **the last *well-formed*
ballot per credential**. No identity is needed to decide which ballot supersedes which.

**"Well-formed" was added 2026-11-13 and is not a refinement of the wording.**
[`../election/README.md`](../election/README.md) ran the chain end to end and found that applying
the last-ballot rule *before* validity is established lets a malformed later ballot displace a valid
earlier one — the later one is then discarded for being malformed, **the voter has no vote at all,
and the published record shows nothing wrong.** A compromised or merely broken client can do it to
its own voter. **A ballot that cannot be counted must not be able to displace one that can**, so
validity is evaluated first.

**Two consequences to state rather than discover:**

1. **It leaks that a voter re-voted, and how many times**, because multiple ballots appear under one
   credential on the public record. The credential is anonymous, so this is not a voter's name — but
   it is a visible pattern, and in a small anonymity set a pattern is an identifier.
2. **It is a weaker coercion defence than it looks.** Re-voting is the classic answer to coercion,
   and the classic rebuttal applies: it fails "when the attacker knows how the system works or when
   the voter cooperates in a vote sale"
   ([`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §A.2). **It may be offered as a
   convenience and a partial mitigation; it may not be described as coercion resistance.**

**And losing the credential means losing the ability to overrule** — which is a usability question
with a security edge, because any recovery mechanism that re-links a voter to their credential
destroys the guarantee the credential exists to provide.

## 4. The anonymity set floor

Every published tally carries **the size of the anonymity set it was drawn from**, so a voter can
see what their secrecy is actually worth rather than being told it is adequate. Where that number
would be indefensible — a handful of electronic voters in one small jurisdiction — **the tally is
aggregated upward, and the electronic channel should not be opened there at all** (question 19,
option (c)).

**Built 2026-11-14.** `election/AnonymitySet` decides what may be published and aggregates upward
where a set is too small; [`../count/`](../count/README.md) recomputes the figure from a published
record and says whether the tally should have been published at all. **It fires on this
repository's own test record**, which has twelve counted ballots against a floor of 100 — decision
27's number, and the only one this project uses.

**This is a claim in the project's own preferred form: a measured number instead of a reassurance.**
It also gives the first milestone something better to report than that the proofs verified.

## 5. What has to be built, not promised

1. The public record is **published in full and in a form an independent verifier consumes** — not
   a web page that displays conclusions.
2. The applicant register is **a separate system with its own credentials and its own storage**, and
   nothing in the voting back-ends may read it. Decision 19's mechanical isolation check is what
   makes this inspectable.
3. **No log line anywhere pairs an identity with a credential.** This is the most likely single
   cause of the whole design failing in deployment rather than in theory.
4. The anonymity set calculation is **part of the tally output**, not a report someone runs
   afterwards.
