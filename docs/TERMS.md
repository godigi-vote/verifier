# Terms that have two live meanings here

**Written 2026-11-11 because several already collided.** Each entry exists because the word was used
in this project for two different things in the same week. **Where a document is ambiguous, this one
decides which sense was meant.**

**Standing instruction, agreed 2026-11-11: when one of these words is used in the wrong sense, say
so.** Not as a correction for its own sake — a word that has slipped is how a design decision gets
reversed without anyone deciding to reverse it, and §signature below is the live example.

## The five signature-shaped values, named — agreed 2026-11-11, extended 2026-11-13

**Four of these are signatures and one is not, which is why it carries `hash` in its name. None of
them is called `signature`.**

| name | what it is | where |
|---|---|---|
| **`dig_sig`** | the `eParaksts` **qualified electronic signature**, produced in **LVRTC's HSM**, non-repudiably attributable to a named person. **It never touches a ballot** | decision 9, decision 10; [`EPARAKSTS.md`](EPARAKSTS.md) §1 |
| **`blind_sig`** | the credential issuer signing a value it never sees, so no voter↔credential pair exists | decision 13 |
| **`cred_sig`** | the **credential's own** signature, made by the key the voter's device holds and the issuer blind-signed the public half of. It binds a ballot or a revocation to that credential | [`../credential/README.md`](../credential/README.md); decision 10, decision 13 |
| **`log_sig`** | the log's **Ed25519** signature over the 49 bytes of a signed tree head | [`LOG-SPEC.md`](LOG-SPEC.md) §6 |
| **`confirmation_hash`** | **not a signature** — a SHA-256 hash of the **submission** (ballot, credential public key, `blind_sig`, `cred_sig`), which the voter looks up to confirm presence. *It was the hash of the ballot alone until question 36 was decided 2026-11-13* | [`LOG-SPEC.md`](LOG-SPEC.md) §7 |

### The naming rule, which is the point of the renaming

**`signature`, bare and unprefixed, is reserved and never used.** It was the name of the first of
these until 2026-11-11, and the reason for moving off it is that **a bare word is what a new type
silently inherits.** Keeping it empty means a fifth signature cannot arrive and quietly become "the"
signature.

So, for anything added later:

1. **`*_sig` if it is a signature, `*_hash` if it is a hash.** The suffix says what kind of thing it
   is; the prefix says which one.
2. **Give it its name before using it in code**, and add it to this table in the same change.
3. **Never the bare word.** Not `signature`, not `hash`, not `key`.

**`cred_sig` arrived 2026-11-13 by this rule, and it was named before it was used.** It exists
because a credential published on the bulletin board is otherwise a bearer token: anyone who reads
one could cast under it or revoke it. What the issuer blind-signs is therefore the *public half of a
key pair*, and `cred_sig` is what that key produces — see `../credential/README.md`. **`blind_sig`
and `cred_sig` are the two halves of one credential and are not interchangeable**: `blind_sig` says
*this credential was issued to someone entitled*, `cred_sig` says *this ballot was cast by whoever
holds it*.

**One wrinkle recorded rather than left to be discovered: `dig_sig` is generically true of
`blind_sig`, `cred_sig` and `log_sig` too** — all three are digital signatures. It is **reserved by convention**
for the `eParaksts` qualified signature and does not mean "any digital signature" here. (`qes_sig`,
after the eIDAS term of art, would have been unambiguous; `dig_sig` is the chosen name and this
paragraph is the cost of choosing it.)

### Identifier names and prose terms are allowed to differ

Where a legal or standards term already exists, **the prose keeps it and the identifier does not
have to match**:

| identifier | prose term in these documents |
|---|---|
| `dig_sig` | **qualified signature** / qualified electronic signature — the eIDAS term, and the wording LVRTC's own policy uses |
| `confirmation_hash` | **confirmation code** — ElectionGuard's wording, kept inside quotations from its specification |

**So "a qualified signature never touches a ballot" and "`dig_sig` never touches a ballot" are the
same sentence.** This table is what stops a reader thinking they are two claims.

**`confirmation_hash` is what ElectionGuard's specification calls a "confirmation code".** They are
the same artefact. The name here differs deliberately, because *code* says nothing about what the
value is while *hash* says what it is not — and quotations from the specification keep its wording,
so both appear in these documents on purpose.

**This replaced an earlier naming in which the first of these was the bare word `signature`.** That
version had the flaw that the most dangerous value carried the name most likely to be reached for by
default, and that a new type would inherit it. The rule above fixes both.

**The one that matters most: a `dig_sig` never touches a ballot** (decision 10). When someone says
"the voter sees their signature in the registered votes", the thing they see is the
**`confirmation_hash`**. Calling it a signature invites an implementer to put an `eParaksts`
signature on a ballot, **which is the mistake the whole design is arranged to prevent** — and it is
the reason the standing instruction above exists.

## voter_id — the state's, and ours

- **the state's**: there is no pseudonymous voter identifier in Latvian law. `vēlētāja kods` is a
  stand-in for people with no `personas kods`, and the instruction defining it says the personal
  code **is** the voter code — so "voter_id" in a Latvian context means the national identity
  number ([`THE-REGISTER.md`](THE-REGISTER.md) §2).
- **ours**: a **random, single-use, per-election credential**, a function of nothing (decision 12).
  **There is no `voter_id_evote`** — a derived identifier was proposed and rejected, because a hash
  of a low-entropy input is a relabelling and not a pseudonym (question 18).

### single-use — of the voter, not of the ballot

**Recorded 2026-11-13 because the phrase was about to be implemented in the wrong sense.** Decision
12 says identifiers are "random, single-use and per-election". **That means one credential per voter
per election — it does not mean one ballot per credential.** A voter may cast repeatedly under the
same credential and the **last** of those ballots counts
([`DISCLOSURE.md`](DISCLOSURE.md) §3), which is half of Art. 20(5) satisfied with no identity
anywhere. A credential that refused its second use would break re-voting, and re-voting is a
statutory requirement.

## threshold — five things, and two of them are opposites

**Extended 2026-11-17, when a fifth arrived.** The first two are the opposing pair this entry was
written for; the rest were added as they were decided, and **none of them is interchangeable with
another because each counts a different quantity.**

| sense | counts | and decides |
|---|---|---|
| **the guardians' `k`-of-`n`** | guardian **shares** — 3 of 5, decision 14 | how many must **cooperate to decrypt**. Fewer than `k` learn nothing; `k` colluding **can** decrypt an individual ballot |
| **Swiss Post's 1-of-4** | components that must be **honest** | secrecy, with all four needed for liveness ([`PRIOR-ART.md`](PRIOR-ART.md) §2.4) |
| **the witness quorum** | **co-signatures** — 3 of 5, decision 35 | whether a **client proceeds**. Here more is strictly better, which is the opposite of the first |
| **the electoral threshold** | a list's **share of valid envelopes** — 5% | whether a list takes any seats at all |
| **the publication threshold** | **issued credentials** per constituency — default **1**, question 40 | whether the issuer publishes **the signed set** or only the count |

**"A higher threshold" is therefore ambiguous and means the opposite thing in the first and third.**
More parties helps only when more of them are *required* (question 25), and it hurts when more of
them are *sufficient*.

**And the publication threshold is not question 19's anonymity floor.** The floor is **100 electronic
ballots** and decides whether a jurisdiction's tally may be published at all; the publication
threshold counts **credentials issued** and decides what the issuer publishes about them. Same shape,
different quantities, different questions — a municipality can clear one and not the other.

## the link — three different joins

`voter↔credential`, `credential↔ballot`, `voter↔ballot`. **A chain holding two of them implies the
third**, which is why question 25's triangle was worse than it looked, and why "we removed the link"
needs to say which one.

## anonymous — computational, and statistical

- **unlinkable**: no party can *compute* which voter cast which ballot.
- **hidden in a crowd**: the anonymity set. Eleven online voters in a *pagasts*, nine choosing the
  same option, are unlinkable and not anonymous (question 19).

**Both are needed and only the first is cryptographic.** And the second fails without any tracing:
in an eleven-voter jurisdiction a unanimous tally **is** every individual's ballot, by arithmetic
([`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §19.1). So "unlinkable" and "secret" are not the same
claim, and a design can hold the first perfectly while losing the second entirely.

## secret — by construction, and by custody

- **by construction**: no party holds the link, so there is nothing to disclose or leak.
- **by custody**: the link exists and is guarded.

**The project has moved between these more than once**, and the distinction is the single most
important one in this file: *"we deleted it" is not "it never existed."* Current state:
**by custody, time-bounded**, with the conditions for returning to construction in question 24
§24.8.

## verifiable — and for how long

End-to-end verifiability decomposes into **cast as intended**, **recorded as cast** and **counted as
recorded**, with **eligibility** as a separate fourth requirement
([`PRIOR-ART.md`](PRIOR-ART.md) §1). And since decision 25 destroys the record after a stated
period, the property is **"verifiable during a stated window"**, not "verifiable" (question 29.5).

## contestable, and defensible

- **contestable**: a wrong outcome can generate **public evidence** that it is wrong.
- **defensible**: a **correct** outcome can be proved correct, so the system is not "vulnerable to
  crying wolf".

Appel, DeMillo & Stark define both. This project tracked only the first until question 27, and they
fail to different adversaries: contestability to a system that cheats, defensibility to a
complainant who lies.

## spoiled, invalid, blank — three things, and two of them are counted differently

**Raised 2026-11-12, because "spoiled" was about to be used for its third meaning in one design.**
These are not shades of one idea. They differ on the only question that matters — **does the ballot
enter the totals** — and conflating them would put a verification device into the result.

| prose term | identifier | enters the totals? | who produces it |
|---|---|---|---|
| **spoiled** | `spoiled` | **never.** Decrypted and published as a test, and explicitly not counted | the voter, as a **check on their own client** — the Benaloh challenge of decision 22 |
| **invalid paper** | — | the **paper** does not count for any list; the **envelope** does | an **accident**: torn, wrong constituency, or two non-identical papers in one envelope |
| **declared blank** | `blank` | **yes.** It counts as a cast ballot and sits in the threshold's denominator, and it names no list | the voter, as a **position**: *none of these* |

**The rule: `spoiled` is reserved for the Benaloh challenge and may never be used for a cast
ballot.** A spoiled ballot is a measuring instrument; a declared blank is a vote. They share the
English word and nothing else.

**And "invalid" is reserved for the paper channel's accident class**, because it conflates intent
with error and the electronic channel does not have to. **A declared blank is not an invalid
ballot** — it is a valid ballot whose content is a refusal. Where the distinction has to be made in
one sentence: *an invalid paper is a ballot that failed; a declared blank is a ballot that
succeeded in saying no.*

**Why the words were worth fixing before the mechanism.** The declared blank is question 35, and the
measured reason it is not symbolic is there: in 2022 the paper channel's 10,383 blank-or-invalid
envelopes raised the 5% bar by **519 ballot papers**, and a party was excluded by **250**.

## manifest — two files, two jobs, one name

**Added 2026-11-17, found by building [`../roles/manifest/`](../roles/manifest/README.md), which had
to serve one of them and hash the other.** Two files in this repository are called *the manifest* and
only one of them has a manifest hash:

| file | what it is | hashes to |
|---|---|---|
| `record/out/campus/manifest.json` | **the ElectionGuard manifest** — contests, selections, the ballot's shape | `manifest_hash`, which enters `crypto_base_hash` and therefore **every proof in the record** |
| `campus/out/manifest.json` | **the campus election definition** — seats, threshold, lists, the declared-blank count, the anonymity floor, and the generated election's own totals | **nothing.** No hash is taken over it and none should be |

**Where a document says "the manifest hash", it means the first.** A reader who opens the second
looking for it finds a file that produces no such value, which is the failure this entry exists to
prevent.

**They are not the same kind of thing and the difference is not only cryptographic.** The second
carries `valid_envelopes`, `valid_papers`, `declared_blank` and each list's ballots — it describes a
**finished** synthetic election, which is right for `campus/`, whose job is to generate one. The
manifest role publishes at **step 0, before anything happens**, so it serves the first, drops those
fields from the second, and names what it dropped. **A published manifest that carried an election's
totals would be a document published in advance describing its own outcome.**

**The deeper fix is a rename** — `campus/out/manifest.json` to `election.json` — which
`roles/manifest/` has already done inside its own deployment data directory. Repository-wide it
touches `campus/src`, `campus/README.md` and `record/src`'s campus reader, so it is named here as
available rather than done.

## elected — the arithmetic's, and the commission's

**Added 2026-11-17 with README decision 32, because this project had been using the second sense
while computing the first.**

| sense | what it is | who may say it |
|---|---|---|
| **the ordered list** | every candidate ranked by `L + P − A`, and the seats each list takes by Sainte-Laguë | **ours.** `tally/` and `count/` compute it and an outsider re-runs it |
| **elected** | the people who hold the mandates | **CVK's.** It is a declaration, not a computation |

**The two differ for a reason no ballot contains.** A person a seat falls to may already hold a
position they go on holding — a sitting prime minister is the standing example — and the mandate then
**passes to the next person on the list**. That turns on an ongoing state of employment which is in
no ballot, no record and no tally, so no amount of verifiability reaches it. The 5% margin's
application and who enters parliament are likewise the commission's.

**So the sentence to use is "these candidates hold the seats this arithmetic awards, in this
order"**, and the sentence never to use is "these are the elected members". Where a document or a
program's output says *elected* and means the first sense, it is wrong in the way
[`THIRD-PARTY-CHECK.md`](THIRD-PARTY-CHECK.md) §5 is wrong when it says *verified* and means
*internally consistent*. `tally/Election.Result.elected()` returns tallies rather than names, which
is accidentally the right shape and the wrong name.

**What this does not weaken.** The arithmetic is still publicly checkable end to end, and a
substitution is **visible** rather than hidden: it is a change between the published ordering and the
declared membership, which anyone holding the record can see and ask about. **A system that published
only the elected set would hide it.** That is the argument for publishing the ordering, and it is
stronger than the argument for publishing a winner.

## role — in the process, and in Postgres

**Added 2026-11-17, because one sentence had to use both senses and put the second in quotation
marks.** [`../roles/`](../roles/README.md) is twelve **process roles** — what is done, as against an
operator, who does it. A **Postgres login role** is a database credential. `THE-CAMPUS-RUN.md` §2.3
promises "one database role per role", and *that* sentence needs both senses to be read correctly:
one Postgres login per running **instance** of a process role, which for the three witnesses is three
logins and not one.

**Where it mattered:** a sentence about isolation that says "role" without saying which is a sentence
that can be satisfied by the wrong thing. Three witnesses with three OS users, three databases and
**one shared Postgres login** were three witnesses that could read each other's rows — separation by
process role, none by credential. **Built 2026-11-17**: thirteen instances, thirteen logins, thirteen
credentials files, and a check that connects as one and is refused the next by Postgres rather than by
a promise.

## verifier — the program, and the role that keeps what it read

**Added 2026-11-21, after a sweep reported `roles/verifier/` as contradicting itself and it did not.**
Two things carry the name and only one of them is stateless:

- **the verifier PROGRAM** — [`../verifier/`](../verifier/README.md). Zero dependencies, declared and
  enforced; it reads a record directory, recomputes, and exits. **Batch, no port, no database**, and
  that is what `DELIVERABLES.md`'s superseded line meant.
- **the verifier ROLE** — [`../roles/verifier/`](../roles/verifier/README.md). An outsider who was
  handed a record and keeps it: `ingest.sh` writes the bytes into `evote_verifier`, and both
  third-party verifiers, the cross-list check and the count then run over **that** copy. **One
  database, still no port and still no systemd unit** — `DELIVERABLES.md` corrected itself on
  2026-11-17 and the correction sits under the old line rather than replacing it.

**Why the role needs a database when every row copies a published file**, in `schema.sql`'s own words:
*"a verifier who read a directory has verified nothing they can still show."* Question 25 destroys
**our** copy after about a year, and decision 25's sentence is that *"a published record cannot be
deleted, only our copy can"* — so the whole point of handing the record to an outsider is that
**their** copy outlives ours. A directory read once and not kept leaves them with a verdict and
nothing to re-derive it from, which is question 29.5's verifiability becoming a window.

**Where it mattered:** "the verifier needs no database" is true of the program and false of the role,
and a delivery built on the first reading would have shipped an archive keeper with nowhere to keep
anything. **A sentence about the verifier that does not say which one can be satisfied by the wrong
thing** — the same failure this file records for *role*.

## `register_ext` and `register_svc` — the two registers, named by Karlis

**Named 2026-11-17, after the unqualified word "register" produced an answer that could have reversed
decision 31 by accident.** Two systems were both being called the register, and they sit on opposite
sides of this design's most important boundary. **Karlis' instruction: "let's introduce the terms —
`register_ext`, and `register_svc` — so we can differentiate both parts", with the distinction he drew
alongside them: *in real life the external organisation holds the database, and the service that
integrates with the organisation and is part of our solution is just a service, that could at most
hold some cryptographic keys or something for holding the configuration.***

| term | what it is | where it is today | holds the roll? |
|---|---|---|---|
| **`register_ext`** | the **external organisation's** own system | PMLP, VDAA and ETVR in production; on campus the stand-in on **8092**, `roles/register/standin`, database `evote_registry_standin` | **yes.** The roll and the participation mark are its, under its own lawful basis |
| **`register_svc`** | **our** service, which integrates with that organisation | `roles/register/service` on **8082** | **no.** At most keys and configuration. Decision 31: we never hold the roll, we ask it a question — and `roles/register/check.sh` asserts that no `evote_register` database exists in the cluster |

**Use the qualified name in anything new.** The directories, ports and database names predate the
terms and have not been renamed, so the mapping above is the authority: a sentence about "the
register" having a database is true of `register_ext` and a decision about `register_svc`.

**So "the register has a database" is true of one and a decision about the other.** The sentence that
needs care is any sentence of the form *the real register holds a database, so ours should too* — in
real life the system that holds it **is** `register_ext`, which on campus is the stand-in, and the
stand-in has had a database since the day it was written. `register_svc` is the layer that asks.
**That exact sentence was put to Karlis on 2026-11-17 and his answer resolved it in `register_ext`'s
favour**, which is also what the code already did.

**Why the distinction is load-bearing rather than pedantic.** Decision 20 says our eligibility service
is built **so that the register could replace it** without changing what a ballot carries, and
decision 31's sharpest consequence is architectural: the roll's exposure is what identifies voters, so
the one list that must not be ours is that one. **A database on 8082 holding a roll would make the
two systems one**, and the question-17(b) chain built on 2026-11-17 — where our side never sees the
identity code at all — would have nothing left to protect.

## phase — the ELECTION's, and this PROJECT's

**Added 2026-11-19, and corrected by Karlis in the same hour: it is two kinds and not three.** The
2.1 product work is a phase of **the development project**, which is the same kind of thing as the
campus run's phases and has nothing to do with the system's working phases.

| what | what it means | where it is enforced |
|---|---|---|
| **the election's phase** | `BEFORE_ISSUANCE`, `ISSUANCE`, `DIGITAL`, `DIGITAL_CLOSED_OR_LATER` — where *now* sits in the sealed window | **in code**: `roles/issuer/service/window.js` refuses to start on a window it cannot enforce, and a close is a signed statement bound to a **tree size** ([`PHASE-STATEMENT.md`](PHASE-STATEMENT.md)) |
| **the project's phase** | the campus run's **1, 2 and 3** — one host, several operators, real students ([`THE-CAMPUS-RUN.md`](THE-CAMPUS-RUN.md)) — and the **2.1 product phase**, parked behind the 1.91 release (decision 58) | **nothing**. These are plans and sequences of work; `roles/rehearse.sh` is phase 1 having been built, not phase 1 being enforced |

**Why the entry exists.** The election's phase is a thing a **service refuses to cross**; the
project's phase is a thing **people arrange**. A sentence saying *"phase 2"* is ambiguous between a
deployment with other operators and a digital channel that has opened — and only one of those can
refuse a request.

## quorum — four arrangements, and one place the word must not be used

**Added 2026-11-17, when decision 33 rejected a quorum for the one thing that looked most like a
vote. Extended 2026-11-19 by decision 55, which split one role into two and gave the word a fourth
job here.** Four mechanisms in this design count agreeing parties, and they are not the same shape:

| what | the rule | who sets it |
|---|---|---|
| **the witness quorum** — *attestation* | the client demands **three of five** co-signatures on a log head, and what a witness says is **I saw this head** | **the client**, not the log — [`LOG-SPEC.md`](LOG-SPEC.md) §11.3, so a split view must corrupt parties the log did not choose |
| **the mirror replication factor** — *reconstruction, and deliberately **NOT** a quorum* | **three full mirrors** holding the leaves (*I can reproduce the record*) and **three or more hash mirrors** holding the ordered leaf hashes (*I can prove what is in it*). **One verified copy of either kind is authoritative**; the count buys availability and durability, not agreement | decisions 55 and 57, 2026-11-19. **Not the same property as attestation** — a party can honestly attest without mirroring — and **not the same cost**: 32 bytes a leaf against 12.3 MB is why one role became two |
| **the guardians' threshold** | **three of five** shares decrypt; two decrypt nothing | the ceremony, at key generation — decision 14, and it protects **confidentiality only** |
| **the counts** | **all of them must agree**; a disagreement **halts the declaration** | decision 33 — and it is deliberately **not** a quorum |

**TWO OF THE FOUR ARE DELIBERATELY NOT QUORUMS, and the second of them was mis-named here for an
hour on 2026-11-19 before the amendment to decision 55 caught it.** The entry's point is that the
word stops being useful the moment it covers them all:

**The counts are not a quorum** because counting a published record is a pure function of public
bytes.

**And the mirrors are not a quorum either, which is stronger than it sounds.** Karlis asked for *"a
quorum mechanism"* over the copies, and the requirement underneath it — **no single party's copy is
authoritative** — is already met by something better than a majority: **every copy is checked against
a root a quorum of witnesses co-signed.** So a mirror is never believed on its word, **not even a
unanimous set of them**, because all three could be wrong and the root would still convict them. A
majority vote among mirrors would be *weaker*. What the count of mirrors buys is that a copy is
**reachable** and that one surviving is **likely** — availability and durability, which are not
agreement.

**A witness quorum and a guardian threshold are about parties holding different things** — a head one
of them was shown, a share only they have — and that is what makes those two quorums in the useful
sense. Counting a published record is a **pure function of public bytes**: two correct
implementations cannot differ, and every published total carries a decryption proof that says which
one misread the record. **So a majority there would be programs voting on a settled fact**, and the
dissent that was outvoted would be the only one carrying information. Decision 33's reasoning in one
line: *agreement is a signal, not a mechanism.*

**Where the word may be used:** of witnesses, of guardians, and of an operator arrangement. **Where it
may not:** of the counts, and of anything derived from the record by arithmetic alone.
