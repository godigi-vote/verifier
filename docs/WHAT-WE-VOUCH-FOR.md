# What this system holds, and what it can vouch for

**Written 2026-11-19 at Karlis' request: the risk mitigations with the disclaimers.** It exists
because every other document here answers a narrower question — [`THREAT-MODEL.md`](THREAT-MODEL.md)
what an attacker can do, [`DISCLOSURE.md`](DISCLOSURE.md) what is published,
[`THE-DATA.md`](THE-DATA.md) what personal data is processed,
[`THE-OBJECTION.md`](THE-OBJECTION.md) what the literature says cannot be done — and **nobody asking
"so what does it actually promise?" had one page to read.**

**It restates nothing.** Every row points at the mechanism and the check. Where this page and another
disagree, **the other one is right** and this page has drifted: a summary that becomes a second
source of truth is worse than no summary.

## 1. The shape of the claim, which is narrower than the project's subject

**What is offered is the hybrid** (question 23, 2026-11-13): **a digital channel can be added to a
paper election without weakening it.** The standalone claim — that an election can be conducted
digitally and securely — is what is being **worked towards** and is not on offer.

That distinction is load-bearing rather than modest. **In-person voting is primary, an in-person
ballot always supersedes a digital one, and that override is where a voter who detects tampering gets
a remedy.** A design that stood alone would have to answer for the remedy too, and this one does not
yet.

## 2. What the system holds

| what | who holds it | for how long | enforced by |
|---|---|---|---|
| the **roll** — who may vote | **not us.** `register_ext` is the external organisation's system | theirs | decision 31: `register_svc` has **no database at all**, and `roles/rehearse.sh` asserts `holds_roll:false` |
| an **identity code**, briefly | `person_id`, which attests a live person of voting age | **retains nothing** | the issuer's tables and both tiers' output are checked for it, over every run |
| the **spent voucher set** | the issuer | the election | durable Postgres, so a restart loses no voucher |
| **credentials issued** | the issuer, as a published set | published | decision 40, with the threshold defaulted to 1 |
| the **submissions** — ballot, credential, two signatures | the log, and the **full mirrors** | the election and the archive | decisions 55 and 57 |
| the **leaf hashes** | the **hash mirrors** | the election and the archive | 32 bytes a leaf — they cannot read a ballot |
| **one head, 49 bytes, and one offset** | each of five witnesses | the election | `witness/README.md` — they hold no ballot, ever |
| the **published record** | the publisher, and anyone who fetched it | permanently, content-addressed | stage 11 and 13 fetch it with no credential |
| **nothing resembling an address** | **nobody** | — | decision 26, asserted by `tools/isolation.py` over **every source root and every schema** |
| **no voter→ballot link** | **nobody, by construction** | — | the blind signature (question 12). See the limit in §4 |

## 3. What it can vouch for — and what would falsify each one

**A claim is listed here only if something in the repository checks it.** The last column is the
point: a claim nobody could falsify is not a claim.

| it vouches that | because | falsified by |
|---|---|---|
| every **counted** ballot was **entitled** to be there | the credential gate: a blind signature under the constituency's issuer key, a signature over the ballot, revocation, and **seven exclusion reasons every one of which is exercised by real data** | a counted ballot with no valid credential, or an exclusion reason no data exercises |
| a ballot is counted **once**, and re-voting keeps the **last** | `Admission` keeps the highest `logIndex` per credential and excludes the earlier as `SUPERSEDED`, with **validity evaluated before supersession** | two counted ballots under one credential, or a broken retry displacing a good ballot |
| every counted ballot is in a **public append-only record**, and its voter can **prove** it | the log, the casting-time receipt, and §12's chunk — `ReceiptCheck` rebuilds the root from a chunk and the frontier against a head whose key the client ships. **QUALIFIED 2026-11-30: *the client ships* is true of the parked Android client and NOT of the web client that was chosen the same day** — a served page's anchors arrive from the party running the election, which is **question 67, decided 2026-11-30: the anchors travel in a frozen bundle whose hash is published and LOGGED**, so they are checkable by a third party and not by the voter. The record still proves inclusion to anybody who fetches a head independently; what is no longer universal is *the voter's own client checking it without trusting the server* | a receipt that verifies against no published head, or a chunk that rebuilds a different root |
| the record a **stranger** fetches is the record the **log signed** | the published head says `origin deployed`, carries five co-signatures, and `CheckArchive` verifies it against a **published** key — asserted at rehearsal stage 13 over 173 ballots | a published root that is not the root the deployed log served |
| a ballot cast **after the close** is refused | the close is a signed statement bound to a **tree size**, co-signed by a quorum — so *was this in before the close* is `leaf_index < N`, **an ordering question with no clock in it** | a counted leaf at or beyond the close's tree size |
| the **totals** are the record's | `count/` over the served record, `CampusAgreement` ballot by ballot, and **two verifiers this project did not write** | the independent computations disagreeing |
| the **seats** follow the law's arithmetic, publicly | `tally/` reproduces the 14th and 15th Saeima results from CVK's published counts, with no cryptography | a constituency where the arithmetic and the published result differ. **Question 51 is open about what exactly this validated** |
| **nothing published** identifies a voter | `DISCLOSURE.md` §2 enumerates every published figure **in advance**, under question 19's anonymity floor of 100 electronic ballots | a published figure not on that list, or a jurisdiction published below the floor |
| a **two-faced log** convicts itself | five witnesses, a quorum of three, each refusing a second root for a tree size it has signed and **keeping the convicting pair** | a split view that no witness retained evidence of |

## 4. What it cannot vouch for — the disclaimers

**These are not caveats on the claims above. They are the claims this system does not make**, and
each one is somebody's recorded decision rather than an oversight.

- **Not that the voter's device is honest.** Unsolved and conceded — questions 8, 30 and 31. **No
  amount of server redundancy touches it**, and a client that checks a receipt automatically is
  exactly what a tampered client would fake. This catches a dishonest **log**, not a dishonest
  **phone**.
- **Not that a voter is uncoerced.** The position holds against a **remote, scalable** coercer and
  **fails against a present one who can walk the victim to a polling station** (§5.2, §5.4) — which
  is precisely where paper voting fails equally. An empty envelope under duress is
  indistinguishable from a declared blank, and **that is a privacy feature and an attack surface at
  once.**
- **Not that a receipt ever reached a voter, or that one was checked.** `publish/check` prints this
  about its own verdicts. Decision 56 makes checking automatic, which **changes who looks, not
  whether the record can prove they did.**
- **Not that the parties are independent.** The issuer is LVRTC and the log is a contractor under
  CVK — **both state bodies, so this is separation of mandate and not independence** (decisions 39
  and 54). The witnesses and the mirrors have **no agreed operators at all** (questions 38, 55).
  Phase 1 runs every role on one host under one user, and §6.6 says it demonstrates **none** of the
  isolation the design claims.
- **Not that the record conforms to a specification.** **There is no 1.91 specification document** —
  checked against the official releases, which are 2.1, 2.0, 1.1, 1.0, 0.95 and 0.85. What can be
  said is that **two independent programs admit the record**, which is a different claim and in some
  ways a stronger one. A verifier of our own at 1.91 is being written (decision 58.5) and **will not
  change this**, because it would share our reading.
- **Not that the system is available.** An endpoint list removes **our** single point of failure, not
  **the** single point of failure: the network between a voter and us is not ours and neither is the
  phone. [`OUTAGES.md`](OUTAGES.md) is the scenario-by-scenario version.
- **Not that key custody is real.** The guardians' five holders are five directories under one user
  id and one `tar` of them is three shares; the log's head-signing key has **no rotation and no
  recovery**. Both are recorded where the mechanism is, not only here.
- **Not that any of this has met a real voter.** Question 13: **every voter in every run so far was
  invented**, so no number from a run is ever reported as evidence about anything but code. The
  rehearsal prints that in its own output.
- **Not that the law permits all of it.** [`LEGISLATIVE-GAPS.md`](LEGISLATIVE-GAPS.md) lists the gaps;
  §4 is the one the design needs most — the statute gives the in-person override and **not** the
  polling station's power to refuse in-person voting until a digital credential is revoked, which
  question 20 is parked on.

## 5. The risk mitigations, and what each one leaves behind

**Full treatment is [`THREAT-MODEL.md`](THREAT-MODEL.md)'s.** What belongs here is the residue — the
part the mitigation does not reach, which is the only part a reader needs from a summary.

| risk | the mitigation | what it leaves |
|---|---|---|
| a **forged credential** | blind signature, one issuer key per constituency, the credential gate | **the issuer's key is single-signer by RFC 9474** — splitting it reopens question 12, so a compromised issuer key is a forged-credential problem with no threshold under it |
| a **lying log** | five witnesses, quorum of three, co-signatures carrying each witness's own observed time | **three corrupt witnesses forge a view**, and a witness cannot be added once the client has shipped |
| an **omitted ballot** | the casting-time receipt, the published twin, §12's chunk, the mirror diff | **a leaf lost by every copy is invisible to a diff** — only the voter's own receipt shows it |
| a **lost log** | three full mirrors, three hash mirrors, witnessed interval heads, a cold standby | **the head-signing key**, whose loss strands every leaf after the last co-signed head |
| **de-anonymisation** by publication | every figure enumerated in advance, the 100-ballot floor | **`treeSize` over time** is visible to witnesses and mirrors — question 38's traffic analysis, and smaller jurisdictions are where it bites |
| a **compromised phone** | the challenge of decision 22, and the in-person override as the remedy | **everything else.** This is the conceded one |
| **coercion** | secrecy by construction, no receipt that proves a choice | **a present coercer**, who defeats paper equally |
| **an operator** | §9.4's separations, the quorum arrangements | **two state bodies must collude** is weaker than independence, and **nobody has agreed to any of the unnamed roles** |

## 6. How to read a number from this project

**Three rules, and they are enforced in the places the numbers are produced rather than here.**

1. **No run is evidence about voters.** Question 13, printed by the run itself.
2. **A dev-box figure is a dev-box figure.** `README.md`'s measured section says so in its own
   heading, and the rehearsal's timings are labelled with the box they were measured on.
3. **A count is counted by the program that did the work**, not by the script that collected it —
   which is why `roles/REHEARSAL.md` adds two numbers and says whose each one is.
