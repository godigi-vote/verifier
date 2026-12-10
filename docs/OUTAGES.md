# What happens when something is down

**Written 2026-11-19, when there was finally something concrete to say.** Until the mirror tier
(decisions 55 and 57) and the automatic receipt check (decision 56) there was no answer to *what does
a voter see* for most of these — only [`THE-CAMPUS-RUN.md`](THE-CAMPUS-RUN.md) §6.2's table of which
roles sit on the critical path.

**This file is scenarios, not architecture.** §6.2 says which roles matter; §6.4 says why the log
cannot be duplicated; §6.5 names the single points of failure that stay. **What follows is what
actually happens**, role by role and phase by phase, and for each one the only two questions that
matter to a voter: **can I still vote, and is my vote still safe.**

## The three rules everything below follows from

1. **In person beats digital, always** (decision 21). So **total digital failure disenfranchises
   nobody** — polling stations open after the digital channel closes, and an in-person ballot
   supersedes. §6.5 calls this the strongest resilience property in the design, and it is not
   technical.
2. **Issuance closes before casting opens**, and `roles/issuer/service/window.js` **refuses to
   start** unless it does. So a credential is obtained in one window and spent in a later one —
   which means **every issuance-side outage has a remedy in time** rather than needing a second
   host.
3. **`cannot reach` is never `something is wrong`** (decision 55.7). Every client-side failure below
   resolves to *ask another address or ask later*, and exactly one verdict — `ABSENT` — is ever
   reported to a voter as a problem with their ballot.

## The table

**"Can the voter vote?"** is about the digital channel only; the in-person channel is unaffected by
every row.

| what is down | when | can the voter vote? | is anything lost? | the remedy |
|---|---|---|---|---|
| `person_id` (identity) | issuance | **no, not now** | nothing | come back; issuance is open for days (§6.3) |
| `register_ext` (the roll, not ours) | issuance | **no, not now** | nothing | come back. **Not our system**, and it holds the roll |
| `register_svc` | issuance | **no, not now** | nothing | come back. It holds no roll and no database (decision 31), so nothing to restore |
| the issuer | issuance | **no, not now** | nothing | come back. The spent set is durable Postgres, so a restart loses no voucher |
| the issuer | **casting** | **yes** | nothing | **nothing to do** — issuance already closed, and rule 2 is why |
| the manifest | any | **no, not now** | nothing | it is static files, content-addressed; trivially mirrored (§6.2) |
| the log | **casting** | **no, not now** | nothing **already cast** | cast later, or on paper. §6.4: **not fixable by duplication** |
| the log | after casting | **n/a** | nothing | the record is published from evidence already collected |
| a hash mirror | casting or after | **yes** | nothing | the client tries the next address (question 41). The check waits |
| **all** hash mirrors | casting or after | **yes** | nothing | **the voter can cast and cannot check.** Their receipt still verifies offline against the head it carries |
| a full mirror | after | **yes** | nothing | two more hold the leaves |
| **all three** full mirrors | after | **yes** | **the ability to reproduce** the record, if the log is also gone | not voter-facing until it is needed — and it is the case decision 55 exists for |
| one or two witnesses | any | **yes** | nothing | **the quorum covers it** — three of five, so two may drop (decision 35) |
| **three** witnesses | casting | **yes, but** | no head can reach a quorum | nothing published can be believed until a quorum returns. **A security parameter failing, not a capacity one** |
| the publisher | after | **n/a** | nothing | static, content-addressed, trivially mirrored |
| the endpoint list's host | any | **yes** | nothing | the client ships with addresses and fetched the list at start (question 41). **Only addresses are served, never a key** (§6.1) |
| the voter's network | any | **no, not now** | nothing | **not ours**, and §6.5 names it. An endpoint list does nothing about a blocked path |
| the voter's phone | any | **no** | possibly their secrecy | **unsolved and conceded** — questions 8, 30 and 31, and no server redundancy touches it |
| one or two guardians | the count | **n/a** | nothing | three of five decrypt (decision 14) |
| the Postgres cluster | any, **phase 1 only** | **no** | nothing durable | one host is one point of failure for every role on it (§6.6). **Phase 1 demonstrates nothing about resilience and says so** |

## The four that are different in kind

### 1. The log's head-signing key is lost mid-window — and it is the worst case here

**Decision 35 put it in a keystore with no rotation and no recovery.** Added to §6.5 on 2026-11-19,
because that list named the issuer's key and the guardians' threshold and not this one.

**What breaks:** no new head can be signed. So no head covers the final tree, no close can be
published at a tree size, and **the leaves after the last co-signed head are stranded** — their
voters holding a casting-time receipt that proves they cast and nothing that can put them in a
published record.

**What bounds it:** the witnessed interval heads of decision 55 — the log signs a head periodically
and a quorum co-signs it, and the witnesses keep them. **The damage is then one interval, not the
whole window.** The cold standby of §6.4(b) keeps casting alive, at the cost of one key on two
machines with manual promotion as the only barrier to two trees.

**What the voter does:** the stranded ones find their leaf in the published dispute list, **re-cast
if the channel is open**, and vote in person if it has closed. Decision 55.4 is why *re-cast* comes
first: the false-alarm cost of sending someone to a station is that their good digital ballot is
erased.

**Under decision 54 custody of this key is a contract term rather than a statutory one**, which is
the part a lawyer should see.

### 2. Three of five guardians are unavailable at the count

**Not an availability problem — an arithmetic one.** The threshold is three of five, so two absent is
absorbed by design. **Three absent means the totals cannot be decrypted at all**, and there is no
mechanism in this design that recovers from it: the shares are the only way in.

**What it costs:** the election cannot be counted. Not *delayed* — a delayed count is not a lost
vote, which is why §6.2 puts the guardians off the critical path — but **uncountable**, which is a
different thing and belongs here rather than in a table row.

**What bounds it:** custody, which [`../roles/guardians/CUSTODY.md`](../roles/guardians/CUSTODY.md)
records as **not demonstrated** — five directories under one user id in phase 1, and one `tar` of
them is three shares. **So the mitigation is the thing this project has least evidence for**, and
saying otherwise would be the kind of claim it exists to avoid.

### 3. The whole digital channel is down for the entire window

**Nobody is disenfranchised.** Polling stations open afterwards, every voter may vote in person, and
an in-person ballot supersedes a digital one anyway. **A total digital failure is a degradation and
not a disaster**, and this is the one outage case the design handles completely.

**What it costs is the claim, not the election**: a digital channel that did not run has demonstrated
nothing, and a public test run that fell over is evidence against the thesis rather than for it.

### 4. A mirror is lagging rather than down — the case that nearly caused the wrong remedy

**A mirror thirty seconds behind is not an outage and must not look like one.** A client checking a
ballot cast seconds ago gets `HEAD_TOO_OLD` from `ReceiptCheck`: *this copy has not caught up;
nothing is wrong; check again later.* **It is not `ABSENT`.**

**Why this has its own section.** The first version of decision 55.3's remedy said a voter missing
from the record should go in person. Under decision 21 that **erases** a correctly-cast digital
ballot — so a lagging mirror would have produced a voter walking into a polling station and
destroying a vote that was fine. `MirrorTest` asserts over the enum that exactly one outcome is
actionable, so **a sixth one fails the build** until somebody decides whether a voter may be told
about it.

## What this file does not do

- **It does not claim the system is available.** [`THE-CAMPUS-RUN.md`](THE-CAMPUS-RUN.md) §6.1's
  invariant removes *our* single points of failure where it can; **the network between a voter and
  us is not ours and the phone is not ours.** Question 41 is explicit: an endpoint list removes our
  single point of failure, not *the* single point of failure.
- **It does not describe a tested system.** Every row above is reasoning from a decision or from a
  staged check, and **phase 1 runs on one host** — so §6.6 stands: it demonstrates nothing about
  resilience, and the first real evidence is phase 2, which has not happened.
- **It does not cover the operators failing rather than the machines.** A party that declines the
  role, a contractor whose contract ends mid-election, a witness that will not co-sign — those are
  questions 38, 54 and 55's territory, and **an operator refusing is not an outage with a remedy.**
