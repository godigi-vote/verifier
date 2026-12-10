# What data this system touches, and the register we owe for it

**Written 2026-11-16, and it is the first document here to mention data protection at all.** That
absence was a gap: a voting system's documents had an architecture, a threat model and a disclosure
policy, and no record of what personal data it processes or who it answers to for that.

**The rule, from Karlis, 2026-11-16, and it is now README decision 31.** Our business is the
voting. We do not store personal identity codes, names or email addresses. **Where data is used at
all, it is registered, and `Datu valsts inspekcija` is involved on the amount, the retention period
and the purposes** — so the design does as little as possible while still meeting the functionality
targets.

**This document is not a legal opinion and nothing in it has been checked with DVI.** It is written
in the shape the obligation will want, so that the conversation starts from a list rather than from
a blank page. What must be verified before anything is submitted is §6, and question 47 holds the
part that cannot be settled here.

## 1. The rule, stated so it can be checked rather than admired

**Three tests, in order. A component fails the rule if it fails any of them.**

1. **Does it need the datum to do its job at all?** If the job can be done with a yes-or-no answer,
   the datum is not needed and must not be requested.
2. **If it needs it, must it keep it?** Seeing a value and retaining it are different acts.
   Decision 11 already draws that line: the `personas kods` is seen by exactly **one** component,
   which retains nothing — not even a log line.
3. **If it must keep it, for how long, and who may read it?** A retention period with no end date
   is not a retention period.

**And minimisation applies to what we PUBLISH, not only to what we store.** A verifiable election
publishes evidence, and `THREAT-MODEL.md` §8 lists what the record reveals by construction: the
electronic subtotal per jurisdiction, each tally's anonymity set size, the number of credentials
issued, and that a given credential re-voted. None of those names a person, and the anonymity floor
of **100 electronic ballots** exists because a small enough set makes them re-identifying anyway.
**So the floor is a data-minimisation mechanism and not only a secrecy one**, which is worth saying
to a regulator in those words.

## 2. We never hold the roll. We ask it a question

**This is the single most important consequence of the rule, and it changes a deliverable.**

The roll — who may vote — is the one list in this design whose exposure identifies voters. **It is
not ours.** `THE-REGISTER.md` establishes who holds it: PMLP controls the Register, VDAA the online
register, ETVR runs at LVRTC, and CVK only supervises. Decision 20 says our eligibility service is
built **so that the register could replace it without changing what a ballot carries**.

So the register role **queries** the roll and does not copy it. `roles/register/DELIVERABLES.md`
said "the roll of 600 synthetic voters, and the mark" and now says what it must: for the campus
phases the roll belongs to the **university's student registry**, and our side holds no copy.

**The participation mark is personal data too** — it records that a named person voted — and it is
required functionality, because one credential per voter cannot be enforced anywhere else. By the
same rule it belongs **with the registry holder**, not with us. Building the issuer daemon found our
copy of it sitting in memory; that is recorded in `credential/README.md` as the wrong home rather
than as a bug.

## 3. What each role touches

**"Sees" means it passes through memory. "Keeps" means it persists somewhere a restart survives.**

| role | sees | keeps | why, and for how long |
|---|---|---|---|
| identity | **the identity code**, for one session | **nothing** | decision 11: the only component that sees it, and it retains nothing, not even a log line |
| register | the code, to answer one question | the roll and the mark — **but it is not ours**; §2 | the registry holder's retention, under their own basis |
| issuer | **nothing about anyone** — corrected 2026-11-17 | issued counts **and the spent-voucher set** | there is no voter↔credential pair to keep, by construction |
| manifest | nothing about anyone | the election definition | public from the start |
| client | the voter's own choices, on their own device | the credential and the receipt, **on the phone** | the voter's, not ours |
| log | submissions | the tree and the submissions | the retention window of decision 25 — about a year, and it must outlive every dispute window |
| witness | log heads | 49 bytes, the last head seen | no personal data at all; but `treeSize` over time is traffic analysis on a small electorate |
| gates | the published record | nothing | reads only |
| guardians | encrypted totals | one key share each | no individual ballot is ever decrypted |
| publisher | the record | the record, publicly | decision 25's stated window, with `retention.txt` saying so beside it |
| verifier | the published record | its own verdict | nothing of ours |
| custodian | **nothing, in the built chain** | nothing | the link does not exist to be held; `DISCLOSURE.md` records the tier as empty |

**The issuer's row was wrong in both columns until 2026-11-17, and both corrections go the way the
design wanted.** It said the issuer *sees* the identity code to check the register's answer: that
stopped being true on 2026-11-16, when question 17's option (b) made the **register** the relying
party and the issuer was handed a voucher instead — `credential/daemon` has no entry point that takes
a code at all, and `roles/issuer/check.sh` asserts it rather than describing it. And it said the
issuer *keeps* issued counts only: it also keeps the **spent-voucher set**, durably since the web
tier was built, which is not a count. That set holds a 32-hex random voucher id with a `CHECK`
constraint that a `personas kods`, a name and an email address all fail, and a **date** rather than a
timestamp — a millisecond expiry would have written an issuance timeline into a table, which
[`THREAT-MODEL.md`](THREAT-MODEL.md) §7.2 is about.

**Nowhere in that table is a name, an email address or a postal address, and nowhere is an IP
address** — decision 26, checked by `tools/isolation.py` in two directions since question 44: no
source may name an address-handling API, and **no schema may name an address column**, because a
value can be read from a request and used without ever being stored.

## 4. What the campus phases change, and why the phasing is now a data-protection argument too

**Karlis set the phases for engineering reasons. They happen to be the right order for this as
well**, which is worth noticing because it means the two constraints do not conflict.

| phase | personal data processed | what that means for the obligation |
|---|---|---|
| **1** simulated voters | **none.** Every person is invented — surnames begin with Q, W or X, which Latvian does not have, and identity codes with 99, which no day can be | nothing to register, and nothing to ask DVI about |
| **2** real students, synthetic identity | **no identity codes.** Real people cast real ballots through a stand-in authenticator | the thinnest processing that still tests the chain; this is the phase to describe to DVI first |
| **3** real students, real `eParaksts` | the identity leg, for real | **this is the phase that needs the conversation finished before it starts** |

**So phase 2 is not merely safer, it is the phase in which there is least to justify** — and the
only leg it leaves untested is the one phase 3 exists for.

## 4a. What a published ballot says about WHEN — question 70, 2026-12-01

**The record carries a `timestamp` per ballot and it is one constant per election**, the sealed
window's `casting_opens_at`, so **no published field says when one voter's ballot was formed.** What
is public is the **order**, because a log's leaf index is monotone and that is what makes inclusion
checkable at all.

**This is a data-protection claim and therefore has to be mechanised rather than promised**:
`web_client/src/record191.js` takes the field from `castingTimestamp(window)` and **refuses a ballot
that has none**, so a client cannot stamp one from its own clock by omission. The `object_id` is the
confirmation code for the same reason — a second per-ballot identifier would be a second thing that
could carry something.

## 5. What this means for the build, concretely

- **No table in any schema holds a name, an identity code, an email address or an IP address.**
  `isolation.py` check 6 enforces the address half mechanically; the rest is enforced by there being
  no column for it, and a schema review is the deliverable that proves it.
- **The identity service writes no log line about a person.** Its own deliverable asserts it: ask it
  for the same person twice and nothing records either request.
- **Our side holds no roll.** The register service queries the registry holder.
- **The participation mark is the registry holder's**, not ours.
- **Every published figure is in `THREAT-MODEL.md` §8 or it is not published.** A figure nobody
  decided to publish is not minimised, it is unexamined.

## 6. What must be verified before anything is submitted, and is not asserted here

**None of the following has been checked, and this document must not be read as saying it has.**

- **Which register the obligation actually requires, and of whom.** Regulation 2016/679 Art. 30
  records of processing is the obvious candidate and the roles above are written to fill it, but
  **who the controller and the processor are in a hybrid election is exactly the question** — CVK,
  the registry holder, the issuer's operator and a university may each be one, and question 39 says
  nobody has agreed to run the issuer at all.
- **Whether a data protection impact assessment is required.** A voting system is the shape of
  processing that usually triggers one. *Usually* is not a finding.
- **What `Datu valsts inspekcija` expects, and when in the process it expects it.** Before a pilot,
  before real data, or on registration — this determines whether phase 2 or phase 3 is the trigger,
  and it is a question to ask them rather than to answer here.
- **Whether a campus run has a lawful basis at all.** A statutory election is a public task; **a
  student election is not a statutory election** — question 1 settled that the subject is a public
  election and a campus run is a venue, not a redefinition. So the basis for phase 3 would be the
  university's own, or consent, and that is a conversation with the university and with DVI before
  it is a line of code.

**That list is question 47.** Everything above it can be built; nothing in it can be decided here.
