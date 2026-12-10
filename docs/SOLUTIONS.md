# Two solutions, one system — what is shared and what is answered twice

**Asked for 2026-11-21 by Karlis:** *"lets define different Readme for each solution — one readme for
app-based voting, one readme for web-based (with app-based auth). these are separate variations we
could build the whole election-solution, and both deserve their place to be, so the colluding
questions are answered differently in each solution."*

**This file is the index and the rule. The two solutions are:**

| | |
|---|---|
| [`SOLUTION-APP.md`](SOLUTION-APP.md) | **app-based voting** — an Android client holding a StrongBox credential. The original design |
| [`SOLUTION-WEB.md`](SOLUTION-WEB.md) | **web-based voting with app-based authentication** — a browser client, `eParaksts mobile` for identity |

## 1. The rule that keeps this from becoming a mess

**A QUESTION NUMBER STILL MEANS ONE QUESTION.** `docs/OPEN-QUESTIONS.md` and
`docs/QUESTIONS-DECIDED.md` are not forked and never will be: a number lives in exactly one of them,
nothing is renumbered, and `tools/doccheck.py` enforces it. **What forks is the ANSWER, and only for
the questions listed in §3.**

**So a question has at most two answers and each is labelled with its solution.** A sentence about the
client that does not say which solution it belongs to is a sentence that can be satisfied by the wrong
thing — the failure [`TERMS.md`](TERMS.md) already records for *role* and for *verifier*.

**`tools/doccheck.py` checks that both solution documents answer the SAME SET of colliding
questions.** If one grows an answer the other lacks, the check fails. That is the invariant that makes
this structure hold rather than drift.

## 2. What is shared, which is nearly everything

**Both solutions are the same election system with a different surface.** Shared, byte for byte:

- **the record** — [`MANIFEST-SPEC.md`](MANIFEST-SPEC.md), the ElectionGuard 1.91 shape, and the two
  independent verifiers that accept it;
- **the log, the witnesses and the mirrors** — [`LOG-SPEC.md`](LOG-SPEC.md), co-signing, the receipt
  check, the split-view detection;
- **the guardians** — the key ceremony and 3-of-5 threshold decryption;
- **the publisher and the verifier** — content addressing, [`eu/VERIFICATION-FACT.md`](eu/VERIFICATION-FACT.md),
  and an outsider's archive that outlives ours;
- **the arithmetic** — `count/` and `tally/`, reproducing two real elections;
- **the cross-list proof** — [`CROSS-LIST-PROOF.md`](CROSS-LIST-PROOF.md);
- **the anonymity floor**, the disclosure tiers, and `register_ext` / `register_svc`;
- **the issuer and the blind signature** — RFC 9474, one credential per voter;
- **the paper channel and its supersession** — decision 21, which both solutions depend on;
- **every word in [`TERMS.md`](TERMS.md)** and every prohibition in
  [`WHAT-WE-VOUCH-FOR.md`](WHAT-WE-VOUCH-FOR.md).

**Ten of the thirteen process roles are identical.** What differs is the client, the custody of the
credential, and the transport of the identity assertion.

## 3. The colliding questions — the index both solutions must answer

**These and only these are answered per solution.** Each row links to where the options live; the
answers are in the two documents.

| question | what collides |
|---|---|
| q8 | whether side-loading and Play Protect are a product question at all |
| q14 | one device, or a surface and an authenticator |
| q20 | re-voting against unlinkability — **the statutory one** |
| q30 | keeping the client untampered |
| q31 | device control, and refusing a compromised device |
| q60 | whether a credential can live on a platform we do not build for |
| **README decision 7** | which surface votes. Not a numbered question, and it collides hardest |

**Anything not in this table has one answer and both solutions inherit it.** Adding a row is a
decision: it means conceding that the two designs genuinely differ there, rather than that one of them
has not been thought through yet.

## 4. DECIDED 2026-11-30 — Solution W is built, Solution A is parked

**This section said, from 2026-11-21 to 2026-11-30, that the one thing this structure does not decide
is which solution is built. IT IS NOW DECIDED.** Karlis, closing question 60: *"We need a way to
vote. and web-client voting unlocks more devices than android-app possibly could. So in the end —
lets go with web-client casting now."*

**Solution W is the path. Solution A is PARKED, not retired** — and the three colliding questions
that are Solution A's were all answered the same day (q8, q30, q31,
[`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md)), **so resuming it re-reads rather than re-decides.**

**§1's rule is unchanged and still does the work it was written for:** a number means one question,
the ANSWER forks, and q14's forked answers both stand — *one device* in Solution A, *a surface and an
authenticator* in Solution W, with **Solution W's in force** because that is the solution being
built. **Nothing was renumbered and question 14 was not overruled.**

**README decision 7 moved on 2026-11-30**, which [`SOLUTION-WEB.md`](SOLUTION-WEB.md) said was
Karlis' act and not a document's. It was his act.

### 4.1 What this structure still does not decide

**Which solution is built was the only item here. What is left is smaller and worth keeping:** [`THE-OBJECTIVE.md`](THE-OBJECTIVE.md) holds what is being worked on, and
both of these are surfaces onto work that is mostly shared. **Nor does it make them equally ready**:
one has a conceded unsolved problem and a missing device, the other has a conceded unsolved problem and
no client at all. Each document says which.
