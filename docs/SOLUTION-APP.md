# Solution A — app-based voting

**The original design, and the one every decision before 2026-11-21 assumed.** One Android
application, one device, a credential whose key cannot leave it.

**Shared with the other solution: nearly everything** — [`SOLUTIONS.md`](SOLUTIONS.md) §2 lists it.
What is specific to this solution is below.

**STATUS 2026-11-30: PARKED, and the client does not exist.** Question 60 chose the web client as
the surface that casts, so **[`SOLUTION-WEB.md`](SOLUTION-WEB.md) is the path and this one is parked**
— [`SOLUTIONS.md`](SOLUTIONS.md) §4. `measure/` is the only Android artifact and it **has never run**,
for want of a device.

**Parked is not retired, and this document is why.** All three of this solution's open colliding
questions were **answered on 2026-11-30, the same day it was parked** — q8, q30 and q31, in full,
with their options and costs, in [`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md). **So resuming this
solution means re-reading rather than re-deciding**, which is the only reason to answer questions for
a surface that was being set down in the same hour.

## 1. The surface

**Voting happens in the Android application, on one device.** The web page is the public verification
surface and never a voting surface — README decision 7 **as it stood until 2026-11-30, when Karlis
moved it.** That reading is **this parked solution's** and is kept unchanged here, which is what a
parked solution is for; the system being built is [`SOLUTION-WEB.md`](SOLUTION-WEB.md).

**The identity assertion arrives by QR and a separate app.** Decision 48: the voting surface shows a
QR for the *request*; the identity application photographs it; the server sends a nonce bound to the
request id; the device signs it with its StrongBox key. **Nothing PIN-shaped crosses the network and
the voting surface never learns a durable identifier.**

## 2. The credential and its custody

**A key pair generated in StrongBox, whose private half cannot leave the device.** `minSdk 28` was
chosen for exactly this — [`THE-IDENTITY-APP.md`](THE-IDENTITY-APP.md) §3.4. The public half is
blind-signed by the issuer, which never sees it.

**This is the strongest custody available to this project**, and it is the reason q14 landed where it
did.

## 3. Identity

**`eParaksts mobile`**, with **`epic.lks`** as the stand-in for the campus run while LVRTC access is
missing. The relying party is the register, never the voting surface.

## 4. Re-voting

**The mechanism is built and the statute is not satisfied.** `Admission` makes the last ballot under a
credential win. Cross-channel override uses the paper precedent — the voter revokes their own
credential — and the second half of that sentence, *ETVR's participation mark lets the station refuse
until they do*, **was shown false on 2026-11-30**: the register holds no electronic-vote field and the
only statutory refusal fires on a wet signature
([`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md) §20, [`LEGISLATIVE-GAPS.md`](LEGISLATIVE-GAPS.md) §4.1).

**q20 remains open here**, and the reason is recorded rather than worked around: the answer rests on a
polling station refusing in-person voting until revocation, and **no statute granting that power has
been found.**

## 5. The colliding questions, answered for this solution

| question | answer in Solution A |
|---|---|
| q8 | **DECIDED 2026-11-30: (a), accept the channel** and document what a voter sees, including the install Play Protect refuses — §4 below. `DEPLOYED-FAILURES.md` §5 demoted it to second-order and decision 21 makes a refused install a paper voter. **The MEASUREMENT is still blocked on one Android device** |
| q14 | **ANSWERED: one device.** Voting happens only in the Android application. The reason is two capabilities at once — a key the back end cannot extract, and a client whose integrity can be argued about |
| q20 | **ANSWERED 2026-11-30**, and the answer is the shared one: the voter withdraws their own credential at a **station terminal**, which needs no statutory power because offering a facility is not refusing a ballot. **For this parked solution the receipt lives on the voter's own device**, so the escrow of question 68 is the other solution's recovery path and not this one's |
| q30 | **DECIDED 2026-11-30: log every released build in `log/`, reproducible builds with published hashes, remedy as the thing that works, attestation as telemetry only — and a FREEZE instead of a pre-election update.** §30.4's build-id-in-ballot was **NOT taken**, so the record does not partition voters by build. **Unbuilt: nothing in `log/` logs a build** |
| q31 | **DECIDED 2026-11-30: (c) plus (d)** — refuse at install and first run, never at cast time and never locally, and publish the national aggregate. **The gate may NOT ship until §31.4's per-build verdict behaviour is measured on real devices**, because the verdict tracks *Google-certified* rather than *secure* |
| q60 | **ANSWERED ELSEWHERE 2026-11-30, and the *impossible* became the mechanism.** A device-bound WebAuthn passkey is a non-exportable key on any platform, so q60 was decided as **(c) inside (d)** and this solution was parked by the same answer. The row it replaces read *"impossible, the key is in StrongBox"* |
| README decision 7 | **MOVED 2026-11-30.** It held here from 2026-11-21 until Karlis moved it: the web page is now a voting surface. **For this solution, parked, the original reading is what would resume** |

## 6. What it concedes

- **The untrusted client.** `THREAT-MODEL.md` §1: there is no second channel in the digital path, so
  this project has no cryptographic answer to a compromised device. The remedy is paper.
- **Platform coverage.** iOS is not built and carries a price tag the project has not committed to,
  which is what raised q60.
- **Nothing is measured on a handset.** Every performance statement about the client is absent rather
  than optimistic.

## 7. What exists

**Of this solution specifically: the benchmark harness, unrun.** Everything else that exists is shared
with the other solution and is listed in [`SOLUTIONS.md`](SOLUTIONS.md) §2.

## 8. What this solution costs that the other does not

**Two mobile applications, or one plus a stand-in** — and an iOS build, or no iOS voters. Plus the
device this project does not have, which currently blocks three questions.

## 9. What a voter sees when they install it — question 8's answer, written down

**Added 2026-11-30, because question 8's answer was *(a) accept the channel AND document what a voter
sees*, and the documenting half needed no device.** It describes **this parked solution**; in
[`SOLUTION-WEB.md`](SOLUTION-WEB.md) none of it exists.

**Nothing below is measured.** Android's wording, the exact dialogs and whether Play Protect warns or
refuses on a given handset and OS version are **what `BACKLOG.md` entry 2's device is for.** This is
the sequence the design intends and the fallback at each step, which is the part that can be written
honestly without one.

| step | what the voter does | what can go wrong, and what they are told |
|---|---|---|
| **1** | Opens the published address and installs our client, `apps.lks` | On a device where installing from an unknown source is not yet permitted, Android asks for that permission **per installing app**. The page says so before the tap, in the words Android uses, because a voter who meets an unexplained refusal stops |
| **2** | `apps.lks` installs `evote.lks` | **Play Protect may warn, and may refuse outright** (§2.5). A refusal here is the case this question exists for |
| **3** | Votes | — |

**What a voter is told when the install is refused, and it is the whole of the answer:** *the paper
channel is primary, it is open, and nothing is lost.* Decision 21 put in-person voting first and the
digital phase closes before it opens, so **a refused install is a voter who votes on paper**, not a
voter who cannot vote. **That sentence may be said only while decision 21 holds** — in a system where
the app is the only channel it would be false, and §31.5 says the same thing about refusing a rooted
device.

**What must NOT be said, and it is the Voatz lesson in one line:** that an app from the official store
would have been safer. **Voatz was in the Play Store and was reverse-engineered from its own APK**,
and its store-side device gating **pushed unsupported users toward side-loading** — so the official
channel created the risk it was supposed to prevent (`DEPLOYED-FAILURES.md` §5).

**The distribution channel for a national vote is not decided** — [`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md)
§8.2 records what Karlis expects (our own store, or a side-load from a trusted national server) and
the sub-decision it opens, which is **who signs**.
