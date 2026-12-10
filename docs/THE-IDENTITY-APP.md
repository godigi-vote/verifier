# `epic.lks` — the identity application, and what it may not become

**Specified by Karlis, 2026-11-16.** EPIC is *electronic person identification credential*: a second
Android application standing in for `eParaksts mobile` for the student rollout, with its own web
back end. This document captures the design as given, then says plainly where it collides with
decisions already taken — because the collisions are the useful part and one of them changes the
scheme's shape.

**It is a substitute, and `THE-CAMPUS-RUN.md` §4's three rules apply to it unchanged.** It must not
be better than the real thing in a way that flatters the design, must not be worse in a way that
invalidates the test, and **must never sign a ballot** — decision 10 puts the qualified signing key
in LVRTC's HSM, not on the phone.

## 1. The design, as settled on 2026-11-16

**Specified by Karlis, then corrected by him in two passes on the same day.** What is written here
is the settled version; §3 keeps what was corrected and why, because a design document that shows
only its final state teaches nobody why the alternatives were worse.

### One enrolment, not two

**Enrolment happens with the identity provider and NEVER with the voting system.** There is no
enrolment at `web.evote.lks` at all: the first vote is the first contact.

| | |
|---|---|
| **Enrolment** | The person enrols at `web.epic.lks`. The device generates a **StrongBox key that cannot leave it**; the server keeps the public key, an **epic-side identity id** — the `personas kods` analogue — and a birth year. Biometric, PIN-1 and PIN-2 are set up locally. **`web.epic` knows a person and a device. It does not know they are a voter.** |
| **1** | The voter opens `evote.lks`, which displays a **request QR**. |
| **2** | `epic.lks` scans it, authenticates locally, and signs the challenge with the device key. |
| **3** | The assertion — *a live person, of voting age, identity E* — goes **to the register**, which is the relying party. **No jurisdiction and no eligibility come back to `epic.lks`**: those are not the identity provider's to learn. The voting front end learns only that request `R` was satisfied. |
| **4** | The register verifies the assertion, looks `E` up by `vēlētāja kods`, **marks participation**, and sends the issuer a **single-use entitlement voucher** — *bearer is entitled, jurisdiction J, valid once* — carrying nothing about the person. |
| **5** | The issuer verifies the voucher and **blind-signs the device's blinded public key**. It never sees `E`, and never signs the kods: a credential derived from an identity would be linkable to it, which decisions 12 and 13 forbid. The device unblinds. |

**Question 17 amended 2026-11-16 to option (b) for the campus**, with (a) as the production
fallback. The improvement is one sentence: **under (a) one component of ours sees the identity;
under (b) none does.**

**Nothing standing is stored on the evote side at any point**, which is the property the whole design
turns on.

### One identity, many relying parties

**`epic.lks` holds one person's identity and as many relying parties as that person has** — an
office directory, `evote.lks`, anything else. This follows `eParaksts`, which holds one identity and
lets endpoints ask for *that* user's authentication rather than holding a list of identities.

**Many identities per device was the version considered and dropped**, because a device carrying
several people's credentials is a transfer mechanism for the thing a secret ballot exists to prevent
([`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §B). Many relying parties per identity
carries no such risk.

**And it makes the request display load-bearing rather than cosmetic.** With one credential serving
several endpoints, the app showing **which target is asking** is what stops one relying party
triggering an authentication the user believes is for another.

### The keys are local, and that is the decision

The device key is generated on the device, lives in **StrongBox**, and never leaves it. Decision 15
already bought this: `minSdk 28` was chosen for StrongBox and the modern `BiometricPrompt`. The
server holds **public keys, the enrolment record and a revocation list** — nothing that could forge
an identity.

### What `web.epic` learns, which is not nothing

**One identity serving many relying parties means the identity provider sees every authentication
the person makes, everywhere** — including that `E` authenticated to `evote.lks` at a particular
minute. That is a real central visibility point and it is **a property of the real `eParaksts`
too**, which is why question 15 put LVRTC inside the trust boundary, option (b), recorded as
reversible.

**The mitigation is already in the design and is not new work:** `THREAT-MODEL.md` §7.2 recommends
issuing credentials early and spending them later, which breaks the link between *authenticated at
14:32* and *voted at 14:33*. A substitute that was quietly better than `eParaksts` here would be
flattering the design; one that was quietly worse would invalidate the test.

## 2. What is right about it, before the objections

**The request id shown on both sides is real transaction binding**, and it is the countermeasure
that defeats the common attack on this shape of scheme: an attacker who triggers an authentication
cannot make the victim's screen show the attacker's target. Keep it, and show the **target** as
prominently as the id.

**Decision 15 already paid for what this needs.** `minSdk 28` was chosen for StrongBox and the
modern `BiometricPrompt`, so a hardware-backed non-exportable key and a system biometric prompt are
available rather than aspirational.

**A second application is the right shape**, because it keeps the identity leg out of the voting
client — which is decision 7's separation, now with the identity surface on a different app rather
than merely a different screen.

## 3. Five findings, in the order they would hurt

### 3.1 It must not return eligibility or jurisdiction — ACCEPTED, and §1 reflects it

**This is the one that changes the scheme.** Decision 11 is *two facts from two authorities*: the
identity service attests that a live person is of voting age, and **only the register attests
entitlement**. The flow as written has `web.epic.lks` return validity, jurisdiction *and*
eligibility — which collapses the two authorities into one and makes the campus run a rehearsal of a
different design from the one being proposed.

**The fix is small and already built.** `epic.lks` returns an authenticated identity and an age
attestation. `evote.lks` then asks the register — the service on 8082, which queries the holder —
for entitlement and jurisdiction. Nothing else changes, and the separation survives.

### 3.2 A `user_id` typed into the voting surface is a standing identifier at exactly the wrong place

Decision 12: identifiers are **random, single-use and per-election, never derived**. A `user_id` the
voter types into an `evote.lks` page is none of those: it is stable across elections, and it tells
the voting surface *who is about to vote and when* — the timing correlation `THREAT-MODEL.md` §7.2
exists to close.

**Invert the scan.** `evote.lks` displays a QR for the **request**, and `epic.lks` photographs it —
the same gesture enrolment already uses. The voting surface then learns only that request `R` was
satisfied; it never learns a durable identifier, and the voter types nothing.

### 3.3 A PIN validated server-side is a short secret in a place that can be brute-forced

PIN-2 as specified is encrypted under the key and validated by hash at the server. Two problems: a
static encrypted blob **replays**, and a server that can validate a four- or six-digit PIN can be
made to **brute-force it offline** if its database ever leaks.

**Make PIN-2 gate the key rather than travel.** The server sends a nonce bound to the request id;
the device signs it with the hardware key; PIN-2 and the biometric are what unlock *use* of that key
on the device. Nothing PIN-shaped crosses the network. If a server-side secret is genuinely wanted
for a second factor, it needs a slow KDF, a per-user salt, and server-side rate limiting — and it
would still be the weakest part of the scheme.

### 3.4 Holding the cryptographic material server-side is backwards — ACCEPTED: the keys are local

The stated reason — a stolen phone should not hold crucial material — is the right worry with the
wrong remedy. **A device credential is worth something precisely because the key is on the device
and cannot leave it.** StrongBox gives a non-exportable key; the biometric and PIN-1 gate its use;
a stolen phone is answered by that gate and by revocation.

Moving key material to the server does not protect a stolen phone. It creates **one place whose
compromise forges every identity**, which is the shape of failure this whole project is built to
avoid. What the server should hold is public keys, the enrolment record, and a revocation list.

### 3.5 Several identities on one device is a coercion surface — SETTLED: one identity, many relying parties

The app holding several identities means one person can carry several people's credentials, which is
transfer of the thing a secret ballot exists to make untransferable —
[`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §B. Real `eParaksts` bounds this with
qualified issuance; a substitute has no such bound unless enrolment is supervised.

**Karlis settled it the same day by looking at what `eParaksts` actually does:** it holds one
identity, and endpoints ask for that user's authentication rather than it holding a list of
identities. So `epic.lks` holds **one identity and many relying parties**, which carries none of
the transfer risk, and §1 records it.

### How the app learns a request is waiting — DECIDED 2026-11-17

**Three mechanisms, and no push provider.** Question 49:

- **Same device** — `evote.lks` wakes `epic.lks` with an **Intent**, through an Android App Link
  verified by `assetlinks.json` and bound to the app's signing certificate. Not a custom `epic://`
  scheme: any application can claim one.
- **Different devices** — the voter scans the **request QR** from the voting page, which is the same
  gesture as enrolment.
- **On demand** — a *check for pending requests* button, which costs nothing and covers an intent
  that did not fire.

**The intent is a hint and never the channel of trust.** The result comes back over the network as
the **signed assertion the register verifies**, never as an intent extra — otherwise an application
that hijacked the return could forge an authentication. It is §6.1's invariant again: the
app-to-app hop carries no authority, the signature does.

**No background polling service.** A five-second foreground service was decided on 2026-11-16 and
withdrawn a day later, because a voter who has asked to authenticate is at one surface or the other.
It would have cost a persistent notification, an Android 14 foreground-service type, about
seventeen thousand requests a day, and a continuous presence log at `web.epic`.

## 4. The transport nobody has considered

**Push has never been mentioned anywhere in this repository**, and the obvious implementation puts
Google in the authentication path of a voting system: FCM is how Android push normally works, and
decision 2 already refuses Google Play for this app. A dependency on Google to *deliver an
authentication challenge* is a larger concession than refusing their store avoided.

That is question 49, and for a campus run the cheap answer is that **the app polls when opened** —
no push service, no dependency, and a voter who is already holding their phone.

## 5. What it replaces

[`../roles/identity/service/`](../roles/identity/service/) — `person_id`, built 2026-11-16 — is the
placeholder's first form: authenticate, attest age, retain nothing. **`epic.lks` is its successor
and `web.epic.lks` is where that service's interface goes**, with the retention rule unchanged: the
component that sees an identity code keeps nothing, not even a log line.

~~**If it becomes a separate product**~~ — **IT DID, ON 2026-12-05**, and this sentence predicted the
arrangement correctly: it left this repository the way `apps.lks` did, **a sibling that this project
depends on by reference and never by restatement**, because a fact that lives in two documents
eventually disagrees with itself. Question 77, option (a), over a recommendation to wait for phase 3.

**AND THE RESTATEMENT RULE WAS WHAT THE MOVE ACTUALLY COST**, rather than the `git mv` this file
priced: the byte layouts of all three artefacts had been written into
[`THE-ENROLMENT-SYNC.md`](THE-ENROLMENT-SYNC.md), which is **the relying party's** document. They
are `epic.lks`'s `FORMATS.md`'s now — **that repository is published separately** (`QUESTIONS-DECIDED.md` §79, reversed 2026-12-09), and this reference becomes a URL to it at step 5 of `THE-FIRST-PUBLICATION.md` rather than a link that resolves only inside a working copy — — **the flow is the relying
party's and the format is the provider's**, and a format described by the party that consumes it is a
format that drifts the day the two disagree.

**What the move did NOT buy is a third party**, and `THREAT-MODEL.md`'s **TA-5.1** was added by the
same change so that nobody reads the directory layout as the argument: one operator provisions both
sides, so in the student rollout the identity provider is us.

## 5a. The enrolment that was dropped, and why

**A second enrolment at `web.evote.lks` was proposed and dropped on 2026-11-16.** It would have
generated a random `user_id` at the evote side and bound the `epic.lks` identity to it.

**It was dropped because decision 12 abolishes exactly that by name: "There is no
`voter_id_evote`."** A stored random identifier would be random but **standing** — the same person
would be the same pseudonym in every election, so the voting side would hold a longitudinal record
of who voted when, and compelling it would map pseudonyms back to people.

**And it was unnecessary.** The per-election identifier already exists and is stronger: the
**blind-signed credential** is random, generated on the device, single-use, and unlinkable by
mathematics rather than by policy. A standing pseudonym upstream of it adds a correlation handle and
no guarantee.

**There was a practical trap in it too.** If the voting side held only a pseudonym, something would
still have to answer *may this person vote*, and the register's roll is keyed by identity — so
either the voting side or `web.epic` would hold an identity↔pseudonym map, and **decision 11 permits
exactly one component to see an identity, retaining nothing.**

**What survives from the idea is the part that was right:** the identity-side id and the evote-side
identifier must be different things. They are — the epic-side id is the `personas kods` analogue,
and the evote-side identifier is the credential.

## 7. REVIVED 2026-12-04 — as the voter-side `eParaksts` mimic, and nothing more

**Karlis:** *"while we dont have integration with eparaksts, lets revive the epic.lks as a solution
that mimicks the voter-side eparaksts. in epic there are only voter_id that is now static, and each
android device registers its own voter_id on enrolment."*

**It was demoted to a fallback on 2026-11-30** by question 60, which chose the web client and parked
the Android path ([`THE-WEB-CLIENT.md`](THE-WEB-CLIENT.md)). **What revives it is not that decision
reversing: it is that `eParaksts` is not integrated and the web client cannot authenticate anybody
without something standing where it will stand.**

### The static `voter_id` is the `personas kods` analogue, which is what §5a already established

**His description is the sanctioned shape and not a departure.** §5a dropped a second enrolment that
would have bound the epic identity to a random `user_id` on OUR side, because decision 12 abolishes
exactly that by name — *there is no `voter_id_evote`* — and a stored random identifier is random but
**standing**. What survived is that **the identity-side id and the evote-side identifier are
different things**, and the epic-side id is the `personas kods` analogue. A static per-device
`voter_id` IS that analogue.

**Three conditions carry over from the real thing, and they are the whole of what makes it
acceptable:**

1. **Exactly one component ever sees it** and retains nothing — decision 11, and `roles/identity` is
   that component today.
2. **It never becomes the election identifier.** That stays the **blind-signed, random, single-use
   credential** (decisions 12 and 13), unlinkable by mathematics rather than by policy.
3. **It is never typed into the voting surface** — §3.2 in full: *a `user_id` typed into the voting
   surface is a standing identifier at exactly the wrong place.*

### What returns with it, and what does not

**Returns:** an Android artefact, and with it `minSdk`, StrongBox, distribution through `apps.lks`
and the open sub-decision of **who signs the build** (question 8's answer). **Does not return:** the
Android *voting* client. Question 60 stands — **the surface that casts is the web page**, and
`epic.lks` authenticates for it exactly as `eParaksts` would.

### The line that belongs in its first paragraph

**A STAND-IN IDENTITY IS NOT AN IDENTITY.** Nothing `epic.lks` attests is eIDAS-qualified, so every
claim resting on it is scoped to the student rollout the way question 13 scopes synthetic data: *no
result from a synthetic run is ever evidence.* The same discipline, applied to a person.

### Two questions it raises, and neither is answerable here

**76 — what authorises an enrolment**, because *"each device registers its own voter_id"* leaves open
whether a device may claim any id at all. **77 — where the code lives**, because §5 of this document
already anticipated it: *if it becomes a separate product, it leaves this repository the way
`apps.lks` did — a sibling this project depends on by reference and never by restatement.*
[`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md).

## 6. What is open — ~~two questions~~ NEITHER, since 2026-11-17

**Both were decided on 2026-11-17 and this section read as open until 2026-12-03**, which matters
because `epic.lks` is the component they belong to and a reader starting here would have taken two
settled decisions for live ones.

**Question 48** — how a request binds to a device — was decided as **the request QR**, and it closed
**49** with it: the phone does not have to be *told* a request is waiting, because the voter carries
it across. That is what removed Google from the authentication path, which is the concession §4 below
still describes as the one nobody had considered. **Question 49's own answer is therefore "no push at
all"**, and the §4 note stands as the reasoning rather than as a live problem.

The questions, as they were recorded: **48** — the authentication protocol: how a request binds to a
device without the voting surface learning a standing identifier, and how PIN-2 participates without
being brute-forceable. **49** — how the phone learns that a request is waiting.

Everything in §3 other than those two has a clear answer and is written above as a correction rather
than an option.
