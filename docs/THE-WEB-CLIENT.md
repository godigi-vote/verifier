# The web client — the surface moves, and the voter performs the de-duplication

**Specified 2026-11-21 by Karlis**, from a constraint and an observation: *"technically all phones
have web-browsers, so we could serve the gui part on web, and use the existing eparaksts-mobile
applications to handle the authentication part"*, and then the mechanism that makes it work — *"once
our first digital vote is done, we have the receipt. we could also generate a link for web-client that
would invalidate this first vote."*

**STATUS 2026-11-30: THE DECIDED DESIGN, and there is still no web client.** Question 60 was decided
as **(c) inside (d)** — the credential is a device-bound passkey and **this client casts** — so this
document stopped being a proposal: [`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §60,
[`SOLUTIONS.md`](SOLUTIONS.md) §4. **What has not changed is the code**: there is still no client, and
the line below is kept because it is the fact a reader needs.

**There is still no web client**, and the sentence that used to sit here —
*"nothing of the web client is built"* — is narrowed rather than kept, because by 2026-11-26 three
pieces of it are: the **cryptographic core** and its cross-check, the **credential's RFC 9474
blinding** (verified by the platform's own RSA-PSS), and the **submission's framing with the three
log proofs a client must check** — all in [`../web_client/`](../web_client/README.md), 192 checks
against vectors the Java emitted.

**What makes it still not a client**: nothing sends anything anywhere, there is no
ballot screen and no identity flow, and serving it needs TLS. ~~what goes in a submission's ballot
field is question 65, the contest selection-limit proof is question 64, credential custody is §4's
open decision~~ — **all three closed**: 65 and 64 on 2026-11-26 and both built (`record/` 11-27, the
browser 11-29), and **custody was decided on 2026-11-30** as §4's passkey. **What replaced them is
question 67, decided 2026-11-30**: nothing ships in a page, so the anchors travel in a frozen bundle
whose hash is published and logged. **No claim may be made from any of it** —
[`WHAT-WE-VOUCH-FOR.md`](WHAT-WE-VOUCH-FOR.md), and the measurement that matters is still a
handset's rather than this box's.

## 1. Why this is not a smaller version of the Android client

**It answers question 20, which this repository calls *"the statutory requirement that resists this
design hardest"*.** That is the claim this document rests on, so it goes first.

*Vietējo pašvaldību referendumu likums* Art. 20(5): **the last electronic vote counts, and an in-person
vote overrides an electronic one.** Question 20's own reading of why that is hard: Art. 20(6) *"can
only anonymise **after** the count — **the link is what performs the de-duplication**"*.

**So the statute's de-duplication mechanism IS the voter-to-vote link this project refuses to hold.**
Every previous attempt here either held the link (and lost unlinkability) or dropped re-voting (and
departed from the statute).

**The receipt changes who performs it.** The voter names their own prior ballot and withdraws it.
De-duplication still happens, and **nobody but the voter ever holds the link** — created by them, at
the moment they choose to re-vote, for their own ballot only. The statute's model holds everybody's
link until after the count; this holds one voter's, momentarily, at their own initiative. **That is
strictly less disclosure than the statute assumes, which is the first time this design has been able
to say that about re-voting.**

## 2. The shape

| | |
|---|---|
| **the GUI** | a web page, served by us, in any browser on any platform |
| **identity** | **`eParaksts mobile`, which exists on iOS and Android already** |
| **the credential** | generated in the browser, blind-signed by the issuer, never seen by it |
| **the ballot** | encrypted in the browser, submitted, receipted |
| **the remedy** | the polling station. Decision 21 is unchanged and now carries more weight |

**THE RELYING PARTY IS THE IDENTITY ROLE AND NEVER THE PAGE.** This is the one wiring constraint that
cannot be got wrong. [`THE-IDENTITY-APP.md`](THE-IDENTITY-APP.md) already specifies it: the assertion
*"goes to the register, which is the relying party"*, and *"the voting front end learns only that
request R was satisfied."* Make the page the OIDC client instead and **decision 12 breaks
immediately** — the page would learn a durable identifier. [`../roles/identity/`](../roles/identity/README.md)
is that separate role and it already exists.

**Decision 10 is unchanged**: `eParaksts` authenticates and never signs a ballot; its qualified key
stays in LVRTC's HSM.

## 3. What this removes, which is the argument for it

- **`epic.lks` stops being required.** Its own first line calls it *"a second Android application
  **standing in for** `eParaksts mobile` for the student rollout"* — it exists because LVRTC access is
  missing, not because the design needs an app of ours. **It becomes a fallback for the campus run if
  LVRTC refuses**, which is a better thing for it to be.
- **iOS costs nothing**, which is what raised question 60.
- **Question 8 dissolves**: no side-loading, no Play Protect, no app store. **It was nevertheless ANSWERED for Solution A on 2026-11-30 before that solution was parked**, so nothing is lost if A resumes.
- **The missing Android device stops blocking the measurement** — §6.
- **Everything downstream is untouched**: log, witnesses, mirrors, guardians, publisher, verifier,
  count, the record format, the anonymity floor. This is a client-and-custody change, not a system
  change.

## 4. Credential custody, and the fact that forces the choice

**VERIFIED 2026-11-21 against current browser behaviour: Safari deletes all script-writable storage —
IndexedDB, the Cache API, `localStorage` — after seven days of Safari use without interaction with
that origin, for any origin the user has not installed to the home screen. `navigator.storage.persist()`
does not stop it in a normal tab.**

Against that: `Admission` makes the last ballot under a credential win, grouping on
`credId = SHA-256(public key)`, so **the credential must survive from issuance until the voter's last
re-vote.** A key in `IndexedDB` does not.

| option | what it buys | what it costs |
|---|---|---|
| **install to the home screen** | exemption from that counter | *"nothing to install"* is gone, and the installed page is still served and updated by us — **storage, not integrity** |
| **the credential IS a device-bound passkey** | survives eviction; a non-extractable key; **question 60 already named this** — *"WebAuthn separates custody from integrity"* | enforcement work: require platform attachment and **refuse backup-eligible credentials by their backup flags**, because a cloud-synced passkey voids *"the key cannot leave the device"* |
| **no digital re-voting** | the credential never outlives the session, so eviction stops mattering | **departs from Art. 20(5)**, which §1 says is not ours to drop |

**DECIDED 2026-11-30: the passkey, with the fallback of §5's revocation when custody is lost anyway.** Recommended here from 2026-11-21; chosen as part of question 60's answer. The
third option is now known to be closed by statute rather than merely unattractive.

## 5. Re-voting: the receipt names, `eParaksts` authorises

**The problem nobody had named.** To revoke credential X somebody must name X — and **the register
never learns X, because it was blind-signed.** Only the voter's device knows it. So revoke-and-reissue
appears to need the old device, which defeats the purpose of changing platform.

**The receipt is the one artefact that breaks that**: it lets a voter name a credential they no longer
hold.

**The split is normative and must not be collapsed:**

1. **The receipt NAMES the prior ballot. It MUST NOT authorise anything.** A receipt is made to be
   shown. If showing it voids a vote, then a coercer, a family member or a shoulder-surfer can cancel
   a ballot.
2. **A fresh `eParaksts` authentication AUTHORISES the withdrawal.** Someone holding only the receipt
   can do nothing; the voter can act from any device.
3. **The link in a URL carries a POINTER, NEVER AN AUTHORISATION.** A URL reaches browser history,
   server logs, a referer header and a chat message. A link that carries revocation authority is a
   credential in the worst available container.
4. **The register permits exactly one re-issuance per withdrawal** — `issued` becomes a small state
   machine rather than a set, which is question 60's shape. **BUILT 2026-11-30**: two counters per
   person in `Register.java` and in the `participation` table, a withdrawal that is not owed refused,
   and the attesting caller gated on a declared secret — [`../roles/register/README.md`](../roles/register/README.md).

### The three costs, priced rather than mentioned

- **Withdrawal drops EVERY ballot under that credential, not just the last** — exclusion happens
  before supersession (`Admission.java:157-160`). So the semantics are **withdraw, then vote again**,
  not *overwrite*. A voter must understand that before they click.
- **The voter must cooperate**, exactly as they must at a polling station today.
- **The re-voter surrenders their own unlinkability at that moment**, and nobody else's. And the set
  of people who re-voted may be small — **a correlation handle against the anonymity floor**, which
  question 60 already flagged. **This is the cost worth Karlis's judgement rather than mine**, because
  the voters who use it are the ones most likely to have had a reason.

## 6. What must be measured before the GUI is written

**4096-bit ElGamal in a phone browser. Nobody anywhere has published this number** —
[`ELECTIONGUARD.md`](ELECTIONGUARD.md) §5 — and question 8 has blocked on it for want of an Android
device to side-load onto.

**A browser needs no app, no side-loading and no provisioning**, so the measurement is now available
on any handset for ten minutes. [`../web_client/`](../web_client/README.md) carries the operations to
time. **A desktop or Node figure is not a phone figure and may not stand in for one.**

## 7. The decisions this moves, named so they are moved deliberately

| | |
|---|---|
| **README decision 7** | *"voting happens only in the Android application… The web page is the public verification surface, not a voting surface."* **MOVED BY KARLIS 2026-11-30**, which is what this table was for |
| **question 14** | *"one device"* — its reason was two capabilities, and a passkey supplies one of them. **NOT overruled**: q14's answer forks per solution and Solution W's is now in force. **The other capability is SPENT**, which §8 states |
| **question 60** | this is its answer, by a route it half-identified — **DECIDED 2026-11-30** |
| **question 20** | §1 is a proposed answer to it. ~~It remains open until Karlis says otherwise~~ — **ANSWERED 2026-11-30**: option (a) mechanised at a station terminal, the escrow as recovery, and the residual as a legislative ask |
| **[`THE-IDENTITY-APP.md`](THE-IDENTITY-APP.md)** | `epic.lks` is demoted from planned component to fallback |

## 8. What is conceded, and must be written beside any claim

- **Code integrity is unsolved and web-only makes it more load-bearing.** The voter cannot know what
  code formed their ballot, and the party serving that code runs the election. `THREAT-MODEL.md` §1
  has conceded the untrusted client all along; this removes the one attested component that might have
  mitigated it. **CORRECTED 2026-11-30: the sentence that used to stand here — *"there is no attested
  device anywhere in the vote path"* — conflated two things.** A device-bound passkey **is** a
  non-exportable hardware key, so **custody is answered**; what is unanswered is **integrity**, and
  that is the whole of the concession.
- **The inclusion-proof capability, which is the specific thing this project invited comparison on.**
  Question 14's better reason was that a client can hold a key the back end never sees **and check an
  inclusion proof itself** — the two things Trail of Bits named as missing from Voatz. **The first is
  answered and the second is spent**, because the page that would check the proof is served by the
  party running the election. **So the claim that every voter's client checks its own inclusion proof
  may not be made of this solution without naming who served the checker** —
  [`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §60.3.
- **The anchors, question 67, decided 2026-11-30: a frozen versioned bundle whose hash is published
  and LOGGED.** §6.1's *keys ship, and only addresses are served* is quoted in six places and **a
  served page ships nothing**, so the anchors travel in the bundle and the bundle is what a third
  party checks. **What does not survive is any claim that the client verifies its own anchors.**
- **Device attestation is given up, not answered.** Questions 30 and 31 assumed Android signals. A
  browser offers no equivalent.
- **Paper is the only remedy left**, so decision 21 carries it alone.
- **The Benaloh challenge still needs a second device**, and on a phone browser the identity app and
  the voting page are on the same handset, which collapses the out-of-band property a desktop browser
  plus a phone would have given. **Support both modes and say which is stronger.**

## 9. Not established

- **The LVRTC relying-party agreement.** `EParakstsIdentity.MISSING` is unchanged: no registered
  relying party, restricted age scopes, and *"not even a sandbox identity to authenticate as."* **The
  EUDI wallet path of [`THE-OBJECTIVE.md`](THE-OBJECTIVE.md) §3 is the testable hedge** and needs
  nobody's permission.
- **Whether `eParaksts mobile` supports the browser flow this needs**, on both platforms, and what
  access costs. [`EPARAKSTS.md`](EPARAKSTS.md) §6.1 is the authority and this document asserts nothing
  about it.
- **The measurement of §6.**
- **Whether a withdrawal can be published without the withdrawal itself being the correlation
  handle.** §5's third cost is stated, not solved.
