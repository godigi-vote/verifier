# Solution W — web-based voting, with app-based authentication

**Specified 2026-11-21.** A browser client on any platform, `eParaksts mobile` for identity, and the
voter performing the de-duplication that the statute performs with a link.

**The design in full is [`THE-WEB-CLIENT.md`](THE-WEB-CLIENT.md)**; this is the solution README and the
per-question answers. **Shared with the other solution: nearly everything** —
[`SOLUTIONS.md`](SOLUTIONS.md) §2.

**DECIDED 2026-11-30: THIS IS THE PATH.** Question 60 chose **(c) inside (d)** — the credential is a
device-bound passkey and **the web client casts** — so this document stops being one of two variations
and becomes the system being built. [`SOLUTIONS.md`](SOLUTIONS.md) §4, and
[`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §60. **Solution A is parked, not retired.**

**STATUS: no client exists either.** What exists is the cryptographic core and its cross-check in
[`../web_client/`](../web_client/README.md) — **192 checks** against vectors the Java emitted: the
ballot's arithmetic, **the credential's blinding**, and **the submission's framing with the three
proofs a client must check against the log** — and a page that times the first two on a handset.
**Still no client**: what goes in a submission's ballot field is question 65, and nothing sends
anything anywhere.

## 1. The surface

**The GUI is a web page, served by us, in any browser on any platform.** Every phone has one, so
there is no app store, no side-loading and no iOS build.

**THE RELYING PARTY IS THE IDENTITY ROLE AND NEVER THE PAGE.** This is the wiring constraint that
cannot be got wrong: `THE-IDENTITY-APP.md` already specifies that the assertion *"goes to the
register, which is the relying party"* and the voting front end *"learns only that request R was
satisfied."* Make the page the OIDC client and **decision 12 breaks immediately.**

## 2. The credential and its custody

**A device-bound passkey — DECIDED 2026-11-30, not recommended any more** (question 60.1 item 1) — because script-writable browser storage is not durable
enough to hold a credential that must survive until the voter's last re-vote. Verified: **Safari
deletes IndexedDB, the Cache API and `localStorage` after seven days of use without interaction with
that origin, for any origin not installed to the home screen**, and `persist()` does not stop it.

**Enforcement is part of the design, not a detail**: require platform attachment and **refuse
backup-eligible credentials by their backup flags**, because a cloud-synced passkey voids *"the key
cannot leave the device."*

**This is weaker than StrongBox and it is the honest price of the solution.** **It is also the
decided price**, and the thing it buys is that the credential is now **platform-neutral**: a native
client, if one is ever wanted, is a UI over an existing credential rather than a new identity system.

**In parked Solution A the credential remains the StrongBox key question 14 chose** — the same curve,
the same non-exportability — so this part of question 60's answer is **this solution's custody
mechanism** rather than a change made to a solution nobody is building.

## 3. Identity

**`eParaksts mobile`, which already exists on iOS and Android.** `epic.lks` is demoted from a planned
component to a fallback for the campus run if LVRTC refuses. Decision 10 is unchanged: eParaksts
authenticates and never signs a ballot.

## 4. Re-voting

**The receipt names; `eParaksts` authorises.** The register never learns the credential — it was blind
signed — so only the voter can name a prior ballot, and the receipt is the artefact that lets them do
it from a device they no longer hold the credential on.

**A link carries a POINTER, NEVER AN AUTHORISATION.** A receipt is made to be shown; if showing it
voids a vote, anyone who sees it can cancel a ballot.

**This is a proposed answer to q20** and the argument is in [`THE-WEB-CLIENT.md`](THE-WEB-CLIENT.md)
§1: the statute de-duplicates by holding the link; here the voter performs the de-duplication and
nobody else ever holds it. **Strictly less disclosure than the statute assumes.**

## 5. The colliding questions, answered for this solution

| question | answer in Solution W |
|---|---|
| q8 | **DISSOLVED.** No app store, no side-loading, no Play Protect. And the measurement it blocked is now takeable on any handset — `web_client/index.html` |
| q14 | **ANSWERED DIFFERENTLY: a surface and an authenticator.** The browser votes; the phone authenticates. q14's two capabilities are split, and a passkey supplies the custody half |
| q20 | **ANSWERED 2026-11-30: the voter de-duplicates.** Receipt names, `eParaksts` authorises, one re-issuance per withdrawal, at a **station terminal** — and the receipt is recoverable from **question 68's escrow** when the device is gone. **Three costs priced** in `THE-WEB-CLIENT.md` §5. The law was read and **no station refusal power exists**, so the voter who cannot authenticate at all is a **legislative ask** rather than an engineering gap |
| q30 | **CONCEDED, NOT ANSWERED.** Code is re-delivered on every visit, so the voter cannot know what formed their ballot, and the party serving it runs the election. **Worse here than in Solution A, and it is the price** |
| q31 | **CONCEDED.** A browser offers no attestation and no rooted-device verdict. There is no equivalent to measure |
| q60 | **THIS SOLUTION IS ITS ANSWER — and q60 was DECIDED that way on 2026-11-30**, by the route it half-identified: *"WebAuthn separates custody from integrity"*. Karlis: *"web-client voting unlocks more devices than android-app possibly could"* |
| README decision 7 | **MOVED BY KARLIS 2026-11-30.** The web page becomes **a** voting surface, and the one being built. This row said moving it was his act and not this document's — **he took it** |

## 6. What it concedes

- **Code integrity, more than Solution A does.** The code that forms a ballot is **re-delivered by
  the origin on every visit**, authenticated only by TLS to a domain, and **the party serving it runs
  the election** — so paper is the remedy left, and decision 21 carries it alone. **Corrected
  2026-11-30: it is not true that there is *no* hardware in the vote path** — a device-bound passkey
  is a non-exportable hardware key, and it is the custody half that WebAuthn answers completely. What
  is missing is the **integrity** half, and the sentence that used to stand here conflated them.
- **The anchors — question 67, raised and DECIDED 2026-11-30.** Nothing ships, so §6.1's invariant
  has no mechanism here as written; what replaces it is **a frozen, versioned bundle whose hash is
  published and logged**. Decision 56's receipt check still runs with no network call, against anchors
  that are as trustworthy as the bundle. **The concession that remains is that the voter cannot check
  the bundle from inside it** — a third party can, and a bundle served to one voter is caught only if
  somebody else fetches that version.
- **Device attestation**, entirely.
- **The out-of-band property, when both are on one handset.** A desktop browser plus a phone is
  genuinely two devices; a phone browser plus the same phone's app is not. **Support both and say
  which is stronger.**
- **TLS is mandatory, not advisable.** `crypto.subtle` is undefined outside a secure context, so the
  page cannot hash at all over plain http.

## 7. What exists

**Of this solution specifically**: [`../web_client/`](../web_client/README.md) — the 4096-bit group
extracted mechanically from `Eg.java`, the §3 hash, ElGamal encryption and accumulation, RFC 9474
blinding against `BlindSignature.java`, the log's hashes and proofs against
`MerkleVerifier.java`, **192 checks**
against the Java, a Node benchmark and a browser page. **Not a client**: no ballot interface, no
identity flow, and **nothing that sends a submission anywhere** — the framing and the receipt's
checks are built (see above) and what goes in a submission's **ballot field** is question 65. The
credential's blinding is built; **issuance needs the issuer**, which is `credential/`'s and a
registered relying party.

## 8. What this solution costs that the other does not

**The custody downgrade of §2, the integrity concession of §6, and a second implementation of
security-critical code** — the zero-or-one proof, the contest limit proof and RFC 9474 blinding all
have to exist in JavaScript and agree with the Java exactly.

**What it buys**: no app to build or ship, **every platform at once** — which is the reason Karlis
chose it — and the measurement that blocked three questions, takeable today on any handset.
