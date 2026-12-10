# The proposed architecture, and what holds

**Proposed 2026-11-10.** The first end-to-end architecture for this system. This document records it,
credits what is strong in it, and states plainly what does not hold — **including one element that
would publicly destroy ballot secrecy and must not be built as described.**

## 1. The proposal as stated

Four isolated back-ends, each holding one mapping, so that no single system holds the whole chain:

| component | holds |
|---|---|
| **backend_1** | voter ↔ session. The voters list lives here. |
| **backend_2** | session ↔ crypto_session |
| **backend_3** | crypto_session ↔ ballot |
| **backend_4** | the ballots and their count |

Plus:

- a voter receives an **anonymous `ballot_hash`** and **sets a PIN**; `ballot_hash` + PIN can
  **decrypt the ballot content**
- the chain **may be linked only before the count takes place**
- **administrative rule: `backend_2` is nulled before the count**
- **`backend_3` is reachable only under three-person joint custody** — e.g. the head of the election
  commission, the President, and the head of government
- **if the count of `backend_2` sessions matches the count of ballots, the vote is uncompromised**

## 2. What is strong in it, and should be kept

**2.1 The chain gives one-of-three-honest ballot secrecy, which is a strong property.**
Reconstructing voter→ballot requires *all three* of `backend_1`, `backend_2` and `backend_3`. So
**secrecy survives unless all three are compromised** — equivalently, it holds if any one of them is
honest. That is the same shape as the Swiss Post Voting System's four control components, which is
1-of-4-honest ([`PRIOR-ART.md`](PRIOR-ART.md) §2.4), arrived at independently. It is a better
secrecy bound than the `k`-of-`n` threshold in decision 14, which fails to `k` colluding guardians.

**2.2 Limiting the *lifetime* of the link is the right instinct.** "May be linked only before the
count" recognises that a link's danger is a function of how long it exists, which is the correct
thing to attack.

**2.3 Separating the voters list from the ballot store** — `backend_1` from `backend_4` — is exactly
[`THREAT-MODEL.md`](THREAT-MODEL.md) §7.4: the component keyed by entitlement and the component
keyed by ballot must not be the same component.

**2.4 Institutional custody of the most sensitive mapping is a real control**, and naming the
custodians is better than leaving them implied.

## 3. The PIN-decryptable ballot — REMOVED 2026-11-10

**Decided: decryptability is gone.** `ballot_hash` stays as a `confirmation_hash`; the PIN decryption
is not built. README decision 22. The analysis below is kept because it is the reason, and because
the idea will occur to someone again.

**This is the one element that is not a trade-off but a defect, and it fails twice over.**

**3.1 It is incompatible with publishing the ballots, and publishing them is decision 16.**
[`DISCLOSURE.md`](DISCLOSURE.md) requires every encrypted ballot to be public, because that is what
makes the tally verifiable by anyone. If a published ciphertext can be decrypted with
`ballot_hash` + a PIN, then **anyone who downloads the record can brute-force the PIN offline**. A
four-digit PIN is 10⁴ trials; six digits is 10⁶. That is milliseconds per ballot on a laptop, and it
is **every ballot in the election, publicly, permanently**.

Server-side rate limiting does not help, because the attack is offline against published data. This
is not hypothetical: the Voatz analysis brute-forced an **eight**-digit PIN with no rate limit "in
roughly two days on a relatively recent commodity laptop"
([`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) §5a), and that attacker needed the device. Here the
data is published on purpose.

**3.2 Even if nothing were published, it hands every voter a transferable receipt.** A voter who can
decrypt their own ballot can *show* it. That is a proof of how they voted that a coercer or a vote
buyer can demand. ElectionGuard's specification states the general form of this, and it is the
weaker version of the same problem: *"any group that has the ability to decrypt individual ballots
can also coerce voters by demanding to see their confirmation codes."* Helios ships a **"Coerce
Me!" button** to make the point ([`PRIOR-ART.md`](PRIOR-ART.md) §2.2). **A decryptable ballot is
receipt-freeness abandoned.**

**3.3 What the voter actually wanted, and the mechanism that delivers it without either failure.**
The goal — a voter can satisfy themselves their ballot is real and counted — is right, and
end-to-end verifiability already solves it in two pieces, neither of which decrypts anything:

- **"recorded as cast":** the voter's **`confirmation_hash`** is a hash over their ciphertext. They
  look it up on the public record and find their ballot present and unaltered. **No decryption, no
  receipt** — the code proves presence, not content.
- **"cast as intended":** the **Benaloh challenge** — before casting, the voter may spoil the ballot
  and have it decrypted and shown. Spoiled ballots are published decrypted and **never counted**, so
  a decrypted ballot is by construction not a vote and cannot serve as a receipt.

**Keep the `ballot_hash` as a `confirmation_hash`. Delete the PIN decryption.** The voter loses
nothing they needed and the election keeps its secrecy.

## 4. Nulling `backend_2` is a promise, not a mechanism

[`THREAT-MODEL.md`](THREAT-MODEL.md) §7 draws this line and the proposal lands on the wrong side of
it. "Administrative rule" is the definition of a promise: it is verified by inspecting the operator,
and it is defeated by a backup, a replica, a snapshot, a write-ahead log, disk forensics, or an
insider with a copy.

**And the deeper problem is that deletion is retroactively defeatable.** The link *existed*. Anyone
who captured `backend_2` while it was live holds the chain forever, and the nulling tells them
nothing and costs them nothing. Compare the alternative: **if the link never existed, capturing
everything gains nothing.**

That is the whole difference between the two designs, in one line:

> **This design's secrecy is "we deleted the key". A blind signature's is "there was never a key".**

Nulling is still worth doing. It is just not where the guarantee can rest.

## 5. A count match does not prove the vote is uncompromised

**It proves two numbers agree.** It does not detect:

- a ballot whose **content** was altered — the count is unchanged
- a ballot **substituted** for another — the count is unchanged
- a session and ballot **injected together** — both counts rise
- a session and ballot **dropped together** — both counts fall
- a **tally computed wrongly** from ballots that are all present and correct

A reconciliation check is a useful operational control and it is **not integrity evidence**, because
believing it requires trusting whoever did the counting. That is precisely the sentence this project
exists to defeat: *"'trust me' is not evidence"*
([`THE-OBJECTION.md`](THE-OBJECTION.md) §2.2).

**Integrity evidence is the proofs**: a well-formedness proof per ballot, a proof that the
aggregation ran over exactly the published set, and a proof that the decryption was correct — each
re-checkable by anyone who distrusts us. Keep the count match as a cross-check that would catch an
operational blunder early. Do not present it as proof.

## 6. The three custodians are a capability, and the capability is the problem

Three-person joint custody of `backend_3` is a serious control, and it raises three issues worth
deciding deliberately rather than inheriting.

**6.1 It makes de-anonymisation a policy decision rather than an impossibility.** The guarantee a
voter receives becomes "the President and the head of government will not agree to unmask me". That
is a governance promise, not a secrecy property, and it is available to exactly the people with the
most to gain from using it.

**6.2 Putting the executive inside the election's secrecy boundary is an institutional objection
independent of the cryptography.** It is the kind of thing that sinks a system politically whatever
its proofs say, and it should be tested with someone who knows Latvian election law before it is
built.

**6.3 The capability would be exercised at every election, not exceptionally.** Disqualifying an
in-person voter's digital ballots requires walking the whole chain — `backend_1` → `backend_2` →
`backend_3`. So the three custodians are convened **before every count**, which makes an emergency
mechanism routine and erodes the control by familiarity.

**And the fix removes the need for `backend_3` altogether**, which is the strongest argument for it.

## 7. The same architecture, with the three defects removed

**Keep the isolated chain for eligibility. Remove it from the ballot.**

1. **`eParaksts`** proves a live person of voting age; the register says they may vote
   (decision 11).
2. **The issuer blind-signs a random, single-use, per-election credential** (decisions 12, 13). It
   records *that* a voter was served, never *what*. `backend_1` keeps the voters list; it never sees
   a credential.
3. **The ballot carries only the credential.** There is no `crypto_session ↔ ballot` mapping to
   hold, so **`backend_3` does not exist** — and neither does the three-person unmasking capability,
   nor the routine ceremony of §6.3. **Corrected 2026-11-13: "the credential" is a key pair, and the
   ballot carries its public half, the `blind_sig` over that half, and a `cred_sig` over the ballot**
   ([`../credential/README.md`](../credential/README.md)). A bearer value published on the bulletin
   board is usable by whoever reads it — including to supersede the owner's own ballot, since the
   last one counts — so the credential has to be something only its holder can act with. This is the
   ballot-signing key of decision 10, bound to an entitlement by the blind signature.
4. **The in-person override revokes the credential rather than identifying the ballot.** Revocation
   needs no decryption and no identity: the credential is a random value, it goes on a **public
   revocation list**, and the counters exclude it. The voter revokes in the app, or at the station,
   with station-side refusal as the backstop (question 20).
5. **The voter's assurance is a `confirmation_hash` plus the option to challenge** (§3.3), not a
   decryptable ballot.
6. **Integrity is the published proofs** (§5); the count match stays as an operational cross-check.
7. **`backend_2`'s nulling stays** as defence in depth, now protecting something that is no longer
   load-bearing.

**What this keeps from the proposal:** isolated back-ends, a chain no single party can walk, the
voters list separate from the ballots, limited link lifetime, institutional custody where it is still
needed, and the count reconciliation.

**What it buys over the proposal:** ballot secrecy that survives *all* parties being hostile rather
than one of three being honest; no capability to unmask that anyone could ever be pressured into
using; no receipt a coercer can demand; and integrity that an outsider can check rather than
reconcile.

## 8. Separating the channels in time — stated 2026-11-10

**The purpose was restated, and it changes what has to be proved: in-person voting is the main way,
the digital channel is an *append* to it, and the aims are to beat voter laziness and an entrenched
point of view.** With that, **the digital phase closes before in-person voting opens.**

This is a large simplification and it earns the project something it did not have.

### 8.1 What it buys

1. **No concurrent cross-channel state.** The system never needs live synchronisation with polling
   stations, which removes a whole class of race conditions and decouples the digital channel's
   availability from election day. Availability is the only failure class in
   [`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) that has ever voided real elections (§2b), so this
   is not a small gain.
2. **Disqualification becomes one batch operation** between the close of in-person voting and the
   count — which is what the proposal described, now with nothing running concurrently.
3. **Timing correlation improves** ([`THREAT-MODEL.md`](THREAT-MODEL.md) §7.2). Issuance and casting
   both sit inside a bounded window, and the tally happens after everything, so batching and mixing
   have somewhere to hide.
4. **The anonymity set is well defined** — all digital voters form one batch, counted together,
   which is what question 19's published figure is computed over.

### 8.2 The part that matters most: an in-person override is a *remedy*

**[`THE-OBJECTION.md`](THE-OBJECTION.md) §2.2 is the hardest objection in the literature**, and its
sharpest form is that a voter who detects a discrepancy produces no public evidence and **has no
recourse**. Every system in [`PRIOR-ART.md`](PRIOR-ART.md) fails here, and
[`THREAT-MODEL.md`](THREAT-MODEL.md) §4 scores contestability as *absent*.

**If in-person always overrides, recourse exists.** A voter who looks up their `confirmation_hash` and
finds their ballot missing or altered can **walk into a polling station and cast a paper ballot that
supersedes it**. They need to convince nobody, prove nothing, and file no complaint.

**State the limits precisely, because the temptation to overclaim here is large:**

- **This is individual recourse, not systemic contestability.** It repairs *that voter's* vote. It
  does not generate public evidence that the system misbehaved, and it does nothing for the voters
  who never checked.
- **It only helps those who check**, and the measured rates are **~4%** (Takoma Park) and **~30%**
  (UCL) — with the Marky finding that people believe they verified when they did not
  ([`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §A.1).
- **It is a partial step toward strong software independence**, not an achievement of it. Rivest &
  Wack require that a detected error "can be corrected without re-running the election"; this
  corrects one voter's error without a re-run, and leaves a systemic error uncorrected.

**Even so, it is more than any surveyed system offers**, and it comes free from deciding that paper
is primary. It also moves this design toward STAR-Vote's shape — cryptography *plus* paper *plus*
something that gates the electronic record ([`PRIOR-ART.md`](PRIOR-ART.md) §2.5) — which is the only
family in the literature that scores well on contestability.

### 8.3 Two costs, and one hard operational rule

**The hard rule: nothing about the digital result may be published before every channel closes.**
*(Enforced since 2026-11-14 by `election/Phase`, which refuses rather than warns — it is the kind of
rule a well-meaning dashboard breaks.)* No
tally, no partial counts, no per-option turnout, nothing — or the digital phase influences the
in-person vote. This is a real constraint on the published record, and it resolves cleanly into
**two stages**:

| stage | published when | contents |
|---|---|---|
| **1** | at the close of the digital phase | every **encrypted** ballot, its well-formedness proof, and the list of credentials that cast. **Reveals nothing** — ciphertexts and zero-knowledge proofs disclose no votes — and it is what lets a voter check "recorded as cast" **in time to use the remedy in §8.2** |
| **2** | after in-person voting closes and disqualification completes | the revocation list, the aggregation, the tally and its decryption proofs, and the anonymity set size |

**Stage 1 is what makes the remedy real**, because a voter has to be able to check *before* the
polling stations close.

**The second cost is inherited rather than introduced:** digital voters vote earlier, so they vote
on less information than those who wait. That is the standing objection to advance voting in general,
and Latvia's statute already builds it in — the referendum e-service runs Monday to Wednesday before
referendum day ([`THE-REGISTER.md`](THE-REGISTER.md) §3). Worth naming so nobody discovers it as a
surprise.

### 8.4 What it does not solve

**Time separation does not answer question 20.** Disqualifying a specific voter's digital ballot
still requires either the voter surrendering their credential or somebody holding the link — the
constraint in question 20 is unchanged. **What it does is make the voter-surrender path clean**:
there is no live digital session to race, the voter already holds a final credential, and the
station's job is a single revocation. That is the version worth building.
