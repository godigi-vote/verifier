# Threat model

**Written 2026-11-10, before any code, and written to be embarrassing rather than reassuring.**
Every system in [`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) had a security story. The ones that
survived contact with researchers were the ones whose authors had written down what they did *not*
guarantee — Belenios, Civitas and Swiss Post all state their assumptions plainly, and all three are
still standing. Voatz did not, and is not.

This document is **the authority on what this project claims**. A claim made anywhere else that
contradicts it is wrong. It is numbered so it can be cited, and it changes only by a dated entry in
[`STATUS.md`](STATUS.md).

## 1. The assumption that is not mitigated

**TA-1. The voter's device is trusted, and nothing in this design reduces that.**

This followed from question 14, settled 2026-11-10: voting happens only in the Android application,
on one device, so **there is no second channel.** That is weaker than Estonia's 2013 system, which at
least used two pieces of hardware, and Estonia's was defeated in 2014 by tandem malware on both
([`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) §1).

**RESTATED 2026-11-30, AND TA-1 GETS WORSE RATHER THAN BETTER.** Question 60 chose the **web client**
as the surface that casts ([`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §60), so the sentence
*"there is no second channel"* is no longer the right statement of the problem. **The right statement
is that the code which forms a ballot is now re-delivered by the origin on every visit, authenticated
only by TLS to a domain, and the party serving it runs the election.** A phone browser plus the same
phone's identity app is **not** two devices; a desktop browser plus a phone genuinely is, and the
design supports both and must say which is stronger
([`SOLUTION-WEB.md`](SOLUTION-WEB.md) §6).

**What is answered, so that the concession is not larger than the truth:** a device-bound WebAuthn
passkey is a **non-exportable hardware key**, so the *custody* half of question 14's reason holds on
the new surface. **It is the *integrity* half that is spent** — and **question 67, decided 2026-11-30**, replaces the
shipped anchors with a **frozen bundle whose hash is published and logged**: checkable by a third
party, not by the voter.

It is stated first, and in the form Civitas used, because Civitas is the project that handled this
honestly:

> "Voters trust their voting clients. Voters enter votes directly into their clients. No mechanism
> ensures that the client will preserve the integrity or the confidentiality of votes."
> — Clarkson, Chong, Myers, IEEE S&P 2008

**An attacker with code execution on the voter's phone can:** cast a different vote than the voter
chose while displaying the voter's own choice; suppress the vote so it is indistinguishable from
abstention; learn how the voter voted; and defeat any verification step this app performs, because
that step runs on the same device. That is not speculation — all four were demonstrated against a
deployed native voting app ([`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) §5).

**What this costs the project's thesis:** the untrusted client is one of the three surviving
objections ([`THE-OBJECTION.md`](THE-OBJECTION.md) §1), and as of today **this design does not
answer it**. Attacking it is the (a) step of question 10 and requires a non-convergent second
channel (question 14, option (c)), which is deliberately left open rather than closed.

**What may therefore never be said:** that the system is secure against a compromised voter device,
that attestation or root detection makes the client trustworthy, or that the Android app is "safer
than the browser" in a sense that bears on TA-1. Neither surface is trustworthy; the app was chosen
because it can hold a key and check a proof, not because it resists compromise. **And since
2026-11-30 that sentence may not be used to recommend the app either**: the project chose the browser,
so what is true is that **custody survived the change and the self-checked inclusion proof did not.**

## 2. The parties

| party | what it is | what it can do if hostile |
|---|---|---|
| **the voter's browser** | **the voting surface since 2026-11-30** (question 60), re-delivered by the origin on every visit | everything in §1, and it is the party that composes the ballot |
| **whoever serves the page** | not a party in this table before 2026-11-30, and now the one that matters most on the client side | serve one voter a page that encrypts a different vote — and the voter's own hardware signs it, non-repudiably |
| **the voter's phone** | the identity surface, and the voting surface in **parked** Solution A | everything in §1 |
| **the back-ends** | several, mutually isolated (decision 6); shape open, question 2 | see TA-2, TA-3 |
| **the bulletin board** | the published record, served on the web page | show different records to different people — see TA-4 |
| **LVRTC** | the qualified trust service behind `eParaksts` | vouch for a person who is not there; see TA-5 |
| **`epic.lks`** | **the identity provider in the student rollout, and IT IS US** — a stand-in for `eParaksts`, in its own repository since 2026-12-05 and run by the same hands | **everything LVRTC can do in TA-5, with none of LVRTC's constraints**: vouch for a person who is not there, under a key our own operator provisioned into our own identity role. See TA-5.1 |
| **this project** | author of the client, operator of the back-ends | everything a back-end can do, plus ship a malicious client — see TA-6 |
| **a network attacker** | between phone and back-ends | see TA-7 |
| **an outside researcher** | not hostile; the intended adversary of question 10(a) | read everything, and should be able to |

## 3. Trust assumptions

**TA-1. The voter's device is trusted.** §1. Not mitigated. The project's central open problem.

**TA-5.1. IN THE STUDENT ROLLOUT THE IDENTITY PROVIDER IS US, and no repository boundary changes
that.** Added 2026-12-05, when `epic.lks` became a sibling product under question 77 — and the
reason it is added *by* that move rather than despite it is that **the move makes the opposite claim
look available.** It is not:

- **One operator provisions both sides.** `roles/identity` is given `epic.lks`'s assertion key out of
  band, by the same person who holds the private half. A relying party that was handed its trust
  anchor by the party it is meant to be checking has not checked anything.
- **So TA-5's mitigation does not apply here.** Against LVRTC the argument is that a qualified trust
  service is a regulated third party with its own supervisory body, its own audits and its own
  liability. **A stand-in has none of those**, and the thing that makes it tolerable is not a control
  but a scope: the electorate is synthetic, every identity code begins `99` — which no day of a month
  can be — and the published gates refuse anything shaped like a real one.
- **What the separate repository DOES buy, and it is in the future tense:** the ability to make this
  claim false later, by somebody else running one of them. Until that happens, **a reader must not
  infer a third party from a directory layout**, and this row exists so that nobody does.

**What would move it:** `eParaksts` itself (phase 3, blocked on a signed contract), or a different
party operating the provider with a key we never hold. Neither is near.

**TA-5.2. AN ENROLMENT VOUCHER IS A BEARER SECRET, and whoever takes one enrols as that person.**
Added 2026-12-05 with question 76, which decided a one-time code over an alternative with no secret
in it — so the risk is accepted rather than absent and belongs here rather than in a footnote.

- **What a stolen voucher buys:** one enrolment, as **one named person**, once. Each is bound to one
  roll code, so it cannot be redeemed as somebody else; it is single-use, so the real owner's own
  attempt then fails **visibly**, which is the detection.
- **What bounds it is the handover and not the cryptography.** 60 bits from `SecureRandom` makes
  guessing irrelevant and there is no network to guess over; the exposure is a sheet of paper between
  an organiser's hand and a person's. **So the control that matters is procedural after all** — which
  is the objection the answer overruled, surviving as a residual rather than as a design.
- **And the sheet cannot be reprinted**, because the provider stores only `H(code | secret)`. An
  organiser who loses it issues new vouchers, which invalidates nothing already handed out but does
  mean a lost sheet is a set of vouchers nobody can account for.
- **What would move it:** an enrolment witnessed by the organiser in addition to the code — the
  alternative that was not taken — or a rollout small enough that one person watches every
  enrolment.

**TA-2. Tally integrity requires trusting no back-end.** This is the one strong guarantee available
and it is what [`PRIOR-ART.md`](PRIOR-ART.md) §3 says is already solved: per-ballot well-formedness
proofs plus either homomorphic aggregation with a threshold-decryption proof or a verifiable
mixnet, all re-checkable from the published record by anyone. Belenios' phrasing is the target —
"The decryption trustees may all be corrupted" — and the model to copy, because it makes integrity
independent of the thing this project operates.

**TA-3. Ballot secrecy requires that fewer than the threshold of back-ends collude.** The threshold
shape is question 2 and the literature answers it two ways: k-of-n with robustness (ElectionGuard,
typically 3-of-5, tolerates absent guardians) or 1-of-N-honest with N-of-N liveness and human
dispute resolution (Swiss Post, four components). **Note what this assumption does *not* cover:
secrecy against the voter's own device is TA-1 and is not bought by any threshold.**

**TA-4. A consistent bulletin board is assumed, not proven.** Every system surveyed assumes an
append-only record with one global view, and Belenios concedes its own board is "a public web page"
([`PRIOR-ART.md`](PRIOR-ART.md) §4.2). If the board can show different records to different voters,
verifiability degrades — the clash attack. **Mitigation to implement, not to assume:** confirmation
codes bound to ballot content, ballot chaining, and a published record whose consistency a third
party can check independently.

**TA-5. LVRTC is trusted for identity, and only for identity.** The qualified signing key is in
LVRTC's HSM, not on the phone ([`EPARAKSTS.md`](EPARAKSTS.md) §1), so decision 10 confines
`eParaksts` to **authentication** and signs ballots with a key the client holds and no back-end
sees. LVRTC can therefore vouch for a person who is not present; it cannot produce a ballot.

**TA-6. This project is not trusted for integrity, and is trusted for availability.** Integrity
follows from TA-2. Availability does not, and cannot be fixed cryptographically — end-to-end
verifiability explicitly does not address denial of service
([`THE-OBJECTION.md`](THE-OBJECTION.md) §2.8), and availability is the **only** failure in
[`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) that ever voided real elections (§2b).

**TA-7. The network is hostile.** TLS alone is assumed insufficient: the Voatz vote leaked to a
*passive* observer through TLS record lengths, made worse by the app's own extra encryption
defeating compression. **Constant-size ballot submissions are a requirement, not an optimisation.**

**And the requirement reaches inside the ballot, not only around it** (question 33.2). The ballot's
**size and proof structure must be identical for every voter in a constituency** — same number of
ciphertexts, same proof types, same submission length — **whichever list they chose and however many
candidates they marked.** Any variation *is* the vote, leaked in metadata, and it is leaked before
anyone decrypts anything. This is why the untouched lists are carried as encrypted zeros rather than
omitted, and why the cheaper "encrypts zero" proof cannot be used for them.

**TA-8. Nothing may depend on the official, unmodified client running.** Trail of Bits, on Voatz:
"there is no way to prevent modified clients from interacting with the system … Ensure that the
security of the Voatz protocol does not rely on the assumption that the official, unmodified clients
are being run." **This is the design rule that most directly contradicts an attestation-first
instinct**, and it is adopted.

**TA-10. Three named officials are trusted for ballot secrecy.** Decided 2026-11-10
([`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) question 24, option (b)). The voter↔ballot link **exists**,
under institutional custody, with three authoritative office-holders responsible for it. **Ballot
secrecy is therefore a property of their conduct and of the law, not of the construction.** This
assumption did not exist before and it is the largest single trust assumption in this document.

**TA-11. REVISED 2026-11-10 by [`THE-LAW.md`](THE-LAW.md): there is no standing police key, because
no Latvian instrument creates one.** The link exists only **between the close of the digital phase
and the break before counting**, which is the window *Saeimas vēlēšanu likums* Art. 48.1 already
permits for registration envelopes. **What is trusted is the break**: that it happens, that it is
irreversible, and that no copy outlived it. The three office-holders of TA-10 witness and attest it.

**So the assumption is bounded in time rather than standing** — which is weaker than "held by nobody
by construction" and much stronger than a permanent custodial key. **It is also the same assumption
Latvian paper elections already run on**, which is the fairest thing that can be said for it.

**TA-12. The system's acknowledgements are non-repudiable.** Every accepted ballot returns a
signed receipt carrying its `confirmation_hash`, a timestamp and an inclusion proof. **The system
cannot later deny an acknowledgement it issued, and nobody can forge one it did not** — which is
what makes a false claim of a lost ballot refutable without unsealing anything (question 27).

**TA-9. The source is public.** Concealment bought Voatz a delay and nothing else
([`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) §8), and a proof nobody may inspect is not a proof.

## 4. The scorecard

The five minimal requirements are **the critics' own** — Park, Specter, Narula & Rivest, 2021 — which
is why they are used here instead of a list of this project's choosing. Status is as of 2026-11-10,
with nothing built.

| requirement | status | why |
|---|---|---|
| **(i) ballot secrecy** | **bounded in time — revised twice on 2026-11-10** | the link exists during the digital and disqualification phases and is destroyed before counting (TA-10, TA-11), which is the window Latvian law already permits for registration envelopes. So the guarantee is "the break happened and no copy outlived it", plus TA-3's non-collusion — **not** "nobody ever held it", and still nothing against the voter's device (TA-1). |
| **(ii) software independence** | **partial** | the tally is checkable from the published record without trusting our software. **The cast step is not**, because there is no artefact and no second device. |
| **(iii) voter-verifiable ballots** | **weak** | any cast-as-intended check runs on the device it is meant to check. The Benaloh challenge on a compromised phone verifies the phone to itself. |
| **(iv) contestability** | **absent as evidence; a remedy now exists** — updated 2026-11-10 | A voter still produces no transferable, third-party-checkable evidence, and **no system surveyed has that**. But with in-person voting primary and the digital phase closing first ([`ARCHITECTURE.md`](ARCHITECTURE.md) §8.2), a voter who checks their `confirmation_hash` and finds their ballot altered **can supersede it with a paper ballot**, convincing nobody. That is *individual recourse*, not systemic contestability: it repairs one vote, generates no public evidence, and helps only the ~4–30% who check. |
| **(iv-b) defensibility** — added 2026-11-10 | **weak, and mechanically fixable** | the pair to contestability: proving publicly that a *correct* outcome is correct, without which a system is "vulnerable to 'crying wolf'". **This row was missing from the scorecard.** Today the answer to a bad-faith claim is our own assurance. **Signed acknowledgements with inclusion proofs** would make most false claims refutable by anyone — question 27. |
| **(v) auditing** | **partial** | the tally can be audited by anyone from the record; the cast step cannot be audited at all. |

**Read the (iv) row as the project's best opportunity rather than its worst score.** It is the one
line where the literature has no answer and where a prototype could contribute something that is
not a re-implementation — and it sits directly on the objection's hardest clause, *"'trust me' is
not evidence."*

## 5. What is explicitly not claimed

1. **No JCJ-grade coercion resistance** — that needs an untappable registration channel and a
   trusted client, and this design has neither. **But the position is now specific rather than
   blanket, and §5.1 states it class by class**, which is what
   [`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §D.5 asks for: name the subset, concede
   the rest.
2. **No secrecy or integrity against a compromised voter device** (TA-1).
2a. **No ballot secrecy against the custodians** (TA-10, TA-11). The design does not prevent the
   state from learning how any individual voted; it restricts who may and under what process.
   **Every public claim about secrecy must say this**, because a reader will otherwise assume the
   cryptographic meaning.
3. **No availability guarantee** (TA-6).
4. **No eligibility guarantee beyond LVRTC's** (TA-5). Anti-stuffing comes from question 12's
   registrar separation, which is a separate mechanism and currently undecided.
5. **No everlasting privacy — ballot secrecy has a computational expiry date, and this is not
   fixable by choosing a bigger standard group.** The design publishes ciphertexts on purpose
   ([`DISCLOSURE.md`](DISCLOSURE.md) §2), so the assumption protecting them must hold for as long as
   the ballots matter. The asymmetry is the literature's, not ours — Moran & Naor, CRYPTO 2006:
   "integrity that depends on computational assumptions only requires the assumptions to hold
   **during** the election, **privacy** that depends on computational assumptions requires them to
   hold **forever**." The PoPETs 2023 survey states the consequence plainly: an adversary who later
   learns which ciphertext belongs to which voter may "**break privacy of voters
   retrospectively**".
   **And 4096 bits does not buy forever.** ECRYPT/ENISA place 3072 at "near term — at least ten
   years" and require **15360** for thirty-to-fifty-year security; BSI TR-02102-1 (2026-01)
   recommends classical finite-field key agreement only **until 2031**, and beyond that only
   combined with a quantum-safe KEM. **So a voter's ballot is protected for years, not for their
   lifetime**, and anyone claiming otherwise is wrong. The literature's answer is a different
   construction — "everlasting privacy" via perfectly-hiding commitments and a perfectly private
   audit trail (Moran & Naor 2006; Cuvelier, Pereira & Peters, ESORICS 2013) — **which
   ElectionGuard does not provide, and whose own documentation never raises the question**: its
   specification and its authors' USENIX Security 2024 paper contain no occurrence of "quantum",
   "everlasting" or "long-term".
5a. **A retention limit is not a secrecy guarantee.** The published record is to be destroyed after
   a stated period (question 29), which is right, lawful and more cautious than Latvian paper
   practice — **and it does not bound the secrecy horizon, because publication is irreversible.**
   Anyone who downloaded the record during the window keeps it, including an adversary harvesting
   against future hardware. **Deletion protects against the careless, not the patient.** It is
   defence in depth and must never be described as the answer to item 5.
6. **No readiness to count real votes.** Decision 5. The gap between (b) and (a) in question 10 is
   the whole distance.

## 5.1 The coercion position, class by class

**Two decisions compose into a real defence, and it is worth stating precisely because most deployed
systems claim either more or less than they have.** Decision 22 removes ballot decryptability, so
**no transferable receipt exists**; decision 21 plus the re-vote rule mean **a voter may supersede
their own ballot** — another digital ballot replaces the published one, or a paper ballot overrides
everything.

Benaloh's split is the frame ([`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §B.3): he
argues pre-election coercion has no technical defence anywhere, the booth included, while
post-election coercion is defensible.

| class | status | why |
|---|---|---|
| **Post-election coercion** — "prove to me afterwards how you voted" | **defended** | there is no receipt to produce (decision 22), and even a watched vote can be superseded afterwards. This is the half Benaloh says is defensible, and these two decisions genuinely take it. |
| **Remotely-enforced, scalable pre-election coercion** — "vote in front of me", by camera, remote access or a visitor | **defeated — revised 2026-11-10** | §5.2 |
| **Physically-enforced coercion** — confinement, escort, preventing attendance | **not defeated, and not newly enabled** | it defeats paper voting equally; the digital channel widens nothing here (§5.2) |
| **Escape to the booth** | **the mechanism the defence rests on** | a paper ballot overrides everything and the booth is physically isolated. **Its availability is therefore load-bearing** — see the limiting case in §5.3 |
| **Forced abstention** | **partly mitigated against a remote coercer; NOT mitigated against a present one — revised 2026-11-12** | the public record lists only anonymous credentials, so **a remote coercer cannot verify from it that their victim abstained**, and the ETVR participation mark could, which is a reason it must never become queryable by the public. **But a coercer who can accompany the victim has a stronger instrument than abstention, and decision 21 is what gives it to them — see §5.4.** |
| **Forced erasure** — "come with me and submit an empty envelope" | **not defeated, and newly enabled by decision 21 — added 2026-11-12** | §5.4 |
| **Vote selling** | **harder, and unreliable for the buyer** | no receipt means no remote verification after the fact; and §5.2's verification problem applies — a buyer cannot observe the *absence* of a later override |

## 5.4 Forced erasure: the booth backstop cuts both ways — added 2026-11-12

**§5.3 says the defence rests on the voter's ability to reach the booth. The same fact hands a
present coercer a tool, and it was missed until question 35 made it visible.**

**The attack.** A coercer accompanies the victim to the polling station and has them submit an
**empty envelope** — which Latvian practice fully permits and the counting instruction treats as a
valid envelope with no valid ballot paper ([`THE-BALLOT.md`](THE-BALLOT.md) §5, §10). Under README
decision 21 an in-person ballot **always supersedes a digital one**. So the empty envelope does not
merely add a blank vote: **it erases whatever the victim voted digitally**, and the coercer can
**observe the attendance** that produced it.

**Why this is worse than forced abstention, which the row above treats as partly mitigated.**

| | forced abstention | forced erasure |
|---|---|---|
| what the coercer must achieve | the victim never votes | the victim attends and submits nothing |
| can the coercer verify it? | **not from the public record** | **yes — by being there** |
| does it destroy an existing vote? | no, there was none | **yes, a digital one already cast** |
| does the victim have a remedy? | they may still vote later | **none; the digital phase has closed** |

**Decision 21 is the cause, and its benefit is real, so this is a trade and not a mistake.** The
override is what gives a voter who detects tampering an actual remedy — the thing
[`THE-OBJECTION.md`](THE-OBJECTION.md) says the literature finds missing. **The same mechanism that
lets an honest voter overrule a compromised client lets a coercer overrule an honest voter.** A
superseding channel cannot tell which of those it is doing.

**What does not fix it.**

- **Removing the override** would remove §5.2's entire coercion defence and §5.3's backstop. Strictly
  worse.
- **Refusing empty envelopes** is not available: they are lawful, and a voter who finds no good option
  has a right to say so — question 35 is the decision that makes that explicit rather than incidental.
- **Detecting it** is not available either: an empty envelope submitted under duress is
  indistinguishable from question 35's declared blank. **That indistinguishability is a privacy
  feature and an attack surface at once**, and nothing in this design can have one without the other.

**What is honest to say.** The coercion position of §5.1 holds against a **remote, scalable** coercer
and **fails against a present one who can walk the victim to a polling station** — which is precisely
where §5.2 already concedes that paper voting fails equally. **The one thing decision 21 adds is that
the present coercer can now destroy a vote rather than merely prevent one.** That addition is this
design's, it is not inherited from paper, and it is the cost of the remedy the override buys.

**Unresolved, and recorded as such:** whether the erasure can be bounded without losing the override —
for example by letting the digital channel's own record show that a credential's ballot was
superseded, which it already does ([`DISCLOSURE.md`](DISCLOSURE.md)), while revealing nothing about
by what. That does not stop the attack; it might make it visible in aggregate.

## 5.2 Why the booth backstop defeats the scalable case — revised 2026-11-10

**An earlier version of this document conceded pre-election coercion flatly. That was wrong for the
case that matters, and the correction is structural rather than cryptographic.**

The concession assumed a coercer could win by controlling the *timing* — demand the vote in the
final hour of the digital window, so there is no later opportunity. **That reasoning fails against
decision 21's ordering.** The digital phase closes *before* in-person voting opens, and a paper
ballot overrides everything. **So the last binding act in this system is always a paper ballot cast
inside a booth**, and there is no final hour of the digital window that a coercer can occupy,
because the digital window is never last.

Two consequences, and the second is the stronger one:

1. **A coercer cannot be present for the binding act.** The booth is physically isolated. To win,
   they must prevent the victim from attending at all, or accompany them inside — neither of which
   is shoulder-surfing, remote access, or a camera.
2. **A coercer can never verify that the coercion held.** They may watch the digital vote; they
   cannot observe the *absence* of a later paper ballot. **The sale is unverifiable, so the market
   is unreliable** — and unreliable markets do not scale.

**Benaloh's sentence is the one to measure this against:** "we have no effective technical means to
prevent simple, economically-scalable, **remotely-enforced**, pre-election coercion"
([`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §B.3). **Remote enforcement cannot reach a
booth.** What remains is physical coercion, which is not remotely enforced, does not scale, and
**already defeats paper voting** — so the digital channel adds no new surface to it.

**The one genuinely new risk the digital channel introduces is informational:** a voter coerced
digitally who does not know they can override. That is an awareness problem, not a cryptographic
one, and it is addressable — but it must be addressed, because the whole defence depends on the
victim knowing it exists.

**And note what kind of argument this is.** The defence is **architectural, not mathematical.** No
cryptography in this system resists coercion; the ordering of the channels does. Most of the
literature's coercion analysis assumes remote voting **replaces** the booth, and under that
assumption the objection holds. **This design never replaces it.**

## 5.3 The limiting case, which is sharp and must not be hidden

**The booth backstop only protects voters who can reach a booth.** For anyone whose digital ballot
is their *only* channel — voters abroad, the housebound, the hospitalised — there is no override,
and **the full pre-election coercion objection returns for exactly those voters.**

So, stated plainly: **this design's coercion defence works precisely where remote voting was least
needed, and fails where it was most needed.** That is not a reason to abandon it; it is the boundary
of the claim, and it has to be published with the claim. It also means **the digital channel must
never be extended to a group that has no in-person alternative without re-opening this analysis for
them** — which is the single easiest way for this design to be quietly broken later by a
well-intentioned convenience.

**So the claim this project may make, and it is stronger than first written:** *post-election
coercion is defeated by the absence of a receipt; remotely-enforced, scalable pre-election coercion
is defeated by the booth remaining the final authority and by the coercer's inability to verify that
no override followed; physically-enforced coercion is not defeated and is not made worse; and for
any voter with no in-person channel, none of this holds.*

**It still may not be called "coercion-resistant"** — that term has a formal meaning (JCJ) requiring
an untappable registration channel and a trusted client, and this design has neither. The accurate
phrasing is that **the coercion defence is architectural**: it comes from the ordering of the
channels, not from the cryptography, and it inherits the booth's properties rather than replacing
them.

## 6. What would move each row

So the threat model is a plan and not only a disclaimer.

- **(iii) and (i)-against-device** need question 14's option (c): a genuinely non-convergent second
  channel, with the correlated-compromise probability measured rather than asserted.
- **(iv)** has gained its remedy and still needs its *evidence*: a failed verification should
  produce a signed, transferable complaint a third party can check against the published record
  without trusting either the voter or us. **Design this before the verifiable core is finished, not
  after**, because a complaint has to be about evidence the core actually emits. The remedy half is
  [`ARCHITECTURE.md`](ARCHITECTURE.md) §8.2 and depends on **stage-1 publication happening early
  enough for a voter to still reach a polling station** (§8.3).
- **(ii)** improves as soon as the published record and an independent verifier exist, which is the
  question 10(b) objective now in progress.
- **(v)** follows (ii) for the tally and (iii) for the cast step.
- **TA-7** is discharged by constant-size submissions and nothing else.
- **TA-4** is discharged by a consistency check a third party can run, not by our own assurance.

## 7. What "anonymous to an extent" means, precisely

**The design operates on random, single-use, per-election identifiers** (question 18). A random
value is a function of nothing, so it cannot be inverted, enumerated or recomputed. **That removes
the computable link and nothing else.** Five things bound the anonymity that remains, and they are
listed with whether each is closed by a *mechanism* or only by a *promise* — because a promise is
what fails.

**7.0 Struck 2026-11-10.** This section previously claimed the voter↔ballot link was "held by
nobody, by construction". **That is no longer true** — see TA-10 and TA-11. The bounds below still
describe what the *cryptography* does and does not hide, and they are now bounds on secrecy from
everyone **except** the custodians.

**7.1 Issuance observation — the issuer saw both sides.** Whatever hands a voter a credential has
just seen their entitlement established. Randomness removes the computable link, not the
*observed* one.
- **Promise:** the issuer does not retain the pair. Fails to an insider, a subpoena, a backup or a
  log line.
- **Mechanism:** a **blind signature** — the issuer signs a value it never sees, so there is no pair
  to retain. **This is the single highest-value upgrade available in the whole design**, because it
  converts the central secrecy guarantee from conduct into mathematics. It is question 12's live
  choice.
- Either way, the issuer records only **that a voter was served**, never **what they were served**.

**7.2 Timing correlation.** A voter authenticates at 10:03:17 and a ballot bearing a fresh
credential appears at 10:03:19. The pair is obvious to anyone who can see both events, and this is
a commonly missed attack rather than an exotic one.
- **Mechanism:** separate issuance from casting in time, batch, and mix. **Credentials must be
  usable later, not immediately**, and that is a protocol requirement rather than an operational
  nicety.
- **And this is also the only real mitigation for §7.3, which is the useful finding: 7.2 and 7.3
  have the same fix.** Issue credentials at the opening of the digital window and let a voter cast
  at any point inside it. Then thousands of people share each bucket, the pairing of two
  connections seconds apart stops existing, and **the correlation collapses for the network observer
  as well as for us** — without an anonymising network, which a voting app can hardly ship. **One
  design choice closes both open edges**, and decision 21's time-separated phases already give it
  the room.

**7.3 Channel metadata.** Same IP, same TLS session, same device characteristics, link the two
events regardless of what the identifier contains. TA-7 already says the network is hostile.
JCJ **proves** an anonymous channel is a minimal requirement for coercion resistance
([`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §B.1), and the same channel is needed for
ballot secrecy against an observer.
- **Decision 26 closes the part we control: no voter address is logged, ever, and no address is
  stored against a credential.** That is necessary and it is the right default.
- **It does not close the part we do not control.** Not logging means we do not *retain* it; the
  connection still carries it. The server process sees it, any proxy sees it, and **the network
  between the voter and us sees it** — ISP, transit, a state-level observer. So "this address
  authenticated at 10:03:17, that address cast at 10:03:19" is available to **anyone on the path**,
  and to `eParaksts` plus us jointly if authentication and casting are separate services. **Our
  restraint is not the adversary's constraint.**
- **Status: narrowed, not closed**, and the remaining mitigation is §7.2's, not a logging policy.
  **A random identifier carried over an identifying channel is linkable by the channel**, and this
  must not be assumed away by either the identifier's randomness or by our not writing it down.

**7.4 Double-voting prevention needs state, and the state must be the right shape.** Preventing one
voter from obtaining two credentials requires a record that *this voter was served*. Preventing one
credential voting twice requires a record of *which credentials have voted*.
- **Mechanism:** keep those two records in **different components** and let neither hold both
  halves. The first is keyed by entitlement and holds no credential; the second is keyed by
  credential and holds no identity. **The failure mode is one database containing both**, which is
  how a correct design becomes an incorrect deployment.

**7.4a The custodial link, which subsumes the four bounds above.** Where a held link exists, 7.1
to 7.4 describe obstacles to *other* adversaries. They do not constrain the custodians at all.
**Defence in depth is still worth building** — a custodian who must assemble a link from three
isolated systems under a published procedure is a different risk from one with a single query — but
it is depth behind a door that opens.

**7.5 The anonymity set.** Unlinkability does not help when few people voted. This is question 19,
it is statistical rather than cryptographic, **and it is the one bound that no mechanism here
controls.** Publishing a verifiable record discloses more than a paper count does, so verifiability
and this bound pull against each other.

**So the claim this project may make, stated so it can be checked:** *ballots carry no value derived
from any identity; the link between a voter and a ballot is not computable; it remains observable at
issuance unless blind signatures are used, correlatable by timing unless issuance and casting are
separated, correlatable by channel metadata which is currently unaddressed, and bounded above by the
number of people who voted.* **Anything shorter than that sentence overstates it.**

## 8. Where ballot secrecy actually stands

**An index, not a new claim.** Every row points at the item that owns it, so this section cannot
drift away from them. It exists because "where does the secrecy argument still bite?" is a fair
question whose answer was spread across five documents.

**The shape of the answer: the cryptography inside the system is not where the remaining leaks
are.** A blind-signed random credential closes the *computable* link, and the transparency log
addresses *integrity*. **What is left is all at the edges — the device, the channel, the size of the
crowd, and time.**

| exposure | status | owned by |
|---|---|---|
| **The voter's own device** | **conceded, unmitigated.** Code execution on the phone sees the choice before encryption. No credential scheme, log or identifier helps | §1, TA-1 |
| **Channel metadata** — same IP, same TLS session links authentication to casting | **narrowed by decision 26** (no address logged, ever) **and not closed**: the network still sees both connections, and our restraint is not the adversary's constraint. Fixed by §7.2's mechanism, not by a logging policy | §7.3 |
| **The anonymity set** — few voters, fewer choices | **open, and not cryptographic.** Policy settled (publish the set size, refuse the channel below a floor); the arithmetic is unfixable by design | §7.5, question 19 |
| **The computational horizon** — published ciphertexts outlive their assumptions | **conceded, with the limit published.** 4096 bits buys years, not a lifetime, and **a retention limit does not fix it because publication is irreversible** | §5 items 5 and 5a, question 29 |
| **Timing correlation** — authenticate at 10:03:17, ballot appears at 10:03:19 | **open, addressable now, and worth the most of anything here**: issuing credentials early and casting later closes **this and channel metadata together** | §7.2 |
| **Re-vote pattern** — several ballots under one credential show *that* a voter re-voted | **open.** In a small anonymity set a pattern is an identifier | [`DISCLOSURE.md`](DISCLOSURE.md) §3 |
| **The custodial link, while it exists** | **retained but time-bounded** — from the close of the digital phase to the break before counting. **Not removed:** question 24 §24.8 gives the conditions under which it would be, and they are not met | TA-10, TA-11 |
| **Issuance observation** — the issuer saw the voter | **closed by decision 13.** The blind signature means there is no pair to retain, which is the one bound converted from conduct into mathematics | §7.1 |

**So the thing worth building next is one mechanism, not two: credentials issued early and usable
later, inside the digital window (§7.2).** It closes timing and channel metadata together, needs no
device and no further decision, and decision 21's time-separated phases already leave room for it.

## 9. What bounds a compromised client

**The question this answers: can a recompiled application on a compromised device submit a large
number of false ballots? No — and the reason is worth stating precisely, because it is the strongest
structural property this design has and it is easy to describe slightly wrong.**

### 9.1 One of the four values is the barrier; two of them are not barriers at all

| value | role here |
|---|---|
| **`blind_sig`** | **the barrier.** A ballot is counted only if it carries a valid credential, and a recompiled client **cannot mint one** — it does not hold the issuer's key. It can produce unlimited ballots; they are worthless |
| **`dig_sig`** | **the gate upstream of the barrier.** It decides *who gets* a credential: `eParaksts` authentication plus the register's eligibility answer |
| **`log_sig`** | **evidence, not a barrier.** It proves what the record said; it refuses nothing |
| **`confirmation_hash`** | **evidence, not a barrier.** It proves a ballot's presence; it admits nothing |

**So "the set of signatures is the barrier" is half right in a way that matters.** Treating the
`confirmation_hash` or the `log_sig` as access control would be a design error — they are how a
wrong outcome is *detected*, not how it is *prevented*.

### 9.2 The bound is on scale, not on correctness

**A compromised device still casts one false ballot: its owner's.** That is TA-1 and nothing here
changes it. What the credential does is make the attacker's yield **linear in the number of devices
they compromise**, with no multiplier — N compromised phones give N wrong votes, each spending a
legitimate credential, and **no amount of recompiling produces the N+1st.**

**That converts "break the election" into "compromise a large fraction of the electorate's
phones"**, which is a cost argument rather than an impossibility. The literature prices it:
Park, Specter, Narula & Rivest put a weaponised Android 0-day at **order $6M against $768M of
campaign spend** ([`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §B.3). **So the bound is
real and it is not comfortable**, and a mass-malware campaign is precisely the threat the literature
reports as unanswered.

### 9.3 The barrier's real attack surface is issuance, not the credential cryptography

**Nobody will forge a `blind_sig`. They will obtain a genuine one belonging to someone else.** If an
attacker can authenticate as another person, the issuer signs for them and the credential is valid —
the cryptography worked exactly as designed.

**This is measured, and against this configuration.** Springall et al. built client malware that
captured **ID-card PINs** and voted on the victim's behalf, "bypassing safeguards such as the
national ID smartcard system and smartphone verification app"
([`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) §1). `eParaksts mobile` holds its authentication key
on the phone and its signing key behind a password in LVRTC's HSM
([`EPARAKSTS.md`](EPARAKSTS.md) §1), so **a device that is already compromised is in position to
capture what is typed into it.**

**So the strength of the barrier is the strength of authentication at issuance, and that is on the
compromised device too.** It does not collapse the property in §9.2 — an attacker still needs the
victim's device or credentials, one at a time — but it means the barrier is not independent of TA-1,
and it must not be described as if it were.

### 9.4 The matching check, which is a gap this section closes

**The credential stops a *client* stuffing the ballot box. Nothing above stops the *issuer*.** An
issuer that minted extra credentials would produce ballots indistinguishable from honest ones.

**Belenios is the reference and states the target**: "no ballot can be added unless **both** the
registrar and the voting server are corrupted" ([`PRIOR-ART.md`](PRIOR-ART.md) §2.3). ElectionGuard
declines the problem — eligibility "needs to be ensured through the traditional voter identification
mechanisms" — and Helios answers it by publishing the voter list, which this design will not do.

**Requirement: publish the number of credentials issued, nationally, so that an excess is visible**
against the number of ballots cast and against the register's count of who authenticated. It is a
single number and leaks nothing. **Per-jurisdiction counts are forbidden by question 19's floor** —
a count of three in a *pagasts* is an identifier. Added to
[`DISCLOSURE.md`](DISCLOSURE.md) §2's public tier.

## 10. What the design does guarantee

**This document is otherwise a list of limits, which is deliberate — but three properties are
genuinely held and should be claimed, because a reader who only sees the limits will understate
them.**

**10.1 Ballot confidentiality does not depend on TLS.** The ballot is encrypted under the election
public key **before it reaches the network**. An attacker who reads, modifies or spoofs the entire
connection sees ciphertexts and zero-knowledge proofs — **the same material published to the world
on purpose** ([`DISCLOSURE.md`](DISCLOSURE.md) §2). So there is nothing for a network attacker to
learn that is not already public, and **a broken or spoofed TLS session does not cost ballot
secrecy.** TA-7 still stands: TLS alone is assumed insufficient, and constant-size submissions are
required because Voatz's vote leaked to a *passive* observer through record lengths.

**10.2 A valid ballot cannot be derived from another valid ballot.** Altering a selection's
ciphertext requires producing a fresh disjunctive range proof, which requires encryption randomness
the attacker does not have; and a ballot is bound to its credential, so a captured ballot cannot be
re-attached to a different voter. **Malleability is what the well-formedness proof exists to
prevent.**

**10.3 A ballot's validity is checkable by anyone, with no secret.** No permutation, no session key,
no server-held mapping. **This is the property most easily traded away by accident** — every scheme
that makes validity checkable only by a party holding a secret forfeits it, and it is the one thing
that separates evidence from assurance.

**What all three have in common: they hold against an adversary who owns the network and are
untouched by TA-1.** The device remains the conceded threat, and §8 is the index of what is not
held.
