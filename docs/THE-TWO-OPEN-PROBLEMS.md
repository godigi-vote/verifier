# The two problems that cannot be moved to a server

**The voter's device, and coercion.** These are what is left after
[`PRIOR-ART.md`](PRIOR-ART.md) §3 concedes the tally. **This is the project's actual target**, and
this document holds the measured numbers any claim of progress has to beat.

Read in full this session unless marked otherwise.

## A. The untrusted client

### A.1 The Benaloh challenge, and the fact that voters fail it

The mechanism for *cast as intended*: the device commits to a ciphertext **before** the voter
chooses whether to cast it or spoil-and-inspect it. Benaloh, *Ballot Casting Assurance via
Voter-Initiated Poll Station Auditing*, EVT 2007,
<https://www.usenix.org/legacy/event/evt07/tech/full_papers/benaloh/benaloh.pdf>.

Two things in Benaloh's own words. The guarantee is **aggregate, not per-voter** — "It is no longer
necessary for each voter to independently audit the vote creation devices" (EVT 2006) — and the
floor is brutal:

> "If no ballots are challenged, there is no reason to have any faith in the integrity of the
> election tally."

He also names the coercion interaction himself: a coercer can dictate the challenge as a function
of the ciphertext, so "a coercer can always ensure there is at least a 25% chance of exposing any
attempt by a voter to defy the coercion."

**And voters do not perform it correctly.** Marky, Kulyk, Renaud, Volkamer, *What Did I Really Vote
For? On the Usability of Verifiable E-Voting Schemes*, CHI 2018, n=95, three Benaloh variants,
screen-recorded:

> "it is particularly alarming that in all investigated approaches participants thought they had
> verified although they have failed."

**18.75–38.7% could not complete verification; up to 25.8% self-reported success while the
recordings showed failure.** <https://rke.abertay.ac.uk/ws/portalfiles/portal/14702506/Renaud_WhatDidIReallyVoteFor_Author_2018.pdf>

Supporting: Acemyan, Kortum, Byrne, Wallach, USENIX JETS 2(3), 2014 — "With Helios, 16 (43%) voters
performed any type of vote verification action." Olembo et al., USEC '14 — "voters often do not
perceive a need to verify, due to their trust in the people and processes involved."

Even the game theory is contested rather than settled: Culnane & Teague (GameSec 2016) argue no
rational voter audit strategy exists *(paywalled, not read)*; Jamroga, arXiv:2307.03258, rebuts —
"there exist simple rational strategies that justify the usefulness of Benaloh challenge".

**And a failed challenge gives the voter no recourse.** Dispute resolution is a property
*Public Evidence from Secret Ballots* (arXiv:1707.08619) frames as open and mostly absent.

### A.2 Code voting and return codes

Chaum's SureVote (WOTE 2001, <https://vote.caltech.edu/wote01/pdfs/surevote.pdf>) — the device sees
only codes, never candidates. Norway deployed it; Gjøsteen, eprint 2013/473 *(abstract only, eprint
403s)*: "so-called return codes allow voters to verify that their ballots will be counted as cast".

**The cost is logistical and it was paid.** OSCE/ODIHR's Norway 2013 final report documents
"significant procedural problems with the process of printing return codes on polling cards in 2011
… resulted in late delivery of polling cards to some voters."
<https://odihr.osce.org/sites/default/files/f/documents/b/a/333011.pdf> Trials ended June 2014.

**And voters miss manipulations anyway.** Kulyk, Volkamer, Müller, Renaud, VOTING@FC 2020, n=128,
Swiss-style code sheets: "While the majority of the participants in the Original-Replace group
detected the manipulation, **one fourth failed to do so**." The second failure mode is worse and is
directly exploitable — some participants said they would "login again and try one more time to cast
the vote", **so an attacker cheats only on the first attempt.**

What return codes buy: cast-as-intended against a compromised device with zero voter cryptography.
What they assume: an out-of-band channel the attacker does not control, threshold-honest code
generation, and a voter who actually compares. **What they do not buy: receipt-freeness — the sheet
is evidence — and nothing against vote-and-abort.**

### A.3 Split trust and trusted execution

Du-Vote (Grewal, Ryan, Chen, Clarkson, IEEE CSF 2015,
<https://markryan.eu/research/papers/pdf/15-Du-Vote.pdf>) used an independent hardware token:
"privacy is guaranteed as long as at least either the voter's computer, or the server and the
hardware token, are not controlled by the adversary." **It was then cryptanalysed** — Kremer &
Rønne, *To Du or not to Du*, EuroS&P 2016, attacks on both verifiability and privacy *(paywalled;
the break is real per indexed abstracts but no verbatim text was obtained)*.

**TEE-based voting clients are thin and unattacked** — scattered one-offs, nothing with the
attacked-and-survived standing of the Helios/JCJ lineage. And one inverted result worth keeping:
Puddu et al., *TEEvil*, arXiv:1903.00449, shows TEEs can **enable** "subverting electronic voting by
enabling the sale of votes" with deniability.

### A.4 Android attestation does not move the trust boundary

Google's own documentation concedes the floor: on non-Play-certified or pre-2017 devices, software
attestation uses a hardcoded non-secret key, so "the attestation might have been created by an
attacker pretending to provide secure hardware". And `MEETS_STRONG_INTEGRITY` on Android ≤12 "does
not require… a recent security update."

Peer-reviewed: Ibrahim, Imran, Bianchi, *SafetyNOT*, MobiSys 2021 — "we found that **none** of the
analyzed apps invoking the SafetyNet API uses it in a fully correct way"; over half check
client-side, "rendering their checks trivially bypassable."

**Demonstrated against a real voting app**, and this is the single most relevant finding in the
whole sweep — see [`DEPLOYED-FAILURES.md`](DEPLOYED-FAILURES.md) §5.

**Verdict: attestation raises attacker cost; it does not move the trust boundary.** It says nothing
about app-layer compromise on a stock, locked, patched, attested device — overlays, accessibility
abuse, a legitimately signed malicious app, a post-boot 0-day.

### A.5 The second-device assumption is empirically false

Springall et al., CCS 2014, on Estonia's phone verification app:

> "The verification app is premised on the notion that the smartphone is an independent device that
> is unlikely to be compromised at the same time as the client PC. However, **modern smartphones
> are not well isolated from users' PCs**."

Their *Bad Verify* attack ships tandem PC+phone malware so the fake verifier shows the voter their
intended candidate. Their conclusion: "it will become increasingly unsafe to treat them as
independent devices."

**This is the sentence that should govern this project's two surfaces.** See question 14.

## B. Coercion

### B.1 JCJ — a real definition and a real mechanism, with a cost

Juels, Catalano, Jakobsson, *Coercion-Resistant Electronic Elections*,
<https://eprint.iacr.org/2002/165>, WPES 2005. Strictly stronger than receipt-freeness: it covers
forced abstention and randomisation too.

> "We define a scheme to be coercion-resistant if it is infeasible for the adversary to determine
> whether a coerced voter complies with the demands."

Mechanism: an anonymous credential checked blindly against a published roll, so "an attacker who is
given a fake credential ẽ by a coerced voter cannot tell whether or not the credential is valid…
after divulging fake credential ẽ, a voter can go and vote again using her real credential e."

**Assumptions, in their words: "Registration does involve an untappable channel"** plus an anonymous
channel at casting plus threshold-honest registrars. They prove the second is unavoidable:
"Anonymous channels are in fact a minimal requirement for any coercion-resistant schemes." And the
cost: "the overhead for tallying authorities is quadratic in the number of voters. Thus the scheme
is only practical for small elections." Linear-time successors fix O(n²)→O(n) **only**; the
untappable registration channel and the fake-credential burden survive *(Springer, not read)*.

### B.2 Civitas — it runs, and its authors concede the client

Clarkson, Chong, Myers, IEEE S&P 2008,
<https://www.cs.cornell.edu/andru/papers/civitas-oakland08.pdf>. JCJ implemented, in Jif, so
information-flow policies are enforced in the implementation. Measured: ~325 ms per credential
share, ~20 ms to submit, under 1.4 s per voter for four authorities, 18,000 voters/hour per
registration teller; tabulation "39 seconds per voter per authority" — 500 voters in blocks of 100
took five hours.

**Their Trust Assumption 3, verbatim, is this project's problem stated by someone else:**

> "Voters trust their voting clients. Voters enter votes directly into their clients. No mechanism
> ensures that the client will preserve the integrity or the confidentiality of votes."

And they concede what it costs: "Requiring trusted voter clients compromises our goal of a remote
voting system… Thus voters might need to travel to a location where an organization they trust has
provided a client application running on a trustworthy hardware and software platform." It is one
of two open problems in their §10; in-person registration is the other.

**Fake credentials are hard for people.** Merino et al., IEEE S&P 2024, arXiv:2404.12075 *(abstract
only)*: "87% successfully created their credentials without assistance; 83% both successfully
created and properly used their credentials" — **so roughly one in six mishandled them, and ~10%
voted with the fake credential and thereby discarded their real vote.**

Mitigation rather than resistance: Selene (Ryan, Rønne, Iovino, eprint 2015/1105) reveals trackers
only after votes are posted, "to close off the coercer's window of opportunity"; the authors admit a
coercer can claim a tracker as his own.

### B.3 The booth, and Benaloh's split — the most useful axis found

Park, Specter, Narula, Rivest, *Going from bad to worse*, J. Cybersecurity 7(1), 2021,
<https://people.csail.mit.edu/rivest/pubs/PSNR20.pdf> — on why the booth is the mechanism: "Voters
using remote voting system lack the seclusion provided by a physical polling place, so a coercer or
vote buyer can look over the shoulder of a voter to confirm that they are voting as instructed."
And directly on JCJ/Civitas/Selene: "these proposals are innovative but unrealistic: they are quite
complex, and most seriously, their security relies upon voters' devices being uncompromised and
functioning as intended, an unrealistic assumption." They price the attack: a weaponised Android
0-day at order **$6M against $768M of campaign spend**.

**The contrarian source, and the one to design against** — Benaloh, *Rethinking Voter Coercion: The
Realities Imposed by Technology*, USENIX JETS 1(1), 2013,
<https://www.usenix.org/system/files/jets/issues/jets-0101-benaloh.pdf>. He argues the booth is
*already* failing: cheap wearable cameras mean "a coercer can demand that a victimized voter wear a
video recorder, establish identity by standing before a mirror… and then move into a poll site to
vote." His conclusion:

> "we have no effective technical means to prevent simple, economically-scalable,
> remotely-enforced, pre-election coercion."

**And he splits the problem: pre-election coercion is hopeless, post-election coercion is
defensible.** That distinction is the most useful design axis in the entire sweep, because it lets
this project claim something true instead of something total.

**A correction to [`THE-OBJECTION.md`](THE-OBJECTION.md) §0:** Chevallier-Mames et al., *On Some
Incompatible Properties of Voting Schemes*, LNCS 6000, is **still not read** (Springer), but it is
now identified: it concerns **universal verifiability vs unconditional privacy vs receipt-freeness**.
It is **not** a "no booth ⇒ no coercion resistance" theorem and must never be cited as one.

## C. Direct answers

1. **The untrusted client is OPEN** — not partially mitigated in any way that survives a targeted
   attacker. The evidence is self-admission plus demonstration: Civitas lists it as Trust
   Assumption 3 and an open problem (2008, unchanged); Park/Specter/Narula/Rivest reject the whole
   crypto-voting line on this ground; and it has been demonstrated twice on deployed systems
   (Estonia, Voatz). Every partial mitigation leaks: the Benaloh challenge is an aggregate
   guarantee voters measurably fail to execute **while believing they succeeded**; return codes
   need an uncontrolled out-of-band channel and still lose a quarter of voters; split trust was
   cryptanalysed; attestation raises cost only.
2. **Coercion resistance is solved in theory, open in practice — and the obstruction is (1).** JCJ
   gives a definition and a mechanism; Civitas shows it runs. But every instance needs an
   untappable registration channel (in practice: appear in person) and a trusted client, which
   together hand back the supervision remote voting was meant to remove. **Benaloh goes further:
   pre-election coercion has no technical defence anywhere, booth included.** So: never claim
   coercion resistance. Claim a named subset and say which classes are abandoned.

## D. What would count as progress rather than re-implementation

Directly usable as the answer to question 10.

1. **Do not re-ship the Benaloh challenge or return codes as-is.** Both exist; their open edge is
   human, not cryptographic. Progress is a **measured** study showing a UI that raises correct
   verification above the baselines above — 18.75–38.7% non-completion, 25% missed manipulation,
   false confidence in every variant — **with screen-recorded ground truth rather than self-report**,
   and a path for the voter who detects tampering that is not "log in and try again".
2. **Provide dispute resolution.** Every scheme surveyed lacks it. A prototype where a failed
   challenge produces a **transferable, third-party-checkable complaint** with a defined remedy
   would be new, and it is the direct answer to `THE-OBJECTION.md` §2.2.
3. **If attestation is used, state exactly what it buys and demonstrate a defeat.** The honest
   contribution is an adversary model where the device is stock, locked, patched and attested **and
   still compromised at app layer**, with a statement of what survives. Claiming attestation makes
   the client trusted would be a regression on Voatz.
4. **Break the second-device assumption or stop relying on it.** A companion verifier on the same
   phone is a step backwards from 2014. A genuinely non-convergent channel — post, a dumb token,
   another person's device, an in-person kiosk — with the correlated-compromise probability
   quantified, would be progress.
5. **On coercion, scope instead of resisting.** Implement Benaloh's pre/post split, state which
   classes are conceded, and if fake credentials are implemented, publish the error rate against
   the 2024 baseline. **Reducing the ~10% self-disenfranchisement rate would itself be a result.**
6. **Negative results count.** "We attested, we hardened, we Benaloh'd, here is the working attack
   and the measured voter failure rate" is a contribution. A working cryptographic stack is not.
