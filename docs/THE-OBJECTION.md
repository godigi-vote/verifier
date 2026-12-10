# What the objection actually asserts

**The claim this project exists to disprove, stated from primary sources rather than from
recollection — to the standard `apps.lks/docs/ARCHITECTURE.md` §2 sets: a claim, the source it was
read from, and the quote that establishes it.**

This document is **the authority on what is being argued against**. Nothing here is this project's
opinion. Where a section says a thing is solved, that is the literature conceding it, which matters
more than anything this project could assert.

## 0. Reading provenance (2026-11-10)

Read in full text: Rivest & Wack 2006; Stark & Wagner 2012; Lindeman & Stark 2012;
Appel/DeMillo/Stark 2019; Stark & Xie 2022; Park/Specter/Narula/Rivest 2021; the US Vote Foundation
E2E-VIV report and its expert statements 2015; Specter & Halderman 2020; Specter/Koppel/Weitzner
2020; Springall et al. 2014; CISA/EAC/FBI/NIST 2020; Verified Voting 2021.

**Two gaps, stated rather than papered over.** NASEM *Securing the Vote* (2018) was read through
the publisher's online reader and not as raw PDF; the recommendation wording below is independently
confirmed verbatim in the CISA and Verified Voting documents that were read directly. And
Chevallier-Mames et al., *On Some Incompatible Properties of Voting Schemes*, **could not be
downloaded** — so **this project makes no claim about a formal impossibility theorem**, in either
direction, until that paper is read. **Identified later the same day** (see
[`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md) §B.3): it concerns universal verifiability
vs unconditional privacy vs receipt-freeness, and it is **not** a "no booth ⇒ no coercion
resistance" theorem. Still unread; never cite it as one.

## 1. The objection in its strongest form

Not "the server can be hacked", and not "software cannot be trusted". Both of those are answered in
the literature (§3). The objection that survives is about the voter's own device:

> In remote digital voting the voter's intent is expressed only to an unsecurable device the voter
> owns, so **(i)** any discrepancy is visible to the voter alone and therefore generates no public
> evidence — it is *non-contestable*; **(ii)** there is no voter-verified artefact independent of
> that software from which a correct outcome could be reconstructed — it is not *strongly
> software-independent*, so the only remedy for a detected error is re-running the election; and
> **(iii)** verification receipts plus unsupervised voting make coercion and vote-selling cheap.
> Privacy loss and denial of service on the client are irreversible and undetectable after the
> fact, and end-to-end verifiability is **explicitly conceded** not to fix them.

**That is the thing to disprove.** Any design that answers the tally and not this is answering a
different objection.

## 2. The objections, most fundamental first

Each row is tagged by where it bites: **client** (the voter's device), **server** (the tally),
**ceremony** (procedure, coercion, usability), **audit** (evidence and recovery after the fact).

### 2.1 Client-side malware — client — *fundamental for privacy and availability*

The vote exists in cleartext on the voter's device before encryption, so malware can modify, leak
or silently discard it.

> "The malware threat is ubiquitous now and is fundamental to all online voting systems. No device
> is safe from malware infection."
> — Jefferson et al., expert statement in US Vote Foundation, *The Future of Voting* (E2E-VIV
> report), 2015, p.113.
> <https://usvotefoundation-drupal.s3.amazonaws.com/prod/E2EVIV_full_report.pdf>

The same source holds it **impossible** to stop a ballot "just being thrown away by the malware
before the ballot is encrypted", and says every known workaround — code voting, separate hardware,
an independent second channel — "involve some complication in the voting process". Measured, not
only argued: Springall/Halderman et al. built "client-side attacks that silently steal votes on
voters' own computers, **bypassing safeguards such as the national ID smartcard system and
smartphone verification app**" (Estonia, CCS 2014,
<https://jhalderm.com/pub/papers/ivoting-ccs14.pdf>).

**That clause is the one this project has to answer directly**, because a national ID smartcard and
a phone app are precisely what decision 9 brings.

### 2.2 Non-contestability — audit — *a structural property, not a bug*

> "We say that voting system is contestable if any change or error in its software that results in
> a change or error in a reported election outcome can generate public evidence that the reported
> outcome is not trustworthy."
> — Appel, DeMillo & Stark, *Ballot-Marking Devices Cannot Assure the Will of the Voters*, 2019.
> <https://www.gaverifiedvoting.org/pdf-litigation/20191004-619_10-Cross-Decl-Ex-4-Appel-DeMillo-Stark.pdf>

Their sharpest line is four words: **"'trust me' is not evidence."** The paired property is
*defensible* — the system must also be able to prove publicly that a correct outcome is correct,
or it is "vulnerable to 'crying wolf'". Their conclusion: "Hand-marked paper ballot systems are the
only practical technology for contestable, defensible voting systems."

**Worth noticing: this paper attacks ballot-marking devices in a polling place.** The objection is
to *any device mediating voter intent*, not to the internet. Removing the network does not answer
it.

### 2.3 Strong software independence — audit — *achievable, and the literature says so*

> "A voting system is software-independent if an undetected change or error in its software cannot
> cause an undetectable change or error in an election outcome."
> — Rivest & Wack, *On the notion of "software independence" in voting systems*, 2006, abstract.
> <https://people.csail.mit.edu/rivest/pubs/RW06.pdf>

The strong form adds that a detected error "can be corrected without re-running the election".

**This is the single most important concession in the literature, and it is in the canonical paper
the whole field builds on:** "VVPAT and some cryptographically-based voting systems are
software-independent", and "Most of the recently proposed cryptographic voting systems are
**strongly** software-independent." So the objection is *not* that a digital system cannot be
software-independent. Where it is absent, Stark & Xie are blunt: "there is no way to determine the
correct outcome or which votes were affected", and the only remedy is a new election.

### 2.4 Coercion and vote-selling under digital observation — ceremony — *open research*

> "how to avoid voter coercion and vote selling in the context of digital observation of voting and
> verification."
> — one of five unsolved **research** challenges, E2E-VIV report §9.2.2, p.107.

Jefferson adds that the transaction "would likely be totally undetectable by authorities", and that
the standard defence of letting a voter re-vote ("last vote counts") fails "when the attacker knows
how the system works or when the voter cooperates in a vote sale". The sources concede this is
partly inherent to **all** remote voting, postal included.

### 2.5 Server and tally compromise — server — *the part E2E-V answers*

> "we conclude that using OmniBallot for electronic ballot return represents a severe risk to
> election security and could allow attackers to alter election results without detection."
> — Specter & Halderman, *Security Analysis of the Democracy Live Online Voting System*, 2020.
> <https://internetpolicy.mit.edu/wp-content/uploads/2020/06/OmniBallot.pdf>

Springall et al. target "the implicitly trusted vote counting server" and attribute it to "basic
architectural choices and fundamental limitations on the security and transparency that can be
provided by procedural controls". Specter/Koppel/Weitzner found Voatz flaws letting adversaries
"alter, stop, or expose a user's vote" (USENIX Security 2020).

**This is the objection end-to-end verifiability most directly answers — and therefore the one a
prototype gains least by answering again.** See §3.

### 2.6 Scale and undetectability asymmetry — server + audit — *risk magnitude, not impossibility*

> "one line of code could in principle change millions of electronic ballots in milliseconds,
> whereas changing millions of paper ballots requires physical access and one-by-one handling."
> — Park, Specter, Narula & Rivest, *Going from bad to worse: from Internet voting to blockchain
> voting*, Journal of Cybersecurity 7(1), 2021.
> <https://people.csail.mit.edu/rivest/pubs/PSNR21.pdf>

That paper also gives **five minimal requirements**, which are the cleanest available scorecard for
this project: "(i) ballot secrecy; (ii) software independence; (iii) voter-verifiable ballots;
(iv) contestability; and (v) auditing" — with software independence meaning the work of any
software piece "be checkable, in principle, using non-software-based means".

### 2.7 Remote voter authentication — ceremony — *explicitly not fundamental*

> "while strong remote voter authentication is not a fundamentally unsolvable problem, it is an
> immense practical problem"
> — Jefferson et al., E2E-VIV report, p.113.

The named reason is the absence of a universal cryptographic ID. **Latvia has one** (README
decision 9), which means this project starts past an obstacle the US-centric literature treats as
immense — and it does not get to claim more than that, since the failure mode stated alongside
still applies: "If an attacker has the technical means to impersonate one voter, he can generally
automate and amplify his methods to impersonate thousands."

### 2.8 Denial of service and dispute resolution — availability + audit — *open, and not addressed by E2E-V*

> "The easiest and most intractable malware attack is one that simply prevents the voter from
> successfully voting." — Jefferson, E2E-VIV report, p.114.

"Large-scale dispute resolution" and DoS defence are both on the report's open-research list.
**Availability is the objection end-to-end verifiability explicitly does not touch.**

### 2.9 Verification usability — ceremony — *open*

> "how to make verifiability comprehensible and useful to the average voter" — E2E-VIV §9.2.2.

It matters because **a verification step nobody performs produces no evidence**, which collapses
§2.2 back onto the system.

### 2.10 The policy layer, which is not a technical claim

NASEM *Securing the Vote* (2018), Rec. 5.11: "At the present time, the Internet (or any network
connected to the Internet) should not be used for the return of marked ballots… as no known
technology guarantees the secrecy, security, and verifiability of a marked ballot transmitted over
the Internet." CISA/EAC/FBI/NIST (May 2020): securing internet ballot return "is difficult, if not
impossible, at this time".

**Both are time-indexed judgements with release clauses, and NASEM's pro-digital half is usually
omitted** — Rec. 5.10 asks states to "conduct and assess pilots of end-to-end-verifiable election
systems in elections using paper ballots".

## 3. What the literature itself concedes is solved

This section is why the project's scope must be chosen carefully.

| conceded | by whom |
|---|---|
| **Software independence is achievable** — by paper *or* by cryptographic E2E systems, with most recent crypto systems *strongly* software-independent | Rivest & Wack 2006; Stark & Wagner 2012 |
| **Cast-as-intended and counted-as-cast *integrity* over the internet** | Benaloh, with Rivest, Stark and Teague concurring, E2E-VIV expert statement p.2 |
| **Electronic ballot delivery and marking**, given a printed record the voter verifies | CISA/EAC/FBI/NIST 2020 |
| **Voter authentication is "not a fundamentally unsolvable problem"** | Jefferson et al. |
| **The remaining work is research, not engineering** — "current best practices for building high-assurance distributed systems should be sufficient to address the engineering issues" | E2E-VIV report p.107 |

The boundary is drawn precisely by the people who built E2E-V, and it is worth quoting exactly
because it is the sentence this project has to live inside:

> "When applied to Internet voting, E2E-verifiability mitigates some of the risks described above –
> but does not eliminate them: voters are able to check that their ballots are properly recorded
> and counted, but malware can still compromise privacy, prevent voters from casting their ballots,
> and otherwise hinder voters."
> — E2E-VIV expert statement, p.2.

**Integrity: yes. Privacy and availability: no.** That is the line.

## 4. What the literature says is open

E2E-VIV report §9.2.2, verbatim as a list: large-scale dispute resolution; voter authentication for
public elections; defence against DoS and automated disruption; comprehensible verification;
coercion and vote-selling under digital observation; usable privacy and integrity **in the presence
of client-side malware**.

And the report's own verdict on its own subject, which is the sharpest statement of the position
this project disputes:

> "E2E-V Internet voting systems (E2E-VIV) have exploitable security holes for which there are no
> good solutions today and that preclude them from being suitable for use in public elections for
> the foreseeable future" — the problems "arise before the votes even enter the system" and
> "cannot, with any current technology, be fixed."

**Its recommendation is nevertheless "MOVE FORWARD"**, hedged: "Building a usable, reliable, and
secure Internet voting system may be impossible. Solving the remaining challenges, however, would
have enormous impact on the world."

## 5. What this does to this project

Stated as consequences, not as decisions — the decisions are
[`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md).

1. **Isolated back-ends answer §2.5, which is the conceded part.** They are worth building and they
   are not the proof. A design that stops there has re-derived ElectionGuard.
2. **The proof has to land on §2.1, §2.2 and §2.4** — the voter's device, public evidence of an
   error, and coercion. Question 10's warning was correct and is now sourced.
3. **§2.2 is the one nobody has a digital answer to**, and it is also the one not about the
   internet at all. "'trust me' is not evidence" is the sentence to design against.
4. **§2.7 is where Latvia genuinely helps**, and it is the smaller of the obstacles.
5. **§2.1's measured attack already bypassed a national ID card plus a phone verification app**,
   which is this project's exact configuration. That paper is not optional reading.
6. **Park/Specter/Narula/Rivest's five requirements are the scorecard** to claim against, because
   they are the critics' own.
