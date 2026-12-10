# What already exists, what it proves, and what its own authors concede

**The systems this project would otherwise re-derive.** Same standard as
[`THE-OBJECTION.md`](THE-OBJECTION.md): a claim, the source, the quote. The column that matters
most is the last one — **what the authors say their own system does not do**, because that is where
work is left.

## 0. Reading provenance (2026-11-10)

Read in full text: ElectionGuard *Design Specification v2.1.0*; Helios (USENIX Sec '08) and Helios
2.0 (EVT/WOTE '09); the E2E-VIV report; **Swiss Post Voting System *System Specification v1.6.2*,
169 pages**. Read in full with quotes checked against extracted text: Belenios (Festschrift 2019,
spec v3.0, ESORICS '14), STAR-Vote (arXiv:1211.1904), Prêt à Voter (ESORICS '05, TIFS '09),
Scantegrity II (EVT '08, Takoma Park EVT/WOTE '10), the decomposition papers (Benaloh EVT '07,
arXiv:1504.03778, arXiv:1707.08619).

**Not read, and therefore not relied on:** ElectionGuard's own eprint 2024/955 (abstract only);
the Küsters clash-attack full paper (abstract page only); the STAR-Vote JETS '13 version (only the
arXiv working draft). NASEM quotes are second-hand from the publisher's reader — treat as medium
confidence, and note `THE-OBJECTION.md` confirms the same wording from documents read directly.

## 1. The decomposition everything is measured against

Three links, each with the mechanism that verifies it (Benaloh, Rivest, Ryan, Stark, Teague, Vora,
*End-to-end verifiability*, 2015, <https://arxiv.org/abs/1504.03778>; renamed in Bernhard et al.,
*Public Evidence from Secret Ballots*, 2017, <https://arxiv.org/abs/1707.08619>):

| link | verified by | where it breaks |
|---|---|---|
| **cast as intended** | cut-and-choose (the *Benaloh challenge*), or a pre-printed challengeable ballot | **the voter's own device.** This is the link no amount of back-end separation can help with. |
| **recorded as cast** | the voter looks up their receipt on the public bulletin board | needs enough voters to actually look, and needs the board to show everyone the same thing |
| **counted as recorded** | public NIZK proofs over the published record — verifiable mixnet, or homomorphic aggregation plus a threshold-decryption proof | **considered solved** (§3) |

**Eligibility verifiability is a fourth and separate requirement, not one of the three** — "it should
also be possible to check the list of voters who cast ballots, to ensure that votes are not added to
the collection (i.e., to prevent ballot-box stuffing)" (2017). **It is in tension with coercion
resistance**, and it is the requirement `eParaksts` is most directly useful for.

The constraint that hangs over all of it: **"A verifiable election that nobody bothers to verify
does not produce any meaningful evidence"** (2015), and on that problem, "Little work has been done
on this aspect of the problem" (2017).

## 2. The systems

### 2.1 ElectionGuard — Benaloh, Naehrig, Pereira (Microsoft Research), spec v2.1.0, 2024

<https://github.com/microsoft/electionguard/releases/download/v2.1/EG_Spec_2_1.pdf>

ElGamal-style encryption in a 4096-bit group, **homomorphic aggregation**, NIZK well-formedness
proofs, Pedersen-style distributed key generation across **n guardians with quorum k** — "typical
values for n and k could be 5 and 3" — and "fewer than k partial decryptions reveal nothing about
the tally."

**The concession that matters most to this project**, and it is the heart of why isolated back-ends
are not the proof:

> "the role of guardians is to protect confidentiality of votes. Compromised guardians… cannot
> compromise the integrity of the election tallies."

**The threshold buys privacy. It does not buy integrity, because integrity needs no trust in the
guardians at all.** Also stated plainly: "ElectionGuard is not a complete election system."
Eligibility is handed back: "An E2E-verifiable election does not guarantee that the recorded votes
have been cast by legitimate voters: this needs to be ensured through the traditional voter
identification mechanisms." On the internet, footnote 1: "there are many challenges to responsible
Internet voting that are mitigated but not fully solved by E2E-verifiability." And on coercion, a
sentence that lands directly on question 12: "any group that has the ability to decrypt individual
ballots can also coerce voters by demanding to see their confirmation codes."

### 2.2 Helios — Adida, USENIX Security 2008; Adida, de Marneffe, Pereira, Quisquater, EVT/WOTE 2009

<https://www.usenix.org/legacy/event/sec08/tech/full_papers/adida/adida.pdf> ·
<https://www.usenix.org/legacy/event/evtwote09/tech/full_papers/adida-helios.pdf>

Design slogan, and an unusually honest one: **"Trust no one for integrity, trust Helios for
privacy."** v1 has a single trustee — the server itself. Target: "small clubs, online communities,
and student governments." It ships a **"Coerce Me!" button** "to make it clear that online voting is
inherently coercible", and says outright "With Helios, we do not attempt to solve the coercion
problem."

The non-endorsement is in the 2.0 paper and is the sentence to quote at anyone who cites Helios as
precedent for a public election:

> "UCL and the authors do not endorse the use of Helios 2.0 for large, high-stakes, governmental
> elections where the threat of a targeted virus would be far more realistic."

And on the client: "Helios 2.0… does little to specifically counter the threat of client-side
operating-system or web-browser compromise." Ballot stuffing is **not** cryptographically prevented
— "we expected the set of Helios servers not to stuff the ballot, and we verify this during the
audit phase… by publishing the voter list."

**Measured verification rate, UCL 2009: "Approximately 30% of the voters checked their vote on the
bulletin board."** The author's own conclusion about what that means: "if voters do not verify
their cast ballot, Helios does not provide any verification beyond classic voting systems."

### 2.3 Belenios — Cortier, Gaudry, Glondu

<https://inria.hal.science/hal-02066930> · spec <https://www.belenios.org/specification.pdf>

**The mechanism this project should study hardest**, because it is the one that separates
eligibility from tallying with a second authority. In Helios "a dishonest bulletin board could add
ballots without anyone noticing"; Belenios adds a **registrar** issuing per-voter signing keys, so
"no ballot can be added unless both the registrar and the voting server are corrupted."

Its trust split, stated with a precision worth imitating:

> "Belenios is verifiable provided that the registrar or the voting server are honest and the
> voting device of the voter is honest. The decryption trustees may all be corrupted."

BPRIV privacy and verifiability are **machine-checked in EasyCrypt**, and the election key "is never
computed in any form". The authors' own limits are blunt: "Belenios is not coercion-resistant";
"Belenios should not be used in high stake elections"; "we believe that electronic voting systems
still do not achieve an appropriate security level for high stake elections, such as politically
binding national elections"; "In Belenios, voting devices are assumed to be honest"; and the
bulletin board "is implemented in the most naive way, as a public web page."

**And the operational datum that should be read beside question 9:** in 2018, **87 of 142 elections
ran the degraded mode** where the server also plays registrar and trustee — and in that mode
"almost no security property is preserved, apart from some verifiability." **Separation that is
optional gets switched off by a majority of real deployments.**

### 2.4 Swiss Post Voting System — spec v1.6.2, 2026

<https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/raw/master/System/System_Specification.pdf>

**This is "several back-ends isolated between them", in production, specified in 169 pages, in a
national context.** Read before designing: four **control components**, each combining a return-code
role and a mixing role. Return codes give individual verifiability against a malicious client; a
verifiable mixnet plus decryption gives universal verifiability. The claim:

> "even a powerful adversary, controlling the voting client and most of the server infrastructure,
> cannot alter or drop a vote without being detected by a diligent voter or auditor."

**Its trust shape is the opposite trade-off from ElectionGuard's and the difference is worth
understanding before choosing.** Secrecy is **1-of-4 honest**: "the Swiss Post Voting System
prevents the server from breaking vote secrecy if at least one control component is honest." But
the word *threshold* never appears — liveness is **N-of-N**. All four must mix; if their views of
the ballot list differ "the process halts" and a **human dispute resolver** is required. So
ElectionGuard tolerates missing guardians and Swiss Post does not.

Two admissions to carry forward: the system "assumes a trustworthy setup and printing component…
we believe that there are certain limits for distributing the functionality" of it, and "to provide
vote secrecy, the Swiss Post Voting System assumes that the attacker is not controlling the voting
client."

### 2.5 Prêt à Voter, Scantegrity II, STAR-Vote — the paper-based E2E line

These matter even though this project is remote, because they are where **contestability** actually
got solved, and they solved it with an artefact.

**Prêt à Voter** (Chaum, Ryan, Schneider ESORICS '05; Ryan et al. IEEE TIFS 2009) removes device
trust by randomising candidate order: "The vote recording devices in the booth do not learn the
voter choices." Costs: "Responsibility for the correctness of the electoral roll is outside the
scope"; "We assume that ballot forms cannot be forged"; and collusion between form-generator and a
teller corrupts forms undetectably. Named residual attacks: randomisation, chain voting, discarded
receipts, the Italian attack.

**Scantegrity II** (Chaum et al., EVT 2008,
<https://www.usenix.org/legacy/events/evt08/tech/full_papers/chaum/chaum.pdf>) adds invisible-ink
confirmation codes to an ordinary optical-scan ballot, and claims exactly the property paper alone
lacks: it "allows verification that all cast ballots are included unmodified in the collection of
ballots that are counted—a property assured by neither voter-verified paper audit trails (VVPAT)
nor manual recounts." Privacy is only parity with optical scan. Its first stated assumption is the
social one: "A minimally sufficient number of voters will check their receipts."

Takoma Park 2009 was "the first time any end-to-end (E2E) voting system **with ballot privacy** has
been used in a binding governmental election". **Measured verification rate: ~4%, 66 of 1728
voters.**

**STAR-Vote** (Benaloh, Byrne, Kortum, McBurnett, Pereira, Stark, Wallach et al.,
<https://arxiv.org/pdf/1211.1904>) is the combination — homomorphic E2E crypto **plus** a paper
summary **plus** a risk-limiting audit, "Triple Assurance": "Three lines of evidence are produced to
support each election outcome." Its stated reason for not trusting cryptography alone is the
verification-rate problem again: "there might not be many voters who challenge the system; the
voters who do are hardly representative of the voting public." And: **"We do not want to suggest
that STAR-Vote would be suitable for Internet voting."**

## 3. So is the tally problem solved? Yes — and by whom it is conceded is the point

**For a published, fixed set of encrypted ballots, "counted as recorded" is considered solved.** The
mechanism is public NIZK proofs over a public record: per-ballot well-formedness plus either
homomorphic aggregation with threshold-decryption proofs (ElectionGuard, Belenios, STAR-Vote) or a
verifiable mixnet (Helios v1, Prêt à Voter, Swiss Post). It ships in production specifications with
independent third-party verifiers.

**The strongest evidence that it is closed is that the harshest critics concede it.** Jefferson et
al. — the dissenting appendix of the E2E-VIV report, the most hostile document in the field:

> "Once a voter successfully enters her ballot into the E2E-V system it cannot be undetectably lost
> or modified in any way, even in the presence of bugs or malicious logic."

and, in the next breath, where the work actually is:

> "The problems with E2E-VIV systems arise **before** the votes even enter the system."

## 4. The residual assumptions even on the server side

These are the only places a new back-end design could say something new.

1. **The threshold buys privacy, never integrity.** k-of-n colluding guardians can decrypt
   individual ballots; they cannot forge a tally. Belenios inverts the emphasis and is worth
   copying: verifiability survives *all* trustees being corrupt.
2. **A consistent bulletin board is assumed, not proven.** Every system above assumes an
   append-only record with one global view. Prêt à Voter states it as an assumption; Belenios
   concedes its board is "a public web page"; Swiss Post needs a human when its four components
   disagree. If a server can show different records to different voters, verifiability degrades —
   the **clash attack** (Küsters, Truderung, Vogt, IEEE S&P 2012,
   <https://eprint.iacr.org/2012/116>): "the voting machine manages to provide different voters
   with the same receipt. As a result, the voting authorities can safely replace ballots by new
   ballots." *Abstract read, full paper not.* ElectionGuard's countermeasure — confirmation codes
   bound to ballot content plus a device-info hash and ballot chaining — is spec §3.4.
3. **Verification must actually happen, by enough people.** A social assumption cryptography cannot
   discharge. **The only measured rates found: ~4% (Takoma Park 2009) and ~30% (UCL 2009).**
4. **Eligibility is separate and only partly solved.** Belenios' registrar/server split is the
   cleanest primary mechanism; ElectionGuard punts to "traditional voter identification"; Helios
   punts to publishing the voter list.
5. **The client and coercion are untouched by any of it** — see
   [`THE-TWO-OPEN-PROBLEMS.md`](THE-TWO-OPEN-PROBLEMS.md).

## 5. What this does to this project

1. **"Several back-ends isolated between them" is the explored part, and Swiss Post is its
   reference implementation** — four components, 1-of-4 for secrecy, in national production. Not a
   reason to abandon the architecture; a reason to stop calling it the contribution.
2. **The live choice inside it is a trade-off the literature answered two different ways, not an
   open question:** k-of-n threshold with robustness (ElectionGuard, 3-of-5, tolerates absent
   guardians) against 1-of-N-honest with N-of-N liveness and human dispute resolution (Swiss Post).
   **Pick one deliberately and say why.**
3. **The anti-stuffing mechanism is a second independent authority issuing credentials, not
   back-end isolation** (Belenios). That is the shape question 12 should take, and it is what
   `eParaksts` is genuinely good for.
4. **Belenios' 87-of-142 is the strongest available argument for question 9's option (c).**
   Separation that is a configuration flag gets turned off in production by a majority. If
   isolation is the claim, something has to fail a build when it is violated.
5. **Every paper-based system in §2.5 bought contestability with an artefact the voter verified.**
   This project has no artefact. That is `THE-OBJECTION.md` §2.2 and it is still unanswered.

## 6. To verify: tiled transparency logs, recorded 2026-11-19 because question 56 leans on the shape

**Not read yet, and written down as a shape rather than a citation**, which is this file's own rule:
a claim carries its source or it is not made.

**The shape.** Some transparency logs are served as **fixed-size chunks of the hash tree** — tiles —
which any client fetches without naming the entry it cares about, instead of requesting a per-leaf
inclusion proof. **The Go checksum database's tile layout is the example to read.** They exist
**precisely** to avoid per-leaf queries, for load reasons there and for a privacy reason here.

**Why it matters to this project.** [`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §56 decided that
the client checks its own receipt by fetching a **chunk** rather than asking about its own leaf,
because a per-leaf question hands the log a voter-to-ballot link at the network layer. **That is the
same construction arrived at from a different direction**, and if the tile specifications already
settle the chunk boundary, the boundary-hash set and the indexing, then this project should adopt
their answers rather than invent three of its own.

**What to check specifically:** how a tile's boundary is indexed, whether the published form carries
the sibling hashes needed to rebuild the root from a range, and what the established tile size is —
because §56.3 found that the chunk size **is** the anonymity set and chose it on arithmetic alone.

## 7. sigsum — the nearest neighbour to this project's log, read 2026-12-09

**Why this section exists: the page already names them.** `web/site/index.html` says of the log that
*"a reader who knows the field will think of `sigsum`, and they would be close to right"* — and this
file, which publishes, had nothing behind that invitation. **A published invitation with no entry to
follow it into is the shape of claim this project refuses.** Asked for 2026-12-09 by Karlis: *"for
sigsum — we approached at the problem and solved it our way. does this mean we need to mention them
as similar solution?"*

**Reading provenance, per §0's rule.** `sigsum.org` and `doc/design.md` — *"Sigsum Logging Design
v0"* — read at first hand. **`log.md` v1.0.1, `c2sp.org/tlog-witness` and
`c2sp.org/tlog-cosignature` are NAMED AND NOT READ**, so nothing below rests on them.

### 7.1 What it is, in its own words

**"No signature that an end-user accepts as valid goes unnoticed because it is included in a public
log."** The subject is **the use of a signing key**, not an election. A leaf carries a **checksum of
the signed data, a hash of the signer's public key, and the signature** — and *"storing data and rich
metadata is a non-goal"*, which is the sharpest single difference from our log. Witnesses **poll for
tree heads, check that they are fresh and append-only, and cosign them**; a verifier requires a
**quorum of m of n**. An end-user checks three things: that the checksum is signed by the named key,
that the tree head rebuilds from the leaf and its inclusion proof, and that the head carries enough
valid cosignatures — with **"no new outbound network connections for an end-user."** And deliberately
**no SCT-style promise of logging**, which Certificate Transparency has and they refused.

### 7.2 What is the same, said plainly

- **A witnessed append-only log with an m-of-n cosigning quorum.** Ours is five witnesses with a
  quorum of three (decision 38, README decision 35). **The construction is theirs, and Certificate
  Transparency's before them** — `LOG-SPEC.md` cites CT and RFC 6962 for it.
- **An inclusion proof checked against a cosigned head**, which is the same verifier shape.

### 7.3 What differs, and the reason each difference exists

1. **What a leaf is.** Theirs is a checksum of something held elsewhere; **ours holds the election
   record itself**, because a voter's receipt and a verifier's recount must be answerable from the
   log. **Their stated non-goal is our requirement.**
2. **The two-tier mirror, split by what each tier holds** — a ratio of about **four hundred thousand
   to one**, which is the page's own figure. Nothing in sigsum needs the split, because nothing in
   sigsum is trying to let a cheap mirror answer everything a voter asks.
3. **The chunked receipt check, where the chunk IS the anonymity set** (decision 56, and §56.3 chose
   the size on arithmetic alone). **Their verifier fetches a proof for its own leaf; ours refuses a
   per-leaf question**, because that question hands the log a voter-to-ballot link at the network
   layer. §6 above recorded the tile layouts as the same construction reached for **load** reasons —
   **sigsum reaches the privacy half from the other side**, with *"no new outbound network
   connections"*, and that is worth reading against our chunk fetch rather than treating as unrelated.
4. **The phase boundary bound to a tree size** (`PHASE-STATEMENT.md`). An election has a closing
   instant that has to be provable; a signing log has no phase at all.

### 7.4 What is owed to them: nothing, and the three axes are why

- **Copyright.** `sigsum` appears in **no source file in this tree** — only in prose. Nothing was
  transcribed, and the only transcription debt this project carries is AU-HC's, recorded in `NOTICE`.
- **Patent.** `PATENT-LOOK.md` §5 found **zero IETF disclosures** over this work, and witnessed
  transparency logs are published art since 2013. There is nobody to take a licence from.
- **Trademark.** The rule that governs every other name here: never in a product, company, domain or
  repository name; descriptive prose only — which is what the page does.

**So the convergence is independent and creates no obligation. The entry is still worth its space**,
because `PATENT-LOOK.md` §12.2 says a defensive publication only does its work if it is **specific**.
**Naming the nearest neighbour and then saying exactly what differs is what makes a disclosure usable
against a later filing** — and it is far cheaper to write now than to assemble after an argument has
started.
