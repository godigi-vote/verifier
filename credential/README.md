# `credential/` — the `godigi.vote` credential library: the blind signature, which is the whole of the unlinkability

**RFC 9474 blind RSA signatures, and NOTHING IN HERE DEPENDS ON AN ELECTION.** The name carries this
system's brand because the two are maintained and handed over together — `docs/TRADEMARKS.md` §1.3.2
records that choice and what it costs. **If you came for a blind-signature implementation, this
directory is usable on its own**: a JDK, no framework, no election concepts in the API.

## Three daemons behind three sockets — `daemon/`

**Added 2026-11-16 and doubled on 2026-11-17.** `daemon/` holds this component's **entry points as
the deployment has them**: long-lived processes on **Unix domain sockets**, JDK only, no framework,
wrapping this component rather than reimplementing any of it. `docs/THE-CAMPUS-RUN.md` §2.2 says why
a daemon and not a fork per request — a JVM start is ~98 ms and a heap, `/proc/PID/cmdline` is
readable by other local users, and a fork cannot answer a health check.

| class | role | what it signs | protocol |
|---|---|---|---|
| `IssuerDaemon` | issuer | a **blind** signature it cannot read, one RSA key per jurisdiction | `KEYS`, `COUNTS`, `HEALTH`, `SPENT`, `REPLAY`, `VERIFY`, `ISSUE` |
| `IdentityDaemon` | identity | the **age assertion**, Ed25519 | `HEALTH`, `KEY`, `ASSERT` |
| `RegisterDaemon` | register | the **voucher**, Ed25519, after verifying the assertion | `HEALTH`, `KEY`, `TRUSTED`, `ASSERTION`, `VOUCHER` |

**The second and third are question 50, decided 2026-11-17 option (b)** — *"we came to approach that
cryptography is done in java everywhere"*. Those two signatures were made in `node:crypto` by
`roles/identity/service` and `roles/register/service`, each with an Ed25519 key in a `0600` PKCS#8
file, which made §2.1's *Node performs no cryptography* and §2.2's *the Node tier never has a key*
both false in two of five services — while both files carried comments claiming the opposite.
**They are here rather than in a new component because the mechanisms for both roles already are:**
`Identity` with its `Attestation` and two plugs, and `Roll.Refusal`, whose `UNDERAGE` is the word
`RegisterDaemon` refuses with so that the vocabulary cannot drift from the Java that declares it.

**`SigningKeystore` is shared by those two and `IssuerKeystore` is not folded into it.** One class
for two Ed25519 one-key roles in the same source root costs nothing — decision 19 forbids a helper
shared *across* roots, which is why `log/daemon` and `witness/daemon` hold near-copies instead — and
the issuer's keystore stays its own because it signs with RSA and holds **one key per jurisdiction**,
which is how a blind signature binds an attribute it cannot see. `DaemonSocket` is shared the same
way; `IssuerDaemon` keeps its own copy of that loop, deliberately, because a refactor of the process
holding the most sensitive key in the deployment belongs in a change whose own check is the judge.

**Where each is driven from.** `roles/issuer/check.sh` runs the issuance chain across four processes
and stages a restart of both tiers; `roles/identity/check.sh` and `roles/register/check.sh` drive
theirs, each staging a keystore being created and then **the same one being opened**. A checkout has
no provisioned host, so each role's `service/dev.js` can start its signer the way a provisioning
script would have — and that path is what the issuer's chain exercises.

**Two sentences in this section were out of date and are corrected rather than deleted.** It
described a `./daemon.sh` driving *four* protocol verbs: that script is gone, replaced on 2026-11-17
by `roles/issuer/check.sh`, which reaches port 8083 instead of the socket because **the socket is
`0700` and a voter's device could never have opened it** — and the issuer's protocol has seven verbs
now. It also said the participation mark is held in memory by `daemon/CampusRoll`: that class is
gone with question 17's option (b), **the issuer holds no roll at all**, and the mark is the
registry holder's. What the issuer does hold between restarts is the **spent-voucher set**, and
since 2026-11-17 the truth of that is a table in `evote_issuer` replayed into the daemon by its Node
tier.

**A Unix socket has no peer address**, so there is nothing for this tier to log and decision 26
stays mechanically true here; question 44 confines the address problem to the Node tier. The three
units that run these processes add `RestrictAddressFamilies=AF_UNIX` and `PrivateNetwork=yes`, so
they **cannot** listen on a network socket whatever the code does.

**The keys could not survive a restart** — the issuer's constructor generated its own and exposed
only the public halves, so a restarted daemon had a new key and every credential issued before it
became unverifiable. **That is incompatible with question 41's resilience requirement**: an endpoint
list can route around a dead address, not around a key that changed. It became question 46, decided
2026-11-16 and **implemented 2026-11-17**: a PKCS12 keystore created on a first start and opened on
every start after it, `Issuer` gained a constructor that takes the key pairs rather than generating
them, and each role's check restarts the signer and verifies something signed *before* it. **A
software keystore on the same host is not an HSM** — once opened the key is in the process's memory
and a host compromise reaches it — so what this is is the HSM's shape and not its property, and both
keystore classes say so where the key is opened.

**And a credential is the sharpest case of why that mattered**: it is a blind signature under the
issuer's key and carries no issuer identifier, no key id and no version, so a key that changed did
not degrade a credential — it turned it into a value that verifies under no published key, with
nothing for the voter's device to notice by. The same shape is true one step earlier: a voucher
signed under a register key that changed is refused as **forged**, which reads like an attack rather
than like a restart.

**One trap, written down because the next alias added might hit it**: a key round-tripped through
PKCS12 reports `getAlgorithm() == "EdDSA"` and not `"Ed25519"` — the keystore keeps the curve in the
algorithm parameters and the JCA names the family. Code that compared the string would reject its
own key on the first restart. Neither keystore class pins it.

```
./build.sh                      # the protocol and its properties: 98 checks
./gate.sh                       # the same thing over record/'s real ballots: 36 checks
```

**This is README decision 13**, question 12's answer and question 17's option (a): the issuer signs a
value it never sees, so **there is no voter↔credential pair to retain**. It is not one mechanism
among several. [`../docs/THE-REGISTER.md`](../docs/THE-REGISTER.md) §2 establishes that Latvia has
no state-provided pseudonymous voter identifier — the authoritative key is the `personas kods` and
`vēlētāja kods` is that same number under another name — so **the blind signature is the only source
of unlinkability in the design**, and [`../docs/ELECTIONGUARD.md`](../docs/ELECTIONGUARD.md) §6
establishes that no maintained JVM library provides one. It was always going to be code this project
writes.

Plain Java, no dependencies and no build tool, for the same reason [`../log/`](../log/),
[`../tally/`](../tally/) and [`../record/`](../record/) have none.

## The scheme, and the one that looks right and is not

**Chaum's RSA blind signature, in the form RFC 9474 standardises as RSABSSA.** The device encodes
the credential's public key with PSS, multiplies by `r^e`, and sends that; the issuer exponentiates
by `d`; the device divides by `r`. What comes out is **an ordinary RSASSA-PSS signature over a
message the issuer never saw**.

**Blind Schnorr was the obvious pick and is wrong here.** `record/` already does discrete-log
arithmetic, so reusing that group would have cost nothing — but the **ROS attack** (Benhamouda,
Lepoint, Loss, Orrù, Raykova, EUROCRYPT 2021) forges blind Schnorr signatures in subexponential time
given enough **concurrent** signing sessions, and an issuer serving an electorate is exactly a
concurrent signer. RSA blind signatures have no such bound.

**3072 bits, not 4096.** [`../docs/STATUS.md`](../docs/STATUS.md) 2026-11-11 records that the
election group sits at NIST SP 800-57's 128-bit row with `q = 256` whatever `p` is, and that 4096 is
ElectionGuard *conformance* rather than a security level. The issuer key is not in the record format,
so conformance does not reach it. **And one asymmetry is worth naming: this is the only key in the
design whose exposure is not retrospective.** A published ballot's secrecy must survive forever
([`../docs/THREAT-MODEL.md`](../docs/THREAT-MODEL.md) §5); an issuer key recovered after the
election forges nothing that can still be cast and reveals nothing about any ballot, because it only
ever signed values that carry no vote.

**Verification is not ours.** `BlindSignature.verify` calls `java.security.Signature`. A credential
this component produces is checked by **the JDK's own RSASSA-PSS implementation**, so an error in the
hand-written PSS encoding shows up as a failure rather than as agreement with itself. The encoding is
hand-written only because no JCA interface exposes the encode step separately from the exponentiation,
which is precisely what a blind signature has to split apart.

## The property the whole design rests on, as something checkable

**`theIssuersViewIsConsistentWithEveryCredential` is the check worth reading.** For every issuance
transcript and every published credential it computes a blinding factor that makes *that* transcript
produce *that* credential, and verifies it reconstructs the transcript exactly. All 64 pairings over
8 credentials hold, so **the issuer's view excludes none of the 8! pairings** — which is what "there
is no pair to retain" means, stated as arithmetic rather than as a policy.

**The factor is computed with the issuer's own private key**, deliberately: the party holding the
secret is the party being shown to learn nothing.

And two others are mechanisms rather than promises, which is what question 17 asks for:

- **the issuer retains nothing of its own** — a reflective walk over the issuer object finds no
  `personas kods` and no credential material in any reachable field. The `personas kods` is a
  parameter and never a field; it leaves the frame when the call returns.
- **the register holds no credential**, and does hold the identities, which is where
  [`../docs/DISCLOSURE.md`](../docs/DISCLOSURE.md) §2 puts them. **One-credential-per-voter lives in
  the register and nowhere else**, because the component that sees the kods is not allowed to
  remember who it has served — and the register already marks participation for the paper channel, so
  the mark is an existing mechanism rather than a new one.

## Three corrections to the design documents, which is what building it was for

### 1. The credential is a key pair, not a bearer token

[`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) §7.3 says "the ballot carries only the
credential" and question 20's Reading 1 says revoked credentials "go onto a public revocation list of
random values". **Read literally — a bearer value published on a bulletin board — both are broken by
copying:**

1. anyone reading the published record could put another voter's credential on their own ballot, and
   with last-ballot-per-credential the copy cast **later wins**; and
2. anyone could revoke any credential they had read, which **deletes a vote** and is
   indistinguishable from the holder doing it.

**So what the issuer blind-signs is the public half of a key pair the device generated**, and
casting, re-voting and revoking are each signed with the private half. README decision 10 already
puts a ballot-signing key on the device and says it "composes with question 12(b)"; **this is what
that composition has to be** for the credential to mean anything. The fifth signature-shaped value is
therefore **`cred_sig`**, registered in [`../docs/TERMS.md`](../docs/TERMS.md) under the rule that
file states.

Both halves are checked: a credential copied off the bulletin board onto another ballot is excluded,
and a revocation signed by anyone but the holder is refused.

### 2. A blind signature cannot bind an attribute, so the jurisdiction is bound by *which key signs*

The issuer cannot write "Rīga" into a value it is not allowed to read. **So the attribute has to be
carried by the only thing the issuer does choose — the key.** One RSA key per jurisdiction, all
published; a credential is a Rīga credential because it verifies under Rīga's key and under no other,
and a Rīga credential presented on a Daugavpils ballot is refused with that reason named.

**The cost is explicit:** a credential discloses its jurisdiction, so the anonymity set is the
jurisdiction's electorate rather than the country's (question 19). That is the same set the
per-jurisdiction subtotals already disclose, so it costs nothing new — but it is a property of the
construction and not a choice, and a **partially blind signature** (Abe–Fujisaki) would let one key
carry the attribute. Filed rather than adopted, because it is a construction nobody independent would
check.

### 3. The log's leaf has to be the submission, not the ballot

[`../docs/LOG-SPEC.md`](../docs/LOG-SPEC.md) §7 defines `confirmationHash` as `leafHash(ballot)`, and
[`../publish/`](../publish/) appends the ballot bytes alone. **If the credential rides outside the
leaf, the signed tree head does not cover it**, and two things the gate decides stop being bound:
which credential a ballot was cast under, and therefore which of two ballots is the later one. Both
could be re-associated after publication without changing any root.

`Gate` appends the **submission** — ballot, public key, `blind_sig`, `cred_sig` in one
length-prefixed leaf — and checks that altering `cred_sig` alone changes the leaf. **It was a
specification change, raised as question 36 and decided 2026-11-13**; `LOG-SPEC.md` §7 carries it.

**AND SINCE QUESTION 65 (2026-11-27) THE LEAF CARRIES ONE MORE THING, for the same reason.** It is
versioned — `0x01` first, readable before any framing assumption — and its first field is a **ballot
field** of one or two framed parts: the ballot, and **the cross-list proof beside it** when the
ballot format cannot carry its own. A 1.91 ballot cannot, so until that date our proof travelled
**only** in the record's `cross_list_proofs/`, under no signature — and a proof outside the signed
leaf can be re-paired with another ballot after publication without changing any root, which is
question 36's finding applied to the other half of the submission.

**`Channel` is the first producer to fill it, and it stages both attacks the pair makes possible**:
a **re-association** of two published objects, where the leaf commits to the ballot's own proof and
therefore DISAGREES with the pairing — which `Gates` catches **by comparing bytes, with no key and
no arithmetic** — and a **self-consistent mismatched leaf**, a voter's client submitting a bad pair,
which nothing about bytes can catch and only the proof's challenge binding refuses, at (X.D). One
refusal each, and neither covers the other.

## The identity layer is a boundary with two plugs — question 13

**Decided 2026-11-13: (b), a pluggable identity layer, with (c) — real people on real `eParaksts` —
required for every claim.** `Identity` is that boundary, and it is shaped by question 17's
distinction: **"of voting age" is `eParaksts`' fact and "may vote" is only the register's**, so an
`Attestation` carries the first and never the second. Treating an age assertion as eligibility would
enfranchise the wrong people, which is a correctness bug rather than a privacy one.

**`SyntheticIdentity` is the plug that exists.** Every attestation it issues reports
`evidential() == false` and carries the sentence that must appear beside anything measured from such
a run — *this run exercises the protocol and is evidence about code and nothing else.* **Question
13's rule is in the type rather than in the prose**, because a rule nothing enforces is forgotten at
the moment it matters.

**`EParakstsIdentity` is the plug that does not exist, written down so that what is missing is a
list rather than a feeling:** a registered relying party, which is an agreement with LVRTC and not
an API key; the age scopes, which `EPARAKSTS.md` §6.1 records as restricted access; and the
test-persona gap of §4, which means there is not even a sandbox identity to authenticate as. **It
throws and names the step.** A simulated `eParaksts` would produce attestations that look evidential
and are not, which is the exact failure the decision exists to prevent.

**One deliberate non-feature:** the synthetic layer takes the age as an input rather than parsing it
out of the `personas kods`' date part. The format does encode one, but **`eParaksts` attests age from
the register rather than by parsing an identifier** — a layer that parsed one here would model
something the real layer does not do, and every test written against it would be testing a fiction.

## The eligibility service is swappable, which decision 20 required and the code did not

**README decision 20, from question 17: the eligibility service is ours, "built so the register
could replace it **without changing what a ballot carries**. Nothing waits on the register
agreeing."** That was a property of the design and not of the code, which took a concrete
`Register`.

**`Roll` is the property.** `Issuer` takes one, `Register` implements it — question 17 option (a) —
and the test swaps in a second implementation that is not a `Register` at all and checks that the
credential comes out **the same size, verifying by the same path**, so nothing downstream can tell
which authority answered.

**`StateRegisterRoll` is option (b), written as a list of what is missing** rather than as an
aspiration: `THE-REGISTER.md` §6 establishes that the law describes institution-to-institution flows
only, with **no general query right and no named interface** for a private party; that the
controller is **VDAA and not CVK**, so the request goes to an agency that does not run elections;
and that Art. 4(3)'s VRAA/VDAA discrepancy is unresolved. **It throws and names the step**, because
a simulated register would answer "entitled" for people nobody checked — a correctness failure
dressed as progress.

**And the interface carries neither a ballot nor an age.** No method here takes a ballot, which is
the separation that makes `THREAT-MODEL.md` TA-3 mean anything; and age is the identity layer's fact
while entitlement is this one's. **Two facts, two authorities, two types.** `claim()` also checks
and marks in **one call that cannot be split**, because question 17 forbids the component that sees
the `personas kods` from being what remembers who was served.

## The ordering rule, which `election/` found and this component's tests could not

**The rule everywhere in this repository was *the last ballot per credential counts*.** Applied
before a ballot's validity is established, it destroys votes: a malformed later ballot supersedes a
valid earlier one, is then discarded for being malformed, and **the voter has no vote at all while
the published record looks clean.** A compromised client can do that to its own voter, and so can an
honest-but-broken one.

**So `Admission` takes well-formedness as a predicate and evaluates it *before* the last-ballot
rule** — and `CHALLENGED` goes in the same place, for the same reason: a ballot opened to test the
voter's device (decision 22) is never counted, and it must not displace the real one either. This component cannot judge a ballot's contents — [`../crosslist/`](../crosslist/README.md)
does that and [`../election/`](../election/README.md) joins them — so the caller supplies the test.
`Admission.VERIFIED_ELSEWHERE` exists for callers whose ballots are checked outside, which is
`gate.sh` over `record/`'s ballots, and **it is documented as not being a safe default.**

**And "elsewhere" turned out to exclude exactly the step that can fail — found 2026-11-17 by building
[`../roles/gates/`](../roles/gates/README.md).** The two independent verifiers check the 1.91
selection proofs and the tally; **neither opens the cross-list proofs**, which live in a sidecar
directory and which [`../docs/CROSS-LIST-PROOF.md`](../docs/CROSS-LIST-PROOF.md) §9 says a conformant
verifier does not check. So on a ballot of this record the one well-formedness step that **can** be
violated is the one nobody outside checks, and `gate.sh` asserting `VERIFIED_ELSEWHERE` over it was
asserting the wrong thing. `roles/gates/run.sh` computes a per-ballot verdict instead and hands *that*
to `Admission`, which is what the predicate was for. The constant stays, still unsafe, still
documented: `roles/gates/` shows that **the unsafe default and the vote-destroying order are the same
call**, which is why removing it would hide the lesson rather than fix anything.

The test carries the case both ways: with a well-formedness test the valid earlier ballot still
counts, and without one the malformed later ballot supersedes it. **Nothing in this component's own
tests could have found it** — it has no notion of a malformed ballot, and `crosslist/` has no notion
of two ballots by one voter.

## The gate, over record/'s real ballots

`./gate.sh` runs the admission rules against the **14 ElectionGuard ballots that two independent
verifiers accept**, appended to a real transparency log, with one voter re-voting, one withdrawing
their credential, and one attacker copying a credential off the board.

```
14 record ballots, 15 submissions, 11 counted, 4 excluded (1 superseded, 2 revoked, 1 forged)
```

**The order that decides which ballot counts is the log's leaf index**, not a timestamp — a client
timestamp is worthless because the client is the untrusted part of this system, and the log's order
is fixed by a signed tree head the voter holds an acknowledgement against.

**Both of the withdrawing voter's ballots leave the count, not just the later one.** What is revoked
is the credential, which is what makes the in-person override complete rather than a correction of
the most recent vote.

### And this is a third half no ElectionGuard verifier can reach

`publish/` demonstrated the **completeness** half: a ballot dropped before it reached the record is
invisible from inside the record. This is the other end of the same blindness — **eligibility**.

| the question | who answers it |
|---|---|
| are the published ballots well formed and correctly tallied? | MITRE's and Aarhus's verifiers |
| was my ballot dropped before it got in? | the voter's acknowledgement (`publish/`) |
| **was each published ballot entitled to be there at all?** | **nothing in the record format even has a field for it** |

**The consequence is an ordering requirement, and it is the finding:** the gate has to run **before**
the homomorphic tally. Afterwards there is nothing to subtract, and **nothing in the published record
would show that it was skipped.** The record's tally covers all 14 ballots; the gate counts 11; and
both verifiers return `true` on that record either way. *"Verified by two independent verifiers"
says the arithmetic over the published ballots is right. It says nothing about which ballots were
allowed to be published.*

## What a credential costs a ballot

| field | bytes |
|---|---|
| credential public key (P-256, X.509) | 91 |
| `blind_sig` (RSA-3072, PSS) | 384 |
| `cred_sig` (ECDSA, DER) | 69–72 |
| **per ballot** | **544–547** |

Against the **12.30 MB** a Rīga ballot serialises to ([`../record/README.md`](../record/README.md)),
that is **0.004%**. The credential layer is free at this scale, which is worth knowing because
question 34 treats the record's size as the binding constraint.

**P-256 and not Ed25519, which `log/` uses:** this key has to live in StrongBox on the phone
(question 15, `minSdk 28`), and StrongBox holds EC P-256 and RSA. Android's JCA gained Ed25519 only
at API 33 and no keystore holds it. **A reference implementation should not demonstrate a primitive
the target device cannot hold.**

## What this is not, and these are not quibbles

- **It is one process.** The issuer holds a Java reference to the register, where a deployment has
  two services and a network call. The retention check therefore stops at that boundary and says only
  that the issuer retains nothing *of its own*. **This is the same caveat `record/` carries about
  shares summed in one process**, and it is the part a single program cannot honestly simulate.
- **There is no `eParaksts` and no `dig_sig` here at all.** The register is synthetic and entitlement
  is a field in a record. **So the barrier is built and the gate upstream of it is not** — and
  [`../docs/THREAT-MODEL.md`](../docs/THREAT-MODEL.md) §9.3 is explicit that the real attack surface
  is issuance, not the credential cryptography: *nobody will forge a `blind_sig`, they will obtain a
  genuine one belonging to someone else.* Nothing here addresses that.
- **Nothing outside this project checks any of it.** Unlike `record/`, there is no independent
  verifier to submit this to; the JDK checking the signatures is the whole of the external agreement.
- **No anonymous channel.** §7.3's channel metadata is untouched: the same IP authenticating and
  casting links the two events whatever the credential contains. The mechanism this component *does*
  implement for §7.2 is the time separation — issuance closes before casting opens, and the issuer's
  output is a pure function of what it was given, so nothing a voter carries places them in the
  issuance queue.
- **The custodial link decided in question 24 still exists.** [`../docs/DISCLOSURE.md`](../docs/DISCLOSURE.md)
  is explicit that after that decision the blind signature is **defence in depth rather than a
  guarantee**: it stops the *issuer* reconstructing the pair; it does not remove the link the
  custodial process can assemble.
- **Whoever casts last under a credential wins.** A device compromised after its owner has voted can
  supersede them, and the published record shows two ballots under one credential with no way to tell
  which was the owner's. The bound of §9.2 is unchanged — one compromised device is still one vote —
  and the voter's remedy is the in-person override, not anything here.
- **No timing was measured on a phone.** RSA-3072 blinding and a P-256 signature are new on-device
  work that question 8's missing device would have to measure. Nothing here is evidence about that.
- **It buys no coercion resistance**, which question 12's answer already says: that needs an
  untappable registration channel and a trusted client, and this design has neither.

## The wallet path — `src/.../wallet/` and `WalletIdentity`, built 2026-11-20

**The third implementation of `Identity`, and the first that reads a format this project did not
invent.** `SyntheticIdentity` is the campus mock; `EParakstsIdentity` throws because nobody granted a
relying-party agreement; this one verifies an **SD-JWT VC presentation over OpenID4VP** — the shape an
EU Digital Identity Wallet sends. [`../docs/THE-OBJECTIVE.md`](../docs/THE-OBJECTIVE.md) §3.4 is the
plan it implements.

**It compiles on a JDK alone, and that was the format decision rather than a happy accident.** A
verifier needs one credential format; a wallet must offer both. **SD-JWT VC needs JSON, base64url and
ECDSA — all three already in this tree. mdoc needs CBOR and COSE, which are in none of it.**
`tools/isolation.py` still reports `credential/src` compiling alone with no dependencies, which is the
check that keeps that claim true.

| file | what it does |
|---|---|
| `wallet/Jws.java` | compact JWS, **ES256 and nothing else** — `alg: none` and every other algorithm are refused in code, where no configuration can widen them |
| `wallet/SdJwt.java` | the presentation: issuer signature and validity, **each disclosure matched to a digest**, and the holder's key-binding JWT bound to **our** nonce and **our** audience |
| `wallet/Request.java` | **what we ask for, which is the point of the file** — `DECLARED` is the list Article 5b(2) makes a registrar hold, and `SdJwt` **refuses** a presentation carrying anything outside it |
| `wallet/Anchor.java` | who we believe, and **whether believing them is evidence** — every anchor we can reach today is `demo`, so `evidential()` is false and the caveat travels |
| `wallet/Eligibility.java` | the architecture §3.4 calls answer **(b)**: the register *issues* an entitlement and we verify it, learning nothing about who |
| `wallet/MockAttestor.java` | a synthetic issuer and holder, in `src/` because the staging needs it — the role `campus/`'s synthetic roll plays |
| `WalletIdentity.java` | the `Identity` implementation: one request, one nonce, one presentation, **nothing retained** |

**81 checks, 0 failures** (`java -cp out lks.evote.credential.WalletTest`, wired into `build.sh` as a
second entry point).

**[`../docs/IDENTITY-REQUEST-SPEC.md`](../docs/IDENTITY-REQUEST-SPEC.md) is the normative half** — the
declared list, the eleven duties a verifier owes, the retention rules, and what §7's eligibility
attestation does not enforce. **A third party should be able to audit the identity step from that
document without asking us.**

### Two decisions this encodes, and both are visible in the tests

**NO EXTENSIVE PERSONAL INFORMATION — scope set 2026-11-20.** We request **one** fact: a threshold age
assertion. Not a name, not a birth date, not a portrait, not
`personal_administrative_number`. `declared()` in the test suite asserts the absence of each, because
a scope rule nothing checks is a rule that drifts.

**And `nationalities` is NOT requested either, which is the more interesting half.** It is in the PID
and we could have it. `Identity`'s own rule is that an attestation *"carries the first fact and never
the second"*: citizenship is an input to **eligibility**, and eligibility is `Roll`'s fact. Requesting
an attribute this layer may not act on would enlarge what we hold and change no decision we are
entitled to make.

**THE ATTESTATION THEREFORE CARRIES NO `personas kods` — it is `null`.** `Roll.claim(String)` is keyed
on an identifier, so **a register lookup cannot be made from a wallet identity**, and
`WalletIdentity.NO_LOOKUP` is the sentence to quote when something tries. Question 17 chose where the
identifier lives; a wallet that need not supply one reopens that choice, and
[`../docs/THE-OBJECTIVE.md`](../docs/THE-OBJECTIVE.md) §3.4 leaves the decision where it belongs.

### The problem found while building it, which is not in any plan

**`Roll.claim` checks AND marks in one inseparable call** — that is where one-credential-per-voter is
enforced, because question 17 forbids the component seeing the identifier from persisting it.

**A wallet-held eligibility attestation can carry the check and cannot carry the mark.** Nothing in a
bearer attestation stops the same one being presented twice. So answer (b) is **better for
unlinkability and removes an enforcement**, unless the register issues one-shot attestations, or marks
participation at issuance, or we keep a spent-list keyed on something stable — which reintroduces an
identifier-shaped object that has to be designed rather than assumed. **Named in
`wallet/Eligibility.java`'s header, not solved.**

### What the wallet path is not

- **The test suite is NO LONGER WHOLLY SELF-REFERENTIAL — amended 2026-11-21, and CONDITIONAL since
  2026-12-13**: the two third-party vectors are **fetched rather than carried** (question 81,
  [`testdata/fetch.sh`](testdata/fetch.sh)), because they are presentations and §6 rule 1 forbids
  writing one to a file. Unfetched, the suite prints **84 checks instead of 110** and names the two
  groups that did not run. Most tokens are still
  issued by `MockAttestor` from a key made in the same process. **Two are not**:
  [`testdata/README.md`](testdata/README.md) records RFC 9901's own example, verified against the
  issuer key published in RFC 9901 Appendix A.5, and **a real EUDI PID from the Commission's
  development issuer**, verified against its pinned `x5c` certificate. **Reading the second one
  changed the code three times in one sitting** — `sha3-256`, the `x5c` key, and nested disclosures —
  so the component could not previously have read the attestation it exists to read. What is still
  unchecked against anybody else is a presentation produced *in response to our own request*, which
  needs the Commission's verifier stack and a container runtime.
- **No trust list.** An anchor is passed in, because following whatever a token says about its own
  issuer is the failure this design refuses. **No production anchor exists here.**
- **Not a registered relying party.** Registration is mandatory under Implementing Regulation (EU)
  2025/848 **from 24 December 2026**, and Latvia's registrar is not designated yet. Nothing here may
  be described as registered, conformant or certified — [`../docs/TRADEMARKS.md`](../docs/TRADEMARKS.md)
  §4.
- **The age attribute's home is UNCONFIRMED.** The current PID rulebook appears to have moved
  over-18 to a separate **proof-of-age attestation**; which instrument removed it was not
  established. `Request.AGE_CLAIM` is the one place a change would land.
- **THE RETENTION CHECKS THAT EXIST CANNOT SEE A PRESENTATION — found by audit 2026-12-13, and one
  of them REPORTS PASS.** `gate/Gates.java`'s check greps its output for `\b\d{6}-\d{5}\b`, which
  is a *personas kods* shape: a presentation is 1–6 KB of base64url and defeats it by charset and by
  length. Its `Files.list` is also **non-recursive**, so `out/`'s subdirectories are never read at
  all. **A check that exists and passes is worse than no check**, because it is the one a reader
  trusts. `CredentialTest.nothingRetainsBothHalves` has the same shape — it tests equality against
  *known kods strings*. **Every assumption in this component about what an identity looks like is a
  charset-and-length assumption**, and a wallet presentation breaks all of them. **What was done
  about it**: `WalletTest.walletRetains()` now scans `WalletIdentity`'s object graph for the
  presentation, the key-binding JWT and the nonce, and it was verified to FAIL against a field
  deliberately made to retain one. **What was not**: `Gates.java`'s own check is untouched, because
  changing it changes what the gates job reports in a rehearsal and that is a run rather than an
  edit — [`../docs/STATUS.md`](../docs/STATUS.md) 2026-12-13 carries the debt.
- **Nothing is wired into `Roll` or the gate**, deliberately — see the problem above.
- **No ballot goes anywhere near it.** README decision 10 holds: there is no method here that takes
  one.
