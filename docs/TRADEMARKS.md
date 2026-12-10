# Trademarks, and how this project describes itself

**Written 2026-11-20**, closing [`THIRD-PARTY-INTERESTS.md`](THIRD-PARTY-INTERESTS.md) §5 item 6 —
the trademark axis that inventory did not have.

**The rule this whole document follows from: no licence here conveys a trademark.** MIT conveys none,
and **Apache-2.0 §6 withholds them expressly.** So every third-party name this project uses is used
**nominatively — to say truthfully what our work is compatible with — or not at all.** A patent
question and a copyright question are separate from this one and live in
[`THIRD-PARTY-INTERESTS.md`](THIRD-PARTY-INTERESTS.md).

## 1. Our own names — THE INTERNAL ID IS DECIDED, the external ones are not

**DECIDED 2026-12-09 by Karlis:** *"I would rather leave the `evote.lks` as internal id of our
project, so no renaming takes place. we can assign the external names to specific parts, adding some
mapping document, if required."*

**So there are two naming layers now, and only the inner one is settled.** `evote.lks` is the
**internal identifier** — the repository, the Java package `lks.evote`, the `systemd` units, the
Postgres roles — and **it does not change.** §1.2's measurement is what that decision is made
against: 398 files, 251 Java files, 17 units, 4 roles. **The external names are chosen per part, when
each part needs one**, under the constraints below.

**AND IT IS THE RIGHT WAY ROUND, for a reason §1.1 found rather than assumed.** `evote` is
**descriptive** and therefore **unprotectable** — which is a defect in a brand and **irrelevant in an
internal identifier**, where the only requirements are that it is stable, unambiguous and free of
anybody else's mark. **A name nobody can register is a name nobody can take from us either.**

**Two rules the two layers need, so that the mapping stays a mapping:**

- **The internal id never appears in outward-facing material** — not on the page, not in a quote, not
  in a funding application. A reader who meets `lks.evote` has been shown the wrong document.
- **An external name never enters a package path, a unit name or a database role.** That is what
  makes the external name cheap to change later, which is the whole value of keeping the layers
  apart.
- **AMENDED 2026-12-09, after §1.5's sweep found sixty counter-examples: the first rule is about
  NAMING, not about citing.** A published document may say which file or class implements a clause —
  `src/lks/evote/verifier/Hash.java` is a fact a reader needs. What it may not do is use the
  internal id as **a name for the thing**.

**The mapping document is NOT created yet, deliberately, because no external name is chosen.** When
the first one is, the mapping belongs here as §1.3 — one table, internal identifier against external
name against the audience it is for — rather than as a new file. **§1's third constraint already says
there are four of them** (the specification, the verifier, the credential library and the system), so
the table has four rows waiting and no entries.

**AND ONE CAVEAT IS RETIRED BY THIS DECISION.** §1.2 closed by saying that if the repository
directories were ever renamed, the rename should come **before** signing
[`THE-ASSIGNMENT.md`](THE-ASSIGNMENT.md), because §1.1 of that document identifies the Work by
repository name. **No rename takes place, so the names in the instrument are final and the ordering
question is gone.**

**The constraints below are unchanged, and they now bind the EXTERNAL names.** When a name is chosen, these
constraints bind it:

- **No third party's mark in a product, company or domain name**: not ElectionGuard, not eParaksts,
  not EUDI or EU Digital Identity Wallet, not Saeima, not CVK. Not as a prefix, not as a suffix, not
  in a repository or organisation name.
- **The name must not assert the claim.** Anything of the shape *Verified-*, *Certified-*, *Trusted-*
  or *Secure-* states a conclusion the product would then have to defend, and this project's whole
  posture is that a claim belongs beside its evidence rather than in a brand.
- **Separate names for separate things.** The specification, the verifier, the credential library and
  the system are four products with four audiences — see [`FUNDING.md`](FUNDING.md) §8.1.
- **Check before committing**: EUIPO, the Latvian trademark register, the domain, and the code-hosting
  organisation name. **A name in use elsewhere is cheaper to discover now than after publication.**

### 1.1 THE CHECK, run 2026-12-09 — the domain half is settled, the register half is not

**What is first-hand and what is not, before any of it is relied on.** The `.lv` registry's own WHOIS
service (`whois.nic.lv`, port 43) answered directly, so the `.lv` rows below are **first-hand**. DNS
was read directly for the rest. **EUIPO's eSearch, the `Patentu valde` database and EUR-Lex's CELEX
page each returned no usable content to an automated request** — the same refusal
[`PATENT-LOOK.md`](PATENT-LOOK.md) §7 recorded a month earlier — so **every trademark line below is
second-hand**, from independent secondary sources, and **none of it is a register search.**

| name | what the check found |
|---|---|
| `evote.lv` | **FREE** — `whois.nic.lv`, 2026-12-09 |
| `e-vote.lv` | **ACTIVE**, held by a natural person in LV |
| `evote.eu` | registered, parked on a domain marketplace |
| `godigi.vote` | **REGISTERED, and served from Porkbun static hosting** — the same host `web/deploy-porkbun.py` deploys to. Answers `200` with Porkbun's own placeholder page |
| `digi.vote` | the same four nameservers; serves nothing |
| `godigi.lv` | **FREE** |

**`evote` AS A MARK: descriptive, and that cuts both ways.** Second-hand but consistent across
sources: the General Court dismissed **T-175/19 on 19.12.2019**, upholding refusal of the word mark
**eVoter** under Art. 7(1)(b) and (c) of Reg. 2017/1001 — *descriptive character and no distinctive
character* — over classes 9, 35, 38, 41, 42 and 45. And EUTM **018000525**, *"we.vote secured
certified e.vote"* (Full Certificate, S.L., filed 14.12.2018), is recorded as **registered** in the
software-services classes. **So a descriptive term is one nobody easily monopolises against our
descriptive use, and one we could not register either:** `evote.lks` passes §1's first three
constraints and is **usable**, not **protectable**.

**`godigi`: nothing found in this field, and a crowded family around it.** `GODIGIT` and `DIGIT`
(insurance, India), `GODIGITAL` (media distribution, and separately banking services, US) and `GODIG`
(electronic publishing, US) sit in other classes, and **nothing was found in election software.** But
a name inside a crowded `go-digi*` family is **weaker than it looks**, and this check cannot see
either register.

**WHAT IS STILL NOT ESTABLISHED, and it is an attorney's hour rather than another search:** no
first-hand search of EUIPO or the Latvian register; whether any Latvian national mark exists; and
whether a composite registration such as 018000525 could ground an opposition. **That cost is only
worth paying for a name that is to be DEFENDED.** A name that is only to be *used* needs the domain,
and the domain is checked above.

### 1.2 How deep a rename would go — measured 2026-12-09, because the question was asked

**Karlis, 2026-12-09:** *"if we rename our project to some specific `godigi.vote`, will that work
better? that might involve changing the rebrand of all the roles family as well, right?"* — **yes it
would, and the size is worth knowing before it is decided rather than after.**

| where `evote` is written | count |
|---|---|
| files containing it | **398**, at **2,377** occurrences |
| Java files under `lks/evote/` | **251**, carrying **340** `package` and `import` lines |
| `systemd` units named `evote-*` | **17** |
| shell, Python, conf and SQL files | **98** |
| Postgres roles — `evote`, `evote_verifier`, `evote_issuer`, `evote_guardian` | **4** |
| markdown documents | **57** |

**AND THE DECISION THIS INFORMS IS NOT "WHICH NAME" BUT "HOW DEEP", which §1's third constraint
already separates.** The product's name and the code's identifiers are different things. **A brand at
the surface** — the page, the domain, the documents a buyer or an assessor reads — **costs the page
and the documents.** A rename reaching `lks.evote`, the unit names and the database roles is **a full
re-verification event**: every role's deployment path changes, and the figure that would have to be
re-earned is the **71,893-check rehearsal**. **Nobody outside this project ever reads a Java package
name.**

**One ordering consequence for [`THE-ASSIGNMENT.md`](THE-ASSIGNMENT.md), since §1.1 of that document
identifies the Work by repository name:** if the repository directories are ever renamed, **rename
first and sign afterwards.** A signature over the old names stays valid — it is a historical
identification — but it costs a due-diligence reader an explanation that a one-day reordering avoids.

### 1.3 THE MAPPING — opened 2026-12-09, because the external brand is now `godigi.vote`

**Karlis:** *"from outside our `evote.lks` will be likely referenced by `godigi.vote` product…
`lksolutions` is a company, and this project is only a fraction of what `lksolutions` does… I can
imagine [handing over] the `evote.lks` project to some company that works more on the electronic
voting, thus setting it tight with our `lksolutions` is not what I would need."*

**THE REASONING IS RIGHT AND IT IS ABOUT TRANSFER FRICTION, not about taste.** What makes a hand-over
expensive is a dependency the receiver cannot take with them. **A company name is exactly that
dependency** — it would have to be renamed out of every artifact or licensed back — while a product
brand can be conveyed in one list. **And it costs the authorship strategy nothing:**
[`THE-MARKET.md`](THE-MARKET.md) §9.7 rests on the AUTHOR being findable, and moral rights do not
transfer under [`THE-ASSIGNMENT.md`](THE-ASSIGNMENT.md) §3.1 whoever owns the brand.

| what | external name | audience | state |
|---|---|---|---|
| the page and the domain | **`godigi.vote`** | everybody | **held** |
| the verifier (`verifier/`) | **`godigi.vote` verifier** | institutions, academics, other implementers | **DECIDED 2026-12-09** |
| the conformance vector set | **`godigi.vote/vectors/1`**, **`godigi.vote/proofs/1`** | implementers, normatively | **MINTED 2026-12-09** — `verifier/VECTORS.md` §1.4 |
| the specification (`verifier/SPEC-1.91.md`) | **`godigi.vote` verifier specification, edition 1** | institutions; this is the one an outsider cites | **DECIDED 2026-12-09**, applied |
| the credential library (`credential/`) | **`godigi.vote` credential library** | engineers, including reuse outside elections | **DECIDED 2026-12-09**, applied — the cost is paid in its README's first line |
| the system / the service | **`godigi.vote`** | an operator, a buyer | **DECIDED 2026-12-09** — it is also `NOTICE`'s first line now |
| the published repository and its hosting organisation | **`godigi-vote/verifier`** | **the citation path, so it is the most-read name of all** | **DECIDED 2026-12-09** — the organisation is not created yet |

**NAMING THE VERIFIER AFTER ITS MAKER IS THE CONVENTION HERE, not a concession.** The two independent
verifiers this project reads are identified by their organisations — MITRE's and AU-HC's — and the
comparison a reader wants to make is *"these three implementations agree on this record"*. **What the
brand may never name is the FORMAT:** `docs/eu/` names no country and no institution, `doccheck`
enforces it, and the verification fact's signed bytes carry a format version and **no producer
field** — checked 2026-12-09. **A branded implementation emitting a brand-free fact is what makes a
second implementation possible at all.**

**What stays internal and unmapped:** `evote.lks`, `lks.evote`, the 17 `systemd` units, the 4 Postgres
roles. §1's two rules still hold in both directions — the internal id never appears outward, and an
external name never enters a package path, a unit name or a database role. **The vector-set
identifiers are the exception that proves the rule:** they looked internal because they live in
`verifier/`, and they were external all along, because a conforming reader must match them.

### 1.3.1 Does the brand need REGISTERING? Not for a hand-over — and here is the line

**Asked 2026-12-09:** *"do we need some trademark registering as well? these external identifiers are
the only 2 things that hold our code with the new brand."*

**First, a correction to the premise, because it matters for what has to be protected.** The two
identifiers tie the **artifacts** to the brand. **They do not carry title to anything.** Title runs
through [`THE-ASSIGNMENT.md`](THE-ASSIGNMENT.md) to `NOTICE`'s copyright line and
[`../LICENSING.md`](../LICENSING.md)'s holder row, which name a **legal person** and not a brand —
and that is the separation working as intended: **on a hand-over the holder line changes and
`godigi.vote/vectors/1` does not.** Which is the whole reason the identifier was rooted at a domain
rather than at a company.

**Second, the registration question, and the shape of the answer is NOT VERIFIED AT FIRST HAND HERE
— it is the general EU shape and an attorney's half-hour would settle it.** The EU is a
**registration-first** system: there is no common-law mark arising from use as in the United States,
and an unregistered sign gets only narrow protection — unfair competition, and EUTMR Art. 8(4) for
signs of **more than local significance**. **So without a registration what exists is the domain, the
two identifiers, and goodwill.**

**That is enough to USE the name and enough to HAND IT OVER. It is not enough to STOP anybody.** The
decision rule, given §1.1 found a crowded `go-digi*` family:

- **A hand-over at a reasonable price → do not register.** The receiver gets the domain, the
  identifiers, the repository and the assignment chain, and can register it themselves if they want
  teeth. Paying for a right in order to transfer it unused is spending on the buyer's behalf.
- **Register only if the name is to be DEFENDED** — years of selling services under it — **or if the
  registration is meant to be part of the price.**
- **Either way the fees are not checked here.** EUIPO's and `Patentu valde`'s current schedules are a
  five-minute read and no number should be quoted from memory.

### 1.3.2 The four names, DECIDED 2026-12-09 — *"I have no objections to these identifiers. they seem reasonable."*

**ALL FOUR ARE DECIDED**, on the proposals below and with the costs each one names. **They are
applied as of 2026-12-09** — see §1.4 for what applying them touched and what it found.

| | proposal | why, and what it costs |
|---|---|---|
| **the system / the service** | **`godigi.vote`** | the domain *is* the product name, which is what his own sentence implied. Nothing to check that §1.1 has not checked |
| **the verifier** | **`godigi.vote verifier`** | **decided 2026-12-09.** The convention here — MITRE's and AU-HC's are named for their makers |
| **the specification** | **`godigi.vote verifier specification`, edition numbered OURS** | §2 forbids the mark in a name and permits *"implements the ElectionGuard 1.91 specification"* in prose, so the title is brand + generic noun and the target is named descriptively beneath it |
| **the credential library** | **`godigi.vote credential`** | keeps the hand-over bundle whole, and **costs reuse** — see below |
| **the published repository and hosting organisation** | **`godigi-vote/verifier`** | **checked 2026-12-09, and this is the row with a finding in it** |

**THE SPECIFICATION MUST NOT INHERIT SOMEBODY ELSE'S VERSION NUMBER, which is a trap this project
already has the facts to avoid.** [`../verifier/SPEC-1.91.md`](../verifier/SPEC-1.91.md) §1.1
established that **"1.91" is MITRE's VERIFIER version against the 1.0 specification** — not a document
anybody failed to find. So `1.91` names **what our specification targets**, never **which edition of
ours it is.** A title of the shape *"the 1.91 specification"* would quietly claim to be the official
one, which is the `ElectionGuard-approved` failure §2 forbids in a different costume. **Proposed
shape:**

> **`godigi.vote` verifier specification, edition 1**
> *the verification duties for an election record in the ElectionGuard 1.91 shape*

**THE CREDENTIAL LIBRARY IS THE ONE PLACE WHERE THE BRAND COSTS SOMETHING, and it is worth saying
before the name is chosen.** Its value is **reuse outside elections** — it is on
[`../LICENSING.md`](../LICENSING.md)'s list of reusable parts, and it is an RFC 9474 blind-signature
implementation with no election-specific dependency. **A `.vote`-branded name reads election-specific
to exactly the audience that would reuse it**: a ticketing or metering team searching for blind
signatures will not look twice at something called `godigi.vote credential`.

- **Keep it in the family (recommended)** — the hand-over bundle stays one list, and the reuse
  audience arrives through the specification anyway. **The cost is paid in the README's first line**,
  which must say it implements RFC 9474 and depends on nothing in this system.
- **Give it a neutral name** — better for reuse, and it **splits the bundle**: a second name to own,
  check and transfer, for a part that earns nothing today.

**THE REPOSITORY NAME IS THE MOST-READ NAME IN THE PROJECT**, because a citation is a path. Checked
2026-12-09 by asking the hosts directly: **`godigi-vote` is free on GitHub and on Codeberg**, as is
`godigivote`; GitLab answers a redirect to sign-in for both present and absent names, so it says
nothing either way. **And the bare `godigi` is ALREADY TAKEN on GitHub and on GitLab** — which is
§1.1's crowded `go-digi*` family turning up in the one register that answers an automated question.
**So the `.vote` part is load-bearing in the organisation name and not decoration**: `godigi-vote`,
with the first repository called `verifier`, giving the citation **`godigi-vote/verifier`**.

**THE RELEASE NUMBER FOLLOWS THE SAME RULE, decided 2026-12-09: `godigi.vote 1.2.0`.** The old
`1.91.01` led with **MITRE's verifier version against the 1.0 specification**, which is the defect
§1.3.2 fixed in the specification's title. **And because ElectionGuard itself has released 1.0 and
1.1, a bare *"1.2"* reads as the next version of theirs** — so the number is never written without
the brand in front of it, and what it targets is stated in words. `delivery/README.md` holds the
scheme.

**AND ONE RULE THAT COSTS NOTHING TO SET NOW AND IS EXPENSIVE TO SET LATER: one written form.**
**Lowercase `godigi.vote`, in prose and in identifiers alike.** A brand written three ways is three
brands; the format identifiers minted in §1.3 are already lowercase, and matching them means the name
is never transliterated between a document and a file. **The organisation name is the single
exception, and only because a dot is not allowed in one.**

### 1.4 APPLYING THE NAMES, 2026-12-09 — what it touched, and the two gaps it exposed

**The titles were the first thing to change, and one of them was a RULE VIOLATION rather than a
cosmetic matter.** `verifier/SPEC-1.91.md` was titled *"ElectionGuard 1.91, written down"* — **the
mark in a document's name, which §2's own "not permitted" column forbids** — and the document
publishes. Four titles now lead with the brand and name the mark descriptively beneath it:

| file | now |
|---|---|
| `verifier/SPEC-1.91.md` | *`godigi.vote` verifier specification, edition 1* |
| `verifier/README.md` | *the `godigi.vote` verifier* |
| `verifier/VECTORS.md` | *the `godigi.vote` conformance vector set for 1.91* |
| `publication/PUBLIC-README.md` | *`godigi.vote` — a verifier for ElectionGuard 1.91 records…* |

**AND §2's DISCLAIMER RULE WAS BEING MET IN ONE FILE OUT OF TWENTY.** *"Wherever the mark appears,
carry the disclaimer"* — and of the **20 published documents that name ElectionGuard**, the statement
appeared only in `web/site/index.html` and in this file. **`NOTICE` did not mention trademarks at
all.** It does now, and that placement is the fix rather than a convenience: **Apache-2.0 §4(d)
requires a redistributor to carry `NOTICE`**, so the statement travels with every copy instead of
living on a page somebody may never load. The five published documents where the mark is most
prominent carry a one-line footer as well.

**So the rule now has a meaning that can be satisfied**, which *"wherever the mark appears"* did not:
**`NOTICE` for every copy, the published front page, and a footer in any document whose title or
headline uses the mark.**

### 1.5 WHERE THE INTERNAL ID REACHES PUBLISHED BYTES — swept 2026-12-09, and the rule needed refining

**Every string literal in the 503 published files was searched for the internal id.** The result
splits three ways, and **the first class is the reason §1's rule needed a sentence added to it.**

**1. CODE CITATIONS — legitimate, and about sixty of them.** `src/lks/evote/verifier/Hash.java`,
`java -cp out lks.evote.log.Dump`, `lks.evote.witness.CheckStatement`. **A specification that tells a
reader which file implements a clause is doing its job**, and §1's *"the internal id never appears in
outward-facing material"* was written about **naming the product**, not about citing the code. **Both
readings matter, so the rule now says which it means:** the internal id may be *cited*; it may not be
used as a *name for the thing*.

**2. MATCH-ME IDENTIFIERS — the expensive class, and one is still open.** A value an outsider's
software must compare against ours:

| | state |
|---|---|
| the two vector-set `format` values | **re-minted** to `godigi.vote/vectors/1` and `godigi.vote/proofs/1` — `verifier/VECTORS.md` §1.4 |
| the SD-JWT VC **credential type** a wallet and a relying party match on — `Request.java`'s `ELIGIBILITY_VCT` | **RE-MINTED 2026-12-09** to **`https://godigi.vote/credential/eligibility/1`**, from `urn:evote:eligibility:1`. **The draft check found a defect, not just a branding question** — see below |

**THE `vct` WAS ALSO WRONG ON ITS OWN TERMS, which the draft check found and the brand question only
led to.** **draft-ietf-oauth-sd-jwt-vc-28** (30 November 2026) requires a `vct` to be *"a
Collision-Resistant Name as defined in Section 2 of RFC 7515"* — and **RFC 7515's own example of one
is a name under a domain the issuer controls.** `urn:evote:eligibility:1` used a **made-up `urn:`
namespace identifier**, registered with nobody, which is the opposite of collision-resistant. **So
the new value is more conforming and not merely better branded.**

**Two things the `https` form buys, and one obligation it creates.** The draft says that *"if the
type is a URL using the HTTPS scheme, Type Metadata might be retrievable from that URL, and it is at
the consumer's discretion whether to attempt to retrieve"* it, with an optional `vct#integrity` hash
over that document. **So the type can grow metadata later without changing the identifier** — and
**the domain is now part of the credential type**, exactly as `verifier/VECTORS.md` §1.4 says of the
format identifiers. **One task falls out of it, due when the page is served:** that path must either
carry Type Metadata or carry nothing — **what it must not do is answer a metadata fetch with a
hosting provider's placeholder page**, which is what `godigi.vote` serves today.

**Ran when it was re-minted:** `credential/build.sh` — **98 checks, 0 failures**, and `WalletTest`'s
**81 checks, 0 failures**. The type is compared as an opaque string everywhere, so nothing parsed the
old scheme. **`PID_VCT` is untouched**: `urn:eudi:pid:1` is the EUDI framework's identifier and not
ours to mint.

**3. REPRODUCE-ME CONSTANTS — and the recommendation here is the opposite one, deliberately.**
`docs/CROSS-LIST-PROOF.md` derives its anchors from the seed `"evote.lks cross-list anchors v1"`.
**Nobody has to recognise a seed; they have to reproduce values from it** — so it carries no brand
obligation, and re-minting it would change every derived anchor and cost a regeneration plus a
re-verification for a cosmetic gain. **Leave it.** Its own `v1` means a future change is already a
versioned one if it is ever wanted.

**THE DISTINCTION IS WORTH KEEPING, because it is what makes this cheap:** an identifier that
outsiders must **match** gets the brand; a constant they merely **reproduce** does not. The same
reasoning parks the remaining cosmetic hits — the demonstration fixtures' labels
(*"evote.lks demonstration record"*, regenerating them costs a record build), the benchmark message in
`web_client/index.html`, `evote-web-client` in a `package.json`, and the example hostname
`web.evote.lks` in `docs/THE-IDENTITY-APP.md`. **None is load-bearing; all are cheap whenever the
files are next touched.**

## 2. ElectionGuard — what may be said, and what may not

**Microsoft's Trademark and Brand Guidelines govern this regardless of registration status**, and
registration status itself **could not be established** — the trademark registers refused automated
access ([`PATENT-LOOK.md`](PATENT-LOOK.md) §7).

| permitted | not permitted |
|---|---|
| *"implements the ElectionGuard 1.91 specification"* | **the mark in our product, company, domain, repository or social-account name** |
| *"produces an ElectionGuard-shaped election record"* | *"ElectionGuard-certified"*, *"ElectionGuard-approved"*, *"official"* — none of which anybody has granted |
| *"compatible with"* / *"interoperable with"*, which the guidelines expressly allow | logos, icons, or any brand asset |
| naming it in prose, documentation and specification text | **implying affiliation, endorsement, support or partnership** |

**Wherever the mark appears, carry the disclaimer:**

> ElectionGuard is a trademark of Microsoft Corporation. This project is not affiliated with,
> endorsed by, or supported by Microsoft.

**And do not lean on the association rhetorically.** [`THIRD-PARTY-INTERESTS.md`](THIRD-PARTY-INTERESTS.md)
§3.2 records that **no public instrument grants ElectionGuard implementers a patent licence.** Being
loud about a relationship we do not have, while holding no licence, is the worst available footing.

## 3. eParaksts and LVRTC

**No published third-party branding policy was found** ([`PATENT-LOOK.md`](PATENT-LOOK.md) §7), and
what exists is partner integration documentation — which implies **naming it is governed by a partner
agreement rather than a public permission.**

- **Permitted today**: descriptive statements in documentation — *"integrates with eParaksts mobile as
  an identity provider"* — which is exactly what [`EPARAKSTS.md`](EPARAKSTS.md) does.
- **Not permitted**: the mark in a product or company name; any suggestion that LVRTC has reviewed,
  approved or supplied anything.
- **Before any commercial material names it, ask.** The question is drafted at
  [`PATENT-LOOK.md`](PATENT-LOOK.md) §8.

## 4. The EUDI wallet, the EU, and a trap specific to it

**"Conformant" is a status that is assessed, not a word a vendor may help itself to.** ARF v3.0.0
introduces a Functional Conformance Assessment Framework, and a **wallet-relying-party access
certificate** is something a registrar issues
([`THE-OBJECTIVE.md`](THE-OBJECTIVE.md) §3.3). Until then:

- **Permitted**: *"implements OpenID4VP and SD-JWT VC as specified in the Architecture and Reference
  Framework"*, *"tested against the European Commission's reference implementation"* — if it has
  been.
- **Not permitted**: *"EU-certified"*, *"EUDI-compliant"*, *"approved under eIDAS"*, *"a registered
  relying party"* before registration exists, or **the EU emblem**, whose use is separately regulated.
- **And do not describe a demo run as a wallet integration.** A test wallet is not a member state's
  wallet, which is the same rule `Attestation.evidential()` already enforces in the type.

## 5. Saeima, CVK, and institution names

- **Never in a product, company or domain name.** Latvian sources indicate a company name may not
  contain the name of a state institution; **the controlling article was not pinned**
  ([`PATENT-LOOK.md`](PATENT-LOOK.md) §7), so the safe rule is the strict one.
- **Permitted**: factual reference — *"for Latvian Saeima elections"*, *"reproduces CVK's published
  2022 results"*, which [`../tally/`](../tally/README.md) can say because it does.
- **Not permitted**: anything implying that CVK has adopted, endorsed, commissioned or reviewed this
  work. **CVK has not.**

## 6. The standing rule: a description replaces adjectives with checkable facts

**Raised 2026-11-20 against the phrase *"industry-leading research"*, and the objection generalises.**

**An unverifiable superlative costs more here than it buys**, for three reasons: it is the exact claim
shape [`WHAT-WE-VOUCH-FOR.md`](WHAT-WE-VOUCH-FOR.md) exists to refuse; a reader who spots one
unchecked adjective discounts the precise sentences beside it; and praising another party's work in
superlatives **reads as affiliation**, which §2 forbids.

**It was also not true as stated.** ElectionGuard is the most widely implemented E2E-verifiable
toolkit with published specifications — it is **not** the leading deployed system, and the research it
rests on is academic rather than industrial: the Benaloh challenge, homomorphic tallying, threshold
decryption, blind signatures, all attributed in [`PRIOR-ART.md`](PRIOR-ART.md). **The specification
itself is more modest than the phrase**: page 5 of the vendored documents says *"ElectionGuard is not
a complete election system."* **Inflating what the authors qualify is a bad look in front of anyone
who has read them.**

### The sentences that are approved because they are checkable

- *"Built to the ElectionGuard 1.91 specification."*
- *"Its election record is accepted by two independent third-party verifiers — MITRE's and Aarhus
  University's."* **This is the strongest sentence this project owns**, and almost nobody in the
  market can say it.
- *"Implements end-to-end verifiable voting as set out in the published research — the Benaloh
  challenge, homomorphic tallying, threshold decryption — and RFC 9474 blind signatures for
  eligibility."*
- *"Built against ElectionGuard 1.91 — the version both independent verifiers target, and for which
  no specification was ever published. We wrote the specification."*
- **Added 2026-11-23**: *"The specification's test anchors are reproduced by both independent
  verifiers' own hash functions, run over a published vector file of 26 cases that anybody can check
  in a second with a JDK."* **Checkable: `verifier/crosscheck/crosscheck.sh`, 17 checks and 0 failures
  from each, `verifier/VECTORS.md` §5.1.**

**What that fifth sentence must NOT be stretched into**, because the distance is small and the
difference is everything: it says **their code reproduces our anchors**. It does **not** say the
specification is correct, that they have reviewed it, that anything is conformant or certified, or
that a third party has **acted** — nobody at AU-HC or MITRE has been asked, told or involved, and
their software was run by us against our own values. **"Both verifiers accept our record" and "both
verifiers' hash functions reproduce our anchors" are two different sentences**, and the forbidden
shapes below include any passive construction that blurs them.

**The fourth one is better than any superlative**, because it is a claim about **our** work rather than
praise for somebody else's.

### Forbidden shapes, listed so they are recognised

**"industry-leading", "military-grade", "unhackable", "bank-grade", "fully verified", "certified",
"audited" (until one has been), "trusted by"** — and **any passive construction that implies a third
party acted when none did.**

### And two guardrails from decision 58.3, which bind every description

- **Not that our record is *"verified against a specification"*.** It is verified **by two independent
  programs**, which is a different and in some ways stronger claim —
  [`THIRD-PARTY-CHECK.md`](THIRD-PARTY-CHECK.md) is where it is made.
- **Not that a verifier of ours adds independence to our own record.** It shares our reading and, at
  1.91, our ancestry.

## 7. Not established

- **Our own product names.** §1 holds the constraints and no name.
- **Whether "ElectionGuard" is a registered mark**, and in which classes.
- **The controlling Latvian provision** on institution names in company names.
- **Whether LVRTC requires an agreement** before a commercial product names eParaksts — §3, and the
  question is drafted.
