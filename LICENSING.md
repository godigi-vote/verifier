# Licensing

**Decided 2026-11-19, question 59: a dual licence with Apache-2.0 as the open half — "for the time
being", and [`#what-can-still-be-changed`](#what-can-still-be-changed) says exactly what that means.**

| | |
|---|---|
| **the open half** | **Apache License 2.0** — [`LICENSE`](LICENSE), with the attributions in [`NOTICE`](NOTICE) |
| **the other half** | **commercial terms on request.** Not drafted; there is nothing to sell yet — and [the fee shape is SERVICES](#the-fee-shape--services-decided-2026-12-05), decided 2026-12-05 |
| **contributions** | **not accepted.** Open to use, closed to contribution — [and why](#contributions--not-accepted-decided-2026-12-05) |
| **copyright holder** | **SIA LK Solutions**, reg. **40203383781** — decided 2026-12-05 and **the written assignment is SIGNED and in force 2026-12-10 00:17:13 EET** ([`docs/THE-ASSIGNMENT.md`](docs/THE-ASSIGNMENT.md)). **No separate timestamp was applied**, decided 2026-12-10 — the second signature's instant is the in-force time, and the ordering that mattered is evidenced from the publication's end: `docs/THE-ASSIGNMENT.md`'s header. [Why, and what does not move](#decided-2026-12-05-the-sia-holds-the-economic-rights) |
| **authorship** | **Karlis Laganovskis.** Moral rights do not transfer; the company gains the licence and the invoice, not the credit |
| **written by** | not a lawyer. See [below](#this-was-not-drafted-by-a-lawyer) |

## Why Apache-2.0 and not MIT

**Because of patents, and this project had just finished writing down why.**
[`docs/THIRD-PARTY-INTERESTS.md`](docs/THIRD-PARTY-INTERESTS.md) §3.1: **MIT grants no patent
licence. Apache-2.0 does** — §3 grants one from every contributor, and §3's termination clause makes
a contributor who later sues over a patent lose their own licence.

**In a field where every dependency we have is MIT**, that asymmetry is the whole argument: inbound we
get copyright permission and no patent peace, and **outbound we can at least offer better than we
received.** For election software that somebody is asked to trust, offering a patent grant is part of
being trustworthy.

**Apache-2.0 also requires a `NOTICE` file to be carried downstream**, which is the mechanism that
closed the one licence obligation this project was plainly failing: AU-HC's copyright notice, owed
because `Eg.java`'s parameters and hash were transcribed from their source.

## What can still be changed

**Everything, today — and that is a fact about this repository rather than about the licence.**

**This repository has never been pushed anywhere.** No remote, no publication, no copy in anybody
else's hands. **So no grant has reached anybody, and the choice above costs nothing yet and can be
replaced outright.**

**What changes at the first publication, and it is worth understanding before that happens:**

- **A grant already made cannot be retracted.** Anyone who receives a version under Apache-2.0 keeps
  those rights to that version **permanently**, whatever this file later says.
- **Future versions can be licensed differently**, because the copyright holder may offer their own
  work on any terms they like.
- **So "we can change it later" is true forwards and false backwards.** Relicensing affects what
  happens next; it cannot recall what is out.

**The practical consequence: the decision that matters is the one taken immediately before the first
publication, not this one.** This file exists so that the repository is not *unlicensed* while the
work continues — which was the actual problem question 59 was raised about.

## Contributions — NOT ACCEPTED, decided 2026-12-05

**This project does not accept code contributions.** It is open to **use** and closed to
**contribution**, and that is a decision rather than a stage it has not reached yet.

**Karlis, 2026-12-05, when the alternative was put to him as a contributor agreement:** *"I am not
sure about invitation for collaboration. We have been working specifically to build the system
end-to-end. I imagine the collaboration would be on staging/testing/applications, but that does not
mean some collaboration to our repository."*

**What IS welcome, and it is the most useful thing anybody can send:** a report of a defect in the
specification, in the verifier or in the vector set. An issue or an e-mail. Not a pull request.

### Why this is the cheaper answer and not the lazy one

**A dual licence requires the copyright holder to hold all the copyright.** The commercial half is
only offerable in work he owns — so **the moment somebody else contributes without an agreement, the
commercial half stops covering the whole.** That was recorded here as *named and not solved*, with
the fix being a contributor licence agreement, an assignment, or a developer-certificate-of-origin.

**Refusing contributions solves it outright instead, and protects two things rather than one:**

- **The commercial half always covers the whole tree**, because there is never anybody else's
  copyright in it. No assignment, no CLA, no paperwork to administer.
- **AND THE EUPL-1.2 OPTION STAYS OPEN PERMANENTLY** — found 2026-11-20: **Apache-2.0 is not on
  EUPL-1.2's list of compatible licences**, so if a public tender ever requires the EUPL, the holder
  of **all** the copyright can simply *add* it as a third outbound licence. **An un-agreed
  contribution is exactly what takes that away**, so a closed door keeps an option that an open one
  spends.

**IT IS AN ESTABLISHED POSTURE AND NOT AN ECCENTRIC ONE.** SQLite is the obvious precedent: entirely
open to use, closed to contributions, and nobody reads it as unserious. For a project whose
publishable half is **a specification and a reference implementation of it**, a single author is a
feature of the artefact — `verifier/SPEC-1.91.md` attributes every clause, and a reconstruction with
mixed provenance would be worth less, not more.

### What this does NOT buy, said here so nobody is surprised by it

**Anybody may still fork this, use it and SELL it.** That is Apache-2.0 working as chosen, not a
collaboration anybody has to agree to — question 59 priced it deliberately: *anybody may take it,
including a vendor who sells it without us, and for a system whose claim is that it can be inspected
that may be the point rather than the cost.* Closing contributions changes who may put code **in**.
It changes nothing about who may take code **out**.

### And the collaboration that IS wanted is not a licensing question at all

**Staging, testing and applications live in the half that is not published** — `roles/`, `campus/`,
`delivery/`, and the sibling `epic.lks`. None of it is in
[`publication/include`](publication/include). So a collaborator there needs **access to unpublished
material, which is an agreement and not a licence**, and no change to this file serves it.

[`delivery/`](delivery/README.md) is already the mechanism: one self-contained archive per role, built
from a git ref, reproducible byte for byte, carrying `LICENSE`, `NOTICE`, this file and the role's own
specifications inside it. **That is how a role is handed to somebody to stage without handing them the
repository.**

**So the two kinds of openness are separable and can both be stated without contradiction: the
published half is open to use and closed to contribution; the unpublished half is closed to both and
reachable by agreement.**

## The fee shape — SERVICES, decided 2026-12-05

**Apache-2.0 permits anyone to use and sell this for free, so a fee has to attach to something the
open half does not give away.** [`docs/THE-MARKET.md`](docs/THE-MARKET.md) §8 records four shapes and
left both the shape and the boundary undecided, with a timing rule: **a grant already made cannot be
retracted, so the boundary is decided immediately before the first publication, not after.** This is
that decision.

| shape | taken? | why |
|---|---|---|
| **services** — integration, deployment, operation | **YES** | *"nothing; everything may be published."* It is the only row that costs the open half nothing, and the only one §9.7's corrected position supports: *"there is no product here. There are hours."* |
| **open core** — components never published | no | it would require drawing a boundary of withheld components **before** first publication, and the publishable set was chosen for reputation rather than for leverage. §9.7 settled that no component here is defensible: the Commission ships a free Apache-2.0 wallet stack, and the reader is *"a blog post, not a product"* |
| **attestation** — a certificate that a deployment is the audited system | no | *"makes us a certifier, with the liability that implies"* — and this project holds no audit, so the certificate would assert what `docs/TRADEMARKS.md` §6 forbids asserting |
| **hosted operation** — we run the log, the witnesses or the issuer | no | *"we become an operator, with uptime obligations"*, which a one-person company is the wrong shape for, and `docs/THREAT-MODEL.md` already says an operator we are is not an operator anybody should have to trust |

**SO THE OPEN-CORE OPTION IS CLOSED DELIBERATELY RATHER THAN BY DRIFT**, which is what the timing rule
exists for: after the first publication it cannot be reopened for anything disclosed, and leaving it
unanswered until then would have been the same as answering it this way without noticing.

**What is still true of the other half:** *commercial terms on request, not drafted.* A services
engagement is a contract about hours, and the first one is where that gets written — not here, and not
in advance of a client.

## No part of this is licensed separately — decided 2026-12-05

**One arrangement covers the repository, and the separation that the market needs is by NAME rather
than by TERMS.** Asked on 2026-12-05 for the parts that might carry their own licence — the verifier
and its specification, the EUDI wallet reader, the transparency log and its witnesses, the public
arithmetic, the identity stand-in — and the answer is that **none of them should.**

**Three reasons, in order of what they cost if ignored:**

1. **A dual licence is only offerable by whoever holds all the copyright.** Multiplying licences
   multiplies the one condition the whole arrangement rests on. One licence, one holder, one
   condition to keep true.
2. **[`docs/THE-MARKET.md`](docs/THE-MARKET.md) §9.7 already settled that the revenue is hours and not
   components** — *"there is no product here. There are hours."* Per-part licensing is infrastructure
   for a product business this project decided it is not running, and it would defend nothing: the
   Commission ships a free Apache-2.0 wallet stack, and `FUNDING.md` calls the log carve-out *"the
   weakest on merit… reinventing sigsum, and they would be close to right."*
3. **And the commercial reach is already available without it.**
   [`docs/TRADEMARKS.md`](docs/TRADEMARKS.md) §1 settled that *"the specification, the verifier, the
   credential library and the system are four products with four audiences"* — **four names, four
   audiences, one licence.** The market separation costs nothing legal.

**WHAT IS SEPARABLE IS PUBLICATION, AND THAT IS ALREADY BUILT.**
[`publication/include`](publication/include) is a declared, enforced list of three carve-outs, and
[`docs/FUNDING.md`](docs/FUNDING.md) §8.1's own words are that *"the reason the commercial half is
untouched by any of this"* is that a carve-out boundary is about **scope and never about licence.** A
subset can be published, funded or delivered without this file changing a word — and
[`delivery/`](delivery/README.md) already hands a role to somebody as a self-contained archive with
`LICENSE`, `NOTICE` and this file inside it.

**One technical fact that bears on how parts are offered, because getting it wrong invites a bug
report:** `log/`, `witness/` and `mirror/` are **one** licensable unit, not three. The witnesses and
the mirrors are written against the log and do not build without it (`tools/isolation.py`'s declared
table). `verifier/`, the wallet reader, `endpoints/src` and `tally/` genuinely do stand alone on a
JDK.

## Who holds the copyright, now that there is a company

**Raised 2026-11-20, when a SIA entered the picture, and it is not settled.** This file names
**Karlis Laganovskis** as the copyright holder. Latvian law does not leave that to assumption for
software:

> **`Autortiesību likums` 12. pants** — *"Ja datorprogrammu izstrādājis darbinieks, pildot darba
> uzdevumu, visas šādā veidā radītās datorprogrammas autora mantiskās tiesības pieder darba
> devējam"*

**Computer programs are the exception in that article and the exception runs against the author:**
where an ordinary work leaves the economic rights with its author, **a computer program written by an
employee on a work assignment carries them to the employer** — subject to whatever the contract says
instead.

**Why it matters here and did not matter last week: a dual licence is only offerable by whoever holds
all of the rights.** If the company becomes the grant beneficiary, the voucher applicant, or
otherwise the entity on whose assignment this code is written, **the commercial half may be the
company's to offer rather than his** — and the two must not be stated inconsistently in the same
repository.

**It is a choice before it is a risk.** A company can hold a grant, invoice and carry liability,
which may well be the better shape. **What must not happen is discovering the answer afterwards.**
[`docs/FUNDING.md`](docs/FUNDING.md) §6 holds the funding side of this, and §7 item 1 makes it the
first thing to settle.

### DECIDED 2026-12-05: THE SIA HOLDS THE ECONOMIC RIGHTS

**Karlis:** *"I believe we should put the SIA there. Because contract with the SIA is more a B2B act,
and it usually is valued higher. I see no reason to keep it personal at this point."*

**And the B2B argument is the stronger one, stronger than the reasoning this file had.** It answers
§9.7's *buyer problem* directly, which nothing else on the list did:
[`docs/THE-MARKET.md`](docs/THE-MARKET.md) records that *"the entities that most need help have
procurement that effectively excludes a sole trader"* and that *"the entities that can contract an
individual easily are the vendors, and a vendor hires rather than buys."* **A sole trader is the
shape the market excludes; a company is the shape it contracts.** The fee shape decided above is
**services**, and services are sold under contracts — so the holder and the revenue model now agree
instead of pulling apart.

**It also aligns the voucher rather than costing it.** The LIAA instrument requires a **merchant in
the Commercial Register**, so the applicant has to be the SIA in any case; and MK noteikumi Nr. 644
§55 requires the deliverables to be **the applicant's property** at final-report date. With the SIA
holding the rights those two conditions stop being in tension. Under the earlier arrangement they
were: a personal holder and a company applicant could not both satisfy §55.

**TWO THINGS THIS OBLIGES, and the first is not optional:**

**THE INSTRUMENT IS DRAFTED AND NOT SIGNED:** [`docs/THE-ASSIGNMENT.md`](docs/THE-ASSIGNMENT.md),
2026-12-05 — the clauses, a sole member's decision to sign beside it, the signing sequence, and the
answer on `eParaksts` (yes, **and apply a qualified timestamp**, because a signature proves who and
not when).

**NO LAWYER, decided the same day**, and the draft is written for that: the objection to signing in
two capacities protects other shareholders and creditors, and **a one-member company has neither**;
and a transfer between a sole member and his own company involves no payment. **What changed rather
than being dropped is that the document now STATES that no separate consideration is given** — *no
amount* and *no clause* are different things, and a blank field reads as an unfinished document to the
only reader who matters, which is somebody who is not us. `tools/doccheck.py` prints it as pending
before every document commit.

1. **A WRITTEN, DATED ASSIGNMENT FROM HIM TO THE SIA, covering the work that already exists.** 12.
   pants carries the rights to an employer **for work written on a work assignment** — it does not
   reach backwards. **This repository predates the company** (first commit 2026-11-09; the SIA
   entered the picture 2026-11-20), and most of it was not written on anybody's assignment. **So the
   article does not move what is already here; only an assignment does.** Without one the tree is
   split between two holders, which is the exact defect this section was opened to avoid — and a
   dual licence offered by either of them would then be incomplete.
2. **And the assignment must be dated BEFORE the first publication**, for *What can still be changed*'s
   reason: a grant already made cannot be retracted, and a grant made by the wrong holder cannot be
   tidied up afterwards.

**WHAT DOES NOT MOVE, and it is the part worth knowing because it is the project's actual asset:
authorship.** Latvian law transfers **mantiskās tiesības** — the economic rights. **Personal
(moral) rights stay with the author**, so *"the specification and the vector set make the AUTHOR
findable"* ([`docs/THE-MARKET.md`](docs/THE-MARKET.md)) is untouched by this: `verifier/SPEC-1.91.md`
is still his work, attributed to him, and the reputation it earns is his and not the company's.
**The company gains the right to license and to invoice. It does not gain the authorship.**

**AND ONE CONSEQUENCE STATED PLAINLY, because it is the cost side of a choice made for good
reasons:** an asset held by a company leaves with that company. If the SIA is ever sold, wound up or
passes out of his control, **the economic rights in this work go with it** — where a personal holder
keeps them whatever happens to any company. That is not an argument against the decision; it is the
thing to remember before the SIA is ever used for anything else.

**THE ANSWER TO *"do You see one?"* — no.** There is no reason to keep it personal that survives
contact with the fee shape. The one argument that looked like it pointed the other way, that
reputation attaches to a person rather than a company, turns out not to be a copyright question at
all: moral rights already handle it.

## What a grant would fix in place — and no grant is being pursued since 2026-12-03

**NLnet Restack is dropped** ([`docs/FUNDING.md`](docs/FUNDING.md) §1), so nothing external is fixing
anything in place today. **The rule is kept because it applies to the next open-deliverable fund,
whoever it is:** the deliverables a grant pays for must ship under an OSI-approved licence —
Apache-2.0 qualifies — and **they cannot then be withdrawn.** What such a fund forbids is being paid
to build a component and then not publishing that component.

**So a grant does not change the licence. It changes the date of the first publication** — and with
none in play, **that date is ours**, which does not make the decision smaller: this file's own point
is that the decision that matters is the one taken immediately before the first publication, and it is
no less irreversible for being unforced.

## This was not drafted by a lawyer

**The licence text itself is canonical** — [`LICENSE`](LICENSE) is the Apache Software Foundation's
own `LICENSE-2.0.txt`, fetched 2026-11-19 from `apache.org/licenses/LICENSE-2.0.txt`, **verbatim
except for the appendix boilerplate's copyright line, which the appendix itself instructs you to
fill in.** Nothing was typed from memory.

**What was not reviewed is everything else**: whether a dual licence is the right commercial
structure, whether the inbound MIT obligations are fully discharged by [`NOTICE`](NOTICE), and whether
the transcription question of §1.2 needs more than a notice. **Those are
[`docs/THIRD-PARTY-INTERESTS.md`](docs/THIRD-PARTY-INTERESTS.md)'s questions and they are still
open.**

**A first patent search HAS now been done — 2026-11-20, [`docs/PATENT-LOOK.md`](docs/PATENT-LOOK.md)
— and it changes nothing about this file.** It was a keyword pass by a non-lawyer, it draws no
freedom-to-operate conclusion, and `docs/BACKLOG.md` entry 1 still holds the second stage, now blocked
on an attorney rather than on search budget. **A licence is not a clearance**: Apache-2.0 grants the
patents *we* hold and says nothing about anybody else's. What the pass did establish is that
**no public instrument grants ElectionGuard implementers a patent licence** — so the asymmetry this
file is built on is real and unimproved.

## Files

| file | what it is |
|---|---|
| [`LICENSE`](LICENSE) | Apache License 2.0, verbatim |
| [`NOTICE`](NOTICE) | the attribution notice Apache-2.0 §4(d) requires, **and** the third-party notices we owe |
| this file | the dual arrangement, and what is still undecided |
