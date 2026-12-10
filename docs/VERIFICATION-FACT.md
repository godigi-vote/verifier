# The verification fact — the LATVIAN PROFILE

**The format is not here any more.** The signed bytes, the derivation of every part, the comparison
rule and the duties of a conforming verifier are
[`eu/VERIFICATION-FACT.md`](eu/VERIFICATION-FACT.md), which names no institution and no national
trust service. **This document is one deployment's answers to the questions that one leaves open.**

**Split 2026-12-05**, at Karlis' instruction: *"we need to offer real generic version, and have our
Latvian part aside… and we will need the webpage to have separate topics on each, so that it is clear
this system may be used for almost any democratic election, including Latvian. and for Generic
description we need to put the limitations we found during our work."*

**Why this one and not the other four mechanism specifications.**
[`eu/THE-JURISDICTION-PROFILE.md`](eu/THE-JURISDICTION-PROFILE.md)'s opening table counted them:
`PHASE-STATEMENT.md` names a country **0** times, `MANIFEST-SPEC.md` **1**, `LOG-SPEC.md` **2**,
`CROSS-LIST-PROOF.md` **3** — and this one, before the split, **about fourteen.** The reason is
structural rather than careless: **a fact is something an ORGANISATION signs, and the signing
organisation had been written in.**

**AND IT RESTATES NONE OF THE BYTES, deliberately.** `eu/README.md`'s rule is that a copy drifts: a
profile repeating the 250-byte table would eventually disagree with it, and the disagreement would be
found by somebody implementing from the wrong one. **If you want the format, follow the link. If you
want Latvia's answers, they are below.**

---

## 1. Who the collecting authority is — CVK

**The generic §1a names a role: the party that receives verified results, compares them, registers
them and decides the total.** In Latvia that is **CVK**, and Karlis' own description is what the
generic section was written from:

> *"CVK as a super-contractor does not have many options than to trust the actual verifiers, so it
> gathers the result-sets and the documents, compares them and registers the signed documents as
> facts for making informed decisions about total result."*

**Two consequences that are facts about CVK rather than about the format:**

- **CVK combines the digital counts with the in-person ones PER CONSTITUENCY and apportions seats
  there** — which is why the generic §3.3 requires the results blob to carry a structured
  per-jurisdiction list, and why a fact made today commits to counts with no jurisdiction level in
  them. That is question 61's work and the generic §7 lists it.
- **The seats, the threshold and the ordering are CVK's**, applied to the digital counts **combined
  with the in-person results, which arrive later** and supersede a digital ballot. **So a fact is a
  statement about one input of two**, and the second does not exist when the fact is made.

**What is NOT established:** that CVK would accept a fact, register one, or treat agreement between
facts as anything. Nothing in this project has been shown to CVK, and
[`THE-MARKET.md`](THE-MARKET.md) §5 records that the procurement door is closed by a Cabinet
decision. **This section describes a deployment that does not exist.**

## 2. The trust services — LVRTC, and what is actually checked

**The generic §3.6 and §5a require two things of a jurisdiction and answer neither:** a granted
qualified timestamp service, and a qualified signature or seal a legal person can hold. **Latvia's
answer to the first is yes and VERIFIED; to the second it is NOT ESTABLISHED HERE.**

[`EPARAKSTS.md`](EPARAKSTS.md) §5 establishes that the **Latvian trusted list carries granted QTST
timestamp services from LVRTC**, validatable against the LOTL with **no contract and no account**. So
a qualified timestamp over a fact's 250 bytes fixes when it existed, by a third party, with legal
standing.

**WHETHER A LATVIAN LEGAL PERSON CAN HOLD A QUALIFIED SEAL IS NOT ESTABLISHED IN THIS REPOSITORY, and
an earlier version of this paragraph said it was.** It cited `EPARAKSTS.md` §4 for the claim. **That
citation was wrong twice over** — corrected 2026-12-05: the sentence about a *juridiskā persona* is in
**§3**, and it says a legal person may be **a relying party with a contract**, which is a different
thing from holding a seal. A qualified electronic **seal** is its own eIDAS instrument and nothing
here has checked whether LVRTC issues one.

**What that costs the delivered document of §5a: nothing yet, and here is why.** A qualified
signature by a **natural person** has the legal effect of a handwritten one, and an organisation
signs through whoever represents it. **So the delivered document can be signed by a representative's
own qualified signature** and still bind the organisation — a seal would be tidier and is not
required. **What a deployment must check for itself is whether its own law accepts that for the
document in question.**

**AND THE HONEST LIMIT, which `EPARAKSTS.md` §5 states of itself: the validation path is established
on paper and has never been executed here.** No EU DSS run, and the concrete OCSP, CRL and TSA
endpoints are not yet enumerated from certificate extensions. **So Latvia's answer to the generic
requirement is "available", not "demonstrated".**

## 3. The register — the transparency log this project already runs

**The generic §4a recommends appending each fact's digest to a witnessed append-only log** so that a
reader can establish nothing was dropped, and leaves the choice to the deployment.

**Latvia's answer is that the log exists**: `LOG-SPEC.md`'s log, witnessed by **five** with a quorum
of three (decision 38 and README decision 35). So the recommendation costs nothing here, and the
signed tree head also supplies the free half of the generic §3.6's timestamp problem.

**What it still does not give**, unchanged from the generic text: that every fact anybody *made* was
registered. A verifier whose fact is refused registration is outside the log's guarantee, and the
only defence is that it can publish its own.

## 4. What a Latvian deployment would still have to decide

- **Whether the register is one log or one per constituency.** A national result assembled from
  several records needs a fact per record, and a missing one is a hole in the total rather than in a
  part.
- **Who holds a verifier key.** For MITRE's and Aarhus University's verifiers that is a conversation
  nobody has had; for ours it is decision 62.5's answer that the signer is an organisation holding a
  key, and `verifier/` holds none by design.
- **And the combination rule itself**, which is the largest gap in the generic §8 item 3 and is a
  matter of Latvian electoral law rather than of this format.

---

## Where everything else went

| what you want | where it is |
|---|---|
| the 250 signed bytes, and every digest's derivation | [`eu/VERIFICATION-FACT.md`](eu/VERIFICATION-FACT.md) §§2–3 |
| comparing two facts | that document, §4 |
| what a conforming verifier must do | that document, §5 |
| the delivered document, and why it is a second artifact | that document, §5a |
| test anchors | that document, §6 |
| what the format does not cover | that document, §7 |
| **the limitations found while building it, gathered in one place** | that document, **§8** |
| the implementation | `verifier/`'s `Fact` and `Facts`, decision 62.5 — it produces the bytes and signs nothing |
