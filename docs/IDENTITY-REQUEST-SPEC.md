# The identity request — normative

**Written 2026-11-21**, as item 5 of [`THE-OBJECTIVE.md`](THE-OBJECTIVE.md) §3.4's build list, and it
is not housekeeping.

**ARTICLE 5b(2) AND (3) OF THE eIDAS REGULATION AS AMENDED MAKE THIS DOCUMENT AN ARTIFACT RATHER THAN
A COURTESY.** A registered relying party declares its intended use *"including an indication of the
data to be requested"*, and then *"shall not request users to provide any data other than that
indicated"*. So the declared list is a published commitment, and **writing it down is how we found out
whether our request was minimal.** §3 is the part that changed because of the writing.

**What this specifies**: what the identity step asks an EU Digital Identity Wallet for, what a verifier
MUST check before believing it, and what MUST NOT be kept afterwards. **A third party should be able
to implement or audit the identity step from this document without asking us**, which is the standard
[`PHASE-STATEMENT.md`](PHASE-STATEMENT.md) sets for a document in this repository.

**Implemented by** `credential/src/lks/evote/credential/wallet/` and `WalletIdentity.java`, checked by
`WalletTest` — 55 checks, 0 failures as of 2026-11-21.

## 1. Two facts, three authorities

**`Identity`'s rule is that an attestation *"carries the first fact and never the second"***, and the
wallet does not change it — it adds a third holder of a fact:

| fact | who attests it | where it lands |
|---|---|---|
| **of voting age** | the wallet, from a PID or a proof-of-age attestation | `Identity.Attestation.ofVotingAge()` |
| **may vote in this election** | **the register** — citizenship, residence and legal capacity, which no identity provider knows | `Roll`, or §7's attestation |
| **this device holds the credential** | the holder's own key, via key binding | §5 duty 7 |

**The identity step MUST NOT determine eligibility**, and no implementation may infer it from an age
fact or a nationality. That is question 17's answer and it is a correctness rule, not a privacy
preference: treating an age assertion as eligibility **enfranchises the wrong people.**

## 2. The declared attribute list — normative

**An implementation MUST request exactly these and MUST refuse a presentation carrying anything
else:**

| claim | type | from |
|---|---|---|
| `age_equal_or_over` | an object of threshold → boolean, **whose members are disclosed individually** | PID, or a proof-of-age attestation |
| `election` | string, an election scope id | the register's eligibility attestation (§7) |
| `eligible` | boolean | the register's eligibility attestation (§7) |

**That is the whole list.** `Request.DECLARED` is its implementation and `WalletTest` asserts its
size, so the list and the code cannot drift apart silently.

## 3. What MUST NOT be requested, and the second one is the interesting half

**MUST NOT**: `family_name`, `given_name`, `birth_date`, `portrait`,
`personal_administrative_number`, or any other PID attribute.

**AND MUST NOT: `nationalities`** — even though it is mandatory in the PID and available for the
asking. **Citizenship is an input to eligibility, and eligibility is the register's fact (§1).**
Requesting an attribute this layer may not act on would enlarge what we hold and **change no decision
we are entitled to make**, which is minimisation theatre rather than minimisation.

**THE CONSEQUENCE IS NORMATIVE AND MUST NOT BE WORKED AROUND.** `Roll.claim(String personasKods)` is
keyed on an identifier; **a wallet identity carries none**, so no register lookup can be made from it.
An implementation MUST NOT reintroduce an identifier request in order to restore that lookup **without
reopening question 17** — the whole point of this scope is that the identifier is not collected.
`WalletIdentity.NO_LOOKUP` is the sentence to quote when something tries.

## 4. The request

1. **Protocol**: OpenID4VP, remote, with a DCQL query. `response_type` MUST be `vp_token`.
2. **Format**: `dc+sd-jwt` (SD-JWT VC). **mdoc MUST NOT be required**, because a verifier needs one
   format and this one keeps the component JDK-only — [`THE-OBJECTIVE.md`](THE-OBJECTIVE.md) §3.4.
3. **Algorithm**: ES256 for signatures. An implementation MUST fix the accepted signature algorithm
   **in code**, MUST refuse `none`, and MUST NOT take the algorithm from the token's own header as
   permission. **For digests it MUST accept `sha-256` and `sha3-256` and no others** — the second
   because the Commission's own development PID issuer uses it, found 2026-11-21 by reading a
   published PID that a `sha-256`-only reader refuses outright.
4. **The nonce MUST be ours**, freshly generated per session, at least 256 bits. A nonce the relying
   party did not choose makes key binding prove nothing.
5. **The audience MUST be our own client identifier**, and MUST be checked on the way back (§5 duty 7).
6. A request MUST be answerable once. **A nonce MUST NOT be accepted twice.**

## 5. The verifier's duties — numbered, so an auditor can tick them

An implementation MUST, in this order, and MUST fail closed on any of them:

1. **Verify the issuer's signature** over the issuer-signed JWT, under a key obtained from a trust
   anchor the relying party configured — **never from the token's own claims about its issuer.**
2. **Refuse any algorithm but ES256**, `none` included.
3. **Check `vct`** against the expected attestation type.
4. **Check the validity window** — `exp` in the future, `nbf` not in the future.
5. **Match every disclosure to a digest** committed in the token. An unmatched **disclosure** is a
   failure. An unmatched **digest** is not: that is a claim the holder withheld, which is the format
   working.
5a. **Reconstruct STRUCTURALLY, and identify a claim by its PATH.** Disclosures nest: a real PID
   carries `age_equal_or_over` as an object whose only member is its own `_sd`, so the over-18 flag
   arrives as a disclosure named `18` **inside** it. An implementation MUST insert a disclosure at the
   level whose `_sd` committed it, MUST identify it as `age_equal_or_over.18`, and MUST treat a
   declared path as covering its descendants — **and not the reverse.** A flat reconstruction both
   loses the meaning and refuses the claim under duty 6.
6. **Refuse any disclosed claim outside §2's list** — Article 5b(3). A presentation carrying more than
   we declared MUST be refused rather than ignored, because **the quietest way to breach that article
   is to be given something and not notice.**
7. **Check key binding**: a key-binding JWT MUST be present, typed `kb+jwt`, signed by the key in the
   token's `cnf.jwk`, carrying **our** nonce and **our** audience, and an `sd_hash` that covers the
   presentation as received up to and including its final `~`. This is what detects a disclosure added
   or removed after the holder signed.
8. **Decide the age question monotonically.** An assertion at a threshold **at or above** the required
   age satisfies it; over-21 implies over-18. The reverse MUST NOT be inferred.
9. **Distinguish "cannot answer" from "no".** If no assertion at or above the threshold was disclosed,
   an implementation MUST signal unavailability — `Identity.Unavailable`, which is *"not a refusal of
   the person"* — and MUST NOT report `ofVotingAge == false`, which asserts something the presentation
   does not establish.
10. **Record provenance in the attestation**: the trust anchor, the threshold applied, whether key
    binding held. `Attestation.assurance()` carries it.
11. **Mark the result non-evidential unless the anchor is a production trust anchor.** A demo issuer
    verifies perfectly and is evidence about code and nothing else — question 13.

## 6. Retention — what MUST NOT be kept

**An eParaksts age scope returned a threshold fact with no identifier. A wallet presentation is a
signed document.** So:

1. A presentation MUST NOT be written to any log, file, database or trace.
2. A presentation MUST NOT outlive the call that verifies it.
3. The nonce MUST be deleted when used — **which is also the replay check** — and MUST expire
   otherwise. `WalletIdentity.NONCE_TTL_SECONDS` is 300.
4. No part of a presentation may be retained to key anything later. **If any of this stops being
   true, the unlinkability claim weakens quietly, which is how it would actually happen.**

## 7. The register's eligibility attestation, and the enforcement it loses

**The preferred architecture** — [`THE-OBJECTIVE.md`](THE-OBJECTIVE.md) §3.4 answer (b) — is that the
register **issues** an attestation (`election`, `eligible`) and we verify it, learning nothing about
who. An implementation MUST check the `election` claim against the election it is serving: **an
attestation for another election is a valid attestation and still the wrong answer.**

**AND IT MUST BE STATED THAT THIS LOSES SOMETHING.** `Roll.claim` *checks and marks in one call that
cannot be split*, which is where one-credential-per-voter is enforced. **A bearer attestation carries
the check and not the mark.** Until one of the following is chosen, this path MUST NOT be described as
enforcing one credential per voter:

- the register issues **one-shot** attestations and will not reissue;
- the register **marks participation at issuance** rather than at use;
- the relying party keeps a **spent list** keyed on something stable about the attestation — which
  reintroduces an identifier-shaped object and MUST be designed rather than assumed.

**This is question 17's business, and its wallet half was DECIDED on 2026-12-11 as the architecture
above — the register issues, and it marks participation AT ISSUANCE**, which is the second of the
three remedies listed here and the one question 17's own design already used. **Until a register
agrees to issue, this path still MUST NOT be described as enforcing one credential per voter**: what
changed is which remedy is chosen, not that one is in force.

## 8. What an implementation of this document may NOT claim

**Not registered, not conformant, not certified, not approved** — see
[`TRADEMARKS.md`](TRADEMARKS.md) §4. Relying-party registration is mandatory under Implementing
Regulation (EU) 2025/848 **from 24 December 2026**, and Latvia's registrar is not designated. **A demo
run is not a wallet integration.**

## 9. Open, and named rather than carried quietly

- **Where the age fact lives is UNCONFIRMED.** The current PID rulebook appears to have moved over-18
  to a separate proof-of-age attestation; **which instrument removed it was not established.**
  `Request.AGE_CLAIM` is the single place a correction lands.
- **Latvia's relying-party registrar** is unnamed.
- ~~**Question 17**, as above and in §3.~~ **DECIDED 2026-12-11**: the register issues the
  attestation and marks at issuance. **What stays open is nobody's to decide here** — whether a
  register will do it.
- **No conformance vectors are published BY us for this document** — though the implementation is no
  longer checked only against itself. **Amended 2026-11-21**: it verifies RFC 9901's published example
  against RFC 9901 Appendix A.5's key, and **a real EUDI PID against its pinned `x5c` certificate.**
  What remains unchecked is a presentation produced **in response to our own request**, which needs
  the Commission's verifier stack and a container runtime — neither available in the session that
  wrote this.
