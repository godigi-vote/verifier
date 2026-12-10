# The election manifest — the normative format

**Decision 61, 2026-11-19; written 2026-11-20.** The manifest is the document that says **what the
election is**. It is an ElectionGuard 1.91 `manifest.json`, and this specification exists because
**no 1.91 document defines one** — `verifier/SPEC-1.91.md` §7 item 2 is that gap, and §6.1 records
that **neither third-party verifier binds the manifest to the record's base hash at all.**

## 1. What it gives, and what is deliberately NOT in it

**What it gives**: the jurisdictions, the contests, the selections, the election type and the period.
Enough that a reader can interpret a published result without asking anybody what the election was.

**WHAT IS DELIBERATELY ABSENT — decision 61.1, and this is the clause most likely to be undone by
somebody trying to be helpful:**

| in | out |
|---|---|
| `geopolitical_units` — the jurisdictions | **the seat count per constituency** |
| `contests` and their `ballot_selections` | **the threshold** |
| `type` — it tells a reader how to INTERPRET | **any apportionment rule** |
| `start_date`, `end_date` | |

**The reason is not economy, it is entitlement.** Karlis: *"the verifier is not entitled to
aggregation or assigning the seats."* Seats and thresholds are **the law's** —
`count/Count.java` cites *Saeimas vēlēšanu likums*, which apportions them before any vote is cast —
and putting them here would put aggregation parameters **inside the object a verifier attests to**. A
verifier holding the seat count is a verifier somebody can ask about seats.

**So: the manifest says what the election IS. It does not say how the result is AGGREGATED.**

## 2. The jurisdiction level — and it used to point at nothing

**Every contest carries `electoral_district_id`.** Until 2026-11-19 `geopolitical_units` was emitted
as a literal `[]`, so **that reference resolved to nothing**: the record named a district it never
declared.

```json
"geopolitical_units": [
  { "object_id": "constituency-demo", "name": "Demonstration constituency", "type": "district" }
]
```

**The id is DERIVED, not a literal** — from the election definition's own constituency where there is
one (`record/Generate.districtId()`), because a hardcoded district is a district that is wrong for
every other election.

**Required**: every `electoral_district_id` appearing on a contest MUST be the `object_id` of a
declared unit, and every declared unit MUST be referenced by at least one contest. §5 is where a
verifier checks it.

## 3. The per-jurisdiction result index — and why it is ADDITIVE

**Decision 63.2 requires the signed result to be a structured list of per-jurisdiction results.**
`tally.json` therefore carries a `jurisdictions` index **beside** `contests`, never around it:

```json
{ "tally_id": "...", "name": "...",
  "jurisdictions": { "constituency-demo": ["contest-lists", "contest-cand-0-0", "..."] },
  "contests":      { "contest-lists": { "...": "..." } } }
```

**NESTING THE CONTESTS UNDER JURISDICTIONS WOULD BREAK BOTH THIRD-PARTY VERIFIERS.** Each reads
`tally.json` and each expects `contests` at the top level. **This is the same argument that ruled out
an XML parameters document** (`OPEN-QUESTIONS.md` question 61) and it applies here for the same
reason: the only independent verification this project has would stop working.

**An added key is safe, and that is measured rather than assumed**: AU-HC unmarshals without
`DisallowUnknownFields`, so unknown keys are dropped silently, and MITRE's loader reads only the
fields it names. **A reader wanting one jurisdiction's result joins `jurisdictions[d]` to
`contests[id]`**, deterministically and without interpretation.

## 4. What commits this document

**The content address of its bytes, and nothing cleverer** — `eu/VERIFICATION-FACT.md` §3.0 and decision
62.6. `roles/publisher` already addresses every published path as `H(0x00 || bytes)`, RFC 6962, so a
verification fact's `election` field **is** that address and covers **every field here**, including
ones that were empty before today.

**`manifest_hash` is a different thing and covers less.** `record/ManifestHash` hashes a *derived
tuple* — the spec version, then each contest's id, selection count and selection ids — with **no JSON
canonicalisation**, so `name`, the dates, `type` and `geopolitical_units` fall **outside** it. It is
what enters ElectionGuard's base-hash chain, and extending it to cover these fields was **considered
and deferred**: §7 says why.

**And §6.1 still stands: neither third-party verifier binds `manifest.json` to the base hash**, so a
manifest remains swappable for another of the same contest shape as far as *they* are concerned.
**Nothing in this document repairs that** — `UPSTREAM-REPORT.md` is the drafted and unsent report.

**AMENDED 2026-11-24: OUR OWN verifier binds it now, and the distinction is the whole of the
amendment.** `SPEC-1.91.md` §3.4 and §3.5 write the chain from the group parameters through the
manifest hash to `crypto_base_hash`, and `verifier/src` recomputes it — so on a record this project
produced, **a swapped manifest stops verifying here** while passing both of theirs. Two things are
unchanged: §6.1, because their step 1 feeds the chain a hardcoded manifest hash; and the scope of
`manifest_hash` itself, which still covers the derived tuple and not `name`, the dates, `type` or
`geopolitical_units` — §7's deferral stands, and what covers those is the content address of the
bytes.

## 5. What a conforming verifier must do

1. **Resolve every `electoral_district_id`** against the declared `geopolitical_units`, and require
   every declared unit to be referenced.
2. **Require `tally.json`'s `jurisdictions` index to name only declared units**, and to name all of
   them.
3. **Require every contest to appear under exactly one jurisdiction**, and the index to agree with
   that contest's own `electoral_district_id` — *the same fact stated twice*, which is the only reason
   checking them against each other establishes anything.
4. **Refuse to infer a jurisdiction** for a contest that has none. An unassigned contest is a result
   nobody can place.

**Implemented**: `verifier/src/lks/evote/verifier/Verify.java`, three checks, and **neither
third-party verifier performs any of them** — AU-HC's schema does not declare `geopolitical_units`
and MITRE's loader does not name it. `SPEC-1.91.md` §7.1.6 item 10.

## 6. Test anchors

**The negative one is the anchor that matters, and it is exercised.** Take a conforming record, drop
one contest from its declared district's index, and index it under a jurisdiction the manifest never
declared. A conforming verifier MUST report:

- **the undeclared jurisdiction** — check 2 fails;
- **the disagreement with that contest's own `electoral_district_id`** — check 3 fails;
- **and check 1 MUST STILL PASS**, because the contest was *moved* and not duplicated.

**That last line is the point of the anchor**: it is what distinguishes three independent checks from
one check written three ways.

### 6.1 And the binding's own negative anchor — EXERCISED 2026-11-24

**Take the demonstration record, rename one selection in `manifest.json` and change nothing else.**
`selection-list-0` became `selection-list-IMPOSTOR`, which is a manifest of the same *shape*
describing a different election. A conforming verifier MUST report, and ours does:

- **the structural check fails IN BOTH DIRECTIONS** — *"`contest-lists/selection-list-IMPOSTOR` is
  declared and was not counted"* and *"`contest-lists/selection-list-0` was COUNTED and is declared
  nowhere"*. One direction alone would have missed a rename;
- **§3.5's binding fails** under `--ours`, and reports a **finding** without it, because a manifest
  hash that is not ours is either a substitution or another producer's scheme and a record does not
  say which;
- **and §3.4 MUST STILL PASS.** The published `manifest_hash` is bound to the base hash and the base
  hash to every challenge, so **the number is not what moved** — which is exactly how the verifier
  knows the file was the thing substituted.

**The last line is this anchor's point too.** A check that failed everywhere on a tampered record
would say nothing about *what* was tampered with.

## 7. What this specification does not yet cover

- **No signature.** Decision 61 calls for a signed fixed-layout statement over this document's digest.
  `roles/manifest` **holds no signing key by design** (`service/db.js`: *"this service holds no signing
  key"*), so this is the same custody question as a verification fact's key, under question 46's rule
  that a software keystore on the same host is not an HSM. **Sealing today is a hash plus a one-row
  database constraint plus refusal to start.**
- **`ManifestHash` is NOT extended, deliberately — and it departs from decision 61, which asked for
  it.** 62.6 removed the need: a fact's `election` digest covers the bytes, so the new fields are
  committed without it. §6.1 removed the other benefit: extending it buys no third-party binding.
  **What it would still buy is our own base hash committing to the jurisdictions; what it costs is
  moving every existing record's base hash.** Recorded as a reversible judgement, not a decision.
- **`parties`, `candidates` and `ballot_styles` are still `[]`.** They are ElectionGuard fields that
  exist and are empty, and populating them means **writing candidate names**, which is question 63's
  sample-data work and not this document's — the records are marked `SYNTHETIC` precisely so that
  invented names are never mistaken for real ones.
- **One jurisdiction per record is all that has been exercised.** The format admits several and
  nothing has produced one. **Ragged jurisdictions are unhandled everywhere** — the same gap
  `CROSS-LIST-PROOF.md` §10 names, where the guard bound is taken from the first list and the rest
  must match.
- **What happens to a jurisdiction below question 19's anonymity floor.** Decision 63.2 makes the
  disclosure set the election owner's call after aggregation, so **a per-jurisdiction result may
  legitimately never be published** — and then a fact about it is a signature nobody outside can test.
  `eu/VERIFICATION-FACT.md` §4 carries that consequence; nothing here says how the manifest should
  describe a jurisdiction whose result is withheld.
