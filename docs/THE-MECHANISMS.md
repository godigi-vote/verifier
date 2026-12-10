# The mechanisms, enumerated — what this project built that a search found nothing on

**Why this document exists, and it is the only reason.**
[`PATENT-LOOK.md`](PATENT-LOOK.md) §12.2 records that a publication only becomes useful prior art if
it clears three evidential gaps — a provable date, findability, and **specificity**: *"prior art
defeats a claim only if it discloses the features; a repository of code discloses plenty, in a form
nobody maps onto claim language."* **This file is the specificity half.** It states each mechanism
concretely enough that a reader comparing it against a later patent claim can do so without reading
the implementation.

**WHAT THIS IS NOT, before anything else.** It is **not a patent claim** and asserts no priority —
[`PATENT-LOOK.md`](PATENT-LOOK.md) §11 decided not to file. It is **not an assertion that these are
novel**: `THIRD-PARTY-INTERESTS.md` §3.4's own words are that they *"are the parts a search is most
likely to find nothing on"*, which is a statement about a search and not about the art. It is **not a
clearance** — §4 of that file: *"Not that the project is clear of third-party patents. Nothing here
establishes that and no search was run."* And it is not legal advice;
[`WHAT-WE-VOUCH-FOR.md`](WHAT-WE-VOUCH-FOR.md) governs what this project claims.

**THREE, NOT FOUR.** §3.4 names *"the phase boundary bound to a tree size, the mirror tier split by
what it holds, the chunked receipt check"* — **and the cross-list guard proof is not among them.** It
is §4 here, disclosed deliberately and **labelled as an extension of somebody else's construction**,
because publishing it is what stops a later filing enclosing it. Each section ends with what the
mechanism does **not** establish, because a disclosure that omits the limits is a sales document.

---

## 1. The phase boundary bound to a tree size

**The problem.** An election has a closing instant, and *"a phase transition is an event, not a
moment"* ([`PHASE-STATEMENT.md`](PHASE-STATEMENT.md) §1). Anything that closes a channel by clock
inherits every dispute a clock has.

**The mechanism.** The authority signs a statement that the digital channel closed **at tree size
N**, and the question *was this ballot in before the close?* becomes **`leaf_index < N`** —
*"answerable by an outsider with no clock at all."* A quorum of witnesses then **co-signs the same
bytes**, which is what makes the close agreed rather than asserted.

**Concretely** (§2). Ed25519 over

    0x10 || version(1) || phase(1) || treeSize(8, big endian) || rootHash(32) || election(32) || H(logKey)(32)

— **107 bytes**, `version = 0x01`, and **187 bytes** for a supersession (`window_superseded`, §7.1),
with the phase at a fixed byte so the length is readable before the content. A witness co-signature is
`0x11 || witnessId(8) || those same 107 bytes`: *"the two leading bytes are load-bearing."*
`H(logKey)` is SHA-256 over the log's X.509 SubjectPublicKeyInfo, which makes it a statement about
**one log's** tree; `election` is the sealed manifest hash, so no statement replays into another
election. A verifier accepts only if the phase is `digital_closed`, the log key hash matches, the
authority's signature verifies, and the head it holds is **exactly** that tree size and root hash
(§5) — so *"a quorum over a close means a quorum had seen exactly that tree and no more of it, and
not one of them had to say what time it was."* Quorum is the client's parameter, 2-of-3 by default and
3-of-5 in the deployment: *"an authority that chose which witnesses count could agree a close with
itself"* (§6).

**Why it is not the obvious construction.** The obvious one — append the transition as a leaf — is
rejected by name, because a leaf is already defined as a submission.

**What it does not establish** (§§1, 4, 10): **not** that tree size N was reached at the hour the
commission declared — *"a co-signature attests what a witness saw and never when."* Openings are
**reserved and deliberately inexpressible**, because a statement about an opening would be *"a
timestamp wearing a tree size."* `in_person_closed` is conduct, not a mechanism, and witnesses refuse
it. And *"`authority` is a name and not evidence."*

**Implementation:** `witness/daemon/lks/evote/witness/PhaseStatement.java`, verified by
`CheckStatement.java`; published at `phase/digital_closed.txt` and `GET /close`.

---

## 2. The mirror tier split by what it holds

**The problem.** A voter's verification path and a recount's reproduction path want different things
from a replica, and serving both from one tier makes the expensive one compulsory.

**The mechanism.** Two roles, split by **what each holds** rather than by trust or by operator. A
**full mirror** claims *"I can reproduce the record"* and holds the leaves — about **12.3 MB** each at
a Rīga 1.91 ballot. A **hash mirror** claims *"I can prove what is in it"* and holds the ordered leaf
hashes, **32 bytes** each. *"That ratio — about 400,000 to 1 — is why one role became two"*
([`../mirror/README.md`](../mirror/README.md)).

**Why the split is the point.** *"The ballots are what make a national election frightening; the
verification path never touches them."* A receipt check is a statement about hashes, and so is a diff
between two copies — so **the tier every voter talks to is the cheap one**: about **650 MB at ten
million ballots**, where the leaves would be **123 TB**. Three full mirrors; **three hash mirrors at
minimum and nothing caps the number**, because a mirror cannot forge.

**And a separation that is part of the mechanism, not an operational note:** the mirror operator
**cannot be the log's operator** — *"the log knows when a voter cast and the mirror knows which chunk
they asked for, and one party holding both re-links them."*

**What it does not establish:** *"a hash mirror can serve every receipt check and every diff and can
reproduce nothing"* — that is the trade. A mirror *"can deny service or be caught, and that is the
whole of its power"*; the count is a **replication factor and not a quorum**. It does not make the log
redundant, and **a root cannot name a leaf**.

**Implementation:** `mirror/src/lks/evote/mirror/HashStore.java` and `LeafStore.java`, with the Merkle
arithmetic deliberately kept in `log/src/lks/evote/log/MerkleTree.java` and `MerkleVerifier.java` —
*"those two share no code on purpose."*

---

## 3. The chunked receipt check, where the chunk is the anonymity set

**The problem.** The obvious receipt check asks the log for an inclusion proof for the voter's own
leaf — and *"the question names that leaf to whoever answers, which is a voter-to-ballot link at the
network layer held by whoever runs the log"* ([`LOG-SPEC.md`](LOG-SPEC.md) §12).

**The mechanism.** The client asks instead for a **chunk**: a contiguous range of leaf hashes it
shares with everybody else in that range. **The chunk is the anonymity set.** Because a root cannot be
rebuilt from a subset, the chunk arrives with a **frontier** — the boundary hashes needed to rebuild
the root from the range — produced by a pre-order walk that emits a subtree hash for every node wholly
outside the range, nothing for a node wholly inside it, and splits a straddling node at the largest
power of two below its width. **The order is normative:** *"a verifier that sorted the frontier, or
consumed it backwards, would compute a different root — and would report a voter's good receipt as
missing."* The frontier is at most about **2·log₂(n)** hashes: **about 34 at ten million leaves, near
a kilobyte.**

**The client's order is normative too** (§12.2), and it is the part most easily got wrong: verify the
head's signature under a **shipped** key that *"must not be fetched"*; **then** rebuild the root from
chunk plus frontier and compare — *"a frontier with hashes left over is a failure, not merely a
different root"*; **only then** compare the leaf at the receipt's index against the receipt's
confirmation hash, **positionally and never by search**. *"A client that reorders these establishes
nothing."* One fetch carries head, chunk and frontier together, and **the head in that file is not
trusted** — which is why a mirror can deny service and cannot forge.

**The constant is a privacy parameter, not a tuning knob** (§12.4): **65,536 leaves**, which at 65
bytes a line is **4,259,840 bytes, about 4.06 MiB** — the largest power of two under the 5 MB budget.
*"A power of two is not cosmetic"*: an aligned chunk is a single subtree. **Changing it changes the
format.**

**What it does not establish** (§12.5): not that the record is complete; not that any voter checked —
*"a client that checks automatically is exactly what a tampered client would fake. This catches a
dishonest log; it cannot catch a dishonest phone."* And the anonymity set **is not zero**: whoever
serves chunks learns which chunk an address asked for, which is why the mirrors are somewhere other
than the log's operator.

**Implementation:** `mirror/src/lks/evote/mirror/Chunk.java`, `Chunks.java`, `ReceiptCheck.java`, and
`web_client/src/receipt.js`; `mirror/build.sh` asserts §12.1–§12.2 **over every range of every tree
to 24 leaves**, with four required rejections.

---

## 4. The cross-list guard proof — disclosed, and NOT claimed as novel

**Stated plainly, because the distinction is the honest part:**
[`CROSS-LIST-PROOF.md`](CROSS-LIST-PROOF.md) §5 says *"nothing new is invented here; the construction
is the specification's and only its input and domain separator differ"*, and ElectionGuard 2.1 §3.3.9
itself says such proofs *"are not described in detail in this specification."* **So this is an
extension, and it is disclosed for one reason: publication is what keeps a later filing from
enclosing it.**

**What it proves.** A Latvian voter may mark only candidates on the list they voted for, and this
*"makes that violation publicly detectable without decrypting anything"* (§1). The verifier forms a
**guard ciphertext** from the ballot's own ciphertexts — `A = (α*)^(2n)·(Π α_λ)^(-1)`,
`B = (β*)^(2n)·(Π β_λ)^(-1)` — whose plaintext `u` lies in `{0, …, 2n}` exactly when the ballot is
legitimate, and *"it constrains each slot, not merely their sum"*, because a sum of non-negative
integers is zero only if every term is. A disjunctive Chaum–Pedersen range proof over that ciphertext
is then **`2(2n+1)` elements of `Z_q` and no group elements**, since the verifier recomputes every
commitment. Domain separator **`0x90`**. Soundness needs **`4n < q`** — true by orders of magnitude at
`q = 2^256 − 189`, and *"a conforming implementation must nevertheless check it against the
manifest"*: §8.1 calls that check *"the step that makes §4 true at all."*

**The privacy constraint is part of the mechanism** (§6): every published quantity must depend only on
public data and on the ballot as a whole, and **a guard proof must exist for every list on the
ballot** — producing one only for the chosen list *"identifies the chosen list from the proof
structure with no decryption at all."*

**What it does not establish** (§§4.3, 9, 10): not that the chosen list's marks are the ones the voter
intended; it must not reveal which list was chosen; *"a verifier conforming to ElectionGuard 2.1 and
nothing else will check every part of the record except §7"* — the honest claim is the record plus
**one documented extra step**. **Ragged lists are unhandled**, and a per-list bound is needed before
any of this is deployable.

**Implementation:** `crosslist/src/lks/evote/crosslist/Guard.java` and `RangeProof.java`, the generic
pair in `record/src/lks/evote/record/CrossList.java`, and a **third independent implementation** in
`verifier/src/lks/evote/verifier/CrossList.java`, *"written from this document and compiled alone, so
it shares no code"* with either.

---

## 5. What this document is worth, and the one attribution it could not verify

**It closes `PATENT-LOOK.md` §12.2's third gap, and as of 2026-12-10 the other two are closed too.**
§12.2 wanted three things of a publication: a provable date, findability, and specificity.

| gap | what closes it |
|---|---|
| **a provable date** | **Software Heritage**, content address `swh:1:snp:f9f44a3aeb75e437d91ecd681f972a40655684a3`, visit complete 2026-12-10 21:21 UTC; an `archive.org` snapshot the same minute; and a **Zenodo deposit**, [`10.5281/zenodo.25071990`](https://doi.org/10.5281/zenodo.25071990). **Three parties with no relationship to the author.** There is deliberately **no RFC 3161 token** — `SIGNING.md` says why |
| **findability** | published at `github.com/godigi-vote/verifier`, which Software Heritage crawls, and **citable by DOI**: the concept DOI [`10.5281/zenodo.25071989`](https://doi.org/10.5281/zenodo.25071989) resolves to the newest version |
| **specificity** | **this file** |

**So the enumeration below is no longer only readable — it is datable and citable**, which is the
difference between a disclosure and a disclosure somebody can put in front of an examiner.

**And one honest gap in the sourcing:** the **400,000 to 1** ratio is quoted from
[`../mirror/README.md`](../mirror/README.md), which attributes it to a decision this document's own
research pass did not open. **The two figures it rests on were read at first hand** — about 12.3 MB a
leaf, 32 bytes a hash — so the ratio is reproducible from them, and it is cited to the file that
states it rather than to the decision behind it.
