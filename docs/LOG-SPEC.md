# The transparency log and the acknowledgement — specification

**Version 0.1.0, 2026-11-10.** This document is normative for `log/`, and it exists to satisfy
[`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §26.2 item 1: **a specification complete enough that
someone else can implement a verifier from it without asking us.** If the implementation and this
document disagree, this document is wrong and must be corrected — a verifier written from it is the
point.

## 1. What this gives, and the one thing it does not

**Gives:** that the published record was not altered after publication (tamper-evidence), that
everyone was shown the same record (consistency), and that a named ballot is in it (inclusion).

**Does not give: completeness.** A ballot never written to the log leaves no trace in the log, and
no amount of chaining reveals an absence. **Omission is invisible from inside the record.** The
anti-omission property comes from §6: the voter holds a signed acknowledgement, so a dropped ballot
is provable by the person who lost it. **A log without acknowledgements is not enough, and
acknowledgements without a log are not enough.**

It also gives nothing about whether a ballot encrypted what its voter intended.
[`THREAT-MODEL.md`](THREAT-MODEL.md) TA-1 concedes that and §27.3 of the questions says what is done
instead.

## 2. Hashing

The construction is **RFC 6962** (Certificate Transparency), chosen because it is standardised, has
public test vectors, and can be implemented from a public document by someone who has never spoken
to us. `H` is SHA-256. Leaves and interior nodes are domain-separated by a prefix byte, which is
what prevents a leaf from being presented as an interior node:

```
leafHash(d)        = H(0x00 || d)
nodeHash(l, r)     = H(0x01 || l || r)
emptyRoot          = H()                     // SHA-256 of zero bytes
```

## 3. Merkle Tree Hash

For a list of leaf data `D[n] = d(0) … d(n-1)`:

```
MTH({})       = emptyRoot
MTH({d(0)})   = leafHash(d(0))
MTH(D[n])     = nodeHash( MTH(D[0:k]), MTH(D[k:n]) )      for n > 1
```

where **`k` is the largest power of two strictly less than `n`**. The tree is therefore left-full:
the left subtree is always a complete binary tree.

## 4. Inclusion proof

`PATH(m, D[n])` is the audit path for leaf `m` of a tree of `n` leaves:

```
PATH(0, {d(0)}) = {}
PATH(m, D[n])   = PATH(m, D[0:k])     : MTH(D[k:n])       if m < k
                = PATH(m-k, D[k:n])   : MTH(D[0:k])       if m >= k
```

**Order matters: the sibling of the topmost split is the *last* element of the list.** A verifier
consuming the path from the root downwards therefore reads it back to front.

### 4.1 Verification

A verifier is given `leafHash`, `m`, `n`, the path, and the root it expects. It must compute the
root and compare. It **must not** be given the tree.

```
verifyInclusion(leafHash, m, n, path, root):
    require 0 <= m < n
    pos = path.length - 1
    computed = recompute(leafHash, m, n, path, pos)
    require pos consumed to exactly -1          // a path of the wrong length is a failure
    return computed == root

recompute(leafHash, m, n, path, pos):
    if n == 1: return leafHash
    k = largestPowerOfTwoBelow(n)
    sibling = path[pos--]
    if m < k:  return nodeHash( recompute(leafHash, m, k, path, pos), sibling )
    else:      return nodeHash( sibling, recompute(leafHash, m-k, n-k, path, pos) )
```

**A path that is too long or too short must be rejected**, not merely produce a different root.

## 5. Consistency proof

That a tree of `n` leaves contains a tree of `m` leaves unchanged as its prefix:

```
PROOF(m, D[n])        = SUBPROOF(m, D[n], true)
SUBPROOF(m, D[m], true)  = {}
SUBPROOF(m, D[m], false) = { MTH(D[m]) }
SUBPROOF(m, D[n], b)     = SUBPROOF(m, D[0:k], b)       : MTH(D[k:n])   if m <= k
                         = SUBPROOF(m-k, D[k:n], false) : MTH(D[0:k])   if m >  k
```

The `true` flag means "the verifier already knows this subtree's hash, because it is the old root" —
which is why it is not sent.

### 5.1 Verification

Given `m`, `n`, the proof, `oldRoot` and `newRoot`, recompute **both** and compare both. Mirroring
§5, consuming from the end:

```
sub(m, n, proof, pos, b, oldRoot) -> (old, new):
    if m == n:
        if b:  return (oldRoot, oldRoot)
        h = proof[pos--];  return (h, h)
    k = largestPowerOfTwoBelow(n)
    sibling = proof[pos--]
    if m <= k:
        (o, nw) = sub(m, k, proof, pos, b, oldRoot)
        return (o, nodeHash(nw, sibling))
    else:
        (o, nw) = sub(m-k, n-k, proof, pos, false, oldRoot)
        return (nodeHash(sibling, o), nodeHash(sibling, nw))
```

`m == n` with an empty proof is consistent iff the roots are equal. `m == 0` is rejected: there is
nothing to be consistent with.

## 6. Signed tree head

A tree head is signed over **exactly** these 49 bytes, big-endian, with no framing, no JSON and no
canonicalisation step to get wrong:

| offset | bytes | field |
|---|---|---|
| 0 | 1 | version, `0x01` |
| 1 | 8 | `treeSize`, unsigned 64-bit |
| 9 | 8 | `timestamp`, milliseconds since the Unix epoch |
| 17 | 32 | `rootHash` |

Signature algorithm: **Ed25519**. The log's public key is published and compiled into the Android
client, the same way `apps.lks` pins its repository certificate.

**A verifier must reject a tree head whose `treeSize` is 0**, and must reject two heads with the
same `treeSize` and different `rootHash` — that pair is itself the evidence of misbehaviour, and it
is the one artefact a witness exists to produce.

## 7. The acknowledgement

Returned to the client when a ballot is accepted, and the only thing standing between a dropped
ballot and an unprovable complaint. It carries:

| field | meaning |
|---|---|
| `confirmationHash` | the leaf hash, `leafHash(submission)`. **This is the voter's receipt** — it proves presence, not content |
| `leafIndex` | `m` |
| `path` | `PATH(m, D[n])` against the tree head below |
| `signedTreeHead` | the 49 bytes of §6 |
| `signature` | Ed25519 over those bytes |

**THIS TABLE WAS RIGHT AND THREE IMPLEMENTATIONS WERE NOT, found 2026-11-17 and corrected the same
day.** The 49 bytes of §6 are `version ‖ tree_size ‖ timestamp ‖ root_hash`, so an acknowledgement
without the **timestamp** cannot be checked by anybody — and none of the three places this project
hands one over printed it. `publish/`'s acknowledgement files gave the tree size, the root and the
signature and not the timestamp; `log/daemon`'s `APPEND` and the log service's `/submit` gave neither
the timestamp nor the signature at all, which made the receipt returned **at the moment of casting**
— the one §7 exists for — checkable only by somebody who already trusted it.

**Nobody noticed because every caller held the key.** Each one verified a head it had just made, in
the same process, so the missing field was always available from somewhere else; the archive's
admission only managed it by knowing that `publish/` appends at consecutive milliseconds. **A field a
verifier has to guess is a field that is not published**, and the first party that was genuinely
*handed* an acknowledgement is what found it.

**This document needed no change, which is the point of it existing.** The specification named the
field, the implementations omitted it, and §26.2's test — *complete enough that someone else can
implement a verifier from it without asking us* — is what a reader would have applied to catch this
years earlier than we did.

**AND THE PROPERTY IS NOW ASSERTED RATHER THAN DESCRIBED, 2026-11-17.** `publish/check`'s
`CheckArchive` takes a directory of **casting-time receipts** and verifies each one **on its own** —
the signature over the head the receipt carries, and the path against that head's root — then checks
it is against a tree of `leaf_index + 1` leaves and joins it to the published receipt by leaf index.
The phase 1 rehearsal passes it the 173 receipts the deployed log issued at the moment of casting:
**173 of 173 verify, each against the tree as it stood at that casting.**

**Both halves exist because they answer different questions, and a voter needs both.** A
casting-time receipt proves inclusion in the tree **as it stood then** and says nothing about the
record as published — which is the omission `publish/` exists to convict. A final-head receipt says
nothing about what the voter could know **before they left** — and decision 21's in-person remedy
depends on exactly that: a voter who cannot tell their ballot was recorded has no reason to go and
vote on paper while there is still time.

**What no check here reaches, and the checker prints it itself:** that any receipt ever reached a
voter, or that a voter checked one. **A receipt is a remedy only if somebody holds it**, and there is
no client and no device — question 8.

### What one leaf is — DECIDED 2026-11-13, question 36

**A leaf is the submission, not the ballot alone.** It is, in this order and at these widths:

```
leaf        = 0x01 || framed(ballotField) || framed(publicKey)
                   || framed(blindSig)    || framed(credSig)
framed(x)   = length of x as 4 bytes big-endian || x
ballotField = framed(ballot) [ || framed(cross-list proof) ]
```

and `confirmationHash = leafHash` of that.

**AMENDED 2026-11-27 BY QUESTION 65 — the version byte and the ballot field.** Until then this
section read `ballot || credential public key || blind_sig || cred_sig`, each length-prefixed, with no
version. Two things changed and the four fields did not:

- **a VERSION, as a single leading byte**, which is this project's own convention and not an
  invention: `log/SignedTreeHead`'s `VERSION` is `0x01` with `SIGNED_LENGTH = 1 + 8 + 8 + 32`. **A
  leading byte is readable before any framing assumption** — a version carried as the first framed
  field would have to be parsed by the framing it exists to govern. And it is what makes the NEXT
  change to this layout cheap: a layout with no version can only be changed by changing every reader
  at once. **Every leaf written before 2026-11-27 began with a four-byte length whose first byte is
  `0x00`**, so an old leaf read by a new reader reports version 0 and is **refused by name**;
  [`../mirror/`](../mirror/README.md)'s `Reproduce.fieldsOf` is that reader and says which layout it
  found.
- **the first field is a BALLOT FIELD of one or two framed parts**, which is where our cross-list
  proof rides now. **One part when the ballot format carries its own proof** — `crosslist/`'s
  2.1-style ballots do — **and two when it cannot**, which is every 1.91 ballot
  ([`CROSS-LIST-PROOF.md`](CROSS-LIST-PROOF.md) §10). **An empty second part is never written**: an
  empty framed part and an absent one would be two encodings of one thing, and a reader refuses one.

**Why nested rather than a fifth field**: question 36 names four fields and decided them, and
changing the count to save one nesting level reopens a settled question. The same framing rule is
applied twice, so a reader implements one function.

**And what it closes**: until this, our cross-list proof travelled in the record's
`cross_list_proofs/` and **under no signature at all** — the exact defect question 36 fixed for the
credential, left open for the proof that makes a Latvian ballot well-formed. A proof outside the
signed leaf can be replaced after publication without changing any root.

**Why it is not the ballot.** The count keys on the credential: eligibility, re-vote supersession
and revocation all read it ([`DISCLOSURE.md`](DISCLOSURE.md) §3). A credential outside the leaf is
**covered by no signature**, so which credential a ballot was cast under — and therefore which of
two ballots is the later one — could be re-asserted after publication without changing any root.

**What this does not change.** §9's test anchors are hashes of arbitrary byte strings and are
unaffected. Nothing additional is published: a leaf is a hash either way, and the credential is
already on the published ballot by construction. The voter's receipt now commits to a credential
they already hold.

**[`../publish/`](../publish/README.md) predates this and appends bare ballots**, because the
ballots it carries are `record/`'s and have no credential at all. It is a demonstration of the log
over an existing record, **not a conforming implementation of this section**;
[`../credential/`](../credential/README.md)'s gate and [`../election/`](../election/README.md) are.

**A client must verify all of it before telling the voter their ballot was accepted**, and store it.
Verification is: check the signature against the pinned key, then `verifyInclusion` against the
root in the head. **Both, or the acknowledgement is worthless.**

**What it is worth in a dispute:** a complainant alleging a lost ballot must produce the
acknowledgement. The log cannot forge one it did not issue and cannot deny one it did, so five
acknowledgements against a claim of twenty is a refutation anyone can check — questions 27 and
26.1.

## 8. What a conforming verifier must do

1. Fetch the published record and the tree head; **check the head's signature.**
2. Recompute `MTH` over the published leaves and compare with the head's `rootHash`.
3. Check a consistency proof against every earlier head it has seen.
4. Check any acknowledgement presented to it, from the acknowledgement alone plus the public key.
5. Reject a path of the wrong length, a `treeSize` of 0, and any two heads agreeing on size and
   disagreeing on root.

**It must do all of this without using any code from the implementation that produced the record.**
That is the whole point of writing this down.

## 9. Test anchors

Derived with `sha256sum` rather than recalled, so an implementer can check their primitives before
trusting anything else:

| value | SHA-256 |
|---|---|
| `emptyRoot` = `H()` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `leafHash("")` = `H(0x00)` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `leafHash("d0")` | `c67f9ffe68e0761021341dd516428f42fbdea633731cbdada03bea6b84c652f7` |
| `leafHash("d1")` | `49b717e4d6ecdd82f6f6648cf8f86fdf4a912600a4557398e1733186fa952c1d` |
| `MTH({"d0","d1"})` | `46c78708413a23175f51faf1c22604bccb44482d553b45943b189130ea8221c8` |

### 9.1 Two tree roots, for checking the recursion rather than the primitives

Also derived with `sha256sum` and `xxd`, and chosen because they exercise the left-full split:

| tree | split | `MTH` |
|---|---|---|
| `{"leaf-0","leaf-1","leaf-2"}` | 2/1 | `cf763a041c81ceef1578a6083f75c61bef2e0014f2a3e683a97fcfca5be7f19a` |
| `{"leaf-0" … "leaf-4"}` | 4/1 | `00d21829a5503145348abcf712513eacf2a274211ad83e970202bb5b6d80b286` |

**An implementation that agrees on §9 and disagrees here has the hashing right and the tree wrong**,
which is the likelier of the two mistakes.

## 10. What this specification does not yet cover

Named so they are gaps and not oversights:

- **the serialisation of the published record itself** — the leaves are opaque to the log, and what
  a ballot looks like depends on question 21
- **the gossip mechanism** by which clients compare heads with each other. §11 reduces what it has
  to carry — a client that demands co-signatures from witnesses *it* was shipped with already
  forces a split view to corrupt parties the log did not choose — but it does not remove it
- **log sharding or multiple logs**, which are not needed at a national electorate's scale and
  should not be added speculatively

## 11. Witness co-signing — added 2026-11-13, question 26

**Question 26 was decided in favour of "(a) plus (b)": a published hash-chained record *and*
third-party mirroring with a widely witnessed head.** That makes independent witnesses part of what
this log is, so the wire format is specified here rather than listed as missing.

### 11.1 The co-signature — version 0x03 since 2026-11-17

A witness signs, with **Ed25519** and its own key:

```
0x03 || witnessId (8 bytes) || observedAtMillis (8 bytes, big-endian) || the 49 signed bytes of §6
```

and publishes `witnessId` and `observedAtMillis` beside the signature.

**The leading byte is load-bearing.** A log signs the same 49 bytes under §6; without a distinct
prefix the two signatures are over identical input and a value produced for one role could be
offered as the other.

**`witnessId` is the first 8 bytes of SHA-256 over the witness's public key**, so it is derived
rather than assigned: no registry is needed for witnesses to be told apart, and no witness can claim
another's identifier without that witness's key.

**`observedAtMillis` IS THE WITNESS'S OWN CLOCK, AND IT IS WHY THE VERSION CHANGED.** Version `0x02`
signed `0x02 || witnessId || the 49 bytes` and nothing else — and **all four fields inside those 49
bytes are the log's claim**, the timestamp included. So a witness attested **what** it saw and never
**when**: a log that backdated a head by hours collected co-signatures that carried the backdated
time, and nothing in the published evidence contradicted it. **The witnesses bounded the content of
history and not its timing**, which was discovered on 2026-11-17 when README decision 34 tried to
make them the clock and could not. Decision 35 is the answer and this is its format.

**What the field buys, and it is only worth something in the plural.** One witness's timestamp is one
party's claim. **Five independent timestamps on one head make the spread visible to anybody holding
the public keys** — times that cluster within seconds are evidence of synchronisation, and a witness
drifting by minutes is publicly obvious without auditing anybody's host. **A backdated head becomes
provable** rather than merely suspected, because the witnesses' times disagree with the log's.

**And it is worth nothing if the witnesses share a clock.** Five timestamps from one time server is
**one clock reported five times**, and an attacker who moves that server moves the quorum together
and invisibly. This is §11.5's requirement and it is question 38's reason one layer along: witnesses
that share an **operator** prove nothing about split views; witnesses that share a **time source**
prove nothing about time.

### 11.2 What a witness must do before co-signing

A witness keeps **one head per log** — 49 bytes — and nothing else. Given a new head it must:

1. verify the log's signature, and **reject `treeSize = 0`** (§6);
2. if it has co-signed before for this log:
   - `treeSize` **smaller** than the one it holds → **refuse**, and publish the pair: a rollback;
   - `treeSize` **equal** and `rootHash` **different** → **refuse**, and publish the pair, which is
     §6's evidence of equivocation;
   - `treeSize` **equal** and `rootHash` **the same** → co-sign again;
   - `treeSize` **larger** → require a **consistency proof** (§5) from the head it holds to the new
     one, and **refuse** if it does not verify, publishing both heads;
3. co-sign, and keep the new head.

**The consistency proof is the log's to supply.** Requiring it is what keeps a witness's memory at
one head instead of the whole tree, and is why many witnesses are affordable.

**A witness checks nothing about any ballot and never sees one.** It checks that the log tells one
story.

### 11.3 What a client must do

**`k` is 3 and `n` is 5 since 2026-11-17 — decision 35.** It was 2 of 3. The tolerance of §11.5
makes a witness more likely to drop, because a drifting one refuses honest heads, so Karlis set the
requirement that **two witnesses dropping must not stop the service**. 3-of-5 tolerates two failures
**and** raises forging a split view from two corrupt witnesses to three: better than 2-of-3 on both
axes, and the same arrangement decision 14 chose for the guardians. **2-of-5 was rejected** — it
tolerates three failures while making two corrupt witnesses enough, which trades away the thing
witnesses exist for.

A client accepts a head only if it carries valid co-signatures from **at least `k` distinct
witnesses that the client itself was shipped with**. The threshold and the witness list belong to
the client, never to the log: a log that wants to serve a split view must then corrupt witnesses it
did not choose.

**This is not decision 14's threshold** and the words collide — see
[`TERMS.md`](TERMS.md). A guardian threshold is how many must **cooperate to decrypt**; this is how
many must **agree for a client to proceed**, and here more is strictly better.

### 11.4 The evidence, and what it is not

The published pair of heads is checkable by **anyone holding the log's public key**, without
trusting the witness that found it. **It proves the log told two stories. It does not prove a ballot
was dropped** — a log can equivocate without dropping anything and drop without equivocating.
Omission is caught by the voter holding an acknowledgement (§7), and the two gaps need their own
mechanisms.

**And the protection begins at a witness's *second* head.** A witness that has seen nothing has
nothing to be consistent with, which §5.1 states as `m = 0` being rejected. A log can lie once to a
witness that has never seen it before, which is an argument for witnesses that are long-lived and
for clients that demand several.

**Implemented in [`../witness/`](../witness/README.md)**, with the split view demonstrated rather
than described.

### 11.5 What a witness's clock must do — added 2026-11-17, decision 35

**A witness MUST refuse a head whose `timestamp` differs from ITS OWN RECORDED BASELINE by more than
15 seconds**, and publish the refusal with both values. This is the half that turns detection after
the fact into refusal at the time.

**THE BASELINE, AND WHY IT IS NOT THE LOG'S CLAIM — amended 2026-11-17, decision 37.** This rule
first read *"differs from its own clock"*, which would punish a witness for being honestly and
**constantly** three seconds fast. The quantity that matters is **change**: a steady offset is known
and harmless, a jump is an attack. So each witness records its offset at **enrolment** — `observed −
head.timestamp` — and what the 15 seconds tolerate is **drift from that figure**. **A witness's clock
is never corrected by anybody**: each has its own time source, and the design keeps track of the
difference rather than erasing it.

**AND WITH FIVE WITNESSES THE EVIDENCE ATTRIBUTES THE DRIFT, which is why `n` is 5.** Every
co-signature carries `observedAtMillis` (§11.1), so the published record holds **five independent
offset series** over the same heads. **Five offsets shifting together means the LOG's clock moved;
one shifting alone means that WITNESS's clock moved.** With three you can suspect; with five
independent sources you can attribute — and the arithmetic is over published bytes, so it trusts
nobody.

### 11.6 Enrolment — added 2026-11-17, decision 37

**All five witnesses MUST enrol before the window opens**, and the enrolment statement names **tree
size 0 and the empty root**.

**It dates itself by ordering, which is the point.** A witness refuses a statement about a tree it
does not hold (§11.2), so once a witness has seen one ballot **it can never co-sign an enrolment at
tree 0**. Five co-signatures over tree 0 therefore prove those witnesses were present **before the
first ballot existed**, with no clock involved. This is the single exception to the rule that an
opening has no history: *the witnesses were here before anything happened* does have one.

**All five, not a quorum of three.** Five exist so that **two may drop and still leave the quorum**;
enrolling three spends that margin before anything happens, and the first drop would then take every
head below what any client accepts.

**At enrolment the spread is RECORDED and nothing is refused.** Each witness publishes its own
observed time, and the spread across five independent clocks is published at the moment duty begins.
**What that costs is a witness whose clock is wrong at enrolment writing a wrong baseline**, after
which drift measured from it looks clean. The mitigation is deliberate and is a human one: the spread
is visible to anyone immediately. **The alternative — refusing enrolment on a spread — would mean an
election that cannot open because one operator's time source was slow to settle**, which is a worse
failure than a visible one.

**Why 15 and not 10 or 3600.** The windows this log serves are measured in **days** — the referendum
statute gives three days around the clock — so accuracy is nearly irrelevant and **integrity is
everything**: the attack is backdating by hours, not by milliseconds. A drift of ten seconds is
extremely rare on a synchronised host, so **a refusal at fifteen means something is genuinely wrong
rather than merely busy**. Tighter would refuse honest heads from a witness under load or behind a
slow link; an hour would refuse nothing worth refusing.

**A witness's time source MUST be independent of the other witnesses'.** The tolerance is only
evidence because the clocks are separate; see §11.1.

**WHAT IS DEMANDED IS THE TOLERANCE AND NOT THE PROTOCOL, because only one of them is checkable.**
Nothing in a co-signature reveals a host's time configuration, so *"the witness runs NTS"* can only
be a promise in an operating agreement — conduct, and this document does not pretend otherwise.
*"Your timestamp stays within the tolerance"* is checkable from what is published, and a witness that
drifts **falls out of the quorum by refusing honest heads**, which makes a bad clock self-punishing
rather than merely non-compliant. **NTS (RFC 8915) is the means a witness uses to meet it**, and
authenticated time is the point: plain NTP is spoofable by anyone on the path, and a rule enforced by
time would then be moved by a network attacker rather than by the commission.

**What this still does not establish:** that a head existed at a moment **no witness saw**. The
evidence bounds a head's existence to the interval the witnesses report, and says nothing outside it.
And it says nothing about the voter's device clock, which is the conceded problem.

## 12. The chunk, and the range proof that makes it checkable — added 2026-11-19, question 56

**Why this section exists.** README decision 56 has a voter's client check its own receipt against
the record **automatically**, so that a voter who does nothing learns nothing is wrong. **The
mechanism below is unchanged and still correct; what changed on 2026-11-30 is who supplies the key it
checks against.** Decision 56's *no network call at all* rests on the log's head key shipping inside
an installed application, and the client chosen that day is a served page —
[`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §67, **decided the same day: the key travels in a
frozen bundle whose hash is published and logged.** So the check still runs with no network call,
against anchors that are **as trustworthy as the bundle**, and the bundle is checkable by somebody
other than the voter. **The chunk, the range proof and the privacy argument for them are untouched by
all of this.** The obvious
way to do that is for the client to ask for `PATH(m, D[0:n])` for its own leaf `m` — and **the
question names that leaf to whoever answers**, which is a voter-to-ballot link at the network layer
held by whoever runs the log (question 56.2, and under decision 54 that is a contractor under CVK).

So a client asks for a **chunk**: a contiguous range of leaf hashes it shares with everybody else in
it. **The chunk is the anonymity set.** What this section defines is the proof that makes a chunk
worth anything, because a root cannot be recomputed from a subset of leaves and **a chunk on its own
is the server's word**.

### 12.1 `RANGE(lo, hi, D[0:n])` — the frontier

For `0 ≤ lo < hi ≤ n`, the **frontier** of `D[lo:hi]` is the ordered list of hashes produced by
walking the tree from `(0, n)`:

- at a node covering `[a, b)` that is **entirely outside** `[lo, hi)` — that is `b ≤ lo` or
  `a ≥ hi` — emit `MTH(D[a:b])` and descend no further;
- at a node **entirely inside** `[lo, hi)` — `a ≥ lo` and `b ≤ hi` — emit nothing, because the
  holder of the range computes this subtree itself;
- otherwise the node straddles an edge: let `k` be the largest power of two less than `b - a` and
  recurse into `[a, a + k)` **then** `[a + k, b)`.

A node of one leaf is always one of the first two cases, so the third always has at least two leaves
and the walk terminates.

**THE ORDER IS NORMATIVE.** The walk is pre-order, left before right, and a verifier consumes the
list in exactly that order. A verifier that sorted the frontier, or consumed it backwards, would
compute a different root — and would report a voter's good receipt as missing.

**Size.** At most one emitted subtree per level per edge of the range, so at most about `2·log₂(n)`
hashes — **about 34 at a tree of ten million, near a kilobyte.** A range **aligned** to a power of
two is a single subtree, and its frontier is about `log₂(n)` — half as many. That is why §12.4's
boundary is a power of two.

### 12.2 What a conforming client must do, in this order

1. **Verify the head's signature** under the log's public key, which §6.1 of
   [`THE-CAMPUS-RUN.md`](THE-CAMPUS-RUN.md) ships inside the client and which **must not be
   fetched**. Everything below is arithmetic over bytes this head commits to.
2. **Rebuild `MTH(D[0:n])`** from the chunk's leaf hashes and the frontier, by the walk of §12.1
   with *emit* replaced by *consume*, and compare it to the head's `root_hash`. **A frontier with
   hashes left over is a failure**, not merely a different root: it means the two walks were not the
   same walk, and agreeing on the root by luck would be worse than disagreeing.
3. **Only then** compare the leaf at the receipt's own index with the receipt's `confirmation_hash`.
   The comparison is **positional**, not a search: the tree either has the voter's hash at the index
   their receipt names, or it has a different one there, and the second is the omission `publish/`
   exists to convict.

**A client that reorders these establishes nothing.** Finding a hash in an unverified chunk is the
server's word; verifying a chunk against an unverified head is a statement about nothing.

### 12.3 The served file

Text, one value a line, repeated keys for repeated values, **uppercase** hex — the form `publish/`
already writes. **One fetch carries everything the check needs**, head included, so that a client
has one party to ask and one failure to interpret rather than two of each.

```
tree_size   <n>          the tree this chunk was cut from
timestamp   <millis>     the head's own timestamp
root_hash   <HEX>        MTH(D[0:n])
signature   <HEX>        the log's signature over the 49 bytes of section 6
chunk       <c>          which chunk, by the boundary of section 12.4
first_leaf  <lo>         the leaf index of the first `leaf` line
leaf        <HEX>        one per leaf in the chunk, IN ORDER
frontier    <HEX>        one per frontier hash, in section 12.1's walk order
```

**The head in this file is not trusted**; it is verified under a shipped key. A mirror that edits it
is caught at step 1, and a mirror that edits a leaf or a frontier hash is caught at step 2 — which
is why README decision 55.7 can say a mirror **cannot forge and can only deny service**.

### 12.4 The chunk boundary is a privacy parameter

**65,536 leaves**, which at 65 bytes a line is **4,259,840 bytes, about 4.06 MiB** — the largest
power of two under the 5 MB a client was said to fetch (question 57).

- **A power of two is not cosmetic**: an aligned chunk is a single subtree, so its frontier is the
  smaller kind of §12.1.
- **Only the last chunk is short**, and it is therefore the only one whose frontier is the larger
  kind.
- **It is a declared constant, not a tuning knob.** Two parties that disagree about the boundary
  disagree about which chunk a leaf is in, so a client would fetch the wrong file and **conclude its
  receipt was missing**. Changing it changes the format.

### 12.5 What a chunk does not establish

- **That the record is complete.** A chunk says a leaf is in the signed tree; whether the tree is
  the whole election is §8's question and the witnesses'.
- **That any voter checked.** `publish/check` prints this about receipts already, and it stays true:
  a client that checks automatically is **exactly what a tampered client would fake**. This catches
  a dishonest **log**; it cannot catch a dishonest **phone**, which is question 30 and waits on a
  device.
- **Which leaf a client cared about** — and that is the point. A fetch reveals the chunk and nothing
  finer, so the anonymity set is §12.4's boundary. **It is not zero**: a party that serves chunks
  learns which chunk an address asked about, which is why decision 57 puts the mirrors somewhere
  other than the log's operator.

### 12.6 Test anchors

`mirror/build.sh` asserts §12.1 and §12.2 over every range of every tree to 24 leaves, and
`log/build.sh` asserts the arithmetic itself — including the two degenerate ends an implementer
should check first:

| case | required |
|---|---|
| `lo = 0, hi = n` | the frontier is **empty**, and the rebuilt root equals `rootFromLeafHashes` |
| a neighbouring range's frontier | **rejected** — the off-by-one a server makes must not survive |
| a frontier with one hash too many | **rejected**, by §12.2 step 2 |
| a flipped leaf inside the chunk | **rejected**, so a lying mirror cannot manufacture a missing receipt |

## 13. The leaf dump — added 2026-12-01, question 69

**A dump is an archive of a contiguous run of leaves, carrying the signed tree head it was taken
against.** It exists for one party: a **full mirror**, which holds the leaves so the record can be
reproduced without the log (decision 57) and which, until this section existed, **could not be
filled at all** — §4's routes serve ordered leaf *hashes* and never a leaf.

**WHY NOT A LEAF ROUTE.** A per-leaf `GET /leaf/<n>` hands whoever answers it a **voter-to-ballot
link at the network layer**, which is question 56.2 and the reason §12's chunk exists. An archive has
**no per-request granularity to correlate**: there is no range for a caller to choose.

**It discloses no new class of thing.** [`DISCLOSURE.md`](DISCLOSURE.md) §2 already publishes every
encrypted ballot. What question 69 decided was **timing and granularity**.

### 13.1 The bytes

```
dump    = 0x01 || from (8) || count (8) || sth (49) || framed(signature) || leaf*
leaf    = length (4) || bytes
framed  = length (4) || bytes
```

Big-endian, as everything signed or framed in this specification is. **`sth` is §6's 49 signed bytes
EXACTLY AS THE LOG SIGNED THEM**, not a re-encoding of the same three numbers: a reader must verify
the signature over the bytes the signer produced, and a dump that carried the tree size and root as
fields of its own would invite a writer to re-encode them.

**`from` is the index of the first leaf.** A dump with `from = 0` and `count = tree_size` covers the
whole tree; any other dump is a **fragment**.

### 13.2 What a reader MUST refuse

| case | required |
|---|---|
| a version byte it does not implement | **refused by name** — never parsed by a layout it does not describe |
| `count = 0` | **refused.** A reader that wants the tree size asks §6's head; an archive exists to carry leaves |
| `from + count > tree_size` | **refused** — leaves beyond the tree its own head names are leaves nobody signed for |
| a leaf of zero bytes | **refused.** A submission is a version byte and four framed fields, so nothing valid is empty |
| bytes after the last leaf | **refused.** Trailing bytes mean the writer and the reader disagree |
| a head whose signature does not verify under the key the reader was **provisioned** with | **refused**, and this is the check that makes the SOURCE of an archive irrelevant |

### 13.3 What a reader MUST check before it believes one leaf

1. **The head's signature**, under a key it was provisioned with and **did not fetch** (§11's rule,
   and `roles/register`'s for an identity provider's key).
2. **The root, recomputed** from the leaves it will hold — its own prefix plus this archive's — and
   compared with the root inside that head. **A whole-tree archive can do this alone; a fragment
   cannot**, and an implementation must say which case it is in rather than reporting the fragment as
   wrong.
3. **The consistency proof** from the head it held before (§5), so history cannot be replaced between
   archives.

**AND A FRAGMENT MUST ABUT WHAT THE READER HOLDS.** An archive beginning past the end of a store
would leave a hole, and a store with a hole supports no root at all. This is a refusal, not a repair:
the repair is to fetch the archive that covers the gap.

### 13.4 What an archive is NOT

- **Not a signature by the publisher.** Nothing in a dump is signed by whoever serves it. The head
  inside it is the log's, which is why **an archive may be accepted from anywhere** — a third party
  who mirrors archives, an operator's own route, a disk.
- **Not an attestation.** Decision 55 split attestation from reconstruction: a mirror holding every
  leaf still signs nothing.
- **Not a statement when it is absent.** A server with no archive MUST NOT be read as a log with an
  empty tree. `roles/log`'s route says so in those words, the way the mirror's dispute list does.

### 13.5 Its digest

`H(0x21 || dump)`, where `0x00` is a leaf (§2), `0x01` an interior node and `0x20` a released bundle
(question 67). **So a dump's digest can never be presented as a leaf, a node or a bundle.** The digest
is what a publisher names an archive by and what a third party recomputes from the file it fetched.

### 13.6 Test anchors

`log/build.sh` asserts §13.1–§13.5 — including that **a head from the same tree in another order
verifies as a signature and is caught only by rebuilding the root**, which is the case that shows why
step 2 is not redundant with step 1. `mirror/build.sh` asserts the reader's side, including the
fragment that abuts and the one that would leave a hole.
