# `mirror/` — the copies of the log, and the check a voter's client runs for them

**Built 2026-11-19 for README decisions 55, 56 and 57**, which were taken the same day. Two of the
fourteen roles live here and neither of them signs anything.

| role | claims | holds | how many |
|---|---|---|---|
| **full mirror** | *I can reproduce the record* | the leaves — about **12.3 MB** each at Rīga's 1.91 ballot | **three** |
| **hash mirror** | *I can prove what is in it* | the ordered leaf hashes — **32 bytes** each | **three at minimum**, and nothing caps it |

**That ratio — about 400,000 to 1 — is why one role became two** ([`../docs/QUESTIONS-DECIDED.md`](../docs/QUESTIONS-DECIDED.md) §57).
The ballots are what make a national election frightening; **the verification path never touches
them.** A receipt check is a statement about hashes, and so is a diff between copies: detecting that
a leaf is missing never requires the ballot that was in it. So the tier every voter talks to is the
cheap one — about **650 MB at ten million ballots** in this format, where the leaves would be 123 TB.

## What is here

| file | what it is |
|---|---|
| `Chunks` | the chunk boundary — **an anonymity set, not a buffer size** |
| `Chunk` | the file a mirror serves and a client checks, [`LOG-SPEC.md`](../docs/LOG-SPEC.md) §12 |
| `HashStore` | what a hash mirror holds, and all it holds |
| `ReceiptCheck` | **the check a voter's client runs**, with five outcomes of which exactly one may be shown to the voter |
| `Diff` | the diff between two copies, adjudicated by a co-signed root, refusing to attribute when ambiguous |
| `Dispute` | **the publication of that diff** — decision 55.3's artifact, carrying the remedy and no signature |
| `LeafStore` | what a **FULL** mirror holds: the leaves themselves, one file each, append-only |
| `Reproduce` | **what if the log is gone** — decision 57: prove the store is the signed tree, then recover the ballot set |

**The Merkle arithmetic is not here.** The range proof of §12 is [`../log/`](../log/README.md)'s, on
both sides: `MerkleTree.rangeProof` produces a frontier and `MerkleVerifier.verifyRange` consumes
one, and **those two share no code on purpose** — a verifier that borrowed the prover's arithmetic
could not detect the prover's mistakes. Question 43's rule is the same one: one implementation of
each proof, in Java, and this component is a caller.

## The one property this component exists to hold

**README decision 55.7: `cannot reach` must never be reported as `receipt absent`.**

`ReceiptCheck` returns five outcomes and **only `ABSENT` is actionable**:

| outcome | what happened | told to the voter? |
|---|---|---|
| `INCLUDED` | the signed root requires this leaf | no — nothing is wrong |
| **`ABSENT`** | the chunk verified, covers this leaf, and the hash there is not the receipt's | **yes** — re-cast while the channel is open |
| `HEAD_TOO_OLD` | the head is over fewer leaves than this receipt's index | no — **this mirror has not caught up** |
| `WRONG_CHUNK` | the chunk does not cover this leaf | no — ask again |
| `UNUSABLE` | unreachable, malformed, badly signed, or a frontier that does not rebuild the root | no — **try the next address** |

**Why this is a rule and not a habit.** A diff can be wrong for an entirely benign reason — a mirror
thirty seconds behind — and the two remedies cost wildly different amounts when the alarm is false.
Under decision 21 an in-person ballot **supersedes**, so a voter sent to a polling station by
replication lag has their correctly-cast digital ballot **erased**, at the surface
[`THREAT-MODEL.md`](../docs/THREAT-MODEL.md) §5.4 records for coercion. A re-cast costs one cast and
changes no outcome. `MirrorTest` asserts the rule over the enum itself, so **a sixth outcome fails
the build until somebody decides whether a voter may be told about it.**

**And the re-cast is safe in code that already existed**: `credential/`'s `Admission` keeps the
highest `logIndex` ballot per credential and excludes the earlier as `SUPERSEDED`, with validity
evaluated **before** supersession — so a failed retry cannot cost a voter the ballot they already
had.

## What a mirror cannot do

**It cannot forge.** Every byte it serves is checked by the client against a root inside a head whose
key the client ships with, so a mirror that serves wrong bytes is caught locally, every time. A
mirror can **deny service** or **be caught**, and that is the whole of its power — which is why
decision 55.7 calls the count a **replication factor and not a quorum**: more mirrors is better on
availability, on durability and on question 38's traffic-analysis surface, and the only costs are
storage procured and a party asked.

**It cannot make the log redundant.** [`THE-CAMPUS-RUN.md`](../docs/THE-CAMPUS-RUN.md) §6.4 rules out
two **writers**, and nothing here changes that: **a mirror serves reads and holds bytes and never
signs a head.** One writer, one tree. `Diff` exists because two *copies* disagreeing means one is
behind or lossy — not that two elections exist — and it says which by asking whether each copy
rebuilds the root a witness quorum co-signed.

**It cannot be the log's operator.** Decision 57: the log knows when a voter cast and the mirror
knows which chunk they asked for, and **one party holding both re-links them.**

## What is NOT built yet, stated here because a reader will look for it

- ~~**`roles/mirror/`'s DEPLOYMENT**~~ — this bullet said *"no Node service"* until 2026-11-26, which
  had been wrong since 2026-11-19, and the rest of it was **answered later the same day**:
  [`../roles/mirror/provision.sh`](../roles/mirror/README.md), one template unit instantiated six
  times, and group 17 of `provision-check.sh`. **The ports are an allocation, not a proposal** —
  8093–8095 full, 8096–8098 hash, in `THE-CAMPUS-RUN.md` §3's table. **What is still missing is
  outside this repository**: an operator who is not the log's (decision 57). ~~and an ingest interval
  nobody has decided~~ — **the interval became a TIMER on 2026-11-30**, `evote-mirror-ingest@.timer`
  at fifteen minutes, which puts the decision where an operator makes it rather than leaving it
  undecided.
- ~~**The surviving-set publication** of decision 55.3.~~ **BUILT 2026-11-26** —
  [`Dispute`](src/lks/evote/mirror/Dispute.java), below. **§8.3's timing requirement — that it reach
  a voter while polling stations are still open — remains a property of a deployment** and not of
  this code, and that half is `roles/mirror/`'s.
- ~~**Nothing can fill a full mirror.**~~ **CLOSED 2026-12-01 by question 69**: `Ingest.checkDump`
  takes an **archive** — `lks.evote.log.Dump`, [`../docs/LOG-SPEC.md`](../docs/LOG-SPEC.md) §13 —
  hashes its leaves and hands them to the **same three checks** the hash tier uses, so the signature,
  the recomputed root and the consistency proof stay one implementation rather than two. **An archive
  that would leave a HOLE is refused** (`NOT_CONTIGUOUS`): a store with a hole supports no root at
  all. `Ingest --dump` writes the leaf store and the head file, and `Reproduce` then proves the store
  **is** the signed tree — which is decision 57's claim demonstrated rather than asserted, for the
  first time since 2026-11-19.
- **A client.** ~~There is none and no device to run it on (question 8).~~ **CORRECTED 2026-12-01:
  question 60 made the client a web page on 2026-11-30, so the half that calls this role needs no
  device** — [`../web_client/src/receipt.js`](../web_client/README.md) runs decision 56's check in a
  browser, over a chunk of leaf hashes and the frontier around it. **What there is still none of is a
  COMPLETE client**: no identity flow and nothing that sends. `ReceiptCheck` remains the client's
  *caller* written as a program; the arithmetic it calls is the real thing.

## The dispute list, and the four things it says about itself

**Decision 55.3's artifact, written by [`Dispute`](src/lks/evote/mirror/Dispute.java)**:
`Dispute <storeA> <storeB> <chunkOrHead> <out.txt>`, exit 0 when the copies agree, 1 when one of
them is wrong, 2 when nothing could be attributed. **It writes the file even when they agree**,
because *"we compared them and they agree"* is a publishable fact and its absence is not.

**What it puts in the file, and each line of it is there because leaving it out would mislead:**

1. **THE REMEDY, in the voter's own terms and first** — *re-cast while the channel is open*, which is
   decision 55.4, **and not** *go to a polling station*: an in-person ballot supersedes a digital one,
   so sending voters to stations on replication lag would erase sound votes. The file says that it
   does not mean a ballot is gone.
2. **NO SIGNATURE, and why one would add nothing.** A mirror signs nothing — decision 55.7 — so the
   authority is the **head the file names**, whose root a witness quorum co-signed, plus arithmetic
   anybody can repeat with `Diff`. **The file is checkable rather than trusted.**
3. **The LOG's time and never the mirror's.** The only timestamp is the one inside the signed head;
   a mirror's clock is a claim nothing co-signed, which is decision 53's rule one tier down.
4. **No voter, and it cannot carry one.** A leaf index and a confirmation hash are public by
   construction and the link to a person is in no mirror — which is the property that makes
   publishing this the remedy rather than a second harm.

**And the surviving set is the complement, deliberately not listed.** Naming it *"the surviving-set
publication"* invites a file containing every surviving leaf hash, which at election scale is the
store again — to say what subtraction says. The counts are in the file; the set is the head's tree
size minus the listed indices.

### The distinction `Diff`'s verdict does not draw, and it is the finding from writing this

**A copy that is BEHIND and a copy that has LOST a leaf are both `SECOND_IS_WRONG`.** But a copy that
is thirty seconds behind disputes every leaf it has not reached yet — so a verbatim voter-facing list
would tell everyone who voted in the last minute to re-cast, **an electorate-wide alarm for a cause
that may be entirely benign**, which is exactly the false-alarm asymmetry decision 55.4 weighs.

So the file carries a **shape** beside the verdict:

| shape | what it means |
|---|---|
| `NONE` | nothing is disputed |
| `TAIL_ONLY` | every disputed index is **past the end** of one copy: what a copy that is behind looks like |
| `INTERIOR` | at least one disputed index is **inside** a copy's own range — a leaf it claims to hold and does not, or two copies holding different leaves at one index. **Loss or alteration, not lag** |

**WHAT TO DO WITH A `TAIL_ONLY` LIST IS THE OPERATOR'S CALL and the program says so rather than
deciding.** It does not suppress a list on its own: *a mirror deciding which disputes voters hear
about is the shape of the problem this tier exists to prevent.* **A hole inside a copy's claimed
range is `INTERIOR`** even though it is a missing leaf, which is the case a shape that only looked at
the last index would get wrong — `MirrorTest` stages exactly that.

## What if the log is gone — decision 57's other half

**A hash mirror can serve every receipt check and every diff and can reproduce nothing.** That is
the trade decision 57 made when it split one role into two, and
[`Reproduce`](src/lks/evote/mirror/Reproduce.java) is the other side of it:

```sh
Reproduce <leafStoreDir> <chunkOrHead> <outDir>   # exit 0 reproduced, 1 not the signed tree
```

**THE ROOT IS CHECKED FIRST AND THE ORDER IS NOT NEGOTIABLE.** Recovering a ballot set out of a
store that is not the signed tree would produce the one artifact this tier exists to make
impossible: **a plausible election nobody signed.** So the store is proved to be the log's tree —
its leaf hashes rebuild the root in a head a witness quorum co-signed — and only then are the
ballots recovered. `Reproduce.write` refuses outright on a store that failed.

**What it recovers**: the ballots, in log order, with their confirmation hashes — *the half only the
log ever held.* **What it cannot and must not invent**: `constants.json`, `context.json`, the
manifest, the guardians' files, the tally. **A mirror has never seen any of them**, they are the
election authority's and are published independently, and `REPRODUCED.txt` lists them by name so a
reader is never left to assume a reproduction is a record.

**And the filenames are not the record's, deliberately.** A record names each ballot by the
producer's confirmation code; a leaf is named by its index and its leaf hash. **Turning one into the
other is the producer's naming rule and a mirror asserting it would be reproducing the record's
shape from a rule it does not hold** — so the index carries both numbers and whoever has the rule
applies it.

**A ROOT CANNOT NAME A LEAF**, which is worth stating where a reader would expect otherwise: one
wrong hash anywhere changes the root and nothing about the root says where. `Reproduce` says only
that the store is not the tree, **and points at `Diff`**, which names the index by comparing against
another copy.

**The store is append-only because the log is.** `LeafStore.append` refuses to overwrite a leaf it
holds: *a leaf that arrives twice with different bytes is the log having two trees, which is
`witness/`'s case and not a store's to resolve.* And a store with a gap is **the leaves before it** —
never renumbered, because leaves 0–6 and 8 is a store of seven whose eighth is missing, and
returning eight would compare every later hash against the wrong index.

**This is also the only inverse of question 36's framing in the repository.** `Admission.canonical()`
writes it; `Reproduce.fieldsOf` reads it back and **refuses rather than guessing**: a length that
overruns, a length cut short, and a leaf that does not have exactly four fields.

**AND SINCE QUESTION 65 (2026-11-27) IT READS A VERSION FIRST, AND A BALLOT FIELD OF ONE OR TWO
PARTS.** The leaf is `0x01 || framed(ballotField) || framed(publicKey) || framed(blindSig) ||
framed(credSig)`, where `ballotField = framed(ballot) [|| framed(cross-list proof)]` —
[`../docs/LOG-SPEC.md`](../docs/LOG-SPEC.md) §7. Four more refusals come with it, each named in
the output rather than reported as a field count: **a leaf with no version byte** (every leaf written
before that date, whose first byte is `0x00`) is refused **as the old layout**; a leaf from a
**newer** producer is refused naming both versions; an **empty** second part is refused, because an
empty framed part and an absent one would be two encodings of one thing; and a ballot field with
three parts is refused.

**`Reproduce.VERSION` is a local copy of `Admission.Submission.VERSION` and not an import**, for the
same reason the whole reader is a re-implementation: decision 19 gives this component its own build,
and `tools/isolation.py` check 5 reports an import that leaves a root. **What keeps the two equal is
a vector rather than a type** — `web_client/testdata/java-log-vectors.json`, emitted from the real
`canonical()` and read by this reader's tests and the browser's.

## Running it

```sh
./mirror/build.sh      # compiles against ../log/src and runs MirrorTest -- seconds
```

A JDK and nothing else, like every component here: the specification in
[`LOG-SPEC.md`](../docs/LOG-SPEC.md) §12 has to be implementable by a third party who has not read
this directory.
