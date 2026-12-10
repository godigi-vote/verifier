# `log/` — the transparency log

**The first code in this project, written 2026-11-10.** It implements
[`../docs/LOG-SPEC.md`](../docs/LOG-SPEC.md), which is normative: if the two disagree, the
specification is right and this is a bug.

```
./build.sh          # compiles and runs the tests; exit status is the result
```

**No build tool and no dependencies, on purpose.** `docs/OPEN-QUESTIONS.md` §26.2 requires a
specification complete enough for a third party to write a verifier from, and a reference
implementation that compiles with nothing but a JDK is the most faithful companion to that. It also
gives this component the cleanest possible dependency closure, which is what README decision 19
asks of every back-end.

## Why this was built first

It is the one piece that is needed **whichever way the open decisions go**. It does not depend on
question 21 (whether the tally crypto is adopted or implemented), on question 24 (whether the
voter↔ballot link is retained), or on having an Android device. And it is required for
**defensibility** — proving a correct election correct against a bad-faith claimant — which
`docs/THREAT-MODEL.md` §4 scores as the weakest row with a mechanical fix.

It is also the condition under which the retained link could be dropped: `docs/OPEN-QUESTIONS.md`
§24.8.

## What is here

| file | what it does |
|---|---|
| `Hashing.java` | leaf and node hashing with RFC 6962's domain-separating prefixes, and the tree's split point |
| `MerkleTree.java` | the log's side — append, `MTH`, inclusion paths, consistency proofs |
| `MerkleVerifier.java` | verification, **sharing no code with `MerkleTree`** and never given one. A verifier that borrows the prover's arithmetic cannot catch the prover's mistakes |
| `SignedTreeHead.java` | the fixed 49-byte signed head, Ed25519, and equivocation detection |
| `Acknowledgement.java` | the voter's receipt: `confirmation_hash`, index, path, signed head |
| `TransparencyLog.java` | append a ballot, get a receipt |
| `test/…/LogTest.java` | the tests. No framework, for the same reason there are no dependencies |

## What it proves and what it does not

**Proves:** the published record was not altered, everyone saw the same record, and a named ballot
is in it.

**Does not prove completeness.** A ballot never written leaves no trace in the log, and no chaining
reveals an absence — **omission is invisible from inside the record**. That is why
`Acknowledgement` exists: the receipt lives outside the log, with the one person who would notice.
**A log without receipts is not enough, and receipts without a log are not enough.**

**Proves nothing about what a ballot contains**, or whether it encrypted what its voter intended.
`docs/THREAT-MODEL.md` TA-1 concedes the device.

## How it was checked

**3,979 checks pass** (plus `Release`'s 21 and `Dump`'s 47, each its own entry point) with `javac -Xlint:all` clean, covering inclusion and consistency proofs for
every leaf of every tree size up to 33, and rejection of flipped roots, flipped leaves, flipped proof
steps, wrong indices, truncated and over-long paths, rewritten prefixes, foreign keys and a head
over an empty tree. **`Release`'s own 21 are counted separately**, below.

**The arithmetic was also cross-checked against something other than itself.** The five anchor
hashes in the specification's §9, and the 3- and 5-leaf roots in §9.1, were computed with
`sha256sum` and `xxd` in a shell and compared with this code's output — they agree exactly,
including the left-full 2/1 and 4/1 splits. **Tests that only check an implementation against
itself would have passed on a consistently wrong tree.**

## What this is not yet

**A RELEASE LOG, decided 2026-11-30 — the DIGEST is built, the LOG OF IT is not.** Question 30 chose
**binary transparency** as the mechanism that keeps a client checkable, and question 67 settled what
gets logged on the surface being built: **a frozen, versioned bundle whose hash is published and
logged**, so *which client was current during this election* becomes a public fact and a bundle that
is **not in the log** is detectable. **One item and not two**, since the two questions converged.

**BUILT: [`Release.java`](src/lks/evote/log/Release.java), and 21 checks in its own entry point.** The
canonical manifest of a bundle — every regular file, by the path a browser requests, sorted, each with
its own digest — and a digest over that manifest under its own separator `0x20`, distinct from the
tree's `0x00` and `0x01`, so a bundle value can never be presented as a leaf or a node. **It is
runnable on purpose**: `java -cp out lks.evote.log.Release <dir>` prints the manifest and the digest,
because **a number nobody outside this project can reproduce is not evidence.** Against
`web_client/src` on the day it was written: **seven files, bundle
`b22b0c06885b87e7c06288eab927459cceb4127b7bad55057c666150ea54d2ed`.**

**What the refusals are for.** A **symbolic link** is refused, because the bytes it serves depend on
something outside the bundle; an **empty bundle** is refused, because a digest over nothing is a
digest nobody can check. And **a file moved is a different bundle** — the path is what a browser
requests, so the **file set** is hashed and not the bytes.

**A SEPARATE TREE FROM THE ELECTION LOG, AND THAT IS NOT NEGOTIABLE.** Question 36 made a leaf **the
submission**, and [`../docs/PHASE-STATEMENT.md`](../docs/PHASE-STATEMENT.md) §1 refuses a second kind
of leaf by name: *a log with two kinds of leaf makes every one of them ask which kind it is holding,
and a voter's `confirmation_hash` stops meaning one thing.* So a release goes in a log of its own,
with its own key and its own heads, using this same library — `ReleaseTest` builds two instances and
asserts the election tree is untouched. **Appending a bundle digest to the election's tree would be a
defect, not a shortcut.**

## The leaf dump — [`Dump.java`](src/lks/evote/log/Dump.java), question 69, 2026-12-01

**An archive of a contiguous run of leaves, carrying the signed head it was taken against** —
[`../docs/LOG-SPEC.md`](../docs/LOG-SPEC.md) §13, which is what a third party implements from.

**It exists for the full mirror, which could not be filled at all**: the log serves ordered leaf
*hashes* and never a leaf, and a per-leaf route is refused by question 56.2 because it would hand
whoever answers it a voter-to-ballot link at the network layer. An archive has **no per-request
granularity to correlate.**

**AN ARCHIVE THAT DOES NOT NAME ITS HEAD IS NOT EVIDENCE OF ANYTHING**, which is the invariant this
class exists to enforce: the head's own 49 signed bytes and its signature are *inside* the file, so a
reader checks the log's signature over the log's own tree size and root before it believes one leaf.
**That is what makes the SOURCE irrelevant** — an archive may be accepted from a third party who
mirrors archives, from an operator's route, or from a disk.

| | |
|---|---|
| `of(head, from, leaves)` | refuses an empty dump, a leaf of no bytes, and leaves beyond the head's own tree |
| `bytes()` / `parse(…)` | the §13.1 layout, refusing a version it does not implement and bytes after the last leaf |
| `headVerifies(key)` | step 1, under a **provisioned** key |
| `rebuildsItsOwnRoot()` | step 2 — and it **throws on a fragment** rather than returning false, because false would read as *these leaves are wrong* when the truth is *this is a piece* |
| `digest()` | `H(0x21 ‖ dump)`, separated from a leaf, a node and a bundle |
| `--write` | **the producer's entry point**, which `roles/log/dump.sh` calls |

**The check that shows why step 2 is not redundant with step 1**: a head over the **same leaves in
another order** verifies as a signature — the log really did sign it — and is caught only by
rebuilding the root. A log is an ordered structure, and the same multiset in another order is a
different record.

**NOT BUILT: the release log as a deployed thing** — no key, no heads, no service, no publication
path, and **no definition of a deployment's bundle root**, because which files are *the* bundle is a
deployment's statement rather than this library's. **The old note here said the whole item was parked
with Solution A** ([`../docs/QUESTIONS-DECIDED.md`](../docs/QUESTIONS-DECIDED.md) §30.5); question 67
brought it back for the surface being built, which is why it is half built rather than parked.

**And what it does not buy travels with it wherever it is claimed: the voter cannot perform the
comparison from inside the page**, and a bundle served to one voter is caught only if somebody else
fetches that same version. It makes a hostile bundle **evidenced after the fact**, which is the same
class of protection as the `confirmation_hash`. **It is not an answer to the untrusted client.**


In-memory and single-threaded — **and "durability is a later increment" became imprecise on
2026-11-17, which this paragraph did not notice until 2026-11-26.** Durability exists where a
deployment needs it: [`../roles/log/`](../roles/log/README.md)'s service inserts every submission
into Postgres **before** the tree is touched and **replays the table at start**, in that order and
for the stated reason — *"if the process dies between the two, the row is durable and the restart
replays it; the other order would lose a submission the voter already holds an acknowledgement
for."* **What is in-memory is this library's tree**, which is rebuilt from those rows, and a second
durability mechanism here would be a second place for the same fact to live.

**So what is actually still a later increment is two things**: **concurrency** — this tree is
single-threaded and the service in front of it is single-threaded Node, which is consistent rather
than solved — and **the serialisation of the published record**, which waits on question 21, because
the leaves are whatever a ballot turns out to be. The log treats them as opaque bytes and never needs to know — one fewer
component that could learn what someone voted.

Witness co-signing is **not implemented here, and deliberately not**: it is
[`../witness/`](../witness/README.md)'s, and the two components declare no dependency on each other
in either direction. What this component owns is the artefact a witness signs — the 49 bytes of the
specification's §6, which a co-signature carries verbatim as its tail.

**One thing was added here for the witnesses on 2026-11-17** (§11.6, decision 37):
`SignedTreeHead.emptyTreeBytes` and `signEmptyTree`, the **enrolment statement** — §6's own layout
with `treeSize = 0` and the root of the empty tree, which the five witnesses co-sign *before the
window opens* so that each can record the offset it will be held to. It lives here because **the log
is what signs it**: it is the log's own tree being named as empty, and a baseline taken from a
statement nobody signed would let whoever offered it choose the figure a witness's drift is measured
from. **It is not a head and cannot become one** — §6 requires every verifier to reject a head of
size 0 and the constructor refuses to build one, which is precisely what makes these bytes safe for
the head key to sign. `LogDaemon`'s `ENROLMENT` serves it, and **it takes no argument: the timestamp is this log's own
clock**. A witness's baseline is `observed − statement.timestamp` and its drift afterwards is
`observed − head.timestamp` measured against that, so **the statement and the heads must be stamped
by the same clock** — a caller passing a figure of its own hands every witness a baseline off by the
difference, and the symptom is not a bad enrolment but **all five witnesses refusing the first honest
head**, which reads as five broken witnesses rather than one bad argument. *(Found by driving the
two daemons over their sockets, 2026-11-17.)* Issuing it **once** is the service's job, not this
one's: `roles/log` keeps the statement as a row the way it keeps the close, and offers that one row
to all five — five baselines against five different statements would measure the order the witnesses
were asked in rather than their clocks.

## One gap, found by using it — 2026-11-12

**`TransparencyLog` could not serve an inclusion proof for a leaf already in the log.** A path came
back only from `append()`, so a voter could check their acknowledgement at the moment of casting
**and never again**. A log that cannot answer *"is my ballot still in the tree you published an hour
later?"* is not doing the job [`../docs/LOG-SPEC.md`](../docs/LOG-SPEC.md) §1 claims for it, because
that question is what inclusion is **for**.

`MerkleTree.inclusionPath(index, size)` existed all along — `TransparencyLog` simply did not expose
it. Now it does.

**The gap was invisible until two components were made to work together**
([`../publish/`](../publish/)), which is the usual reason to make them. Nothing in this component's
checks — 1,245 of them at the time — could have caught it: they all test what the log computes, and this was about what it
*offers*.
