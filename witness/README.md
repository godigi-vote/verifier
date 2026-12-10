# `witness/` — the log told two stories, and this is how that becomes evidence

## Five witnesses as five processes — `roles/witness/check.sh`

**Added 2026-11-16.** `daemon/` is one witness behind a Unix domain socket, and
[`../roles/witness/service/`](../roles/witness/service/) is its HTTP tier with its own database.
This component's own check runs five `Witness` objects in one JVM sharing a heap **and five clocks
one process set**; that one runs **five daemons behind five services with five databases**, and
offers them heads over sockets. §26.2 item 4 wants parties that are not us and do not share an
operator, which no program can demonstrate — but a deployment of five of these is the first
arrangement in which the sentence could become true. **Five since 2026-11-17** (decision 35), with a
quorum of three, so that two may drop and the quorum still holds: the margin is the spare, and
raising the count alone was never on the table because three of seven is a cheaper forgery than
three of five.

**And the clocks must not be shared either**, which is the same requirement one layer along:
witnesses that share an *operator* prove nothing about split views, and witnesses that share a *time
source* prove nothing about time. Five timestamps from one time server is **one clock reported five
times**, and an attacker who moves it moves the quorum together and invisibly. **No file can check
that** — nothing in a co-signature reveals a host's time configuration — so it is an operating
agreement (question 38) and this repository says so rather than pretending otherwise.

**Staging a split view across real processes needs a process willing to equivocate**, so
`log/daemon` gained a `FORGE` verb that signs a head over a root it did not compute: one key, two
trees, one size. It is named so nobody mistakes it for a feature, on `crosslist/`'s precedent of
building a deliberately broken parameter set to show that an inequality mattered. The witness
refuses it — `equivocation at size 5` — keeps the memory it had, and holds the convicting pair.

**A witness's 49 bytes are persisted**, because the honest limit "can be lied to once" would
otherwise become *once per restart*. The check restarts a witness and asserts it still refuses the
head it already refused.

**Building that found question 46's third instance, which was worse than the first two — and
2026-11-17 closed it.** A witness replaying its stored head into a fresh daemon used to fail if
**the log** had restarted, because the head was signed by the log's old key: a log restart left
every witness unable to restore its memory, and the split-view defence reset to
can-be-lied-to-once at that moment. All five daemons now reach their signing keys by handle out of
a keystore, so `roles/witness/check.sh` **restarts the log as well**, and a witness restores a head
the dead log process signed. The limit is "can be lied to once" again, and it is not once per
restart of anything.

**What that did not fix, and the check says so in both directions.** A witness's **identity** is in
its keystore and its **memory** is in its Postgres, replayed by its Node tier at that tier's start —
so a Java daemon restarted *alone* is the same witness with no memory, which can be lied to once.
Two mechanisms, and question 46 was one of them. **And a software keystore on the same host is not
an HSM**: five witness keys in five `0700` directories on one machine are reachable by whoever
reaches the machine, which is question 38's option (d) — "us several times over" — wearing better
file permissions. The campus run has the HSM's shape and not its property.

```
./build.sh        # 150 checks: the split view, the enrolment refusal, the
                  # clock tolerance, and the two drift attributions
../roles/witness/check.sh   # across five processes: the split view, a log
                            # restart, a witness restart, and the enrolment
```

**A witness's memory is now 49 bytes AND ONE OFFSET**, and getting the second one back across a
restart took a second mechanism — found 2026-11-17 by restarting a deployed witness.

Replaying the stored enrolment statement through `enrol()` **re-reads the clock**, so the baseline
comes back shifted by the length of the outage: 43 ms came back as 3284 ms after a 3.3-second
restart, and over a window measured in days it comes back as **hours**. The witness then refuses
every honest head on drift — **it would have left the quorum by restarting**, which is the one
failure five witnesses and a quorum of three exist to *absorb* and not to *cause*.

`restore()` recomputes the figure from **two signed things** instead: the log's enrolment statement,
and the co-signature **this witness itself made** over its own observed time. Nobody supplies a
number — a caller offering any other figure produces a signature that does not verify under this
witness's key. It is the same discipline as restoring the 49 bytes: the memory comes back because it
is *checkable*, not because it was stored. And unlike `enrol()` it is **not blocked by holding a
head**, because re-adopting a figure the witness demonstrably committed to *before* the first ballot
is not the lie that co-signing a fresh "the tree is empty" would be — so a restart does not have to
replay the enrolment before the head.

**This is question 26's answer built.** Decided 2026-11-13: *(a) plus (b)* — a published
hash-chained record with inclusion proofs **and** third-party mirroring with a widely witnessed
head. (b) had never been built, and [`../publish/`](../publish/README.md) said so in its own words:
*"no gossip, no witnesses, no second log, so the split-view attack LOG-SPEC §5 is written against is
not demonstrated."*

It is now demonstrated. The wire format is
[`../docs/LOG-SPEC.md`](../docs/LOG-SPEC.md) §11, which that document had been carrying on its
"not yet specified" list.

## What a witness is for, and what it is not

**A signature does not stop a log from signing two trees.** It can show one to the voter and
another to the counters, and every signature on both is valid. That is the split view, and
consistency proofs exist to make it detectable — **by someone who sees both**.

A witness keeps **one head per log, 49 bytes**, and will only co-sign a head that *contains* the
one it holds. So a log wanting two views must either equivocate to a witness — which produces the
evidence — or stop being able to show a co-signed head at all.

**It checks nothing about any ballot and never sees one.** It checks that the log tells one story.

| the question | who answers it |
|---|---|
| are the published ballots well formed and correctly tallied? | MITRE's and Aarhus's verifiers |
| was my ballot dropped before it got in? | the voter's acknowledgement ([`../publish/`](../publish/README.md)) |
| was each published ballot entitled to be there? | the credential gate ([`../election/`](../election/README.md)) |
| **is the log showing everyone the same tree?** | **this** |

## The case the component exists for

```
the first witness co-signs the view it was shown
the second co-signs the other view, and sees nothing wrong
neither witness alone holds any evidence
and the pair convicts the log, checkable by anyone with its public key
```

One log key, two trees, the same `treeSize`, different roots — a voter's ballot in one and not the
other. **Both witnesses behave correctly and neither detects anything.** What finds it is comparing
what they published, which is gossip in one line, and the resulting pair is §6's evidence:
checkable by anyone holding the log's public key, **without trusting either witness**.

A witness shown *both* views detects it alone, and the test covers that too.

## What else it refuses

- **a rollback** — a head at size 3 after one at size 6;
- **a rewrite** — a longer tree that does not contain the witnessed one as a prefix, caught by the
  consistency proof the log cannot produce. The test also checks that the log **cannot refute** the
  evidence with a proof, rather than assuming no such proof exists;
- **a forged co-signature**, a flipped bit, a borrowed identifier — the identifier is derived from
  the witness's public key, so it cannot be claimed without the key;
- **a co-signature replayed onto a later head**;
- **the log's own signature offered as a co-signature**, which is what the `0x03` prefix is for;
- **an edited observation time** — the witness's own clock is *inside* the signed bytes since
  version `0x03`, so whoever republishes the evidence cannot change when a witness said it looked;
- **an enrolment from a witness that has already seen a ballot**, which is the refusal that dates
  the whole mechanism (§11.6) and the one that needs no clock at all;
- **a head whose offset has drifted more than 15 seconds from that witness's own enrolment
  baseline**, with both values named in the refusal. **A steady offset is known and harmless; a
  jump is an attack** — a witness honestly and constantly three seconds fast is never punished for
  it.

And on the client side: **two co-signatures are not three**, the same one three times is not three,
and a co-signature from a witness the client was not shipped with **is not counted at all**. The
threshold is **3 of 5** since 2026-11-17 (§11.3, decision 35) and it is a **parameter everywhere**:
the threshold and the witness list belong to the client, so a log serving a split view must corrupt
parties it did not choose. Five rather than three so that **two may drop and the quorum still
holds** — the margin is the spare.

## Whose clock moved — the thing five witnesses can do and three cannot

Every co-signature carries that witness's own `observedAtMillis`, and every witness recorded a
baseline when it enrolled, so the published bytes hold **five independent offset series** over the
same heads. For a witness `w` and a head `i`: `shift = (observed − logTimestamp) − baseline`.

- **All five shifting together means the LOG's clock moved.** Each witness's own clock is where it
  was and the one number they all subtract from moved, so every difference moves by the same amount.
- **One shifting alone means THAT WITNESS's clock moved.** The log's timestamp is the same number
  for everybody.

`Drift` is the arithmetic and `publish/check`'s `CheckDrift` is the outsider's way into it. **With
three you can suspect; with five you can attribute** — and it is over published bytes, so it trusts
nobody. The staged pair is in `publish/check.sh`: a log's clock moved, then one witness's.

**What it cannot establish.** Not whether a clock is *right*, only whether it *changed* — a baseline
wrong at enrolment is wrong for the whole window, and §11.6 accepts that deliberately rather than
refuse an election that cannot open because one operator's time source was slow to settle. Not
anything about a head no witness saw. Not the middle cases: two of five shifting is consistent with
two bad clocks *and* with a moved log whose other witnesses were absent, and the verdict then names
who moved and blames nobody. And **nothing at all if the witnesses share a time source** — five
timestamps from one server is one clock reported five times, and it would shift together exactly as
a moved log does. That independence is an operating agreement (question 38) and no file can check it.

**The reader's sensitivity is not the refusal tolerance.** Fifteen seconds is what a *witness*
refuses a head on, at the time; the attribution's threshold has to be *smaller*, because a move big
enough to be refused never collects a co-signature at all. Drift inside the tolerance is co-signed
**and recorded**, and that is the case the attribution exists for.

## What this is not

- **The witnesses are objects in one JVM.** §26.2 item 4 requires witnesses that "are not us and do
  not share an operator", and that is a deployment property no single program can demonstrate. What
  is demonstrated is the mechanism they would run.
- **It does not prove a ballot was dropped.** A log can equivocate without dropping anything and
  drop without equivocating; omission is the acknowledgement's job. Two gaps, two mechanisms.
- **The protection begins at a witness's second head.** A witness that has seen nothing has nothing
  to be consistent with — `m = 0` is rejected by §5.1 — so a log can lie once to a witness that has
  never seen it. That is an argument for long-lived witnesses and for clients that demand several,
  and it is a real limit rather than a detail.
- **No gossip protocol.** §11 reduces what gossip must carry; it does not remove it, and
  `LOG-SPEC.md` §10 still lists it as unspecified.
