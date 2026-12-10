# `PHASE-STATEMENT.md` — the normative format of a phase statement

**Normative, 2026-11-17, for README decision 34.** If the implementation and this document disagree,
**this document is right and the code is a bug** — the rule [`LOG-SPEC.md`](LOG-SPEC.md) sets for the
log, applied here for the same reason: §26.2 requires a specification complete enough for a third
party to check a statement **without asking us**. It sits beside `LOG-SPEC.md` and
[`CROSS-LIST-PROOF.md`](CROSS-LIST-PROOF.md) rather than inside either, because a phase statement is
about neither a tree's shape nor a ballot's.

**The implementation is `witness/daemon/lks/evote/witness/PhaseStatement.java`**, which is the only
one, and every party uses it: the commission that signs (`publish/src/.../Close.java`), the
witnesses that co-sign (`witness/daemon/.../WitnessDaemon.java`, verb `COSIGN`), each service that
enforces its own copy (`roles/log`, `roles/publisher`, through a fork of
`lks.evote.witness.CheckStatement`), and the outsider
(`publish/check/.../CheckArchive.java`, `roles/verifier/archive.sh`).

**This document holds itself to `LOG-SPEC.md`'s standard: a third party can check a phase statement
without asking us.** Everything needed is below — the bytes, the two prefixes, the order of the
checks and the test an outsider runs.


## 1. What a phase statement is, and why it is not a leaf

README decision 34, closing question 52: **a phase transition is an event, not a moment.** A
statement says

> the digital channel closed at **tree size N**

is signed by the authority that closed it, and is **agreed** when a quorum of witnesses co-signs it.

**The obvious implementation is wrong and is rejected by name.** Appending the transition to the log
*as a leaf* would make it "an event in the log" — but question 36 decided that a leaf is **the
submission**: `ballot ‖ credential ‖ blind_sig ‖ cred_sig`. The gates read a leaf that way, the
published record's acknowledgements say so in `leaf_source`, and `publish/check`'s `CheckArchive`
rebuilds the tree from leaves of that shape. **A log with two kinds of leaf makes every one of them
ask which kind it is holding, and a voter's `confirmation_hash` stops meaning one thing.**

So the boundary is bound to a **size** instead, and the question that matters becomes an **ordering**
question:

```
was this ballot in before the close?   ->   leaf_index < N
```

**Answerable by an outsider with no clock at all.** That is the property this format exists for, and
it is worth more than any timestamp we could have signed.

**What it buys that a clock cannot: a bad clock can no longer close the channel or extend it**,
because the boundary is a statement over a tree size and not a time. A clock still decides *when the
authority chooses to issue the statement*, and fine-grained lifetimes still need one — the issuer's
two-minute voucher (`roles/issuer/service/server.js`).

**What it does not establish, and the half that is not here:** whether tree size N was reached at the
hour the commission declared. A co-signature attests **what** a witness saw and never **when**;
witness observation times do not exist in this format. They are question 53 — **decided the same
day as decision 35**, which adds `observedAtMillis` to §11.1's co-signature over a **head** and
raises the quorum to 3-of-5. **Nothing in this document depends on that**, and nothing in it is
changed by it: a statement's co-signature is a different signature over different bytes under a
different prefix, in a type of its own.

**What decision 35 does change here is a NUMBER, not a format:** every quorum in the implementation
is a parameter whose default is 2 (2-of-3, the arrangement deployed today). With 3-of-5 the
deployment passes **3** — to `CheckStatement`, to the log's service, to the publisher and to
`CheckArchive` — and the §6 rule still holds: that number is the **verifier's**, never the
authority's.


## 2. The signed bytes

The authority signs, with **Ed25519** and its own key:

```
0x10 || version (1) || phase (1) || treeSize (8, big endian)
     || rootHash (32) || election (32) || H(logKey) (32)
```

107 bytes. `version` is `0x01`.

**AND 187 BYTES FOR A SUPERSESSION, which is the one phase with a second layout** — §7.1. **The
phase is at a fixed offset before every variable part** (byte 2), so a reader reads the phase and
then knows the exact length; a reader that assumed 107 would verify nothing, because the signature is
over the whole bytes.

A witness co-signs **the same 107 bytes** under its own prefix and with the key it already has:

```
0x11 || witnessId (8) || the 107 bytes above
```

**The two leading bytes are load-bearing**, for the reason §11.1 gives for its own: without a
distinct prefix a value produced for one role could be offered as another. The prefixes in use are

| | |
|---|---|
| `0x00`, `0x01` | RFC 6962 leaf and node (§2), and `0x01` again as the signed tree head's version (§6) |
| `0x02`, and `0x03` since decision 35 | a witness's co-signature **over a head** (§11.1) |
| `0x10` | an authority's signature **over a phase statement** |
| `0x11` | a witness's co-signature **over a phase statement** |

**`witnessId` is the same party's identifier as §11.1's**: the first 8 bytes of SHA-256 over the
witness's public key, so a witness that co-signs a head and a witness that co-signs a statement are
**the same party** to a client shipped one witness list. **The pair is this format's own type
(`PhaseStatement.Co`) and not `CoSignature`** — deliberately, because §11.1's record is question
53's to change, and decision 35 did change it on the same day this was written (`0x03`, plus
`observedAtMillis`). A statement that reused that record would have inherited an observation time by
accident, and **this format is free of one on purpose**.

`H(logKey)` is plain SHA-256 over the log's X.509 `SubjectPublicKeyInfo`. It is what makes a
statement about **one log's** tree: without it, "tree size 14 with root R" could be replayed against
any log that happened to pass through that state. `election` is the **sealed `manifest_hash`** —
`roles/manifest` seals it, `record/`'s `context.json` carries it — so a statement cannot be replayed
into another election either.


## 3. The phases, and which of them can be an ordering at all

| phase | code | witnessed | |
|---|---|---|---|
| `issuance_opened` | `0x01` | — | **RESERVED, and not expressible as an ordering.** See below. |
| `casting_opened` | `0x02` | — | **RESERVED**, same reason. |
| `digital_closed` | `0x03` | **yes** | the digital channel closed at tree size N |
| `in_person_closed` | `0x04` | no | every channel closed: the commission's statement, which no log of ours observes |
| `window_superseded` | `0x05` | **yes, and weaker** | the act a sealed window cannot perform — **BUILT 2026-12-03**, §7. A quorum here says *issued no earlier than tree size N* |

**A close has a history and an opening does not**, which is the honest asymmetry in decision 34.
"The digital channel closed at tree size N" is checkable by anybody holding the log: the tree has N
leaves and the close names them. "Casting opened" has nothing behind it — the tree is empty before
the first ballot, and tree size 0 is the same value on both sides of that boundary, so a statement
about an opening would be **a timestamp wearing a tree size**.

**So the openings live in the sealed window and the closes are statements.** `roles/manifest` seals
`issuance_opens_at`, `casting_opens_at` and `digital_closes_at` as part of the election's definition
and serves them at `/window`; every phase-sensitive service enforces its own copy. The two reserved
codes exist so that nobody later numbers something else into them.

**`in_person_closed` is conduct and not a mechanism.** No log of ours observes a polling station
shutting, so there is nothing for a witness to have seen and a co-signature over it would attest a
fact nobody attested — `roles/witness` **refuses** it by name. What it establishes is **authorship**:
the commission said it. [`ARCHITECTURE.md`](ARCHITECTURE.md) §8.3's rule that no digital
result may be published before every channel closes therefore rests on an attested human act, and
this document says so rather than dressing it as a proof.

**It still carries a tree size**: the one the `digital_closed` statement it follows names. That is
the only ordering available for an event nobody watched, and it is enough to stop an in-person close
being presented as having happened **before** the digital close it must follow (decision 21).


## 4. The published file

Plain text, one key per line, `#` comments — the shape every published artifact in this repository
uses, so a third party needs no parser of ours.

```
phase_statement     1
phase               digital_closed
election            <64 hex>            # the sealed manifest_hash
tree_size           14
root_hash           <64 hex>            # the root at that size
log_key_hash        <64 hex>            # SHA-256 over the log's X.509 public key
authority           commission          # A NAME. Outside the signed bytes: not evidence.
authority_key       <hex X.509>
authority_signature <hex>
witness             <16 hex id> <hex signature>
witness_key         <16 hex id> <hex X.509>
```

**A SUPERSESSION CARRIES THREE MORE KEYS AND NO OTHER PHASE MAY** — §7.1, and a reader refuses them
in both directions, because lines outside the signed bytes are evidence of nothing:

```
window_was          1764000000000 1764100000000 1764200000000   # the three sealed instants
window_now          1764000000000 1764100000000 1764209999999   # what they become
supersedes          <64 hex>      # SHA-256 over the artefact this replaces
```

`witness` / `witness_key` repeat, one pair per co-signature. Hex is written uppercase and read
case-insensitively; a key may be hex or base64, because the deployed log serves base64 and `publish/`
writes hex.

**`authority` is a name and not evidence**, exactly as `origin` is in a signed tree head: it is
outside the signed bytes, so a publisher that lied about it would be caught by nothing in the file.
**The key is the evidence** — and only against a key the verifier holds out of band, which is
[`THE-CAMPUS-RUN.md`](THE-CAMPUS-RUN.md) §6.1's invariant: a client checks keys that ship.

**Where it is published:** `phase/digital_closed.txt` and `phase/in_person_closed.txt` in the
published root (`roles/publisher`, **stage one** — a close names the number of digital submissions,
which the signed tree head beside it already carries), and at `GET /close` on the log that closed.
Both serve the **bytes as co-signed**; a re-rendering would break every signature over them.


## 5. What a witness must do before co-signing

A witness keeps **one head per log** and nothing else (§11.2). The one thing it can honestly say
about a close is that **the tree it holds is the tree the close names**, so it co-signs only if:

1. the phase is `digital_closed` — **it refuses every other phase**, and `in_person_closed` for the
   reason in §3;
2. `log_key_hash` is H(the log key it was started with) — not another log's tree;
3. the authority's signature verifies, under the authority key it was shipped with where it has one.
   A witness started without one **says so at every start** and checks only that the statement
   verifies under the key it carries;
4. the head it holds is **exactly** `tree_size` and `root_hash`. A **smaller** tree means it has not
   seen the tree reach that size; a **larger** one means the log went on appending past the close it
   is now asking to have agreed; the same size with a different root is §6's equivocation.

**So a quorum over a close means a quorum had seen exactly that tree and no more of it — and not one
of them had to say what time it was.** That is why a witness can co-sign a statement with the key it
already has, and why question 53's change (the witness's own observation time) lands on
`CoSignature` and not here.

Every refusal names its reason, because a refusal without one is unauditable and the reason is the
evidence.


## 6. What a verifier must do, and what the threshold is

`lks.evote.witness.CheckStatement <statement> [quorum] [trust.txt]` is the implementation; the
checks, in the order a receiving party wants them:

1. **authorship**, under the key the verifier was **given**. Separately from the quorum, because the
   two fail separately: a witness co-signs what it was shown and not who showed it;
2. **the quorum**, counted over **distinct witnesses the verifier itself holds keys for**. §11.3's
   rule applies unchanged: *the threshold and the witness list belong to the client, never to the
   log* — and here, never to the authority either. **An authority that chose which witnesses count
   could agree a close with itself.** For `in_person_closed` a verifier must **not** demand a quorum,
   and must say why;
3. **this election**: `election` is the `manifest_hash` the verifier holds;
4. **this log**: `log_key_hash` is H(the key the verifier fetched from the log);
5. **the ordering test**, which is the point:
   **every counted ballot has `leaf_index < tree_size`**, and the published head's size is that same
   `tree_size`, so no leaf sits beyond the close. Integer comparisons: no clock, no key of ours, no
   permission from us. `CheckArchive` asserts both over a published record.

**A trust file that was named and cannot be read is a refusal**, not a fallback to the keys the
statement carries — which is what any forger would arrange.

The trust file is the keys that ship:

```
authority_key <hex or base64 X.509>
witness_key   <id> <key>        # one per witness the verifier accepts
election      <64 hex>
log_key       <hex or base64 X.509>
```


## 7. What a sealed window cannot do, and where that act lives

**A real election extends its hours by a decision of the commission, and a sealed window cannot be
extended** — that is what sealing it is for. `roles/manifest` refuses a changed window exactly as it
refuses a changed manifest, and `roles/issuer` holds its own copy of the sealed window.

**So the extension is not an edit.** It is a **new signed statement that supersedes the sealed
window**, with its own witnessed agreement, which each service then enforces in place of its copy.
**BUILT 2026-12-03, and this section's five requirements are what it was built from.** They were
written on 2026-11-17 so that whoever implemented it would not have to invent it, and nothing in them
had to be invented — what follows is the list as it stood, with §7.1 and §7.2 recording what the
implementation added and what it did not close.

What such a statement carries:

- the **election** and the **log** bindings of §2, unchanged;
- the **superseded window** — the three instants as sealed — and the **new** ones, so a reader sees
  what moved rather than only what is now true;
- a **monotonicity rule**: an extension may only move an instant **later**, and may not move one that
  is already past. Shortening a window retroactively would invalidate acts already permitted, which
  is `Phase`'s "the clock does not run backwards" applied to the window itself;
- **a tree size, for the agreement to mean anything.** An extension is about the future, so it has no
  ordering of its own; what a witness can attest is the tree it held **when the extension was
  issued**, which bounds the statement's own position in the log's history. A quorum over that says
  *this extension was issued no earlier than tree size N*, which is weaker than a close's agreement
  and should be described as such;
- and a **supersession chain**: each statement names the hash of the one it replaces, so a service
  enforces the **latest** it can verify and a reader can see the whole sequence. Two unrelated
  extensions of one window is the failure this prevents.

### 7.1 What the implementation added, because the list above did not decide it

**THE LAYOUT.** A supersession's signed bytes are §2's 107 plus six instants and the chain link:

```
0x10 || version (1) || phase (1) || treeSize (8) || rootHash (32) || election (32)
     || H(logKey) (32)
     || issuance_was (8) || casting_was (8) || closes_was (8)
     || issuance_now (8) || casting_now (8) || closes_now (8)
     || supersedes (32)
```

187 bytes, and **the phase is at a fixed offset before every variable part**, which is what lets one
format carry two layouts. `lks.evote.witness.PhaseStatement.signedBytes` refuses to write the short
form under `0x05`, so a statement that claims to extend a window and names none cannot be signed.

**THE CHAIN'S ROOT.** `supersedes` is SHA-256 over the artefact replaced: **the sealed window's
declared bytes** for a first extension — the text `roles/manifest` sealed, which it serves at
`/window` — and the previous statement's 187 signed bytes for each one after. The two preimages
cannot be confused: a statement's bytes begin with `0x10`.

**WHO ENFORCES WHAT, because the monotonicity rule has two halves and only one of them is
clock-free.** *An extension may only move an instant later* is pure arithmetic over two triples and
lives in `PhaseStatement.Window`, where every reader gets the same answer forever — it is checked
when a statement is constructed, before it is signed, and by every witness asked to co-sign.
*It may not move one already past* needs a clock, so it is `lks.evote.witness.WindowChain`'s, **with
the clock passed in as an argument** rather than read: a check whose input is the host's clock cannot
be tested, and only the instants a statement actually MOVES are tested, so an extension issued
mid-election is the ordinary case and not an objection.

**WHAT A WITNESS DOES.** It co-signs under the same rule as a close: the head it holds must be
exactly the tree the statement names. A witness holds one head (§11.2), so *I saw a tree of at least
N* is not something it can say about a root at N without a consistency proof it was never given — so
it says the strongest thing it can, which **satisfies this section's reading** ("issued no earlier
than tree size N") and exceeds it. **The cost is named rather than discovered:** an extension is
issued while ballots arrive, so a quorum at exactly N is a moving target and an authority may have to
pause intake to get one.

### 7.2 What is in force, and how a running service is told

`roles/manifest` stores verified statements in `window_supersession` and **serves the window they
leave in force**; the sealed row is never edited and stays the chain's root, so `/window` carries both
the sealed instants and the effective ones. **The STAGE it answers is computed against the window in
force** — which matters more than the instants, because `roles/register` asks that endpoint what
stage it is in and would otherwise refuse authorisations the commission had just extended the hours to
permit.

**`UNIQUE (supersedes)` IS THE FORK PREVENTION AND IT IS THE DATABASE'S.** This section's own failure
to prevent — "two unrelated extensions of one window" — is two statements naming one predecessor, so
the second `INSERT` is refused with no program's help, which is the stance `only_one` already takes
in the same schema. `PhaseStatement.effectiveWindow` refuses the same pair, and **keeps both**: the
pair is the only evidence it happened.

### 7.3 DELIVERY — the sixth requirement, added 2026-12-04 by question 71

**A STATEMENT IS DELIVERED TO A RUNNING SERVICE AND NOT APPLIED BY A RESTART.** This section had five
requirements and none of them said how a verified statement reaches the service that must apply it;
the chain was resolved at start, so an extension took effect when an operator restarted a service on
the authorisation path, mid-election, under time pressure — **the one operational act this section
wanted mechanised, left in place by the section that wanted it.** Question 71 decided shape (b) and
it is normative now:

1. **A service that applies supersessions MUST accept one over its own interface** — `roles/manifest`
   answers `POST /supersede`, taking `{"statement": "<text>"}`, the same envelope `roles/log` takes
   at `/close`. The statement travels **as text**, because every signature over it is over those
   bytes.
2. **DELIVERY IS NOT AN AUTHORITY.** The endpoint demands no credential and MUST NOT treat the
   connection as evidence of anything: the signature is the authorisation. **Anybody may deliver
   one** — the rule `roles/log`'s `/close` has followed since it was built, for the same reason, and
   what follows from it is that a refused delivery costs the deliverer nothing and a verified one is
   the commission's act whoever carried it.
3. **THE WHOLE CHAIN IS RESOLVED BEFORE A ROW EXISTS**, never the delivered link alone: one link
   verifying says nothing about whether it extends the window the service holds, and this section's
   own prevention is a property of the chain. A refusal **stores nothing and moves no hour**, and the
   service says so in those words.
4. **A SERVICE MUST SERVE THE CHAIN IT HOLDS.** The next extension supersedes the last statement's
   187 signed bytes, so those bytes must be obtainable by whoever issues it: `GET /supersede` carries
   them. A chain only the applying service can read is a chain only that service can extend.
5. **AND THE SAME STATEMENT DELIVERED TWICE IS NOT AN ERROR.** A deliverer who cannot tell whether
   the first attempt arrived will send it again; the hash of a statement is its identity, so the
   second delivery stores no second row and says it was already applied.

**WHAT THIS DOES NOT MAKE WRITABLE: the election's definition.** A supersession is **appended** to a
chain whose root is the sealed row, and that row is never touched. The service gained the ability to
be *told*, not the ability to be *changed*.

**AND THE ACT ITSELF HAS A PROCEDURE, which is not a format's business and is named here because the
format is useless without one:** [`../publish/EXTEND.md`](../publish/EXTEND.md), driven by
`publish/extend.sh` — who decides, who signs, who is asked to agree, who may deliver, and what each
of them is entitled to refuse. **Writing it found the gap that made this whole section unusable in a
deployment**: `roles/witness/service` could not express a supersession's fields, so the deployed
witnesses could not co-sign one and no quorum was reachable at all.

**So decision 34's window is a mechanism end to end**: an extension can be issued, agreed, delivered
and enforced without a service being restarted — and the only clock anywhere in it is the applying
service's own, against the one rule that needs one.


## 8. The clock rule, stated where it can be checked

Decision 34's third part: **a service that cannot establish the time keeps serving but may not cross
a phase boundary, and publishes the deviation.** Concretely, as implemented:

| | |
|---|---|
| **how a service knows** | it compares its own clock with the one other clock it already depends on — its Postgres, another process's accounting (`/clock` on the log and the issuer) — and, for the publisher, which has no database, with **the record it serves**, whose `retention.txt` says when it was published |
| **"cannot establish"** | the two disagree by more than a declared tolerance (**60 s**, against windows measured in **days**: the issuer already pays a **one-day** margin for not depending on clock agreement when it prunes), or the second clock is unreachable, or the clock is behind a durable fact this service already holds |
| **what is then refused** | only acts whose permission is an **hour**. The issuer refuses **issuing** and goes on serving `/health`, `/keys` and `/counts`; the publisher's stage stays `DIGITAL`; **the log refuses nothing**, because its boundary is an ordering |
| **what is published** | the deviation, the tolerance and the verdict at `/clock`, and at every service start |
| **the limit** | **two clocks that agree can both be wrong.** This detects divergence, not error. One authenticated source — **NTS (RFC 8915)** from a named party — is what would detect error, and **this repository does not install it** (question 52). Plain NTP would put the enforcement of a rule in the hands of anybody on the network path |
| **the publisher's asymmetry** | it can detect a clock **behind** the record it serves and not one **ahead** of it. That is the argument for publishing a close statement: with one, no clock is consulted at all |


## 9. Test anchors — A REAL VECTOR SINCE 2026-12-03, and it was placeholders until then

**So that an implementation can be checked without running ours, and WITHOUT TRUSTING US.** Every
value is hex, uppercase. **The two public keys are real and the signatures over these exact bytes
verify under them** — which is the whole difference from what this section held before: the block
was well-formed and unsigned, so an implementer could compare their byte layout and nothing else.

**THE PRIVATE KEYS WERE GENERATED FOR THIS BLOCK AND DISCARDED.** They signed nothing but these two
statements and never will: a vector needs a key that VERIFIES, and publishing one that could sign
would be publishing an authority. **So nothing here may be used to sign anything, and nothing here
is any party's key.**

### 9.1 The inputs, which are deliberately legible

```
election      0000000000000000000000000000000000000000000000000000000000000001
root_hash     0000000000000000000000000000000000000000000000000000000000000002
log_key_hash  0000000000000000000000000000000000000000000000000000000000000003
tree_size     14
```

**Round numbers on purpose**, the way `LOG-SPEC.md` §9's anchors are hashes of arbitrary bytes: an
implementer checking a layout should not have to hold 32 random bytes in their eye at the same time.
What is NOT round is everything signed below.

### 9.2 The two keys

```
authority_key
    302A300506032B657003210082AB5034E9D58F53AB4752E17C39DC8E3EE796C84BB854B4
    62F93E241C7E3F99

witness_id    AA9A75EE65784DA8
witness_key
    302A300506032B65700321006510899F4C7371832828BEC32F57CB2F6BAD9DC9D11392F3
    341EB07A6375FCDC
```

`witness_id` is the first 8 bytes of SHA-256 over `witness_key`, which §2 requires and an
implementer can recompute from the key above.

### 9.3 A close — `digital_closed` (`0x03`), 107 bytes

```
signed bytes
    100103000000000000000E00000000000000000000000000000000000000000000000000
    000000000000020000000000000000000000000000000000000000000000000000000000
    0000010000000000000000000000000000000000000000000000000000000000000003

authority_signature
    150955625F25D3B16195008A5776A9B9DA9080246288091D369FA1C721AC03FF1833927F
    30718FE43C7231449E20D8394E7E8D1CB7771F6AE163F2B40A8CFA0A

witness co-signature over 0x11 || witness_id || the 107 bytes
    972E4B9E50013FE5D9818144AEBFCB6FDFEEC0FBA3F68DF1ED19892C5B699980115B9B4D
    7973597F4A2E5BEB80642C8AE9E64A03E41AF87D9009BFECE05BCD00
```

### 9.4 A supersession — `window_superseded` (`0x05`), 187 bytes

**§7.1's layout, and the second anchor this section has ever had.** The windows are
`[1000000000000, 2000000000000, 3000000000000]` becoming
`[1000000000000, 2000000000000, 3600000000000]` — the close moves later and the other two do not —
and `supersedes` is `0000000000000000000000000000000000000000000000000000000000000004`.

```
signed bytes
    100105000000000000000E00000000000000000000000000000000000000000000000000
    000000000000020000000000000000000000000000000000000000000000000000000000
    000001000000000000000000000000000000000000000000000000000000000000000300
    0000E8D4A51000000001D1A94A2000000002BA7DEF3000000000E8D4A51000000001D1A9
    4A20000000034630B8A00000000000000000000000000000000000000000000000000000
    00000000000004

authority_signature
    89BC1532945E78DAD49B5669B6E656F0814257A821A461702B6E5A5BB6AC7878BF15D6CD
    0818B9B62954FE2E36B421D6E71820E75FBAD727BFED73CE75814A00

witness co-signature over 0x11 || witness_id || the 187 bytes
    805D16B0363E7448B452A1738D599B8D45CDFCF7D037C14C3A592720D567C83737768EB2
    66EF482668AF0996EA640A81EF24101DF3562B33246ECE5A5BEEF101
```

### 9.5 What an implementation should check against this

1. **The layout**, by building the signed bytes from §9.1's inputs and comparing — the close is 107
   bytes and the supersession 187, and **the phase byte at offset 2 is what says which**.
2. **The authority's signature**, Ed25519 over those exact bytes under `authority_key`. A reader
   that verifies one of these and not the other has a length bug and no signature bug.
3. **The co-signature**, over `0x11 || witness_id || the statement's bytes` under `witness_key` —
   not over the statement's bytes alone, which is the mistake the two leading prefixes exist to
   make impossible.
4. **The monotonicity rule**, by refusing §9.4's windows in the other order: an extension may only
   move an instant later.

**AND THIS BLOCK IS CHECKED BY A TEST RATHER THAN TRUSTED.**
`witness/test/lks/evote/witness/PhaseStatementTest.java` **reads this file**, extracts these values
and verifies both signatures and both co-signatures under the published keys — so a silent edit to a
normative anchor fails a test instead of misleading an implementer. That is the property the old
note asked for in the words *"the vector must be committed rather than described"*.


## 10. What this format does not cover

- **The witnesses' own observation times** — §53, and the reason the *when* of a close is still
  unestablished. This format is deliberately free of them.
- **A revocation of a statement.** There is none: the log has no operation that reopens a closed
  channel, and a second close is refused as a second story about one channel.
- **Who the commission is.** The key is provisioned and the name in the file is not evidence.
  Question 38 (who runs a witness) and 39 (who runs the issuer) are the neighbourhood this sits in,
  and ~~all of them are open~~ **both were DECIDED on 2026-11-17** — named institutions and CT
  witnesses with no open enrolment, and LVRTC. **What is open is not the decision but the
  agreement**: nobody has been asked, which is the sentence `roles/README.md` makes in those words
  and is a different thing from an undecided question.
- **Anything about a voter.** A statement carries a tree size, two hashes and public keys.
