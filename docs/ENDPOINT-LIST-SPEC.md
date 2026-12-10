# The endpoint list — specification

**Normative.** If [`../endpoints/`](../endpoints/README.md)'s code and this document disagree, this
document is right and the code is a bug — the rule [`LOG-SPEC.md`](LOG-SPEC.md) sets for
[`../log/`](../log/README.md), applied here for the same reason: §26.2 requires a specification
complete enough for a third party to write a verifier from, without asking us. It sits beside the
repository's two other normative specifications, [`LOG-SPEC.md`](LOG-SPEC.md) and
[`CROSS-LIST-PROOF.md`](CROSS-LIST-PROOF.md), because that is where a reader looks for one.

**Written 2026-11-17 for step 9 of [`THE-CAMPUS-RUN.md`](THE-CAMPUS-RUN.md) §7.**
It specifies §6.1's invariant and nothing beyond it. **Two things are deliberately absent because
question 41 leaves them open and this document must not decide them**: how often a client fetches a
list, and who holds the signing key. §9 says what each would add.

## 1. What this gives, and the two things it does not

**Gives:** a client can be told, during an election, that a role has moved — and can check that the
telling came from the key it was built with, is not a replay of an older list, and has not been
altered in a single byte.

**Does not give availability.** The network between a voter and a service is not the operator's,
the phone's connectivity is not the operator's, and a list of endpoints does nothing about either.
It removes *one* operator's single point of failure. It does not remove *the* single point of
failure, and nothing in this document may be read as claiming otherwise (question 41).

**Does not give integrity of anything else.** No key, threshold or election parameter travels in a
list. That is not a restraint on the format; it is the format's purpose. §2 has nowhere to put one.

## 2. The format

### 2.1 The signed bytes

A fixed big-endian layout and not JSON, for `LOG-SPEC.md` §6's reason: a canonicalisation step is a
thing to get wrong, and the whole value of the signature is that an independent implementation
produces the same bytes from the same list.

```
endpoint_list = tag || version || election_id || role_count || role*

tag           1 byte       0x03
version       8 bytes      unsigned big-endian, non-zero
election_id   2 + n bytes  length prefix (unsigned big-endian), then n bytes of UTF-8
role_count    2 bytes      unsigned big-endian, 1..64

role          = role_name || endpoint_count || endpoint*
role_name     2 + n bytes  length prefix, then n bytes of UTF-8
endpoint_count 2 bytes     unsigned big-endian, 1..16
endpoint      2 + n bytes  length prefix, then n bytes of UTF-8
```

**`tag = 0x03` is load-bearing.** `0x01` is a log's signed tree head (`LOG-SPEC.md` §6) and `0x02`
is a witness co-signature (§11.1). An endpoint list is the third artefact an Ed25519 key in this
design signs, and without a distinct prefix a signature produced for one role could be offered as
another. The lengths happen to differ today; **the prefix is the discipline, not the length.**

### 2.2 Field rules

| field | rule | why it is a rule and not a convention |
|---|---|---|
| `version` | `1 .. 2^64 - 1`, compared **unsigned** | `0` is reserved for "this client has no list", so a floor is representable. A *signed* comparison makes `2^63` look older than `2^63 - 1`, which is a rollback an attacker asks for by arithmetic |
| `election_id` | 1..64 bytes, every byte `0x21..0x7e` | A credential is per-election (decision 12) and `Credential.castContext` binds the identifier for the same reason: without it, a list signed for one election replays into the next unchanged, and the version does not help because the next election's versions start low |
| `role_name` | 1..64 bytes, `[a-z-]+` | The naming of `roles/`. A name differing only in case or surrounded by space would be two names for one role, and a client looking one up would silently find nothing — **an outage produced by a spelling** |
| `endpoint` | 1..1024 bytes, every byte `0x21..0x7e` | Opaque. Nothing in this specification parses an endpoint or says what one denotes. The byte range exists so a list cannot smuggle a newline or a NUL into whatever a deployment writes it into |
| total | the encoded list is at most 65536 bytes | So a verifier can bound its buffer before it trusts a length field |

### 2.3 Canonical form

1. **Roles appear in strictly ascending order of the UTF-8 bytes of `role_name`.** Compare byte by
   byte as unsigned values; if one name is a prefix of the other, the shorter sorts first.
   Strictness makes a duplicate `role_name` a violation of the ordering rule and not a separate
   rule.
2. **Endpoints within a role appear in the operator's order and are not sorted.** The order *is*
   the try order, and is therefore data. A repeated endpoint within one role is invalid: it would
   be a retry policy hidden in the data, and retrying is the client's business.
3. **No bytes follow the last endpoint.**

**Why canonical form is normative rather than tidy.** §3 step 5 treats two validly signed lists at
one version with different content as the signer having equivocated. That comparison is sound only
if bytes and lists correspond one to one. If roles could arrive in any order, one list would have
many encodings and **an honest signer re-encoding the same list would look like a signer telling
two stories.** For the same reason, UTF-8 must be decoded strictly: a decoder that replaces a
malformed sequence maps several byte strings onto one list.

**A verifier must reject a non-canonical encoding, not repair it.**

### 2.4 The signature

```
signature = Ed25519(signing_key, endpoint_list)
```

over **exactly** the bytes of §2.1. A client verifies against the bytes it received and **never
re-encodes to compare**: a disagreement between two encoders would then read as a bad signature,
and the failure would be indistinguishable from an attack.

The pair that travels is `(endpoint_list, signature)`. How it travels — one file, two files, a
field in a larger document — is not specified, because nothing in the guarantee depends on it.

## 3. What a client must do

A client holds, **fixed at build time and not updatable at run time by anybody**:

1. the **public half** that verifies a list;
2. the **election identifier** it was built for;
3. a **baseline list**, version ≥ 1, so the client is never without endpoints;
4. and every other key it checks — the issuer key per constituency, the log's head-signing key, the
   witness keys and the threshold `k`, the election public key.

Items 1–3 ship inside the application. **The baseline carries no signature of its own and that is
deliberate**: whoever could change it could already change the application, and the application's
own signature is what covers it. This is question 41's option (a), which that question says is not
exclusive with option (b) — and it is why a refused list is never an outage.

It holds as mutable state: the **highest version it has accepted**, and the list at that version.

On being offered `(bytes, signature)` it must, **in this order**:

1. **Verify the signature** under the shipped public half. Failure → refuse, keep the held list.
2. **Decode** `bytes` per §2, rejecting any non-canonical encoding. Failure → refuse, keep the held
   list.
3. **Compare `election_id`** with its own. Different → refuse, keep the held list. The client
   *checks* the identifier; it never *learns* it.
4. **Compare `version`** with the held version, unsigned. **Lower → refuse** and keep the held
   list: this is an old list replayed over a newer one.
5. **Equal**, and the decoded list differs from the held list → **refuse**, keep the held list, and
   §4 applies. Equal and identical → accept and change nothing.
6. **Higher** → adopt: the list and the version floor both advance.

**Step 1 precedes step 4 and the order is the mechanism.** If the floor advanced on an
unauthenticated list, an attacker would send one at version `2^64 - 1` and the client would refuse
every honest list afterwards — **a permanent outage bought with no key at all.** Only a list whose
signature verified may move the floor.

**On any refusal the client keeps the list it has and goes on using it.** A refusal is not an
outage and must not be treated as one. A client that fell back to nothing on a refused list would
hand an attacker an outage for the price of one replayed message.

### 3.1 Which endpoints a client uses

**A list is authoritative for the roles it names and silent about the roles it does not.** For a
role the held list does not name, the client uses **what shipped** — never a previously served
list. The shipped value is the one nobody can change, so it is the only safe thing to fall back to.

**QUESTION 67, 2026-11-30: this is stated for an INSTALLED client, and the client chosen on 2026-11-30 is a served web page, which ships nothing.** On that surface *what shipped* becomes *what the origin served this visit*, which is the opposite of *the value nobody can change*. The invariant is not withdrawn — it is **mechanised differently on the new surface**. **ANSWERED 2026-11-30 as question 67: a frozen, versioned bundle whose hash is published and LOGGED.** The anchors are in the bundle; a third party can confirm the bundle a voter was served is the one the electorate was served. **The client does NOT verify its own anchors and must never be described as doing so.**

The consequence is deliberate: an operator moving one role must republish the whole list. There is
no "no change" encoding, because an attacker could use one to pin a role to an endpoint they
control while appearing to move everything else.

### 3.2 What a client must not take from a list

- **not a key**, of any kind, for any role;
- **not a threshold** — `LOG-SPEC.md` §11.3 puts the witness threshold and the witness list in the
  client, "never to the log", and a list that could lower `k` would undo that;
- **not an election identifier**;
- **not a retry, timeout or refresh policy.**

§2 provides no field for any of these, which is the strongest enforcement a format can offer: the
invariant is a property of the wire rather than of client discipline.

## 4. Equivocation, and what the evidence is not

Two lists that both verify under one public half, carry one `version`, and differ in content are
**evidence that the key signed two different lists at one version** — the direct analogue of
`LOG-SPEC.md` §6's pair of heads, and checkable by anybody holding the public half, without
trusting the client that found it.

**What it does not prove.** It does not prove either list was served to anybody, does not say which
is honest, and does not prove a ballot went anywhere. **An operator who re-signed a list after a
typo without advancing the version produces this artefact too.** It is evidence of a protocol
violation and not of an attack — `LOG-SPEC.md` §11.4's distinction, in the same shape.

When one half of the pair is the list that shipped, there is no publishable pair: the other half is
inside the application, and what a client can say is "the served list disagrees with the one I was
built with", which is a report and not evidence.

## 5. The signing key

**A keystore from the start — question 46, decided 2026-11-16.** The signer holds a *handle* to a
key in a `java.security.KeyStore` and not the key, so that the key survives a restart, is never in
an argument vector, and is reached through an interface a PKCS#11 provider also implements.

**A software keystore on the same host is not an HSM.** Once loaded the key is in the process's
memory and a host compromise reaches it. **This specification therefore assumes the signing key can
be captured**, and §6 is what that assumption costs.

**The password must not travel in a command-line argument.** `/proc/PID/cmdline` is world-readable,
so a password in `argv` is a password published to every user on the host for the lifetime of the
process.

## 6. The bound: what capturing this key buys an attacker

**It buys the list, and the list buys availability.** An attacker holding the signing key can sign
a list at a higher version naming endpoints they run, and a conforming client will accept it and
use it. They can then make a service unreachable or accept ballots and drop them.

**It buys nothing against integrity**, and this is the asymmetry that makes a served list
acceptable at all:

| what the attacker serves | what refuses it | why the list cannot help |
|---|---|---|
| a credential blind-signed by their own issuer key | `BlindSignature.verify` under the issuer key per constituency | the issuer keys shipped |
| a signed tree head from their own log | `SignedTreeHead.verify` under the log's head-signing key | the log key shipped |
| co-signatures from witnesses they run | `WitnessedHead.acceptable` against the client's own witness set and threshold `k` | the witness keys **and `k`** shipped |
| an acknowledgement for a ballot they dropped | `Acknowledgement.verify` — signature **and** inclusion of the client's own leaf | both rest on the shipped log key |

**The fourth row is a check this specification requires and §6.1's four-item list does not name.**
An attacker can serve a head that is genuine *and* genuinely witnessed — a real head from the real
log, co-signed by the real witnesses, simply from before the voter's ballot. Every shipped-key
check on the head passes. **So a client must check the inclusion of its own leaf against that head
and not merely the head**, or a hostile endpoint convinces it that a dropped ballot was cast.

**One move does leave something provable, and it is the reverse case.** An endpoint can relay a
ballot to the honest log and **withhold the acknowledgement**: the ballot is cast and the voter does
not know it. What is lost is individual verifiability, not the vote, and it is recoverable without
any new mechanism — the voter recomputes the leaf hash from the submission they kept and takes an
inclusion proof against a head the shipped key verifies.

**And where the ballot really was dropped, the voter learns at the time, not afterwards.** A hostile endpoint cannot produce an
acceptable acknowledgement for a ballot it dropped, so there is no receipt to argue with later —
the cast visibly fails instead. `publish/`'s demonstration that *a dropped ballot is provable
afterwards by the voter who kept the receipt* covers the different case of a log that
**acknowledged** a ballot and then omitted it.

## 7. What a conforming verifier must do

1. Refuse a list whose signature does not verify under the key it was built with, **before** reading
   its version.
2. Refuse a non-canonical encoding (§2.3), including trailing bytes and non-strict UTF-8.
3. Refuse a list whose `election_id` is not its own.
4. Refuse a list whose version is lower, compared unsigned, and continue using the list it holds.
5. Refuse a list whose version is equal and whose content differs, and keep the pair.
6. Accept a list whose version is higher, and advance the floor.
7. Take no key, threshold, election identifier or policy from a list.
8. For a role a list does not name, use what shipped.

## 8. Test anchors

**None are published here, and the omission is deliberate.** `LOG-SPEC.md` §9's anchors are hashes:
fixed, independent of any key, and reproducible with `sha256sum`. An endpoint list's signature
depends on a signing key, so an anchor would have to publish one — and a specification that ships a
private key invites an implementation to be tested against the only key it will ever see.

What a third party can reproduce without us is the **canonical encoding**: §2.1's layout over a
named list is deterministic, and the first nine bytes (`0x03` and the version) are checkable by
eye. An implementation should be tested against a key it generated itself, as this repository's own
checks are.

## 9. What this specification does not yet cover

- **When a client fetches a list — DECIDED 2026-11-17: once at start, and again only on failure.**
  Not continuously: a list fetched on a timer makes the list service a standing dependency and a
  place where who-fetched-when accumulates, which on a small electorate is the traffic-analysis
  concern question 38 records against witnesses. Not on-failure-only either, which would make a voter
  whose role moved before they opened the app pay one failed attempt first.

  **This specification still carries no expiry and no validity window, and that is unchanged by the
  decision** — a freshness field without a policy would be an expiry rule adopted by accident, and
  this policy needs no field: a client that fetches at start and on failure has nowhere to put one.
  **A client MUST NOT treat the absence of a fresher list as a reason to refuse an endpoint**, because
  that would turn an unreachable list service into an outage of every role. If a future policy needs
  freshness on the wire, it is a new field and a new `tag` value.
- **Who signs.** **Question 41's remaining half, open**, and it says this is the same question as who
  runs the log, which is question 38. No role serves a list in this repository.
- **How a list is fetched.** No transport is specified, and deliberately: the guarantee is in the
  signature, not in the channel.
- **Revoking the signing key.** There is no mechanism here. The key ships inside the application,
  so replacing it is an application update — the same property, and the same cost, as the witness
  list of `LOG-SPEC.md` §11.3.
- **Per-constituency lists.** One list names all roles. §6.4's option (d) — one log per
  constituency — would want a list per constituency, and §6.4 records what that costs.
- **A role being withdrawn.** A list can move a role and cannot say a role has none. The format
  requires at least one endpoint per role named, and a role absent from a list falls back to what
  shipped (§3.1).
