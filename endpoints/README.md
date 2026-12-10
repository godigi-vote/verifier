# `endpoints/` — the endpoint list, and the asymmetry it rests on

```
./build.sh          # the format, the signer, the client's verifier. 103 checks
./asymmetry.sh      # the hostile-endpoint staging, with log/, witness/ and credential/. 37 checks
```

**Step 9 of [`../docs/THE-CAMPUS-RUN.md`](../docs/THE-CAMPUS-RUN.md) §7**, built now rather than
later for the reason that step gives: §6.1's invariant is cheap to honour from the start and
expensive to impose later. [`ENDPOINT-LIST-SPEC.md`](../docs/ENDPOINT-LIST-SPEC.md) is normative; if it and
this code disagree, it is right and this is a bug.

**QUESTION 67, 2026-11-30: this is stated for an INSTALLED client, and the client chosen on 2026-11-30 is a served web page, which ships nothing.** On that surface *what shipped* becomes *what the origin served this visit*, which is the opposite of *the value nobody can change*. The invariant is not withdrawn — it is **mechanised differently on the new surface**. **ANSWERED 2026-11-30 as question 67: a frozen, versioned bundle whose hash is published and LOGGED.** The anchors are in the bundle; a third party can confirm the bundle a voter was served is the one the electorate was served. **The client does NOT verify its own anchors and must never be described as doing so.**

**The invariant, which is the whole component:** every key the client checks **ships inside the
APK** and is not updatable at run time by anybody. **Only addresses are served** — signed, and
carrying a monotonic version so an old list cannot be replayed over a newer one.

## This is a mechanism waiting for an operator

**No role serves this list, and that is not an omission.** Question 41 narrowed to §6.1's bound and
left two things open, and neither is decided here:

- **whether a client refreshes the list continuously or only on failure.** There is no refresh
  interval in this component, no expiry field in the format, and no timer anywhere. §9 of the
  specification says what adding one would cost.
- **who holds the signing key**, which question 41 says is the same question as **who runs the log**
  — and therefore sits with **question 38**, whose recommendation is to leave it open because every
  option is a conversation with somebody outside this repository.

So nothing was added to §3's table of roles, no service was stood up, and the keystore's certificate
says `OU=operator undecided (questions 38 and 41)` because that is the honest value.

**And the client does not exist either.** `roles/client/` says so and the build order puts the
phones last. `ClientList` is the verifier a client will contain, **standing in for the application**
and exercised by checks instead of by a phone. Nothing here has run on a device.

## What is here

| file | what it does |
|---|---|
| `src/…/EndpointList.java` | the value: version, election identifier, role → endpoints. **No field that could hold a key** |
| `src/…/Wire.java` | the encoder — the operator's half. `0x03`, after the log's `0x01` and a witness's `0x02` |
| `src/…/Decoder.java` | the decoder — the client's half, **sharing no code with `Wire`**, strict and canonical-only |
| `src/…/SignedList.java` | the bytes and the Ed25519 signature over exactly those bytes, and the equivocation pair |
| `src/…/KeystoreHandle.java` | question 46: a handle to a key in a keystore, password by path and never by argument |
| `src/…/ListSigner.java` | the operator's side. Its monotonicity check is a courtesy; the client's is the mechanism |
| `src/…/ClientList.java` | **the client's side** — the shipped key, the shipped election, the shipped baseline, and the seven-step verdict |
| `test/…/EndpointListTest.java` | 103 checks over the format, the keystore and every refusal |
| `gate/…/Asymmetry.java` | 37 checks that stage a **hostile endpoint list** against `log/`, `witness/` and `credential/` |

**Two source roots, for `credential/`'s reason.** `src` and `test` declare nothing and compile with
a JDK alone, so plain `javac` is the judge of the core mechanism. `gate` is the join, declares
`credential`, `log` and `witness`, and `asymmetry.sh` compiles their `src` alongside this one's —
so no component depends on another, exactly as `credential/gate.sh` and `publish/` arrange it.

## What `./asymmetry.sh` stages, and why it is the valuable half

**§6.1's sentence is a claim about a mechanism, so it can be checked rather than asserted.** The
attacker in this staging **holds the private half of the endpoint-list signing key** — the strongest
form of the premise, and the one question 46 does not prevent, since a software keystore on a
compromised host hands over its key. So the hostile list **verifies, is accepted, and the client
follows it.** That is the attack succeeding at the layer it can succeed at.

Then, at the attacker's endpoints:

- a credential their own issuer blind-signed is **well formed under their key and refused under the
  issuer key that shipped**;
- an acknowledgement from their own log **verifies under their log key and is refused under the one
  that shipped**;
- three valid co-signatures from witnesses they run are **acceptable in their own world at the same
  threshold, and counted as zero by the client** — `LOG-SPEC.md` §11.3's property, which is the
  precedent this whole design copies;
- a **genuine** head with their co-signatures attached is still refused, so half-real material does
  not help;
- a list naming **one** witness endpoint does not lower the threshold of two, because the threshold
  shipped and the format has no field for it;
- and the gate — which is *not* a client check — counts nothing their issuer minted.

**One hostile-endpoint move does leave something provable, and it is the opposite of a dropped
ballot.** An endpoint can relay the ballot to the honest log and **withhold the acknowledgement**:
the ballot is cast and the voter does not know it. What is lost is individual verifiability, not the
vote, and it is **recoverable with no new mechanism** — the voter recomputes their own leaf hash
from the submission they kept and takes an inclusion proof against a head the shipped key verifies.
Staged.

**The honest other half is staged too, because an asymmetry with one side shown is an
advertisement.** The voter at the hostile endpoint **did not vote**: their submission is in no leaf
of the honest log, and no acknowledgement they hold verifies. **That is the bound, not a defect
anybody fixed here.** The three answers in the design are all elsewhere — another endpoint in the
list, a credential obtained early and spent later (§6.3), and the in-person channel that supersedes
(§6.5) — and **none of them is implemented here.**

Then the honest list is published at a higher version, the client adopts it, and the same voter with
the same device and the same shipped keys gets a credential, a receipt and a counted ballot.
**Nothing changed but the list.**

## The two corrections this found in §6.1

**Written up because this project treats a document that does not survive being implemented as the
most valuable output.**

**1. §6.1's four-item list is missing the check that actually protects the voter's own ballot.** It
says an attacker cannot make "a forged credential accepted, a ballot counted, a log head believed,
or a witness co-signature fabricated". Three of those are client-side signature checks against
shipped keys and they hold. But **an attacker can serve a head that is genuine *and* genuinely
witnessed** — a real head from the real log, co-signed by the real witnesses, from before the
voter's ballot. Every shipped-key check on the head passes. `Asymmetry` stages exactly that and the
thing that refuses it is the **inclusion of the voter's own leaf**, which §6.1 does not mention. A
client that checked the head and not its own leaf would be told a dropped ballot was cast.

**2. "A dropped ballot is still provable afterwards by the voter who kept the receipt" does not
describe the hostile-endpoint case.** A hostile endpoint cannot produce an acceptable
acknowledgement, so **the voter has no receipt to argue with later** — the cast visibly fails at the
time, which is a better outcome than the sentence suggests and a different one. `publish/`'s
demonstration covers the case of a log that **acknowledged** a ballot and then omitted it. §6.1
borrows it for a case where no acknowledgement was ever issued.

**And §6.6 turns the same sentence into a demonstration plan that cannot be staged as written.** It
lists among the three things phase 2 can demonstrate concretely *"that a ballot sent to a hostile
endpoint and dropped is **provable afterwards by the voter who kept the receipt**"*, and adds
**"the third is the one worth filming"**. There is no receipt in that scenario to film. What can be
filmed is either the *cast visibly failing at the hostile endpoint* — which is a different and
weaker story — or `publish/`'s actual case: a log that acknowledged a ballot and then omitted it.

**And one item in that list is not a client check at all.** "A ballot counted" is the gate's, run
after every channel closes over the published record (`credential/Admission`), and no key in the APK
enforces it. `Asymmetry` runs that check too, so the difference is on the record rather than
implied.

## What it proves and what it does not

**Proves**, as a property of this code: a list signed by the wrong key is refused; an older list
cannot be replayed over a newer one, and a client that refuses one keeps the newer list and goes on
using it; every single-bit flip in the signed bytes is refused, including one that changes only an
endpoint; two lists at one version are refused and produce a pair a third party can check; and a
client following a hostile list still refuses a forged credential, a forged head and a fabricated
co-signature.

**Does not prove** that any of this works in a deployment. Every key here is generated per run and
discarded, the "endpoints" are strings ending in `.example`, no list is fetched over anything, and
**nothing from synthetic data is evidence** (question 13). §6.6 is already blunt that a
single-machine campus run demonstrates nothing about resilience.

**Does not make the system available**, and the specification says so in §1. The network between a
voter and a service is not ours and the phone's connectivity is not ours. An endpoint list removes
*our* single point of failure, not *the* single point of failure.

**Does not prove key custody.** Question 46's keystore buys a key that survives a restart, is not in
an argument vector, and is reached through an interface PKCS#11 also implements. **It is not an
HSM**, and the asymmetry staging assumes the key is captured precisely because a software keystore
on a compromised host hands it over.

## No address-handling API, and this is the component that would trip over it

Decision 26 forbids naming one anywhere in the tree and `tools/isolation.py` checks it. **An
endpoint here is a string of configuration that a client resolves.** This component signs that
string and verifies the signature; it parses nothing, resolves nothing and connects to nothing. The
only rule it applies to an endpoint's contents is that every byte is printable ASCII, so a list
cannot smuggle a newline into whatever a deployment writes it into.

## Signing material never lands in the tree

`build.sh` generates a PKCS12 keystore and a random password into `out/` at check time, under a
`077` umask. `.gitignore` refuses `*.p12`, `*.keystore`, `*.jks` and `out/`, so both apply. **The
password reaches `keytool` on standard input and the checks by path**, because `/proc/PID/cmdline`
is world-readable and a password in `argv` is a password published to every user on the host.
