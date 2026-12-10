# What actually broke, in systems that were actually used

**The empirical half of [`THE-OBJECTION.md`](THE-OBJECTION.md).** Not arguments — findings against
systems carrying real ballots. **§5 is this project's own shape and should be read first.**

Flaw classes: **[C]** client/device · **[S]** server/tally · **[X]** crypto protocol ·
**[I]** implementation · **[O]** operational · **[V]** verifiability-theatre, meaning the system
claimed a proof that did not hold.

## 1. Estonia, 2013 local election — [C][S][O][V]

Not E2E-verifiable by design: "It uses a conceptually simpler design at the cost of having to
implicitly trust the integrity of voters' computers, server components, and the election staff."

Independent (Michigan, Open Rights Group, Hursti, MacAlpine), **partial** source access — "
security-critical pieces of code are missing from the published sources, including the entire
client application"; the client binary was obfuscated, so they rebuilt the system in-lab.

Demonstrated: client malware that captures ID-card PINs and silently replaces the vote, **defeating
the smartphone verification app**; and a server-side chain — a tainted Debian ISO burned to the
setup DVDs plus a kernel-module rootkit that **forged the SHA-256 check**, planting vote-stealing
malware on the counting server. Observed operational lapses: root passwords typed on camera, the
client signed on a PC that also had PokerStars.ee installed, pre-election software fetched over
insecure connections, unattended DVDs in workers' backpacks.

Springall, Finkenauer, Durumeric, Kitcat, Hursti, MacAlpine, Halderman, CCS 2014,
<https://jhalderm.com/pub/papers/ivoting-ccs14.pdf>

Response: the National Electoral Committee rejected it — "The system has been used in six elections
without a single incident which have influenced the outcome." The researchers' reply notes the
client and log-server source were never released. Estonia kept i-voting and later moved to IVXV
with a mixnet *(secondary, not verified from a primary document)*.

## 2. NSW iVote (Scytl), March 2015 — 280,000 ballots — [I][X][V]

Independent (Halderman & Teague), uninvited, **no source access** — only the public client-side JS.

The voting page loaded analytics JavaScript from `ivote.piwikpro.com`, which scored F on Qualys and
accepted 512-bit export suites, so **FREAK** (and, then undisclosed, **Logjam**) gave a network
MITM full code injection into the voting browser.

> "NSWEC patched iVote to correct the network security flaws, but by this time the election had been
> running for five days and **66,000 votes had been cast on the vulnerable system**."

The final Legislative Council seat margin was **3,177 votes**. Also [V]: phone verification shuts
off at close of polls, so last-minute votes are safely alterable; the attacker can MITM the voter to
a fake verification number; and a clash-attack variant suppresses complaint rates — "the
Verification Service could simply lie to the voter about what vote was recorded on their behalf."

Halderman & Teague, VoteID 2015, <https://arxiv.org/pdf/1504.05646>. Response: patched
mid-election, publicly downplayed, iVote kept running through 2019.

## 2b. NSW iVote, December 2021 — [O] — **the only case that voided real elections**

Not a security break. Demand (652,983 iVote votes against 234,401 in 2019) exceeded capacity and
voters could not get in. The NSW Supreme Court **voided three council elections** (Kempsey,
Singleton, Shellharbour Ward A); NSWEC conceded "the problem… was a material irregularity" and the
Commissioner "determined on 15 March 2022 not to use iVote at the State general election in March
2023".
<https://elections.nsw.gov.au/about-us/media-centre/news-and-media-releases/statement-supreme-court-judgement-on-ivote>

**Availability, not cryptography, is the failure that has actually overturned results.** Note that
end-to-end verifiability explicitly does not address it (`THE-OBJECTION.md` §2.8).

## 3. Moscow City Duma, 2019 — [X], twice

Independent (Gaudry, Golovnev), **with** source access — published for public testing.

> "In the first attack we show that the used key sizes are too small. We explain how to retrieve
> the private keys from the public keys in a matter of minutes"

After the fix, "the new implementation was not semantically secure", enabling per-candidate
counting. arXiv:1908.05127 *(abstract read; full text not)*. Both issues were fixed. **Pure
cryptographic breaks are the rarest class here and the easiest to repair.**

## 4. Swiss Post / Scytl sVote, 2019 — [X][V]

Independent (Lewis, Pereira, Teague; also Haines, Haenni), **with** source access — published
February 2019 for a public intrusion test.

> "The implementation of the commitment scheme in the SwissPost-Scytl mixnet uses a **trapdoor
> commitment scheme**, which allows an authority who knows the trapdoor values to generate a shuffle
> proof transcript that passes verification but actually alters votes."

And the part that makes it [V] rather than [I]: "There is no modification of the audit process that
would make it possible to detect if a manipulation happened."
<https://sarahjamielewis.com/evoting/UniversalVerifiabilitySwissPost.pdf> Two further flaws followed
— decryption-proof soundness (non-adaptive Fiat–Shamir, published as *How not to prove your election
outcome*, IEEE S&P 2020) and individual verifiability, **which affected a system already in
production**.

Response, and it is the strongest response any vendor or state made: an emergency patch was pushed
into the **live** NSW iVote 2019 election; the Federal Chancellery **withheld the system from the 19
May 2019 vote**, commissioned three independent reviews, and reviewed certification; Swiss Post
suspended the offering.
<https://www.bk.admin.ch/en/review-swiss-post-system-with-individual-verifiability-2019>

## 5. Voatz — mobile, Android — **read this one twice**

West Virginia 2018 federal election onward. **The same shape as this project: a native mobile
voting app distributed to voters.**

### 5a. MIT — Specter, Koppel, Weitzner, USENIX Security 2020

<https://internetpolicy.mit.edu/wp-content/uploads/2020/02/SecurityAnalysisOfVoatz_Public.pdf>

**No source access, the worst-case of the whole set:** "We were instead forced to adopt a purely
black-box approach, and perform our analysis on a clean-room re-implementation of the server gained
by reverse engineering Voatz's publicly available Android application."

Findings, all [C] unless noted:

- **Anti-tamper is cosmetic.** A root-privileged attacker disables the Zimperium RASP SDK with a
  handful of Xposed hooks.
- **Stealth UI modification** submits the attacker's vote while showing the voter their own; the
  vote can also be silently suppressed, indistinguishable from not voting.
- **PIN and auth data pass through app memory in plaintext**; the local database is unlocked by an
  8-digit PIN with no rate limiting and the salt in plaintext shared-prefs — "an attacker can
  brute-force the key in roughly two days on a relatively recent commodity laptop".
- **A passive network observer reads the vote from TLS record length** [X], because the submission
  embeds the chosen candidate's full metadata — and, memorably, "ironically, Voatz's additional
  cryptography exacerbates this vulnerability" by defeating gzip. An active attacker can then drop
  that ballot selectively.
- **No proof of inclusion anywhere in the client** [V] — "we find no indication that the app
  receives or validates any record that has been authenticated to, or stored in, any form of a
  blockchain."
- **Distribution is itself an attack surface:** unsupported devices are merely hidden in the Play
  Store, pushing users toward sideloading.

The two conclusions to keep:

> "An attacker that controls a user's device also controls their vote, easily brushing aside the
> app's built-in countermeasures."

> "all attacks presented in this paper are viable **regardless of** the app's purported use of a
> blockchain, biometrics, hardware-backed enclaves, and mixnets."

### 5b. Trail of Bits, March 2020 — paid, but with full source

<https://verifiedvoting.org/wp-content/uploads/2020/10/voatz-securityreview.pdf> — "the first
'white-box' assessment of the Voatz system". **48 findings, a third high severity, another quarter
medium.** Server-side [S]: "data validation issues and confused deputies in the Core Server that
could allow one voter to masquerade as another before even touching the blockchain." And:

> "Anyone with administrative access to the Voatz backend servers will have enough information to
> fully reconstruct the entire election, deanonymize votes, deny votes, alter votes, and invalidate
> audit trails."

Android specifics worth reading beside this project's own choices: screen capture by third-party
apps, **the release signing key and keystore passwords committed to git**, a malicious website able
to read app internal storage, weak `deviceId`, **no SafetyNet attestation**, possible JS execution
in the client. Summary: "Mobile clients neglect to use recent API features of Android and iOS".

**Trail of Bits adjudicated the vendor's three public objections to MIT and sided with MIT** — on
"27 versions old": "we did not identify any security relevant changes in the codebase… Neither
change substantively affects MIT's claims"; on the mock server: "The MIT findings are focused within
the Android client and do not rely on intimate knowledge of the Voatz servers." Status: on-device
circumvention **Confirmed**; GUI modification **Confirmed**; PIN cracking **Confirmed**; server
compromise "Confirmed, on all accounts"; the side channel **not fixed** in the code they received.

**Their architectural recommendation is the one this project should start from:**

> "there is no way to prevent modified clients from interacting with the system … Ensure that the
> security of the Voatz protocol does not rely on the assumption that the official, unmodified
> clients are being run."

plus: give the device a signing key the backend never sees, and a real inclusion proof the device
checks. **Voatz had neither.**

Response: Voatz called the work flawed and outdated; West Virginia dropped Voatz for May 2020.

## 6. Democracy Live / OmniBallot, 2020 — [C][S][O], no verifiability at all

Independent (Specter & Halderman), no source access. "OmniBallot uses a simplistic approach to
Internet voting that is vulnerable to vote manipulation by malware on the voter's device and by
insiders or other attackers who can compromise Democracy Live, Amazon, Google, or Cloudflare." Even
in print-and-mail mode "the software sends the voter's identity and ballot choices to Democracy
Live", and the vendor "appears to have no privacy policy".
<https://internetpolicy.mit.edu/wp-content/uploads/2020/06/OmniBallot.pdf> Delaware stopped using
online return.

## 7. ElectionGuard and Belenios — no election-day breaks, and that is partly because of where they run

**No primary report of a security failure in a real ElectionGuard deployment was found.** Its real
uses are **paper-backed, in-person add-ons, not internet voting**: Fulton WI Feb 2020 (398 voters, 4
ballots challenged; a hand count differed by one, traced to a misfiled paper ballot), Inyo County CA
2020 as an RLA privacy tool, Preston ID 2022, College Park MD 2023. **Its own authors rule out the
case this project is in:** E2E-verifiability "does not offer a solution that is suitable for public
elections — it does nothing to protect the voting servers from large scale attacks" (Benaloh,
Naehrig, Pereira, Wallach, USENIX Security 2024,
<https://www.usenix.org/system/files/usenixsecurity24-benaloh.pdf>).

Belenios findings are protocol- and implementation-level, found in deployed code. Haines & Rose,
*Vestigial Vulnerabilities in Deployed Verifiable E-Voting Systems*, eprint 2025/2033 *(abstract
only)*: "ten examples of vulnerabilities or weaknesses… drawn from the SwissPost and Belenios
systems" in "otherwise carefully designed, implemented, and audited systems", **and "all the
solutions we considered are unsatisfactory"**. Also Baloglu, Bursuc, Mauw, Pang, eprint 2020/982 —
Tamarin-derived "new security proofs and attacks on deployed versions of these protocols".

## 8. What the pattern says

**Two classes dominate, and neither is the one vendors defend against.**

1. **The trusted client has never been closed.** Estonia, iVote, Voatz and OmniBallot all fall to
   it, and **both** Voatz reviews independently concluded it is unclosable in principle. What
   deployed systems have instead is detection SDKs, which get hooked out in a few lines.
2. **Verifiability-theatre is second, and it is what actually got systems pulled.** Swiss Post's
   trapdoor commitments (a passing transcript over altered votes, undetectable *by design*),
   iVote's verification service that can simply lie, Voatz's blockchain receipt with no inclusion
   proof in the client. **A verification mechanism that exists on paper and not in code is worse
   than none, because it is used to deflect review.**

Server compromise is real everywhere but is a conventional infrastructure problem. Pure crypto
breaks are rarest and cheapest to fix. **The one failure that voided real elections was plain
operational capacity.**

**And on transparency, the pattern is the opposite of the intuitive one: every genuine break came
from independent researchers, and source access did not protect anyone.** Swiss Post, Moscow and
Belenios were open and broken; Voatz was closed and broken anyway through the APK — "Voatz's lack of
transparency did not significantly hinder our ability to discover the flaws." **Publishing the
source is not a risk to manage; withholding it only delays disclosure.**

## 9. What this does to this project

1. **§5 is the precedent, not an analogy.** A native Android voting app, reverse-engineered from the
   published APK, with every host-based protection defeated. Assume the same treatment and design
   for it.
2. **Trail of Bits' rule is the design constraint:** nothing in the protocol may depend on the
   official unmodified client running. **This is the opposite of what an attestation-first design
   does.**
3. **Give the device a signing key the backend never sees, and an inclusion proof the device
   verifies.** Both are absent from every failed system above, and the second is the mechanical
   half of `THE-OBJECTION.md` §2.2.
4. **The Estonian server-side chain beat a SHA-256 check with a rootkit**, so build-integrity claims
   need to be checkable off the machine that makes them.
5. **Availability is a first-class requirement, not an operational afterthought** — §2b is the only
   entry here that changed an election result.
6. **Do not add encryption inside TLS without analysing length leakage.** Voatz's extra layer made
   the side channel worse by defeating compression.
7. **Publish the source.** §8 says concealment bought Voatz nothing but a delay, and this project's
   claim cannot rest on code nobody may read.
8. **The Voatz release signing key was committed to git.** This project's `.gitignore` excludes
   keystores from the first commit; that is a precedent, not caution.
