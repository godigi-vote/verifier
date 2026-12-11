# `godigi.vote` — a verifier for ElectionGuard 1.91 records, the specification nobody else wrote, and the parts that are useful outside an election

**This tree is a published subset of a working repository.** It carries the pieces that stand on
their own: a verifier for **ElectionGuard 1.91**, the **reconstructed specification** of a version
that has no specification, a **vector set** anybody can run, the generic transparency-log
infrastructure, an **EUDI wallet (SD-JWT VC) presentation reader** that needs nothing but a JDK, and
the public arithmetic of two real Latvian parliamentary elections.

## 0. CHECK WHAT YOU JUST CLONED, before reading a word of it

**This tree is signed.** [`SIGNING.md`](SIGNING.md) is the statement and
[`signing-key.asc`](signing-key.asc) is the key:

    gpg --import signing-key.asc
    git verify-tag v1.2.0

**Fingerprint `287C B2BB E4C2 F9D1 D335  D118 F925 ABD2 C3C5 B781`**, Ed25519, `Kārlis Laganovskis
(godigi.vote release signing) <security@godigi.vote>`. **A signature says WHO.** For WHEN, there is
**no RFC 3161 timestamp token and that is a decision rather than an omission** — `SIGNING.md` says
what it costs, and the independent archives this tree is deposited in are what date it.

### How to cite it

**Concept DOI — use this one** — [`10.5281/zenodo.25071989`](https://doi.org/10.5281/zenodo.25071989),
which always resolves to the newest version. **This release** is
[`10.5281/zenodo.25071990`](https://doi.org/10.5281/zenodo.25071990), deposited 2026-12-10.

> Laganovskis, K. (2026). *godigi.vote 1.2.0 — an ElectionGuard 1.91 verifier, the specification
> nobody else wrote, and a conformance vector set.* SIA LK Solutions.
> https://doi.org/10.5281/zenodo.25071989

**The deposit is a dated third-party copy and not a signature.** Zenodo archives the source tarball,
which has no `.git` in it and therefore carries no signature — **verification runs through
`git verify-tag` against this repository**, and the byte-stable third-party reference is the Software
Heritage content address **`swh:1:snp:f9f44a3aeb75e437d91ecd681f972a40655684a3`**. Three different
things: the signature says *who*, the archives say *when*, the DOI says *how to cite*.

**And what the signature does NOT say:** that the code is correct, that any claim in these documents
is true, or that anybody has reviewed it. **It says these bytes are the bytes that were published.**

---

**It is a prototype. No real voter has ever used it.** What may and may not be said about it is §4,
and that section is the point of this file rather than a disclaimer at the bottom of it.


## 1. This is a SUBSET, and a link that resolves nowhere is deliberate

**The documents here were written in a repository that holds more than this**, and they link to each
other. **Some of those links point at documents that are not published**, and a reader who follows
one will find nothing.

**That is a decision, not a loss.** What is withheld falls into a few kinds, each withheld for a
stated reason kept in the working repository:

- **the working record** — every status entry, every open question and every decided one, which is
  the most interesting material here and the least suitable for publication: it contains abandoned
  ideas, corrections, and reasoning behind decisions not yet taken;
- **commercial material** — pricing, a rate anchor, a reading of an incumbent supplier's position;
- **a patent reading and a third-party inventory**, which name other people's property;
- **readings of Latvian law**, written for ourselves: a legal reading published by a non-lawyer
  invites reliance this project is careful not to invite;
- **a defect report naming real individuals that has not yet been sent to them**;
- **deployment and staging machinery**, out of scope for a first publication;
- **four ElectionGuard specification PDFs**, which carry no licence statement of any kind and are
  therefore referenced by URL and SHA-256 rather than redistributed.

**One withheld document is linked nine times**, more than any other: the objective document that
governs what is worked on. It is governance rather than engineering, and it is withheld on purpose.

**So: a dead link here means "withheld", never "lost".** The count is measured rather than guessed,
and a checker in the working repository reports it before every export.


## 2. Check what you cloned

    sha256sum -c PUBLICATION-MANIFEST.sha256

**It covers every file in the tree except itself**, and it should report no failures. The manifest is
written at export time from the git objects of a single commit; **nothing in this tree was edited on
the way out.**


## 3. What you can run, and the first two need a JDK and nothing else

    ./verifier/build.sh      # the verifier's own checks: the group, the hash, the proofs, the reader
    ./verifier/vectors.sh    # both published vector files: 31 checks on the hash, 12 on the proofs

**No network, no database, no build tool and no dependency.** `verifier/VECTORS.md` is both files'
format and, more importantly, the honest accounting of what passing them is worth — §5 for the hash
vectors and §9 for the proof vectors, **which include one case both third-party verifiers accept and
this verifier refuses**, declared as such.

**A third check reads somebody else's vectors** and needs their repository present:

    AU=/path/to/electionguard-verifier-go ./verifier/check.sh

**And a fourth hands the vector file to somebody else's hash functions** — the strongest evidence in
this tree, and the only thing in it that is not us checking ourselves. It needs the two verifier
checkouts and a Go and a Julia toolchain, and **exits 2 saying "NOTHING WAS CHECKED" when any of that
is absent, rather than passing**:

    ./verifier/crosscheck/crosscheck.sh

**17 checks, 0 failures and 9 counted skips from each of AU-HC's `crypto.Hash` and MITRE's
`eg_hash`** — which is why the specification's §4 is tagged `[BOTH]`. **It copies neither
implementation**: each harness calls their function, both are MIT-licensed and credited in `NOTICE`,
and their repositories are fetched rather than vendored. **It is not an endorsement by either party
and nobody at either has been asked** — see §4.

**And a record can be verified if you have one:**

    ./verifier/build.sh /path/to/election-record

**The specification is `verifier/SPEC-1.91.md`.** It is a **reconstruction from implementations**,
clause by clause, and every clause carries a tag saying what it rests on — both independent
verifiers, one of them, a published document, or only us. Its §0 is the warning that governs it and
§8 is what it must never be used to claim.


## 4. What this is NOT

- **Not certified, not approved, not audited, not validated, and not conformant** to anything. No
  third party has acted on it, and no sentence here should be read as saying one has;
- **not a standard.** ElectionGuard 1.91 has no published specification; the one here is this
  project's reading of two independent verifiers' source, and it can be wrong in the same way both
  of them are;
- **not an endorsement by anyone.** ElectionGuard is a Microsoft project and this is not affiliated
  with, endorsed by or approved by Microsoft; eParaksts is a service of Latvijas Valsts radio un
  televīzijas centrs; the EUDI wallet is a European Commission framework. **Those names are used
  descriptively and nominatively only.** ElectionGuard's own specification says it "is not a complete
  election system", and neither is this;
- **not a voting system you should run an election with.** There is no voting application, no real
  voter has used it, and everything here has been exercised on one host — **separation by user, port
  and database is not separation by operator**;
- **not a verified record.** Two independent third-party verifiers **accept** a record this project
  produced, which is a different and weaker statement than "verified against a specification";
- **the wallet reader is not a registered relying party**, does **no** mdoc, **no** proximity
  presentation, **no** trust-list resolution and **NO CREDENTIAL STATUS OR REVOCATION CHECKING.**
  That last one is a production gap and not a nicety;
- **the published ciphertexts of any election outlive their cryptographic assumptions**, which is a
  property of this whole family of systems and is not fixed by anything in this tree.

`docs/WHAT-WE-VOUCH-FOR.md` is the long form of this section, `docs/THE-TWO-OPEN-PROBLEMS.md` is what
cannot be moved to a server, `docs/THREAT-MODEL.md` is what it defends against, and
`docs/DEPLOYED-FAILURES.md` is what has gone wrong for everybody else.


## 5. Licence, and patches

**Dual-licensed.** `LICENSE` is the Apache-2.0 half and `LICENSING.md` explains the arrangement;
`NOTICE` must travel with redistribution, as Apache-2.0 §4 requires. **No licence here conveys any
trademark right** — Apache-2.0 §6 withholds them expressly — and `docs/TRADEMARKS.md` says which
names may be used how.

**THIS PROJECT DOES NOT ACCEPT CODE CONTRIBUTIONS.** It is open to **use** and closed to
**contribution** — a decision taken 2026-12-05, not a stage it has not reached. An issue or an e-mail
is welcome; a pull request is not, and will be declined rather than left open.

**Reports of a defect in the specification, in the verifier or in the vector set are the most useful
thing anybody can send**, and they are what this tree is published for.

**Why, in one line each:** the publishable half here is **a specification and a reference
implementation of it**, and `verifier/SPEC-1.91.md` attributes every clause to the source it was
reconstructed from — a reconstruction with mixed provenance would be worth less, not more. And a
single author keeps `LICENSING.md`'s arrangement coherent: the commercial half only covers work one
person owns, and the option of adding EUPL-1.2 for a public tender exists only while that is true.

**What this does not restrict:** Apache-2.0 means you may fork this, use it, modify it and sell it,
with no permission from anybody. Closing contributions is about what comes **in**, not what goes
**out**.

## 6. Getting in touch, and why the issue tracker is closed

**Issues, discussions and pull requests are all closed on this repository**, and §5 says why patches
are not accepted: a single author keeps the licensing arrangement coherent, and the reconstruction's
value depends on its provenance being one person's. **That is a decision about what comes IN. It was
never meant to mean there is no way to reach us, and with the tracker closed a reader had no route
at all — which was an accident rather than a policy.**

| what | where |
|---|---|
| **anything at all** — a question, a correction, an interest in using this, a conversation about implementing the specification | **`info@godigi.vote`** |
| **a defect in the code, the specification or the signatures**, or anything you would rather not say in public first | **`security@godigi.vote`**, which is also the release key's identity, and `/.well-known/security.txt` on `godigi.vote` |

**A correction is welcome even though a patch is not.** If a clause of `verifier/SPEC-1.91.md` is
wrong, or a vector disagrees with your implementation, **that is the most useful mail this project
can receive** — the document's whole claim is that a third party can build a verifier from it, and
only a third party can test that claim.

**We answer as a company rather than as a project**, and we will say plainly when we do not know
something. Nothing here is a support commitment: this is a prototype, no real voter has ever used
it, and §4 is the list of what it is not.

---

*ElectionGuard is a trademark of Microsoft Corporation. This project is not affiliated with,
endorsed by, or supported by Microsoft. `NOTICE` carries this statement for every copy of the
work, and `docs/TRADEMARKS.md` §2 is the rule it follows.*
