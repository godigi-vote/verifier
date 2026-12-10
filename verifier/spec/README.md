# `verifier/spec/` — the four documents, by URL and digest rather than by copy

**These four PDFs are the ElectionGuard specifications this project's reconstruction was read
from.** They are **not published with this repository** and
[`fetch.sh`](fetch.sh) plus [`SOURCES.sha256`](SOURCES.sha256) are what replace them —
[`../../docs/THIRD-PARTY-INTERESTS.md`](../../docs/THIRD-PARTY-INTERESTS.md) §5 item 5, and one of
objective one's named done-criteria.

    ./fetch.sh            # into this directory
    ./fetch.sh /some/dir  # somewhere else

## What they are

| version | file | release tag | pages | printed date |
|---|---|---|---|---|
| **1.0** | `EG_spec_v1_0.pdf` | `v1.0`, 2022-01-28 | 38 | none; the PDF was created 2022-01-27 |
| **1.1** | `EG_spec_v1_1.pdf` | `v1.1`, 2022-08-25 | 71 | none; created 2022-08-17 |
| **2.0** | `EG_Spec_2_0.pdf` | `v2.0`, 2023-09-05 | 89 | *"Design Specification / Version 2.0.0 / August 18, 2023"* |
| **2.1** | `EG_Spec_2_1.pdf` | `v2.1`, 2024-08-15 | 110 | *"Design Specification / Version 2.1.0 / August 12, 2024"* |

**Authors**: Josh Benaloh and Michael Naehrig (all four), with Olivier Pereira on 2.1; Microsoft
Research.

**There is no 1.91 document, which is the whole reason this project reconstructed one.**
[`../SPEC-1.91.md`](../SPEC-1.91.md) §1.1 brackets 1.91 between 1.1 and 2.0 and cites these by page.

## Where they live, and the repository moved

**`github.com/Election-Tech-Initiative/electionguard`**, formerly
**`github.com/microsoft/electionguard`** — one HTTP 301 apart, the same repository. **Both spellings
resolve**, and the project's own documentation still links the old one.

**All four are RELEASE ASSETS, not files in the repository tree.** Checked 2026-11-24: `main` holds
no specification PDF, and `docs/spec/index.md` is a table of links out to the releases. **That
distinction is the licensing question**, below.

## The licence position, stated rather than assumed

- **The PDFs themselves carry nothing**: no copyright line, no licence, no trademark notice, no
  patent notice — **308 pages, zero matches**, checked 2026-11-20.
- **The release pages carry nothing either** — checked 2026-11-24. All four bodies are change-notes;
  v1.1's is empty.
- **The repository's `LICENSE` is MIT, "Copyright (c) Microsoft Corporation"**, and its README says
  *"This library and all linked ElectionGuard projects, are licensed under the MIT license. There is
  no fee for using ElectionGuard."*
- **MIT covers "the Software and associated documentation files" of that repository, and these files
  are not in it.** So the grant reaching them is **an inference, not a stated term.**
  [`../../NOTICE`](../../NOTICE) §3 relies on that reading and says it is arguable.

**Which is why they are fetched rather than redistributed.** Fetching a document is not
redistributing it, and **the cheap fix removes the need to be right about the inference** —
`THIRD-PARTY-INTERESTS.md` §2's own words.

## The digests are ours, and that is not a detail

**Nobody publishes a checksum for these.** Checked 2026-11-24: the GitHub release API reports a
**null digest** for all twelve assets in that repository, there is no `SHA256SUMS` file, and no
release note or documentation page lists a hash. **So `SOURCES.sha256` is a pin we computed, not a
corroboration of somebody else's.**

**It is still worth having, for a reason the upstream itself demonstrates**: the project's own site
links version 0.95 at a tag that **404s today**. A link table rots; a tag plus a digest does not.

**And the pin is of the right bytes.** Verified 2026-11-24: each digest matches the copy this
repository had vendored since before 2026-11-09 — **the document the reconstruction was actually read
from**, not merely whatever that URL serves now.

## What is NOT done here, and deleting the local copies is not it

**The four PDFs remain in this repository's working tree and in its history**, and that is
deliberate on both counts:

- **history**: a file committed and later deleted is still in every clone. `publication/`'s own §0
  settles this — the **separate publication repository never copies them**, which solves the problem
  that rewriting history would also have solved, without rewriting history;
- **working tree**: the reconstruction cites page numbers, so a local copy is a working tool. It is
  **excluded from publication by name** (`publication/exclusions`) *and* by the `*.pdf` refusal
  pattern, which `export.sh` applies even to a path somebody adds to `include` by mistake.

**So what this directory changes is what a READER of the published tree gets**: a URL, a tag, a
digest and a script, instead of a dead link to a file that was deliberately withheld.
