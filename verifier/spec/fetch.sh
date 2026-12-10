#!/bin/sh
# Fetch the four ElectionGuard specification documents and verify them.
#
# WHY A SCRIPT INSTEAD OF FOUR FILES. docs/THIRD-PARTY-INTERESTS.md section 2:
# the PDFs carry NO copyright line, NO licence, NO trademark and NO patent
# notice -- 308 pages, zero matches -- and they are GitHub RELEASE ASSETS rather
# than files in the MIT-licensed repository tree, so reading that repository's
# MIT grant onto them is an inference and not a stated term. Confirmed
# 2026-11-24 by reading the release pages themselves: all four say nothing about
# licence, copyright, trademark or patent. Fetching a document is not
# redistributing it, and a URL plus a digest is all a reader needs.
#
# THE DIGESTS ARE OURS AND SOURCES.sha256 SAYS SO. Nobody publishes one: the
# release API's digest field is null for every asset in that repository and
# there is no checksum file anywhere. So this verifies against a pin we computed
# -- which is worth having anyway, because the upstream link table ROTS: the
# project's own site still links v0.95 at a tag that 404s.
#
# THE REPOSITORY MOVED, and both spellings work: it was microsoft/electionguard
# and is now Election-Tech-Initiative/electionguard, one HTTP 301 apart and the
# same repository id. The new name is used here and the old one still resolves.
#
#   ./fetch.sh            # into this directory
#   ./fetch.sh /some/dir  # somewhere else
#
# Exit status: 0 all four fetched and verified, 1 a digest mismatch, 2 not run.
set -e
cd "$(dirname "$0")"
HERE=$PWD
OUT=${1:-$HERE}
BASE=https://github.com/Election-Tech-Initiative/electionguard/releases/download

command -v curl > /dev/null || { echo "curl is not on PATH" >&2; exit 2; }
command -v sha256sum > /dev/null || { echo "sha256sum is not on PATH" >&2; exit 2; }
mkdir -p "$OUT"

# tag/filename, as the release assets are published.
for pair in v1.0/EG_spec_v1_0.pdf \
            v1.1/EG_spec_v1_1.pdf \
            v2.0/EG_Spec_2_0.pdf \
            v2.1/EG_Spec_2_1.pdf; do
    name=${pair#*/}
    printf 'fetching %s ... ' "$name"
    if curl -sSL --fail-with-body --max-time 300 -o "$OUT/$name" "$BASE/$pair"; then
        echo "ok"
    else
        echo "FAILED"
        echo "could not fetch $BASE/$pair -- the tag may have moved, which is the" >&2
        echo "failure mode SOURCES.sha256's own note predicts. NOTHING WAS VERIFIED." >&2
        exit 2
    fi
done

echo
echo "verifying against SOURCES.sha256, which holds OUR digests and not theirs"
( cd "$OUT" && sha256sum -c "$HERE/SOURCES.sha256" ) || {
    echo >&2
    echo "A DIGEST DOES NOT MATCH. Either the asset was replaced under its tag or the" >&2
    echo "download is damaged, and this script cannot tell which. Do not read a" >&2
    echo "document that failed this check as the one the reconstruction was written" >&2
    echo "from -- verifier/SPEC-1.91.md section 1.1 cites page numbers." >&2
    exit 1
}
echo
echo "all four verified. See README.md in this directory for what they are and what"
echo "this project may and may not do with them."
