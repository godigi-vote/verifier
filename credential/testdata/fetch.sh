#!/bin/sh
# Fetch the two third-party vectors and verify them against SOURCES.sha256.
#
# WHY A SCRIPT INSTEAD OF TWO FILES -- question 81, decided 2026-12-13.
# IDENTITY-REQUEST-SPEC.md section 6 rule 1 says a presentation MUST NOT be
# written to any file. These two ARE presentations: the second is a real EU
# Digital Identity PID disclosing a name, a birth date, an address and a
# document number. Nobody's privacy is touched -- the persona is the
# Commission's own development issuer's, the bytes have been public in that
# project's test sources since before this repository existed, and the
# credential expired on 2024-12-31 -- but a published MUST and a committed file
# disagreed, and the rule is the stronger thing to keep. So the bytes are
# fetched and verified rather than carried, the same way the four ElectionGuard
# specification PDFs are (../../verifier/spec/fetch.sh, 2026-11-24).
#
# THE COST, NAMED RATHER THAN HIDDEN. WalletTest's only checks that nobody in
# this repository produced are the ones these bytes drive. Unfetched, they do
# not run -- and the suite SAYS SO and prints a smaller check count, because a
# check that quietly does not run is the failure this project has already been
# bitten by twice (the skipped ordering contrast and the `$?` overwrite, both
# 2026-12-12). It does not fail the build: a red suite by default is a suite
# somebody silences.
#
# THE EXTRACTION IS PART OF THE PIN. Upstream publishes these inside Kotlin test
# sources, not as token files, so this takes the one run of 400+ base64url
# characters beginning with the known prefix. If upstream reformats, the digest
# mismatches and this exits 1 -- which is the right answer: somebody must look.
# Verified 2026-12-13: exactly one candidate in each file, and both reproduce
# the bytes this repository carried since 2026-11-21, byte for byte.
#
#   ./fetch.sh            # into this directory
#   ./fetch.sh /some/dir  # somewhere else
#
# Exit status: 0 both fetched and verified, 1 a digest mismatch, 2 not run.
set -e
cd "$(dirname "$0")"
HERE=$PWD
OUT=${1:-$HERE}

command -v curl > /dev/null || { echo "curl is not on PATH" >&2; exit 2; }
command -v sha256sum > /dev/null || { echo "sha256sum is not on PATH" >&2; exit 2; }
mkdir -p "$OUT"

BASE=https://raw.githubusercontent.com/eu-digital-identity-wallet/eudi-lib-jvm-sdjwt-kt/main/src/test/kotlin/eu/europa/ec/eudi/sdjwt

# source file / our filename / the prefix that identifies the token in it.
for triple in "JwsJsonSerializationTest.kt rfc9901-sd-jwt-kb.txt eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0." \
              "PidDevVerificationTest.kt eudi-dev-pid-sdjwtvc.txt eyJ4NWMiOlsi"; do
    # shellcheck disable=SC2086
    set -- $triple
    src=$1
    name=$2
    prefix=$3

    tmp=$(mktemp)
    if ! curl -sS -f -o "$tmp" "$BASE/$src"; then
        rm -f "$tmp"
        echo "could not fetch $src" >&2
        exit 2
    fi

    token=$(grep -oE '[A-Za-z0-9_.~-]{400,}' "$tmp" | grep "^$prefix" || true)
    rm -f "$tmp"

    if [ -z "$token" ]; then
        echo "no token beginning $prefix in $src: upstream changed shape" >&2
        exit 1
    fi
    if [ "$(printf '%s\n' "$token" | wc -l)" -ne 1 ]; then
        echo "more than one candidate token in $src: the extraction rule is no longer unique" >&2
        exit 1
    fi
    printf '%s\n' "$token" > "$OUT/$name"
    echo "fetched $name ($(printf '%s' "$token" | wc -c) characters)"
done

cd "$OUT"
if sha256sum -c "$HERE/SOURCES.sha256" > /dev/null 2>&1; then
    echo "both vectors verify against SOURCES.sha256"
else
    echo "DIGEST MISMATCH -- what these URLs serve is not what was pinned:" >&2
    sha256sum -c "$HERE/SOURCES.sha256" >&2 || true
    exit 1
fi
