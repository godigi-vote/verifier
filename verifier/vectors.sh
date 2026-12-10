#!/bin/sh
# Run the published vector file against OUR OWN implementation. VECTORS.md is
# the format and what the result is worth.
#
# IT IS THE CHEAP HALF OF SPEC-1.91.md SECTION 7 ITEM 6, AND NOT ITEM 6. Item 6
# wants section 4's anchors cross-checked against BOTH third-party verifiers'
# vectors. This checks a file we wrote against an implementation we wrote, which
# is worth exactly what VECTORS.md section 5 says and no more. What it adds over
# VerifierTest's literals is that the cases are now an artifact somebody else can
# run -- including the three cases item 6 asked for, which no third-party vector
# read so far reaches.
#
# IT NEEDS A JDK AND NOTHING ELSE. No record, no network, no Postgres, no Go and
# no Julia toolchain. About a second warm.
#
# SINCE 2026-11-24 IT RUNS TWO FILES, in two different formats and not two
# versions of one: vectors/eg-1.91-vectors.json is godigi.vote/vectors/1 and pins
# section 3's encoding and hash, and vectors/eg-1.91-proof-vectors.json is
# godigi.vote/proofs/1 and pins section 7.1's three constructions. A reader of
# either format must REFUSE the other by its format string, which is why the
# second file got a new name instead of a version bump -- VECTORS.md section 8
# item 5's own rule, applied the first time something needed it.
#
#   ./vectors.sh                      # both files in this repository
#   ./vectors.sh /path/to/other.json  # ONE file, in either format
#
# Exit status: 0 checked and agreed, 1 a real disagreement, 2 not run.
set -e
cd "$(dirname "$0")"
FILE=${1:-}
PROOFS=vectors/eg-1.91-proof-vectors.json

# ALWAYS BUILD, for check.sh's reason: testing for out/classes would run the
# PREVIOUS build's classes after a source edit and print a pass about code that
# is not on disk.
./build.sh > /tmp/evote-verifier-build.$$ 2>&1 || {
    echo "the verifier does not build or its self-test fails; vectors not attempted" >&2
    cat /tmp/evote-verifier-build.$$ >&2
    rm -f /tmp/evote-verifier-build.$$
    exit 1
}
rm -f /tmp/evote-verifier-build.$$

# ONE FILE IF ASKED FOR ONE, and the format string decides which reader gets it,
# because a reader handed the wrong format refuses rather than guessing.
if [ -n "$FILE" ]; then
    if grep -qF 'godigi.vote/proofs/' "$FILE" 2>/dev/null; then
        exec java -cp out/classes lks.evote.verifier.ProofCheck "$FILE"
    fi
    exec java -cp out/classes lks.evote.verifier.VectorCheck "$FILE"
fi

status=0
java -cp out/classes lks.evote.verifier.VectorCheck vectors/eg-1.91-vectors.json || status=$?
echo
java -cp out/classes lks.evote.verifier.ProofCheck "$PROOFS" || status=$?
exit $status
