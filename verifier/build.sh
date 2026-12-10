#!/bin/sh
# Build and test OUR OWN ElectionGuard 1.91 verifier -- decision 58.5.
#
# IT SHARES NO CODE WITH ANYTHING THAT PRODUCES A RECORD, and that is the only
# reason it is worth having. Its own JSON reader, its own group arithmetic, its
# own hash -- because a verifier that borrowed record/'s code could not detect
# record/'s mistakes, which is the discipline MerkleVerifier keeps from
# MerkleTree. tools/isolation.py declares verifier/src with NO dependencies and
# compiles it ALONE, which is where that claim is enforced rather than promised.
#
# THE TEST IS A CROSS-CHECK THROUGH A DOCUMENT. SPEC-1.91.md section 4's anchors
# were computed from record/Eg.java; VerifierTest recomputes them with a hash
# written from section 3. Agreement is two implementations agreeing THROUGH THE
# SPECIFICATION, which is the only kind worth anything -- and disagreement would
# mean section 3 is wrong, which is what a third implementation is for.
#
#   ./build.sh                      # compile and run the checks, seconds
#   ./build.sh ../record/out/campus # and then verify that record
#   ./verifier/build.sh record/out/campus   # from the repository root, equally
#
# Exit status is the test result.
set -e
# THE RECORD ARGUMENT IS RESOLVED BEFORE THE cd, and that is not a detail: this
# script runs from its own directory, so a caller-relative path like
# "record/out/campus" became "verifier/record/out/campus" and the reader got a
# NoSuchFileException. ../check.sh's own comment documented that broken
# invocation. It is the same trap record/verify.sh paid for on 2026-11-17 --
# following the instruction verified something other than what the reader
# believed -- and the fix is the same shape: make the path mean what the caller
# meant. An absolute path is passed through unchanged, so every existing
# invocation still means what it meant.
# AND THE REST OF THE ARGUMENTS SURVIVE. The first version of this wrote
# set -- "$resolved", which REPLACES every positional parameter -- so --all,
# --proofs and --ballots were silently discarded and the bounded checks reported
# their defaults while appearing to have been told otherwise. Caught by --all
# not changing a count it should have changed. Shift first, then put the
# resolved path back in front of what remains.
case "${1:-}" in
    "") ;;
    /*) ;;
    *)  resolved="$(cd "$(dirname "$1")" 2>/dev/null && pwd)/$(basename "$1")"
        shift
        set -- "$resolved" "$@" ;;
esac
cd "$(dirname "$0")"
rm -rf out
mkdir -p out/classes
javac -Xlint:all -d out/classes $(find src test -name '*.java')
java -cp out/classes lks.evote.verifier.VerifierTest
if [ $# -ge 1 ]; then
    echo
    exec java -cp out/classes lks.evote.verifier.Verify "$@"
fi
