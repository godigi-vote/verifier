#!/bin/sh
# Check OUR sections 2 and 3 against a third party's hash vectors.
#
# IT IS NOT SPEC-1.91.md SECTION 7 ITEM 6, and the program says so in its own
# last line. Item 6 wants section 4's anchors against BOTH verifiers' vectors;
# this checks neither, because the five values here cannot distinguish minimal
# hex from fixed-width -- which is the one error section 3.1 calls the riskiest
# in the project, and the thing section 4's anchors exist to pin. What this does
# establish is that Hash agrees with a third party on the element types these
# values exercise, which is real and narrower.
#
# IT IS CHEAP AND IT READS FILES. No Postgres, no network, no toolchain but a
# JDK. About a second warm; it compiles first on a cold tree, which is a second
# more.
#
# THE VECTORS ARE NOT IN THIS REPOSITORY. They are read out of AU-HC's checkout
# at run time, for the reason record/verify.sh fetches the verifiers rather than
# vendoring them. If the checkout is absent this EXITS 2 and says so on its last
# line -- not zero, because ../check.sh reports a zero-exit step as "ok" and
# "ok" over nothing checked is the worst outcome this check has available.
#
#   ./check.sh                      # the default checkout, as record/verify.sh
#   AU=/path/to/checkout ./check.sh
#
# Exit status: 0 checked and passed, 1 a real disagreement, 2 not run.
set -e
cd "$(dirname "$0")"
AU=${AU:-/tmp/eg-verifier-go}

# ALWAYS BUILD. Testing for out/classes would run the PREVIOUS build's classes
# after a source edit and print a pass about code that is not on disk; an
# interrupted build.sh leaves the directory existing and empty, which would wedge
# it permanently. build.sh is a second and does rm -rf out itself. Its output is
# kept on failure -- discarding it meant a compile error printed nothing at all.
./build.sh > /tmp/evote-verifier-build.$$ 2>&1 || {
    echo "the verifier does not build or its self-test fails; conformance not attempted" >&2
    cat /tmp/evote-verifier-build.$$ >&2
    rm -f /tmp/evote-verifier-build.$$
    exit 1
}
rm -f /tmp/evote-verifier-build.$$

exec java -cp out/classes lks.evote.verifier.ConformCheck "$AU"
