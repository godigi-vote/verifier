#!/bin/sh
# Build and test the log. No build tool and no dependencies on purpose: the
# specification in docs/LOG-SPEC.md has to be implementable by a third party,
# and a reference implementation that compiles with nothing but a JDK is the
# most faithful companion to that claim.
#
# Exit status is the test result.
set -e
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
javac -Xlint:all -d out $(find src test -name '*.java')
java -cp out lks.evote.log.LogTest
# The released artefact's digest is a second entry point rather than more of the
# first -- question 67, and credential/build.sh has the same shape for the same
# reason: it shares no fixture with LogTest and a reader should be able to run
# either alone. Both must pass for this script to.
java -cp out lks.evote.log.ReleaseTest
# And the leaf dump -- question 69, 2026-12-01. A third entry point for the same
# reason: no shared fixture, runnable alone, and all three must pass.
exec java -cp out lks.evote.log.DumpTest
