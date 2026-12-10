#!/bin/sh
# Build and test the witness. It compiles log/'s sources alongside its own, the
# way publish/ does: neither component depends on the other.
#
# Exit status is the test result.
set -e
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
# AND daemon/ SINCE 2026-12-03, because the phase statement lives there and had
# no unit test until the supersession was built: it was exercised only by
# roles/witness/check.sh, which needs the Postgres cluster, and by the rehearsal,
# which is 24 minutes. A format every deployed service reads should be checkable
# in a second.
javac -Xlint:all -d out $(find ../log/src src daemon test -name '*.java')
java -cp out lks.evote.witness.WitnessTest
# A second entry point, the way log/ has three: no shared fixture with the above,
# runnable alone, and both must pass for this script to.
exec java -cp out lks.evote.witness.PhaseStatementTest
