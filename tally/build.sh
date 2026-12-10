#!/bin/sh
# Build and test the tally arithmetic. No dependencies and no build tool, for
# the same reason log/ has none: this is the computation an outsider re-runs to
# check an election, so it should compile with nothing but a JDK.
#
# Exit status is the test result.
set -e
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
javac -Xlint:all -d out $(find src test -name '*.java')
java -cp out lks.evote.tally.TallyTest
# And the same package against a real published election, which is the only
# check here whose answer nobody in this repository produced.
java -cp out lks.evote.tally.Sv2022Test
# And a second real election, because a record can be reproduced by code that is
# right for the wrong reason -- fitted to one election's shape by accident.
exec java -cp out lks.evote.tally.Sv2026Test
