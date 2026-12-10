#!/bin/sh
# Build and test the credential. No build tool and no dependencies, for the same
# reason log/, tally/ and record/ have none.
#
# Exit status is the test result.
set -e
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
javac -Xlint:all -d out $(find src test -name '*.java')
java -cp out lks.evote.credential.CredentialTest
# The wallet path is a second entry point rather than more of the first: it
# shares no fixture with the blind-signature suite and a reader should be able to
# run one without the other. Both must pass for this script to.
exec java -cp out lks.evote.credential.WalletTest
