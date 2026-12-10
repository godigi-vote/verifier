#!/bin/sh
# Build and test the mirror tier -- README decisions 55, 56 and 57.
#
# The mirror is the thirteenth and fourteenth roles: a FULL MIRROR holds the
# log's leaves and can reproduce the record, a HASH MIRROR holds the ordered
# leaf hashes and can prove what is in it. 32 bytes a leaf against the 12.3 MB
# a Riga ballot serialises to is the ratio -- about 400,000 to 1 -- that made
# one role into two.
#
# WHAT THIS COMPONENT IS FOR, in one line each:
#   Chunks        the chunk boundary, which is an ANONYMITY SET and not a buffer
#   Chunk         the file a mirror serves and a client checks, LOG-SPEC s12
#   HashStore     what a hash mirror holds, and all it holds
#   ReceiptCheck  THE CHECK A VOTER'S CLIENT RUNS, with five outcomes of which
#                 exactly one may ever be reported to the voter
#   Diff          the diff between two copies, adjudicated by a co-signed root
#                 and refusing to attribute when the evidence is ambiguous
#   Dispute       the PUBLICATION of that diff -- decision 55.3's artifact
#   LeafStore     what a FULL mirror holds: the leaves, one file each
#   Reproduce     what if the log is gone -- decision 57: prove the store is
#                 the signed tree, then recover the ballot set from it
#
# It compiles against log/ because the Merkle arithmetic is log/'s and must not
# be written twice -- question 43's rule. The RANGE PROOF of LOG-SPEC section 12
# lives there too, prover side on MerkleTree and verifier side on
# MerkleVerifier, which share no code on purpose.
#
# No build tool and no dependencies: a JDK and nothing else, so that the
# document a third party implements from is the specification rather than this
# tree. Exit status is the test result.
set -e
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
javac -Xlint:all -d out $(find ../log/src src test -name '*.java')
exec java -cp out lks.evote.mirror.MirrorTest
