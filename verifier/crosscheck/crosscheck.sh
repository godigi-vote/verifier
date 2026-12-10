#!/bin/sh
# Hand the PUBLISHED vector file to the two verifiers this project did not write.
#
# THIS IS SPEC-1.91.md SECTION 7 ITEM 6's REMAINING HALF, and it is the only
# thing in verifier/ that is not ours checking ours. Section 4's anchors were
# computed by record/Eg.java and recomputed by verifier/Hash.java -- two of our
# own implementations agreeing through a document, which is what section 4.1
# calls the only kind of agreement worth anything AND still agreement between
# two of ours. This script hands the same file to AU-HC's crypto.Hash and
# MITRE's eg_hash and compares.
#
# IT COPIES NOBODY'S CODE. Both harnesses call their function; the vector values
# are ours. Their repositories are MIT-licensed and credited in ../../NOTICE,
# and they are READ FROM A FETCHED CHECKOUT rather than vendored, which is the
# practice ../check.sh already follows for AU-HC's five hash vectors.
#
# WHAT IT NEEDS, and it EXITS 2 rather than passing when any of it is absent --
# "ok" over nothing checked is the worst outcome available to a check:
#   - the two checkouts, which record/verify.sh fetches: /tmp/eg-verifier-go and
#     /tmp/eg-verifier-julia;
#   - the two toolchains, which on this box live OFF the default PATH:
#     $HOME/go-sdk/bin/go and $HOME/julia-sdk/bin/julia. The same defaults
#     roles/verifier/run.sh uses, and the same env names.
#
#   ./crosscheck.sh
#   AU=/path/to/go-verifier MITRE=/path/to/julia-verifier ./crosscheck.sh
#   GO=/usr/bin/go JULIA=/usr/bin/julia ./crosscheck.sh
#
# THE GO HARNESS IS COMPILED INSIDE AU-HC's CHECKOUT, in a subdirectory this
# script creates, because that is the cheapest way to share their go.mod and
# their module cache. The file in THIS directory is the source of truth; the
# checkout is scratch that record/verify.sh re-clones.
#
# Exit status: 0 both agreed, 1 a disagreement, 2 not run.
set -e
cd "$(dirname "$0")"
HERE=$PWD
VECTORS=${VECTORS:-$HERE/../vectors/eg-1.91-vectors.json}
AU=${AU:-/tmp/eg-verifier-go}
MITRE=${MITRE:-/tmp/eg-verifier-julia}
GO=${GO:-$HOME/go-sdk/bin/go}
JULIA=${JULIA:-$HOME/julia-sdk/bin/julia}

missing=0
for path in "$VECTORS" "$AU/go.mod" "$MITRE/Project.toml" "$GO" "$JULIA"; do
    if [ ! -e "$path" ]; then
        echo "   absent: $path" >&2
        missing=$((missing + 1))
    fi
done
if [ "$missing" -ne 0 ]; then
    echo "NOTHING WAS CHECKED: $missing prerequisite(s) absent." >&2
    echo "record/verify.sh fetches the two checkouts; AU, MITRE, GO and JULIA override the paths." >&2
    exit 2
fi

status=0

echo "== AU-HC's crypto.Hash, in Go, over $(basename "$VECTORS")"
mkdir -p "$AU/lks-crosscheck"
cp go/main.go "$AU/lks-crosscheck/main.go"
# GOFLAGS=-mod=mod keeps a missing go.sum entry from being fatal on a checkout
# that was built before; the module cache is already populated by run.sh.
( cd "$AU" && GOFLAGS=-mod=mod "$GO" run ./lks-crosscheck "$VECTORS" ) || status=$?

echo
echo "== MITRE's eg_hash, in Julia, over $(basename "$VECTORS")"
( "$JULIA" --project="$MITRE" "$HERE/julia/check.jl" "$VECTORS" ) || status=$?

echo
if [ "$status" -eq 0 ]; then
    echo "BOTH AGREED. Section 4's values are now reproduced by three implementations,"
    echo "two of which this project did not write -- see ../VECTORS.md section 5.1."
else
    echo "A DISAGREEMENT, exit $status. Either the file is wrong or section 3 is, and"
    echo "running this again does not decide which."
fi
exit $status
