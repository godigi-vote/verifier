#!/bin/sh
# From the published record to the candidates the seats fall to, in the order
# the arithmetic ranks them -- not to the elected members, which is CVK's
# declaration and not ours (README decision 32).
#
# It compiles tally/'s sources and record/'s standalone checker alongside its
# own -- the checker only for its JSON reader, which is the one reader in this
# repository that reads a published record.
#
# ../record/build.sh must have run first.
set -e
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
javac -Xlint:all -d out $(find ../tally/src ../record/check src -name '*.java')
# THE ELECTORAL PARAMETERS ARE STATED HERE, VISIBLY, and Count refuses without
# them since 2026-11-19 (decision 61.1). 5 seats and a 5% threshold are the
# DEMONSTRATION figures for the demonstration record -- not a legal
# apportionment, and not read from the record, because seats and thresholds are
# the law's and a verifier is not entitled to aggregation.
# AND THE SHAPED FORM IS PASSED THROUGH UNCHANGED -- 2026-12-11. Count.java has
# taken `<record> --shape=...` since question 63 and this script could not reach
# it, so every caller of the script was pinned to the open-list form -- which is
# how roles/verifier/run.sh came to run an open-list count over any record it was
# given. The positional form below is untouched, which is the same promise
# Count.java makes about it.
case "${2:-}" in
    --*)
        java -cp out lks.evote.count.Count "$@" ;;
    *)
        java -cp out lks.evote.count.Count \
            "${1:-../record/out/record}" "${2:-5}" "${3:-0.05}" ;;
esac

# ---- the other four ballot shapes -- question 63, 2026-11-29 ---------------
# THE SAMPLE SETS, COUNTED, if ../record/samples.sh has run. Each shape's
# parameters are stated HERE and visibly, for the same reason the two above are:
# seats, thresholds, list lengths, how many an approval contest elects, the
# ballot's own selection limit and THE TIE RULE are the law's or the
# deployment's, and Count refuses every one of them rather than defaulting it.
#
# THE BALLOT COUNT FOR THE APPROVAL SHAPE COMES FROM THE RECORD'S OWN FILES,
# computed here rather than inside Count: an approval tally sums MARKS, so it
# cannot give the number of ballots, and Count reads tally.json and nothing
# else. submitted minus spoiled is the cast set -- the same subtraction
# DISCLOSURE section 4's anonymity set is, done where the files are.
SAMPLES=${SAMPLES:-../record/out/samples}
if [ -d "$SAMPLES" ]; then
    for shape in referendum plurality closed-list approval; do
        record="$SAMPLES/$shape"
        [ -d "$record" ] || continue
        echo
        echo "=== $shape ================================================="
        submitted=$(find "$record/submitted_ballots" -name '*.json' 2>/dev/null | wc -l)
        spoiled=$(find "$record/spoiled_ballots" -name '*.json' 2>/dev/null | wc -l)
        cast=$((submitted - spoiled))
        case "$shape" in
            referendum)
                java -cp out lks.evote.count.Count "$record" --shape=referendum --floor=10 ;;
            plurality)
                java -cp out lks.evote.count.Count "$record" --shape=plurality \
                    --tie=nomination-order --floor=10 ;;
            closed-list)
                java -cp out lks.evote.count.Count "$record" --shape=closed-list \
                    --seats=5 --threshold=0.05 --list-slots=10 --floor=10 ;;
            approval)
                java -cp out lks.evote.count.Count "$record" --shape=approval \
                    --elect=3 --limit=3 --ballots="$cast" --tie=nomination-order --floor=10 ;;
        esac
    done
else
    echo
    echo "no sample sets at $SAMPLES: run ../record/samples.sh to count the other four shapes"
fi
