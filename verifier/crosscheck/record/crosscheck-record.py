#!/usr/bin/env python3
"""Run BOTH third-party verifiers over the base record and every variant.

THIS IS THE EXPERIMENT make-variants.py EXISTS FOR, and it tests this
repository's documents as much as it tests the records: every variant carries a
prediction SPEC-1.91.md already made, and the run either confirms the clause or
finds it wrong.

IT COMPARES EACH VARIANT AGAINST THE BASE RUN, NEVER AGAINST AN ABSOLUTE. AU-HC's
verifier reports step 1 INVALID on every record but its own bundled one --
core/step1.go hardcodes that election's manifest hash and its 5, 3 -- which is
docs/UPSTREAM-REPORT.md's drafted and unsent finding. A runner that read "Election
is invalid" as the answer would learn nothing from any variant. So the signal is
the DELTA: which steps changed verdict relative to the same verifier over the
untouched record.

  ./crosscheck-record.py
  AU=... MITRE=... GO=... JULIA=... ./crosscheck-record.py

Exit status: 0 every prediction held, 1 one did not, 2 not run.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
AU = Path(os.environ.get("AU", "/tmp/eg-verifier-go"))
MITRE = Path(os.environ.get("MITRE", "/tmp/eg-verifier-julia"))
GO = Path(os.environ.get("GO", Path.home() / "go-sdk/bin/go"))
JULIA = Path(os.environ.get("JULIA", Path.home() / "julia-sdk/bin/julia"))
BASE = Path(os.environ.get("RECORD", HERE / "../../../record/out/record")).resolve()
OURS = Path(os.environ.get("OURS", HERE / "../../out/classes")).resolve()
VARIANTS = Path(os.environ.get("VARIANTS", HERE / "out/variants")).resolve()

# What each variant must do, from the clause that predicted it. "reject" and
# "accept" are about the PROOF steps, never about AU-HC's step 1.
# OURS IS A THIRD COLUMN AND NOT A SCORE, added 2026-11-24 when Karlis asked
# whether our verifier works as well. It catches more of these than either, and
# SPEC-1.91.md section 0 is why that is worth less than it looks: it is written
# from a specification THIS PROJECT reconstructed, so where the reconstruction is
# wrong it is wrong in the same direction. The independence stays theirs.
PREDICTION = {
    "schnorr-response-plus-one": ("reject", "reject", "§7.1.1's equation"),
    "schnorr-commitment-times-g": ("reject", "reject", "§7.1.1's equation and challenge"),
    "selection-challenges-swapped": ("reject", "reject", "§7.1.2, recomputed per branch"),
    "selection-stored-pad-times-g": ("accept", "accept", "§7.1.6 item 1: neither reads it"),
    "decryption-response-plus-q": ("reject", "accept", "§7.1.5 and §6.7: the Z_q bound"),
    # CORRECTED 2026-11-24 BY THIS EXPERIMENT. The prediction here was
    # accept/reject, taken from our own verifier's printed claim that AU-HC does
    # not check value == K^tally. It does: step10.go:65, check (10.A),
    # T.Compare(v.powP(&k, t)). The prediction now cites their source instead of
    # our sentence, and Verify.java's output is fixed.
    "tally-count-plus-one": ("reject", "reject",
                             "value == K^tally: step10.go:65 (10.A) AND"
                             " Contest_selections.jl:107"),
    # MEASURED 2026-11-24 and written up as SPEC section 6.8: AU-HC's step 5
    # walks every submitted ballot including the spoiled ones, MITRE's does not.
    # The mirror image of section 6.5, where the roles are reversed.
    "spoiled-selection-challenges-swapped": ("reject", "accept",
                                             "section 6.8: AU-HC covers a spoiled"
                                             " ballot's proofs, MITRE does not"),
}

# What OUR verifier must do with each. The two that both third parties accept are
# the two section 7.1.6 says only we check, so they are the interesting rows.
OURS_PREDICTION = {
    "schnorr-response-plus-one": "reject",
    "schnorr-commitment-times-g": "reject",
    "selection-challenges-swapped": "reject",
    "selection-stored-pad-times-g": "reject",     # section 7.1.6 item 1
    "decryption-response-plus-q": "reject",       # section 7.1.5, the Z_q bound
    "tally-count-plus-one": "reject",             # value == K^tally
    "spoiled-selection-challenges-swapped": None,  # unmeasured: ours is the question
}

AU_STEP = re.compile(r"\[(VALID|INVALID)\]: (\d+)\.")
OURS_TAIL = re.compile(r"(\d+) checks, (\d+) failures")


def au_steps(record):
    """AU-HC's per-step verdicts: {step number: VALID|INVALID}."""
    # STDERR, NOT STDOUT, and the first version of this read stdout and got
    # NOTHING: every AU-HC column in the first matrix was an artefact of an empty
    # parse. Its stdout carries one line -- "Election is invalid" -- and the
    # thirteen per-step verdicts go to the log on stderr. The run printed
    # "AU-HC: 0 steps" against a verifier that had just printed thirteen by
    # hand, which is the only reason it was caught.
    done = subprocess.run(["/tmp/egverify", f"-p={record}/", "-v=1"],
                          capture_output=True, text=True)
    out = done.stdout + done.stderr
    steps = {int(n): v for v, n in ((m.group(1), m.group(2)) for m in AU_STEP.finditer(out))}
    if not steps:
        raise SystemExit(f"AU-HC printed no per-step verdicts for {record}: refusing to"
                         " report a column that parsed nothing")
    return steps


def mitre_verdict(record):
    """MITRE's own answer: validate() returns a boolean, and it is the last line."""
    out = subprocess.run(
        [str(JULIA), f"--project={MITRE}", "-e",
         f'using ElectionGuardVerifier1X; println(validate("{record}"))'],
        capture_output=True, text=True).stdout.strip().splitlines()
    return out[-1].strip() if out else "<no output>"


def ours_verdict(record):
    """Our own verifier, with --all so the bounded defaults cannot miss a variant.

    THE DEFAULTS WOULD HAVE HIDDEN THREE OF THESE. Verify checks residues over
    the first 8 ballots and SELECTION PROOFS over the first 2, which is the right
    trade for a 1,341-ballot record and the wrong one for an experiment whose
    whole content is one altered field in one ballot.
    """
    done = subprocess.run(["java", "-cp", str(OURS), "lks.evote.verifier.Verify",
                           str(record), "--all"], capture_output=True, text=True)
    out = done.stdout + done.stderr
    found = OURS_TAIL.findall(out)
    if not found:
        raise SystemExit(f"our verifier printed no count for {record}: refusing to report"
                         " a column that parsed nothing")
    checks, failures = (int(x) for x in found[-1])
    return ("reject" if failures else "accept"), checks, failures


def main():
    missing = [str(p) for p in (BASE / "constants.json", AU / "go.mod",
                                MITRE / "Project.toml", GO, JULIA,
                                OURS / "lks/evote/verifier/Verify.class") if not p.exists()]
    if not VARIANTS.is_dir():
        missing.append(f"{VARIANTS} (run ./make-variants.py)")
    if missing:
        for m in missing:
            print(f"   absent: {m}", file=sys.stderr)
        print("NOTHING WAS CHECKED.", file=sys.stderr)
        return 2

    print("building AU-HC's verifier")
    subprocess.run([str(GO), "build", "-o", "/tmp/egverify", "."], cwd=AU, check=True)

    print(f"\nthe base record: {BASE}")
    base_steps = au_steps(BASE)
    base_mitre = mitre_verdict(BASE)
    base_ours, base_checks, base_failures = ours_verdict(BASE)
    invalid = sorted(n for n, v in base_steps.items() if v == "INVALID")
    print(f"   AU-HC: {len(base_steps)} steps, INVALID at {invalid or 'none'}"
          f"   <- step 1 is their own bundled-manifest defect, UPSTREAM-REPORT.md")
    print(f"   MITRE: validate() = {base_mitre}")
    print(f"   OURS:  {base_checks} checks, {base_failures} failures")
    if base_failures:
        print("our own verifier fails the UNTOUCHED record: every column below would be"
              " measured against a broken baseline", file=sys.stderr)
        return 1

    rows = []
    for name in sorted(PREDICTION):
        record = VARIANTS / name
        if not record.is_dir():
            print(f"   absent variant: {name}", file=sys.stderr)
            return 2
        steps = au_steps(record)
        changed = sorted(n for n in base_steps
                         if steps.get(n) != base_steps[n]) + \
                  sorted(n for n in steps if n not in base_steps)
        au = "reject" if changed else "accept"
        mitre_said = mitre_verdict(record)
        mitre = "accept" if mitre_said == "true" else "reject"
        ours, ours_checks, ours_failures = ours_verdict(record)
        want_au, want_mitre, why = PREDICTION[name]
        want_ours = OURS_PREDICTION[name]
        held = ((want_au is None) or (au == want_au and mitre == want_mitre)) \
            and (want_ours is None or ours == want_ours)
        rows.append((name, au, changed, mitre, mitre_said, ours, ours_failures,
                     want_au, want_mitre, want_ours, why, held))

    print(f"\n{'variant':30} {'AU-HC':>8} {'MITRE':>8} {'OURS':>8}   prediction")
    failures = 0
    for (name, au, changed, mitre, said, ours, ours_failures,
         want_au, want_mitre, want_ours, why, held) in rows:
        mark = "    " if want_au is None else ("ok  " if held else "FAIL")
        steps = f" (steps {','.join(map(str, changed))})" if changed else ""
        expect = why if want_au is None else f"{want_au}/{want_mitre} -- {why}"
        print(f"{mark} {name:29} {au:>8} {mitre:>8} {ours:>8}   {expect}")
        # EACH COLUMN STATES ITS OWN FACT. The first version printed "AU-HC
        # changed" on every row that had any detail at all, including rows where
        # AU-HC had not changed -- a false sentence in the output of a program
        # whose output is the evidence.
        if changed or said != "true" or ours_failures:
            au_detail = f"steps {','.join(map(str, changed))} flipped" if changed \
                else "no step flipped"
            print(f"       AU-HC: {au_detail}; MITRE: validate() = {said};"
                  f" ours: {ours_failures} failure(s)")
        if not held:
            failures += 1

    print(f"\n{len(rows)} variants, {failures} prediction(s) violated")
    if failures:
        print("A PREDICTION FAILED. The clause that made it is wrong about the verifier,"
              " or the variant does not do what it says -- and which one it is cannot be"
              " decided by running this again.")
        return 1
    caught = sum(1 for r in rows if r[5] == "reject")
    au_caught = sum(1 for r in rows if r[1] == "reject")
    mitre_caught = sum(1 for r in rows if r[3] == "reject")
    print("every prediction held: the clauses are right about both verifiers, including"
          " the two divergences they describe")
    print(f"\ncaught, out of {len(rows)}: AU-HC {au_caught}, MITRE {mitre_caught},"
          f" ours {caught}")
    print("AND OURS COUNTING HIGHEST IS WORTH LESS THAN IT LOOKS -- SPEC-1.91.md section 0:"
          " it is written from a specification THIS PROJECT reconstructed, so where that"
          " reconstruction is wrong it is wrong in the same direction. Three partly"
          " overlapping sets of checks, not one check run three times.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
