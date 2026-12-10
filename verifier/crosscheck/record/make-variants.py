#!/usr/bin/env python3
"""Build perturbed copies of a 1.91 record, one changed field each.

WHY THIS EXISTS, AND IT IS THE ONLY WAY IN. verifier/VECTORS.md section 9.4: the
proof vectors are [UNVERIFIED] against the two third-party verifiers for a
STRUCTURAL reason, not a missing afternoon. Their proof checks are embedded in
record verification -- AU-HC's step5.go walks a record's contests, MITRE's
Selection_encryptions.jl maps over its ballots -- so neither can be pointed at a
loose transcript the way their hash functions could be in crosscheck/go and
crosscheck/julia. A RECORD IS THE ONLY INTERFACE THEY OFFER. So the vectors
become records: one base record and six copies with exactly one field changed.

EVERY CASE CARRIES A PREDICTION THIS REPOSITORY ALREADY WROTE DOWN, which is the
point of the exercise -- the run either confirms the document or finds it wrong:

  1-3  CONTROLS. Both verifiers must reject. If one accepts, it is not checking
       what SPEC-1.91.md section 7.1 says it checks, and the clause is wrong
       about it.
  4    BOTH MUST ACCEPT -- section 7.1.6 item 1: neither verifier reads a
       selection proof's PUBLISHED commitments, both recompute them. This turns
       a reading of their source into an executed fact.
  5    AU-HC MUST REJECT AND MITRE MUST ACCEPT -- section 7.1.5 and section 6.7:
       AU-HC bounds a response in Z_q and MITRE bounds it against p instead. The
       response here is the same residue, moved out of range by adding q.
  6    MITRE MUST REJECT AND AU-HC MUST ACCEPT -- the published count against the
       published encoded value, value == K^tally, which our own verifier's output
       records as a check MITRE makes and AU-HC does not.

NOTHING IS FORGED AND NOTHING NEEDS A SECRET. Every perturbation is arithmetic
over published values, which is why case 6 is a count and not a decryption: a
proof that VERIFIES under a different convention cannot be made without the
guardian secrets, and no record publishes those. The one convention that needed
no perturbation at all is the EIGHT-STEP FOLD of section 7.1.3 -- the base record
is built with it and both verifiers accept the base record, so both compute the
fold. A variant would have added nothing.

  ./make-variants.py [<record>] [<outdir>]

Defaults: record/out/record, and out/variants beside this script.
"""
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(path):
    return json.loads(path.read_text())


def replace_once(path, old, new):
    """Swap one token in the file's own bytes, leaving every other byte alone.

    THE FIRST VERSION OF THIS RE-SERIALISED THE JSON, and that was wrong in a way
    worth recording: the record writes compact single-line JSON, json.dumps wrote
    it back indented, and every variant differed from the base in all 35 lines of
    the file. The verifiers parse JSON and would not have cared -- but the claim
    being made here is "exactly one field changed", and a diff nobody can read
    does not support it. So the edit is textual and the count is asserted.
    """
    text = path.read_text()
    found = text.count(old)
    if found != 1:
        raise SystemExit(f"{path}: the value to replace appears {found} times, not once")
    path.write_text(text.replace(old, new, 1))


def replace_after(path, anchor, old, new):
    """Swap the first occurrence of `old` that follows a unique `anchor`.

    NEEDED BECAUSE A VALUE CAN LEGITIMATELY REPEAT. The first attempt anchored
    the count on the selection's own encoded `value`, which turned out to appear
    five times: most selections have a tally of 0, so their value is K^0 and
    every one of them carries the same string. The selection's object_id is the
    unique thing, so the edit is located by it.
    """
    text = path.read_text()
    found = text.count(anchor)
    if found != 1:
        raise SystemExit(f"{path}: the anchor appears {found} times, not once")
    at = text.index(anchor)
    cut = text.index(old, at)
    path.write_text(text[:cut] + new + text[cut + len(old):])


def hexval(s):
    return int(s, 16)


def tohex(n, like):
    """Hex as the record writes it: uppercase, and the width it replaced."""
    s = format(n, "X")
    if len(s) < len(like):
        s = s.rjust(len(like), "0")
    return s if len(s) % 2 == 0 else "0" + s


def first_selection(ballot):
    return ballot["contests"][0]["ballot_selections"][0]


def ballots(root):
    """The first CAST and the first SPOILED submitted ballot, told apart the way
    SPEC-1.91.md section 7.2 says: by spoiled_ballots/ name against the code.

    THE NAIVE sorted()[0] PICKED A SPOILED BALLOT, and the first run of the
    experiment was confounded by it: a perturbation to a spoiled ballot's
    selection proof may be covered by different steps than a cast ballot's, so
    "MITRE accepted it" could not be read as a fact about section 7.1.2 at all.
    The cast ballot is the clean case; the spoiled one is now a SEPARATE variant
    with no prediction, because no clause here says whether either verifier's
    selection-encryption step covers spoiled ballots.
    """
    spoiled = {p.name for p in (root / "spoiled_ballots").glob("*.json")}
    submitted = sorted((root / "submitted_ballots").glob("*.json"))
    cast = next(p for p in submitted if p.name not in spoiled)
    was_spoiled = next(p for p in submitted if p.name in spoiled)
    return cast, was_spoiled


def tally_selections(tally):
    contests = tally["contests"]
    contests = contests if isinstance(contests, list) else list(contests.values())
    sels = contests[0]["selections"]
    return sels if isinstance(sels, list) else list(sels.values())


def main(argv):
    base = Path(argv[1] if len(argv) > 1 else HERE / "../../../record/out/record").resolve()
    out = Path(argv[2] if len(argv) > 2 else HERE / "out/variants").resolve()
    if not (base / "constants.json").is_file():
        print(f"no record at {base}: run record/build.sh first")
        return 2

    constants = load(base / "constants.json")
    p = hexval(constants["large_prime"])
    q = hexval(constants["small_prime"])
    g = hexval(constants["generator"])

    out.mkdir(parents=True, exist_ok=True)
    made = []

    def variant(name, why, mutate):
        target = out / name
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(base, target)
        mutate(target)
        (target / "WHAT-WAS-CHANGED.txt").write_text(why.strip() + "\n")
        made.append(name)

    # ---- 1. a Schnorr response moved by one --------------------------------
    def schnorr_response(root):
        f = root / "guardians/guardian_G1.json"
        old = load(f)["coefficient_proofs"][0]["response"]
        replace_once(f, old, tohex((hexval(old) + 1) % q, old))

    variant("schnorr-response-plus-one", """
CONTROL. guardians/guardian_G1.json, coefficient_proofs[0].response + 1 mod q.
SPEC-1.91.md section 7.1.1's equation g^v == h * K^c no longer holds.
PREDICTION: both verifiers reject at their guardian-public-key step.
""", schnorr_response)

    # ---- 2. a Schnorr commitment multiplied by g ---------------------------
    def schnorr_commitment(root):
        f = root / "guardians/guardian_G1.json"
        old = load(f)["coefficient_proofs"][0]["commitment"]
        replace_once(f, old, tohex(hexval(old) * g % p, old))

    variant("schnorr-commitment-times-g", """
CONTROL. guardians/guardian_G1.json, coefficient_proofs[0].commitment * g mod p.
It breaks section 7.1.1 twice over: the equation AND the challenge, which is
H(q; public_key, commitment) and covers the commitment.
PREDICTION: both verifiers reject at their guardian-public-key step.
""", schnorr_commitment)

    # ---- 3. the two branch challenges exchanged, sum preserved -------------
    def swap_challenges(f):
        pr = first_selection(load(f))["proof"]
        zero, one = pr["proof_zero_challenge"], pr["proof_one_challenge"]
        # Two edits in two steps would collide on the second count, so the swap
        # goes through a placeholder of the same length.
        marker = "Z" * len(zero)
        replace_once(f, zero, marker)
        replace_once(f, one, zero)
        replace_once(f, marker, one)

    def selection_swap(root):
        swap_challenges(ballots(root)[0])

    def spoiled_swap(root):
        swap_challenges(ballots(root)[1])

    variant("selection-challenges-swapped", """
CONTROL, and the sharpest of the three. The first CAST ballot's first
selection: proof_zero_challenge and proof_one_challenge EXCHANGED. Their SUM is
unchanged, so a verifier that compared only (c0 + c1) against the hash without
recomputing each branch's commitments from its own (c, v) would accept this.
SPEC-1.91.md section 7.1.2 says both recompute per branch.
PREDICTION: both verifiers reject at their selection-encryptions step.
""", selection_swap)

    # ---- 4. a PUBLISHED commitment altered, which nobody reads -------------
    def selection_stored(root):
        f = ballots(root)[0]
        old = first_selection(load(f))["proof"]["proof_zero_pad"]
        replace_once(f, old, tohex(hexval(old) * g % p, old))

    variant("selection-stored-pad-times-g", """
THE FIRST FINDING, and section 7.1.6 item 1 is the prediction. The first CAST
ballot's first selection: the PUBLISHED proof_zero_pad (a0) multiplied
by g, and nothing else touched. Both verifiers RECOMPUTE a0 from (c0, v0) and
hash the recomputed value; neither reads the published one.
PREDICTION: BOTH ACCEPT. Our own verifier refuses it, which is the divergence the
proof vectors record as rejected_by_us_only.
""", selection_stored)

    # ---- 5. a decryption response out of Z_q, same residue -----------------
    def decryption_bound(root):
        f = root / "tally.json"
        old = tally_selections(load(f))[0]["proof"]["response"]
        replace_once(f, old, format(hexval(old) + q, "X"))

    variant("decryption-response-plus-q", """
THE SECOND FINDING, and sections 7.1.5 and 6.7 are the prediction. tally.json's
first selection: proof.response + q. It is the SAME RESIDUE, so every equation in
section 7.1.3 still holds and only a RANGE CHECK can object.
PREDICTION: AU-HC REJECTS -- it bounds a response in Z_q -- and MITRE ACCEPTS,
because section 6.7 found it bounds against p where its own comment says q.
""", decryption_bound)

    # ---- 6. the published count, against the published encoded value -------
    def tally_count(root):
        f = root / "tally.json"
        sel = tally_selections(load(f))[0]
        replace_after(f, f'"object_id":"{sel["object_id"]}"',
                      f'"tally":{sel["tally"]}',
                      f'"tally":{int(sel["tally"]) + 1}')

    variant("tally-count-plus-one", """
THE THIRD FINDING. tally.json's first selection: the plaintext `tally` + 1, with
`value` (K^tally) left alone, so the published count no longer matches the
published encoded value. The decryption proof itself is untouched and still
verifies, because the proof is about `value` and not about the integer beside it.
PREDICTION: MITRE REJECTS -- our own verifier's output records value == K^tally as
a check MITRE makes and AU-HC does not -- and AU-HC ACCEPTS.
""", tally_count)

    # ---- 7. the same swap on a SPOILED ballot, which nothing predicts --------
    variant("spoiled-selection-challenges-swapped", """
NO PREDICTION -- THIS RUN IS THE MEASUREMENT. The same exchange as
selection-challenges-swapped, applied to the first SPOILED ballot instead of the
first cast one. No clause in SPEC-1.91.md says whether either verifier's
selection-encryption step covers a spoiled ballot's proofs: section 6.5 records
only that MITRE checks WELL-FORMEDNESS of spoiled ballots and AU-HC does not.
This variant exists because the first attempt at the experiment perturbed a
spoiled ballot BY ACCIDENT -- sorted()[0] -- and the result could not be
interpreted.
""", spoiled_swap)

    print(f"base record: {base}")
    print(f"{len(made)} variants in {out}:")
    for name in made:
        print(f"   {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
