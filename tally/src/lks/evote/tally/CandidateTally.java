package lks.evote.tally;

/**
 * The three published counts for one candidate, from the {0,1,2} matrix of
 * docs/OPEN-QUESTIONS.md section 33.4.
 *
 * These are what the homomorphic tally decrypts and publishes. Everything in
 * this package is computed from them by arithmetic anyone can re-run, which is
 * the point: the cryptography never needs to know what a Latvian ballot means.
 */
public final class CandidateTally {

    private final int slot;
    private final String name;
    private final long weight0;
    private final long weight1;
    private final long weight2;

    /**
     * @param slot    the candidate's numbered place on the list, which is what
     *                the ballot and the public manifest refer to. A NAME IS NOT
     *                A KEY: the 2022 record has one list with two candidates
     *                both named Andrejs Ivanovs, and names of that frequency are
     *                ordinary in Latvia, so a record keyed on names is ambiguous
     *                at exactly the point that decides who took a seat
     *                (docs/THE-BALLOT.md section 9).
     * @param weight0 ballots giving this candidate weight 0 -- marked "pret" by
     *                a voter of this list, OR cast for a different list. The two
     *                are indistinguishable here, which is why the list's own
     *                total cannot be derived from a candidate (see Election).
     * @param weight1 ballots for this list that left the candidate unmarked
     * @param weight2 ballots for this list that marked the candidate "par"
     */
    public CandidateTally(int slot, String name, long weight0, long weight1, long weight2) {
        if (weight0 < 0 || weight1 < 0 || weight2 < 0) {
            throw new IllegalArgumentException("a tally cannot be negative");
        }
        if (slot < 1) {
            throw new IllegalArgumentException("a slot is numbered from 1");
        }
        this.slot = slot;
        this.name = name;
        this.weight0 = weight0;
        this.weight1 = weight1;
        this.weight2 = weight2;
    }

    /** The candidate's numbered place on the list. This is the identifier. */
    public int slot() {
        return slot;
    }

    /** Display only. Not unique, even within one list. */
    public String name() {
        return name;
    }

    public long weight0() {
        return weight0;
    }

    public long weight1() {
        return weight1;
    }

    public long weight2() {
        return weight2;
    }

    /**
     * Every ballot in the election contributes exactly one of the three.
     *
     * WHICH BALLOTS, THOUGH -- and the two callers in this repository answer
     * differently, which was found on 2026-11-17 by joining the record to the
     * campus data. The difference is exactly the DECLARED BLANKS of decision 29:
     *
     *   count/, from the published record:  weight0 = cast - n1 - n2   (170)
     *   campus/check, from the statute:     weight0 = papers - b + pret (158)
     *
     * NEITHER IS A BUG AND BOTH ARE RIGHT IN THEIR OWN FRAME. A declared-blank
     * ballot names no list, so the statute does not count it among the valid
     * PAPERS a candidate's marks are drawn from -- but a CRYPTOGRAPHIC ballot
     * encrypts every slot it has, so that same ballot does carry a weight-0
     * contribution for every candidate, and the record's figure is the one an
     * outsider recomputes. The record's is therefore the defensible one wherever
     * the two meet.
     *
     * It changes no result: score() is weight1 + 2*weight2 and never reads
     * weight0, so seats and rankings are identical either way -- verified live,
     * where one campus candidate has weight0 110 from the record and 98 from the
     * statute's arithmetic, and an identical score of 73.
     *
     * What it does change is what checkConsistency() asserts, because
     * Election.Constituency.ballotsCast() takes this figure FROM THE FIRST
     * CANDIDATE and checks the rest against it. That makes the check an
     * internal-consistency one in whichever frame the caller built, which is why
     * both callers pass and why the disagreement stayed invisible. Anyone adding
     * a third caller must pick a frame deliberately and say which.
     */
    public long ballotsSeen() {
        return weight0 + weight1 + weight2;
    }

    /**
     * {@code score = n1 + 2*n2}, which is the statute's {@code L + P - A}.
     *
     * Saeimas velesanu likums Art. 39 and Pasvaldibas domes velesanu likums
     * Art. 41(6) -- docs/THE-BALLOT.md section 2. For ballots of this list an
     * unmarked candidate contributes 1, a "par" 2 and a "pret" 0; ballots of
     * other lists contribute 0 and drop out. Substituting L = n1 + n2 + A and
     * P = n2 gives L + P - A = n1 + 2*n2 exactly.
     *
     * A candidate's score can never fall below the number of ballots for the
     * list that did not strike them, which is why the weight is {0,1,2} and
     * never a signed value (docs/THE-BALLOT.md section 7.5).
     */
    public long score() {
        return weight1 + 2 * weight2;
    }

    @Override
    public String toString() {
        return "#" + slot + " " + name + "{0=" + weight0 + ", 1=" + weight1
                + ", 2=" + weight2 + ", score=" + score() + "}";
    }
}
