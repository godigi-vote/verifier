package lks.evote.tally;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * One candidate list in one constituency: its own ballot count, and its
 * candidates' tallies.
 *
 * The list's ballot count is held separately and NOT derived from the
 * candidates. docs/OPEN-QUESTIONS.md section 33.4 claimed it could be derived
 * as n1 + n2; that is wrong, and writing this class is what found it. For a
 * candidate c, n1 + n2 counts the list's ballots that did not strike c, so
 * L = n1 + n2 + A(c) -- and A(c) is not recoverable, because weight0 conflates
 * "struck by a voter of this list" with "voted for another list". So the ballot
 * holds a separate one-hot contest over the lists, which is what section 32.9
 * described before 33.4 over-simplified it.
 */
public final class ListTally {

    private final String name;
    private final int number;
    private final long ballots;
    private final List<CandidateTally> candidates;

    /**
     * @param number  the list's registered number -- its "saraksta numurs". Used
     *                only as the last tie-break, because Saeimas velesanu
     *                likums Art. 38(2)(4) ends "the seat goes to the candidate
     *                list registered first" and the number is assigned at
     *                registration. THAT EQUIVALENCE IS AN ASSUMPTION and is
     *                recorded as one in tally/README.md.
     * @param ballots valid ballot papers cast for this list in this
     *                constituency -- the statute's {@code L}, and the only
     *                figure seat apportionment may see
     *                (Saeima Art. 38(2)(1), docs/THE-BALLOT.md section 3)
     */
    public ListTally(String name, int number, long ballots, List<CandidateTally> candidates) {
        if (ballots < 0) {
            throw new IllegalArgumentException("ballots cannot be negative");
        }
        if (candidates.isEmpty()) {
            throw new IllegalArgumentException("a list with no candidates");
        }
        // The slot is the candidate's identifier, so it has to be unique here
        // or nothing downstream can say which candidate took a seat. Gaps are
        // allowed and are expected: CVK prints a removed candidate's place as
        // "Svitrots", holding the number with no counts against it, and the
        // numbering after it does not shift (docs/THE-BALLOT.md section 9).
        Set<Integer> slots = new HashSet<>();
        for (CandidateTally c : candidates) {
            if (!slots.add(c.slot())) {
                throw new IllegalArgumentException(
                        "list " + name + " repeats slot " + c.slot());
            }
        }
        this.name = name;
        this.number = number;
        this.ballots = ballots;
        this.candidates = List.copyOf(candidates);
    }

    public String name() {
        return name;
    }

    /** The registered list number, which is the statute's last tie-break. */
    public int number() {
        return number;
    }

    /** The statute's {@code L}. Apportionment sees this and nothing else. */
    public long ballots() {
        return ballots;
    }

    public List<CandidateTally> candidates() {
        return candidates;
    }

    /** Candidates by score, highest first; ties in nomination order. */
    public List<CandidateTally> ranked() {
        List<CandidateTally> out = new ArrayList<>(candidates);
        // Ties go to the lower slot, which IS nomination order. THIS IS THE
        // STATUTE, not a default: Saeimas velesanu likums Art. 39 says that if
        // two or more candidates of one list receive an equal number of votes,
        // "vini savstarpeji sarindojami kandidatu saraksta iesniedzeju
        // paredzetaja seciba" -- they are ranked among themselves in the order
        // the list's submitters provided. This file called it a deterministic
        // default until the statute was read at first hand on 2026-11-12. The
        // 2022 record bears it out in all 141 of its ties.
        out.sort(Comparator.comparingLong(CandidateTally::score).reversed()
                .thenComparingInt(CandidateTally::slot));
        return Collections.unmodifiableList(out);
    }

    /**
     * Every candidate's three counts must sum to the same total -- the ballot
     * papers cast in THIS CONSTITUENCY -- because every ballot carries a
     * selection for every slot on every list standing there
     * (docs/OPEN-QUESTIONS.md section 33.1). A mismatch means a malformed or
     * incomplete record, so it is checked rather than assumed.
     *
     * The figure is per constituency and not per election. Passing one national
     * figure is what Election did until the 2022 record was run through it; see
     * Election.Constituency.ballotsCast().
     */
    public void checkConsistency(long ballotsInConstituency) {
        for (CandidateTally c : candidates) {
            if (c.ballotsSeen() != ballotsInConstituency) {
                throw new IllegalStateException(
                        "list " + name + " candidate " + c.name() + " sums to "
                                + c.ballotsSeen() + ", constituency has "
                                + ballotsInConstituency);
            }
        }
        if (ballots > ballotsInConstituency) {
            throw new IllegalStateException(
                    "list " + name + " has more ballots than the constituency");
        }
    }
}
