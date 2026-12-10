package lks.evote.tally;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The whole public computation: from published tallies to the candidates the
 * seats fall to, in the order the arithmetic ranks them.
 *
 * IT DOES NOT COMPUTE WHO IS ELECTED, and that is not modesty -- README
 * decision 32 and docs/TERMS.md. The elected set is not a function of the
 * votes: a mandate passes to the next person on the list when the one a seat
 * falls to already holds a position they go on holding, which turns on an
 * ongoing state of employment that appears in no ballot, record or tally. The
 * declaration is CVK's.
 *
 * Nothing here is cryptographic. It is the deterministic arithmetic of
 * docs/THE-BALLOT.md sections 2 to 4, and the reason it is a separate component
 * is docs/OPEN-QUESTIONS.md section 32.9: the tally only has to yield three
 * numbers per candidate and one per list, and the Latvian rules are then public
 * post-processing anyone can re-run from the published record.
 *
 * The threshold is applied across constituencies before any seat is allocated,
 * and apportionment then runs per constituency -- which is the order the statute
 * sets and is easy to get backwards.
 */
public final class Election {

    /** One constituency: its seats, its valid envelopes, and its lists. */
    public static final class Constituency {
        private final String name;
        private final int seats;
        private final long validEnvelopes;
        private final List<ListTally> lists;

        /**
         * @param validEnvelopes the threshold's denominator -- "the total votes
         *                       cast shall be deemed the total number of valid
         *                       election envelopes", Saeima Art. 38(1). NOT the
         *                       number of ballot papers.
         */
        public Constituency(String name, int seats, long validEnvelopes, List<ListTally> lists) {
            if (seats < 0) {
                throw new IllegalArgumentException("negative seats");
            }
            this.name = name;
            this.seats = seats;
            this.validEnvelopes = validEnvelopes;
            this.lists = List.copyOf(lists);
        }

        public String name() {
            return name;
        }

        public int seats() {
            return seats;
        }

        public long validEnvelopes() {
            return validEnvelopes;
        }

        public List<ListTally> lists() {
            return lists;
        }

        /**
         * The number every candidate's three counts must sum to -- and it is a
         * property of the CONSTITUENCY, not of the election.
         *
         * A ballot carries a selection for every slot it has, and the slots it
         * has are the lists standing in the voter's own constituency
         * (docs/OPEN-QUESTIONS.md section 33.1). A Riga ballot holds no slot for
         * a Vidzeme candidate, so the sums differ between constituencies by
         * construction. This method existed on Election with one figure for the
         * whole country until the 2022 record was run through it, where Riga's
         * 294,095 and Vidzeme's 258,710 made it throw on the second
         * constituency: STATUS.md 2026-11-11 (validation).
         *
         * Taken from the first candidate and then checked against all of them,
         * so a disagreement is an error rather than a silent mis-tally.
         */
        public long ballotsCast() {
            return lists.get(0).candidates().get(0).ballotsSeen();
        }
    }

    /** What a list won in one constituency, and which candidates it falls to. */
    public static final class Result {
        private final String constituency;
        private final String list;
        private final int seats;
        private final List<CandidateTally> elected;

        Result(String constituency, String list, int seats, List<CandidateTally> elected) {
            this.constituency = constituency;
            this.list = list;
            this.seats = seats;
            this.elected = List.copyOf(elected);
        }

        public String constituency() {
            return constituency;
        }

        public String list() {
            return list;
        }

        public int seats() {
            return seats;
        }

        /**
         * The candidates the seats fall to, in the order the arithmetic ranks
         * them. Carries the whole tally rather than a name, because a name does
         * not identify a candidate -- see CandidateTally's slot.
         *
         * THE NAME IS WRONG AND IS KEPT DELIBERATELY. By README decision 32 and
         * docs/TERMS.md, "elected" is CVK's declaration and not ours; what this
         * returns is the ordering. Returning tallies rather than names is
         * accidentally the right shape with the wrong name. Renaming a public
         * method ripples through four components -- count/, election/, record/'s
         * campus reader and tally/'s own tests -- for no behavioural gain, so
         * what the programs PRINT was corrected instead and this stayed.
         */
        public List<CandidateTally> elected() {
            return elected;
        }

        @Override
        public String toString() {
            return constituency + "/" + list + ": " + seats + " -> " + elected;
        }
    }

    private final List<Constituency> constituencies;
    private final double thresholdFraction;

    /** @param thresholdFraction 0.05 for the Saeima and for a municipal council. */
    public Election(List<Constituency> constituencies, double thresholdFraction) {
        if (thresholdFraction < 0 || thresholdFraction >= 1) {
            throw new IllegalArgumentException("threshold out of range");
        }
        this.constituencies = List.copyOf(constituencies);
        this.thresholdFraction = thresholdFraction;
    }

    /**
     * Lists admitted to apportionment: those whose ballots, summed over EVERY
     * constituency, reach the threshold of the total valid envelopes summed over
     * every constituency.
     *
     * "Lists of one and the same name which together across all Latvia have
     * received less than five per cent of the total votes cast do not take part
     * in the distribution of seats" -- Saeima Art. 38(1). So the test is
     * national and the name is the identity, while apportionment below is per
     * constituency.
     */
    public Map<String, Boolean> admitted() {
        Map<String, Long> nationwide = nationwide();
        long envelopes = 0;
        for (Constituency c : constituencies) {
            envelopes += c.validEnvelopes();
        }
        Map<String, Boolean> out = new LinkedHashMap<>();
        for (Map.Entry<String, Long> e : nationwide.entrySet()) {
            out.put(e.getKey(), e.getValue() >= thresholdFraction * envelopes);
        }
        return out;
    }

    /**
     * Each list's ballots summed over every constituency. Needed twice: for the
     * national threshold, and for Art. 38(2)(4)'s tie-break at the cut, which
     * a single constituency cannot evaluate on its own.
     */
    public Map<String, Long> nationwide() {
        Map<String, Long> out = new LinkedHashMap<>();
        for (Constituency c : constituencies) {
            for (ListTally l : c.lists()) {
                out.merge(l.name(), l.ballots(), Long::sum);
            }
        }
        return out;
    }

    /** The full result, constituency by constituency. */
    public List<Result> results() {
        Map<String, Boolean> admitted = admitted();
        Map<String, Long> nationwide = nationwide();
        List<Result> out = new ArrayList<>();
        for (Constituency c : constituencies) {
            List<ListTally> running = new ArrayList<>();
            for (ListTally l : c.lists()) {
                l.checkConsistency(c.ballotsCast());
                if (Boolean.TRUE.equals(admitted.get(l.name()))) {
                    running.add(l);
                }
            }
            Map<String, Integer> seats = Apportionment.seats(running, c.seats(), nationwide);
            for (ListTally l : running) {
                int won = seats.get(l.name());
                List<CandidateTally> elected = new ArrayList<>();
                for (CandidateTally candidate : l.ranked()) {
                    if (elected.size() == won) {
                        break;
                    }
                    elected.add(candidate);
                }
                out.add(new Result(c.name(), l.name(), won, elected));
            }
        }
        return out;
    }

    /** Ballot papers cast across every constituency. Reported, never compared. */
    public long ballotsCast() {
        long sum = 0;
        for (Constituency c : constituencies) {
            sum += c.ballotsCast();
        }
        return sum;
    }
}
