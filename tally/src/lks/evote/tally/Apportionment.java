package lks.evote.tally;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Sainte-Lague with odd divisors, as Saeimas velesanu likums Art. 38(2)(2)
 * states it -- docs/THE-BALLOT.md section 4:
 *
 *   "divide the number of ballot papers cast for each list successively by
 *    1, 3, 5, 7 and so on, until the number of quotients equals the number of
 *    candidates nominated on the list"
 *
 * Quotients are then ranked in one descending order across every list in the
 * constituency, and the highest take the seats. The cap at list length is in
 * the statute and is not an optimisation: a list cannot win more seats than it
 * has candidates.
 *
 * AND THE TIE IS IN THE STATUTE TOO, which this file denied until the statute
 * was read at first hand on 2026-11-12. Art. 38(2)(4) continues:
 *
 *   "Ja dalijums, kura kartas numurs ir vienads ar velesanu apgabala
 *    ievelejamo deputatu skaitu, ir vienads ar vienu vai vairakiem nakamajiem
 *    dalijumiem, deputata vietu sanem kandidatu saraksts, kas ieguvis visa
 *    Latvija vairak balsu. Ja sie kandidatu saraksti ir registreti tikai viena
 *    velesanu apgabala, deputata vietu sanem kandidatu saraksts, kurs
 *    registrets pirmais."
 *
 * So a tie at the cut goes to the list with more ballots NATIONWIDE, and then
 * to the list registered first. This is not a commission decision and never
 * was. The statute specifies only the boundary case; the total order below
 * agrees with it there and is defined everywhere, which is why it is stated as
 * a comparator rather than as a special case at the cut.
 */
public final class Apportionment {

    /** A quotient competing for a seat. */
    private static final class Quotient {
        final String list;
        final long ballots;
        final int divisor;
        final long nationwide;
        final int number;

        Quotient(String list, long ballots, int divisor, long nationwide, int number) {
            this.list = list;
            this.ballots = ballots;
            this.divisor = divisor;
            this.nationwide = nationwide;
            this.number = number;
        }

        /**
         * Compares two quotients WITHOUT dividing, so there is no rounding to
         * argue about and no tie created by one: a/b vs c/d becomes a*d vs c*b.
         * Both divisors are positive, so the inequality direction is preserved.
         *
         * Exact arithmetic throughout. A real electorate keeps the products far
         * inside a long, but an exact comparison costs nothing and a seat
         * decided by a rounding error would be indefensible.
         */
        int compareTo(Quotient other) {
            int byQuotient;
            try {
                byQuotient = Long.compare(
                        Math.multiplyExact(ballots, (long) other.divisor),
                        Math.multiplyExact(other.ballots, (long) divisor));
            } catch (ArithmeticException overflow) {
                byQuotient = BigInteger.valueOf(ballots)
                        .multiply(BigInteger.valueOf(other.divisor))
                        .compareTo(BigInteger.valueOf(other.ballots)
                                .multiply(BigInteger.valueOf(divisor)));
            }
            if (byQuotient != 0) {
                return byQuotient;
            }
            // Art. 38(2)(4), first limb: more ballots in all of Latvia.
            int byNationwide = Long.compare(nationwide, other.nationwide);
            if (byNationwide != 0) {
                return byNationwide;
            }
            // Second limb: the list registered first. Reversed, because this
            // comparator is ascending and a LOWER number must sort HIGHER.
            return Integer.compare(other.number, number);
        }
    }

    private Apportionment() {
    }

    /**
     * Seats per list. {@code lists} are those admitted past the threshold;
     * excluded lists must not be passed, because the statute removes them
     * before apportionment rather than giving them zero.
     *
     * @param nationwide each list's ballots summed over every constituency,
     *                   which Art. 38(2)(4) needs to break a tie at the cut.
     *                   A constituency cannot compute it, so it is passed in.
     */
    public static Map<String, Integer> seats(List<ListTally> lists, int seatsAvailable,
            Map<String, Long> nationwide) {
        if (seatsAvailable < 0) {
            throw new IllegalArgumentException("negative seats");
        }
        List<Quotient> quotients = new ArrayList<>();
        for (ListTally list : lists) {
            long national = nationwide.getOrDefault(list.name(), list.ballots());
            // "until the number of quotients equals the number of candidates
            // nominated on the list" -- so the cap is the list's length.
            for (int i = 0; i < list.candidates().size(); i++) {
                quotients.add(new Quotient(list.name(), list.ballots(), 2 * i + 1,
                        national, list.number()));
            }
        }
        // Descending. Equal quotients are no longer left to input order: the
        // comparator above carries the statute's own tie-break.
        quotients.sort((a, b) -> b.compareTo(a));

        Map<String, Integer> won = new LinkedHashMap<>();
        for (ListTally list : lists) {
            won.put(list.name(), 0);
        }
        int given = 0;
        for (Quotient q : quotients) {
            if (given == seatsAvailable) {
                break;
            }
            if (q.ballots == 0) {
                // A list with no ballots takes no seat, whatever the divisor.
                continue;
            }
            won.put(q.list, won.get(q.list) + 1);
            given++;
        }
        return won;
    }
}
