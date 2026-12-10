package lks.evote.tally;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Tests for the tally arithmetic. No framework, for the same reason log/ has no
 * dependencies.
 *
 * The cases are built from the statutory text in docs/THE-BALLOT.md rather than
 * from this implementation's behaviour, and several of them exist because the
 * statute says something easy to get backwards: the threshold is national while
 * apportionment is per constituency, its denominator is envelopes and not
 * ballot papers, the divisors are odd, the quotients are capped at the list's
 * length, and a "pret" takes a candidate to zero rather than below it.
 */
public final class TallyTest {

    private static int checks = 0;
    private static int failures = 0;

    public static void main(String[] args) {
        scoreIsNeverNegative();
        scoreMatchesTheStatutoryFormula();
        listTotalIsNotDerivableFromACandidate();
        inconsistentTalliesAreRejected();
        divisorsAreOdd();
        quotientsAreCappedAtListLength();
        thresholdIsNationalAndOnEnvelopes();
        marksReorderButDoNotMoveSeats();
        theSeatsFallToTheTopScorers();
        aNameDoesNotIdentifyACandidate();
        tiedQuotientsGoToTheStatutesOrder();
        municipalElectionsNeedNoSeparateCode();

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the cases -------------------------------------------------------

    private static void scoreIsNeverNegative() {
        // Every ballot struck this candidate: 100 of them, plus nothing else.
        CandidateTally struck = new CandidateTally(1, "struck", 100, 0, 0);
        eq("a candidate struck by everyone scores 0", 0, struck.score());

        CandidateTally promoted = new CandidateTally(1, "promoted", 0, 0, 100);
        eq("a candidate promoted by everyone scores 2n", 200, promoted.score());

        CandidateTally plain = new CandidateTally(1, "plain", 0, 100, 0);
        eq("an unmarked candidate scores n", 100, plain.score());
    }

    private static void scoreMatchesTheStatutoryFormula() {
        // L = 50 ballots for the list: 30 unmarked, 12 "par", 8 "pret".
        // 950 ballots went to other lists, so weight0 = 8 + 950.
        long l = 50, par = 12, pret = 8, unmarked = 30, otherLists = 950;
        CandidateTally c = new CandidateTally(1, "c", pret + otherLists, unmarked, par);
        eq("score = n1 + 2*n2", 30 + 24, c.score());
        eq("and that equals L + P - A", l + par - pret, c.score());
        eq("all ballots are accounted for", 1000, c.ballotsSeen());
    }

    private static void listTotalIsNotDerivableFromACandidate() {
        // The error that writing ListTally found: section 33.4 claimed
        // L = n1 + n2. It is not -- the struck ballots are still the list's.
        long l = 50, par = 12, pret = 8, unmarked = 30;
        CandidateTally c = new CandidateTally(1, "c", pret + 950, unmarked, par);
        ok("n1 + n2 is NOT the list total when anyone struck the candidate",
                c.weight1() + c.weight2() != l);
        eq("the list total needs its own contest", l, c.weight1() + c.weight2() + pret);
    }

    private static void inconsistentTalliesAreRejected() {
        // Two candidates whose counts sum differently cannot come from one
        // election, because every ballot carries a selection for every slot.
        List<CandidateTally> cands = List.of(
                new CandidateTally(1, "a", 0, 100, 0),
                new CandidateTally(2, "b", 0, 99, 0));
        ListTally list = new ListTally("L", 1, 100, cands);
        boolean threw = false;
        try {
            list.checkConsistency(100);
        } catch (IllegalStateException expected) {
            threw = true;
        }
        ok("a mismatched candidate sum is rejected", threw);
    }

    private static void divisorsAreOdd() {
        // This case is chosen because it SEPARATES odd divisors from even ones.
        // Three lists with 100, 80 and 21 ballots for 5 seats:
        //
        //   odd  (1,3,5,7,9): 100, 33.3, 20 | 80, 26.7, 16 | 21, 7
        //        top five -> 100, 80, 33.3, 26.7, 21        -> A 2, B 2, C 1
        //   even (1,2,3,...): 100, 50, 33.3 | 80, 40, 26.7 | 21
        //        top five -> 100, 80, 50, 40, 33.3          -> A 3, B 2, C 0
        //
        // So the small list takes a seat under the statute's divisors and none
        // under d'Hondt's. An earlier version of this test used 1000 against
        // 334, which gives the same answer either way and therefore tested
        // nothing.
        Map<String, Integer> seats = Apportionment.seats(
                List.of(list("A", 1, 100, 5), list("B", 2, 80, 5), list("C", 3, 21, 5)),
                5, Map.of());
        eq("odd divisors: the large list takes 2, not 3", 2, seats.get("A"));
        eq("odd divisors: the middle list takes 2", 2, seats.get("B"));
        eq("odd divisors: the small list takes the fifth seat", 1, seats.get("C"));
    }

    private static void quotientsAreCappedAtListLength() {
        // A list with 1 candidate cannot take 3 seats however many ballots it
        // has: "until the number of quotients equals the number of candidates".
        ListTally oneCandidate = list("short", 1, 10_000, 1);
        ListTally threeCandidates = list("long", 2, 100, 3);
        Map<String, Integer> seats =
                Apportionment.seats(List.of(oneCandidate, threeCandidates), 3, Map.of());
        eq("a one-candidate list takes at most one seat", 1, seats.get("short"));
        eq("the rest go to the only other list", 2, seats.get("long"));
    }

    private static void thresholdIsNationalAndOnEnvelopes() {
        // A list with 4% in each of two constituencies is below 5% nationally
        // and must be excluded from both, even though it out-polls a list that
        // got 6% in one constituency and nothing in the other.
        ListTally spreadA = list("spread", 1, 40, 5);
        ListTally spreadB = list("spread", 1, 40, 5);
        ListTally concentratedA = list("concentrated", 2, 60, 5);
        ListTally concentratedB = list("concentrated", 2, 0, 5);
        ListTally filler = list("filler", 3, 900, 5);

        Election election = new Election(List.of(
                new Election.Constituency("A", 5, 1000, List.of(spreadA, concentratedA, filler)),
                new Election.Constituency("B", 5, 1000, List.of(spreadB, concentratedB, filler))),
                0.05);
        Map<String, Boolean> admitted = election.admitted();
        ok("4% in both constituencies is below the national threshold",
                !admitted.get("spread"));
        ok("3% nationally from one constituency is also below",
                !admitted.get("concentrated"));
        ok("90% nationally is admitted", admitted.get("filler"));

        // And the denominator is envelopes rather than ballot papers. The same
        // 900 ballots are admitted against 1,000 envelopes and EXCLUDED against
        // 20,000, which is what makes this a test of the denominator -- the
        // earlier version compared 900 against 4,000 and passed either way.
        Election fewEnvelopes = new Election(List.of(
                new Election.Constituency("A", 5, 1_000, List.of(filler))), 0.05);
        Election manyEnvelopes = new Election(List.of(
                new Election.Constituency("A", 5, 20_000, List.of(filler))), 0.05);
        ok("900 of 1,000 envelopes is admitted",
                fewEnvelopes.admitted().get("filler"));
        ok("the same 900 against 20,000 envelopes is 4.5% and excluded",
                !manyEnvelopes.admitted().get("filler"));
    }

    private static void marksReorderButDoNotMoveSeats() {
        // The statutory property of docs/THE-BALLOT.md section 3: marks change
        // which candidates on a list the seats fall to, never how many the list
        // wins.
        List<CandidateTally> unmarked = List.of(
                new CandidateTally(1, "first", 0, 600, 0),
                new CandidateTally(2, "second", 0, 600, 0));
        List<CandidateTally> heavilyMarked = List.of(
                new CandidateTally(1, "first", 600, 0, 0),
                new CandidateTally(2, "second", 0, 0, 600));

        Map<String, Integer> plain = Apportionment.seats(
                List.of(new ListTally("L", 1, 600, unmarked), list("other", 2, 400, 2)),
                2, Map.of());
        Map<String, Integer> marked = Apportionment.seats(
                List.of(new ListTally("L", 1, 600, heavilyMarked), list("other", 2, 400, 2)),
                2, Map.of());
        eq("seats are unchanged by marks", plain.get("L"), marked.get("L"));

        eq("but the order is reversed", "second",
                new ListTally("L", 1, 600, heavilyMarked).ranked().get(0).name());
        eq("where unmarked keeps nomination order", "first",
                new ListTally("L", 1, 600, unmarked).ranked().get(0).name());
    }

    /**
     * Two candidates with the same name on one list is ordinary rather than
     * exotic -- the 2022 record contains a case, and names of that frequency
     * are common in Latvia (docs/THE-BALLOT.md section 9). So the slot is the
     * identifier, a repeated slot is an error, and the two namesakes must be
     * separable in the result.
     */
    private static void aNameDoesNotIdentifyACandidate() {
        List<CandidateTally> cands = List.of(
                // L = 1000. Slot 1 was struck 500 times, slot 2 promoted 500.
                new CandidateTally(1, "Andris Berzins", 500, 500, 0),     // score 500
                new CandidateTally(2, "Andris Berzins", 0, 500, 500));    // score 1500
        Election election = new Election(List.of(new Election.Constituency(
                "only", 1, 1000, List.of(new ListTally("L", 1, 1000, cands)))), 0.05);
        List<CandidateTally> seated = election.results().get(0).elected();
        eq("the seat falls to one of the two namesakes", 1, seated.size());
        eq("and it is identified by slot", 2, seated.get(0).slot());
        eq("which the name alone could not have told us",
                "Andris Berzins", seated.get(0).name());

        boolean threw = false;
        try {
            new ListTally("L", 1, 10, List.of(
                    new CandidateTally(1, "a", 0, 10, 0),
                    new CandidateTally(1, "b", 0, 10, 0)));
        } catch (IllegalArgumentException expected) {
            threw = true;
        }
        ok("a repeated slot on one list is rejected", threw);

        boolean threwZero = false;
        try {
            new CandidateTally(0, "a", 0, 10, 0);
        } catch (IllegalArgumentException expected) {
            threwZero = true;
        }
        ok("slots are numbered from 1", threwZero);
    }

    /**
     * Saeimas velesanu likums Art. 38(2)(4): a tie at the cut goes to the list
     * with more ballots in all of Latvia, and then to the list registered first.
     * This file asserted the statutes left such a tie to a commission until the
     * statute was read at first hand on 2026-11-12.
     *
     * Two lists tie exactly in constituency A, which has one seat. They differ
     * only nationwide, so nothing inside A can decide it.
     */
    private static void tiedQuotientsGoToTheStatutesOrder() {
        // A: 200 ballots, X 100 and Y 100 -- an exact tie on 100/1.
        // B: 600 ballots, X 500 and Y 100 -- so X leads nationwide 600 to 200.
        Election bigger = twoConstituencies(500, 100);
        eq("the tie in A goes to the list with more ballots nationwide",
                "[X]", seatWinnersIn("A", bigger));

        // Reverse only the other constituency: now Y leads 600 to 200.
        Election smaller = twoConstituencies(100, 500);
        eq("and it follows the nationwide figure rather than the list order",
                "[Y]", seatWinnersIn("A", smaller));

        // Dead level nationwide too: 300 each. The statute's second limb is the
        // list registered first, and X carries number 1.
        Election level = twoConstituencies(300, 300);
        eq("a dead level tie goes to the list registered first",
                "[X]", seatWinnersIn("A", level));
    }

    /** A has one seat and an exact tie; B carries the nationwide difference. */
    private static Election twoConstituencies(long xInB, long yInB) {
        long inB = xInB + yInB;
        return new Election(List.of(
                new Election.Constituency("A", 1, 200, List.of(
                        oneCandidateList("X", 1, 100, 200),
                        oneCandidateList("Y", 2, 100, 200))),
                new Election.Constituency("B", 1, inB, List.of(
                        oneCandidateList("X", 1, xInB, inB),
                        oneCandidateList("Y", 2, yInB, inB)))),
                0.05);
    }

    /** One list, one candidate, every other ballot in the constituency at weight 0. */
    private static ListTally oneCandidateList(String name, int number, long ballots,
            long inConstituency) {
        return new ListTally(name, number, ballots, List.of(
                new CandidateTally(1, name + "-1", inConstituency - ballots, ballots, 0)));
    }

    private static String seatWinnersIn(String constituency, Election election) {
        List<String> won = new ArrayList<>();
        for (Election.Result r : election.results()) {
            if (r.constituency().equals(constituency) && r.seats() > 0) {
                won.add(r.list());
            }
        }
        return won.toString();
    }

    private static void theSeatsFallToTheTopScorers() {
        List<CandidateTally> cands = List.of(
                new CandidateTally(1, "a", 500, 500, 0),    // score 500
                new CandidateTally(2, "b", 0, 500, 500),    // score 1500
                new CandidateTally(3, "c", 0, 1000, 0));    // score 1000
        Election election = new Election(List.of(new Election.Constituency(
                "only", 2, 1000, List.of(new ListTally("L", 1, 1000, cands)))), 0.05);
        List<Election.Result> results = election.results();
        eq("one list, one result", 1, results.size());
        eq("it takes both seats", 2, results.get(0).seats());
        List<Integer> slots = new ArrayList<>();
        List<String> names = new ArrayList<>();
        for (CandidateTally c : results.get(0).elected()) {
            slots.add(c.slot());
            names.add(c.name());
        }
        eq("and the top two scorers take them", "[b, c]", names.toString());
        eq("identified by slot, not by name", "[2, 3]", slots.toString());
    }

    // ---- helpers ---------------------------------------------------------

    /**
     * A municipal council election, to establish that this package already
     * computes one -- read from Pasvaldibas domes velesanu likums Art. 41 at
     * first hand on 2026-11-12 (docs/THE-BALLOT.md section 12).
     *
     * The municipal statute is the Saeima's procedure with the jurisdiction
     * changed:
     *
     *   41(2) under 5% of the total votes cast in THAT MUNICIPALITY is
     *         excluded, and "par nodoto balsu kopskaitu ... uzskatams derigo
     *         velesanu aplokšnu skaits" -- valid ENVELOPES, as for the Saeima;
     *   41(3) divide by 1, 3, 5, 7 ... until the quotients equal the list's
     *         nominated candidates -- word for word Art. 38(2);
     *   41(4) a tie at the cut goes to the list with more votes, and 41(5) then
     *         to the list registered first;
     *   41(6) candidates rank by list votes minus "pret" plus "par".
     *
     * SO NO NEW CODE IS NEEDED, and this test is the evidence rather than the
     * feature. A municipal election is modelled as ONE constituency, which
     * makes Election's national threshold the per-municipality one by
     * construction, and makes Art. 38(2)(4)'s "more votes in all of Latvia"
     * degenerate into Art. 41(4)'s "more votes" because there is nowhere else.
     *
     * The seats + 3 nomination cap is a rule about what a list may SUBMIT, not
     * about apportionment: Apportionment caps quotients at the list's actual
     * length either way.
     */
    private static void municipalElectionsNeedNoSeparateCode() {
        // A 15-seat council. 1,000 valid envelopes, of which 980 papers:
        // A 500, B 300, C 130, D 49 -- and D is below 5% of ENVELOPES (50)
        // while being above 5% of PAPERS (49). The same denominator trap the
        // 2022 Saeima sprang, in a municipal shape.
        long papers = 500 + 300 + 130 + 49;
        Election council = new Election(List.of(new Election.Constituency(
                "Demo novads", 15, 1000, List.of(
                        councilList("A", 1, 500, 18, papers),
                        councilList("B", 2, 300, 18, papers),
                        councilList("C", 3, 130, 18, papers),
                        councilList("D", 4, 49, 18, papers)))), 0.05);
        Map<String, Boolean> admitted = council.admitted();
        ok("a municipal list under 5% of envelopes is excluded", !admitted.get("D"));
        ok("and the three above it are admitted",
                admitted.get("A") && admitted.get("B") && admitted.get("C"));

        Map<String, Integer> seats = new java.util.LinkedHashMap<>();
        int total = 0;
        for (Election.Result r : council.results()) {
            seats.put(r.list(), r.seats());
            total += r.seats();
        }
        eq("the council's 15 seats are all allocated", 15, total);
        eq("D takes none", null, seats.get("D"));
        // 8/5/2. Two things this case does NOT discriminate, said plainly so
        // nobody reads more into it than it proves: d'Hondt gives the same
        // split here (divisorsAreOdd() is what separates the divisors), and
        // although A and B do tie exactly -- at 100, being 500/5 against
        // 300/3, and again at 33.33 -- A is both the higher-voted and the
        // lower-numbered list, so Art. 41(4) and 41(5) agree and the two limbs
        // are not separated either. tiedQuotientsGoToTheStatutesOrder() is the
        // case that separates them, and it needs two constituencies to do it.
        //
        // What this case DOES prove is the denominator: mutating it to ballot
        // papers admits D and moves two seats.
        eq("A takes 8 of 15", 8, seats.get("A"));
        eq("B takes 5", 5, seats.get("B"));
        eq("C takes 2", 2, seats.get("C"));

        // 18 nominated against 15 seats is the statute's seats + 3, so the cap
        // at list length never binds here -- which is why it needs saying.
        ok("seats + 3 is a nomination rule, so the length cap does not bind",
                18 == 15 + 3);
    }

    /**
     * A council list whose candidates are all unmarked. Unlike {@code list},
     * the weights are built against the CONSTITUENCY's paper total, because
     * every candidate's three counts must sum to it -- the invariant the 2022
     * record taught this package (STATUS.md 2026-11-11, validation).
     */
    private static ListTally councilList(String name, int number, long ballots,
            int candidates, long papersInConstituency) {
        List<CandidateTally> out = new ArrayList<>();
        for (int i = 0; i < candidates; i++) {
            out.add(new CandidateTally(i + 1, name + "-" + i,
                    papersInConstituency - ballots, ballots, 0));
        }
        return new ListTally(name, number, ballots, out);
    }

    /** A list whose candidates are all unmarked, so each scores {@code ballots}. */
    private static ListTally list(String name, int number, long ballots, int candidates) {
        List<CandidateTally> out = new ArrayList<>();
        for (int i = 0; i < candidates; i++) {
            out.add(new CandidateTally(i + 1, name + "-" + i, 0, ballots, 0));
        }
        return new ListTally(name, number, ballots, out);
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }

    private static void eq(String what, Object expected, Object actual) {
        checks++;
        if (!String.valueOf(expected).equals(String.valueOf(actual))) {
            failures++;
            System.out.println("FAIL: " + what + "\n  expected " + expected
                    + "\n  actual   " + actual);
        }
    }
}
