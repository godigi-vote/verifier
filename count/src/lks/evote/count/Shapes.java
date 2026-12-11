package lks.evote.count;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import lks.evote.tally.Apportionment;
import lks.evote.tally.CandidateTally;
import lks.evote.tally.ListTally;

/**
 * The counts the four non-open-list ballot shapes need -- question 63, decided
 * and built 2026-11-29.
 *
 * ONE FILE FOR THREE COUNTING RULES, because they are small and they share one
 * property that is the whole point of this component: THEY READ tally.json AND
 * NOTHING ELSE. No key, no nonce, no ciphertext, no manifest. Anybody holding
 * the published record runs them and gets the same answer.
 *
 * AND NONE OF THEM DECIDES AN OUTCOME. docs/ELECTION-TYPES.md's fork table and
 * decision 63.1's layers: we publish per-jurisdiction counts, the election owner
 * aggregates them with the in-person results that arrive later, and the owner
 * declares. So a referendum's validity is not computed here, a seat is not
 * assigned here, and nobody is called elected here -- which is the same
 * discipline README decision 32 imposes on the open-list count beside this file.
 *
 * WHAT THE ELECTORAL PARAMETERS ARE AND WHERE THEY COME FROM: the command line,
 * always, and never the record (decision 61.1 -- a verifier is not entitled to
 * aggregation, so seats, thresholds, list lengths and the number to elect stay
 * OUT of the signed parameters). Every one of them is REFUSED rather than
 * defaulted, including the tie rule, because a tie rule chosen after the vote
 * is electoral law written by whoever happens to run the counter.
 */
final class Shapes {

    private Shapes() {
    }

    /** A selection's id and its decrypted tally, in manifest order. */
    private static List<Map.Entry<String, Long>> ordered(Map<String, Long> tallies,
            String prefix) {
        List<Map.Entry<String, Long>> out = new ArrayList<>();
        for (Map.Entry<String, Long> e : tallies.entrySet()) {
            if (e.getKey().startsWith(prefix)) {
                out.add(e);
            }
        }
        return out;
    }

    // ---- the referendum ---------------------------------------------------

    /**
     * EVERY SELECTION OF EVERY QUESTION, counted, and no verdict --
     * docs/THE-REFERENDUM-RUN.md and THE-REFERENDUM-DEPLOYMENT.md section 5.
     *
     * IT USED TO BE "THREE NUMBERS PER QUESTION" and that was a ballot being
     * read as the format. Karlis, 2026-12-11: a question carries however many
     * options the operator declared -- two, three, five -- and the deliberate
     * blank is ONE OF THEM rather than a case in code. So this program counts
     * what the record holds and names none of it.
     *
     * WHICH OPTION MEANS ABSTAIN IS NOT KNOWN HERE, and that is the decision's
     * cost stated where it lands: "deliberately abstained" and "did not answer"
     * are still different facts, but only the BALLOT's labels say which column
     * is which. An operator who declares no blank option has no column for it.
     *
     * THE ONE INVARIANT WORTH HAVING, and it is free: every question's
     * selections sum to the same number, because every ballot carries every
     * question and the limit proof bounds each contest at one mark. A question
     * whose counts sum to less than another's means ballots that answered one
     * question and not the other -- which this ballot shape cannot produce, so
     * it is a failure here rather than a curiosity. It held for three columns
     * and holds for any number, which is why generalising cost nothing.
     *
     * ORDER IS THE RECORD'S. tally.json is read into insertion-ordered maps, so
     * the columns below come out in the order the manifest declares them rather
     * than in an alphabetical order that would put opt10 between opt1 and opt2.
     */
    static int referendum(Map<String, Long> tallies, long floor, Checks c) {
        Map<String, Map<String, Long>> questions = new LinkedHashMap<>();
        for (Map.Entry<String, Long> e : tallies.entrySet()) {
            String id = e.getKey();
            int dash = id.lastIndexOf('-');
            if (dash <= 0 || dash == id.length() - 1) {
                continue;
            }
            questions.computeIfAbsent(id.substring(0, dash), k -> new LinkedHashMap<>())
                    .put(id.substring(dash + 1), e.getValue());
        }
        c.ok("the record has questions to count", !questions.isEmpty());

        long cast = -1;
        boolean sameEverywhere = true;
        boolean everyQuestionIsOne = true;
        for (Map.Entry<String, Map<String, Long>> e : questions.entrySet()) {
            long answered = 0;
            for (long n : e.getValue().values()) {
                answered += n;
            }
            if (cast < 0) {
                cast = answered;
            }
            sameEverywhere &= answered == cast;
            // A "question" with one selection is not one, and it is the shape
            // of thing a stray tally key would produce -- so it is checked
            // rather than silently counted as a question with one answer.
            everyQuestionIsOne &= e.getValue().size() >= 2;
        }
        c.ok("every question offers at least two selections", everyQuestionIsOne);
        c.ok("every question's selections sum to the same " + cast
                + " ballots, because every ballot carries every question", sameEverywhere);
        c.ok("and that sum is the anonymity set this count was drawn from: " + cast, cast > 0);

        for (Map.Entry<String, Map<String, Long>> e : questions.entrySet()) {
            StringBuilder line = new StringBuilder(String.format("%-14s", e.getKey()));
            for (Map.Entry<String, Long> sel : e.getValue().entrySet()) {
                line.append(String.format("  %s %d", sel.getKey(), sel.getValue()));
            }
            System.out.println(line);
        }
        System.out.println();
        System.out.println("ballots       " + cast);
        System.out.println("WHICH SELECTION MEANS 'deliberately blank' IS THE BALLOT'S TO SAY.");
        System.out.println("This program counts the options the manifest declares and knows");
        System.out.println("the meaning of none of them -- an operator puts a blank option");
        System.out.println("among the selections (THE-REFERENDUM-DEPLOYMENT.md section 6).");
        floorLine(cast, floor, c);
        Checks.notComputedHere(
                "WHETHER ANY QUESTION CARRIED. A participation floor is a fraction of a roll"
                    + " no record holds, and a digital channel cannot establish who did NOT vote"
                    + " (decision 63.2, THE-REFERENDUM-DEPLOYMENT.md section 5).",
                "any threshold at all -- none is applied above, and applying one would be this"
                    + " program writing electoral law.",
                "the in-person channel's counts, which arrive later and supersede a digital"
                    + " ballot (THE-PROCESS.md steps 9 and 14).");
        return c.failures;
    }

    // ---- one seat, and several seats by approval ---------------------------

    /**
     * An argmax over one contest, and the same arithmetic at K seats.
     *
     * THE TIE RULE IS DECLARED OR THIS REFUSES TO COUNT -- docs/
     * THE-ONE-PERSON-RUN.md section 4: a tie between two candidates has to have
     * an answer fixed before anybody voted, and the only rule this repository
     * has ever declared is NOMINATION ORDER, which THE-ONE-PERSON-RUN says in
     * bold a real deployment must not inherit. So the rule is named on the
     * command line, it is named again in the output, and an undeclared one is a
     * refusal rather than a quiet default.
     *
     * THE BLANK IS REPORTED AND NEVER DROPPED (decision 29, question 35): a
     * declared blank is a cast ballot that chose nobody, and a count that hides
     * it reports a different election.
     *
     * AND FOR APPROVAL THE BALLOT COUNT IS NOT DERIVABLE FROM THE TALLY, which
     * is a real consequence of a limit above one and is the reason --ballots is
     * required. A one-of-m contest's selections sum to the ballots that marked
     * something; an approval contest's sum to the MARKS, and three marks on one
     * ballot are indistinguishable here from one mark on three. DISCLOSURE.md
     * section 4's recomputation-from-the-outside therefore needs a number from
     * outside this file for this shape -- the record's submitted_ballots count
     * or the log's tree size -- and it is supplied rather than inferred.
     */
    static int plurality(Map<String, Long> tallies, String tieRule, long floor, Checks c) {
        // One seat, limit 1, and the ballots ARE the marks: at a limit of one
        // no ballot can carry two, so the tally gives the anonymity set.
        return count(tallies, 1, 1, tieRule, 0, floor, c);
    }

    /**
     * The same arithmetic at K seats, with TWO parameters the record does not
     * carry and this program will not guess.
     *
     * `elect` IS NOT `limit`, and conflating them is the easy mistake: the limit
     * is how many options a VOTER may mark (the manifest's votes_allowed, which
     * the ballot's own proof is bound to) and elect is how many seats the
     * contest FILLS, which is a deployment's parameter and appears nowhere in
     * the record. They happen to coincide in the sample set and that is a
     * coincidence of the sample, not a rule -- the first version of this
     * dispatcher used elect as the bound on the marks, which would have checked
     * the wrong quantity on any real approval election.
     */
    static int approval(Map<String, Long> tallies, int elect, int limit, String tieRule,
            long ballots, long floor, Checks c) {
        return count(tallies, elect, limit, tieRule, ballots, floor, c);
    }

    private static int count(Map<String, Long> tallies, int elect, int limit, String tieRule,
            long ballots, long floor, Checks c) {
        List<Map.Entry<String, Long>> candidates = ordered(tallies, "cand-");
        long blank = tallies.getOrDefault("selection-blank", 0L);
        c.ok("the record has candidates to count", !candidates.isEmpty());
        c.ok("the declared blank is present in the tally and is being reported",
                tallies.containsKey("selection-blank"));
        c.ok("there are at least as many candidates as seats to fill",
                candidates.size() >= elect);

        long marks = blank;
        for (Map.Entry<String, Long> e : candidates) {
            marks += e.getValue();
        }
        long cast = ballots > 0 ? ballots : marks;
        if (ballots > 0) {
            // THE BALLOT'S LIMIT IS THE BOUND, not the seat count. A tally
            // carrying more marks than the limit allows is either a tally of a
            // different election or a limit proof that was never checked.
            c.ok("the " + marks + " marks do not exceed what " + ballots + " ballots could carry"
                    + " at the declared selection limit of " + limit,
                    marks <= ballots * (long) limit);
        }

        // Nomination order is the SLOT ORDER, which is the order the ids carry
        // -- cand-0, cand-1, ... -- and is the same order the ballot presented.
        // Sorted by approvals descending, and ties by that index ascending.
        List<Map.Entry<String, Long>> ranked = new ArrayList<>(candidates);
        ranked.sort((a, b) -> {
            int byCount = Long.compare(b.getValue(), a.getValue());
            return byCount != 0 ? byCount : Integer.compare(index(a.getKey()), index(b.getKey()));
        });

        int tiesAtTheCut = 0;
        if (ranked.size() > elect) {
            long lastIn = ranked.get(elect - 1).getValue();
            long firstOut = ranked.get(elect).getValue();
            if (lastIn == firstOut) {
                for (Map.Entry<String, Long> e : ranked) {
                    if (e.getValue() == lastIn) {
                        tiesAtTheCut++;
                    }
                }
            }
        }

        System.out.printf("%-12s %10s%n", "option", "approvals");
        for (Map.Entry<String, Long> e : ranked) {
            System.out.printf("%-12s %10d%n", e.getKey(), e.getValue());
        }
        System.out.printf("%-12s %10d   (a cast ballot that chose nobody)%n",
                "blank", blank);
        System.out.println();
        System.out.println("marks         " + marks
                + (ballots > 0 ? "" : "   -- and at a limit of 1 this is also the ballots that"
                        + " marked something"));
        System.out.println("ballots       " + (ballots > 0
                ? ballots + "   (SUPPLIED: an approval tally cannot give it, see the header)"
                : cast + "   (the marks, since every ballot carries at most one)"));
        System.out.println();
        System.out.println("the arithmetic ranks these " + elect + " first, under the tie rule "
                + tieRule.toUpperCase(java.util.Locale.ROOT) + " declared on the command line:");
        for (int i = 0; i < elect && i < ranked.size(); i++) {
            System.out.println("  " + (i + 1) + ". " + ranked.get(i).getKey()
                    + "  " + ranked.get(i).getValue());
        }
        if (tiesAtTheCut > 0) {
            System.out.println();
            System.out.println("A TIE AT THE CUT: " + tiesAtTheCut + " options share the last"
                    + " place's count, and the order above is the one the DECLARED rule ("
                    + tieRule + ") produces. It was declared before the window, not chosen here.");
        } else {
            System.out.println();
            System.out.println("No tie at the cut, so the declared rule (" + tieRule + ") did not"
                    + " have to be applied -- it is named anyway, because a rule nobody can see is"
                    + " a rule nobody declared.");
        }
        floorLine(cast, floor, c);
        Checks.notComputedHere(
                "WHO IS ELECTED. The ordering above is the arithmetic's; the declaration is the"
                    + " election owner's (README decision 32, docs/TERMS.md).",
                "whether a tie rule is CORRECT. It demonstrates that one was declared in advance"
                    + " and applied -- THE-ONE-PERSON-RUN.md section 4 is blunt that a real"
                    + " deployment must not inherit nomination order.",
                "the in-person channel's counts, which arrive later and supersede a digital"
                    + " ballot.");
        return c.failures;
    }

    private static int index(String id) {
        try {
            return Integer.parseInt(id.substring(id.lastIndexOf('-') + 1));
        } catch (NumberFormatException e) {
            return Integer.MAX_VALUE;
        }
    }

    // ---- a closed list ----------------------------------------------------

    /**
     * A closed list's counts, and the apportionment over them.
     *
     * WHAT A CLOSED LIST DOES NOT PUBLISH, and it is the whole difference from
     * the open-list count beside this file: there are no candidate marks, so
     * there is no intra-list ordering to compute. WHICH PERSON takes a list's
     * seat is the list's own declared order, which is not in the record and is
     * not ours -- so this reports seats PER LIST and names nobody at all.
     *
     * AND THE LIST LENGTH HAS TO BE SUPPLIED. Art. 38's apportionment caps a
     * list's quotients at the number of candidates nominated on it, and a
     * closed-list record carries no candidates to count. So the cap comes from
     * the command line like the seats and the threshold, and is refused rather
     * than assumed -- an uncapped apportionment would silently give a list more
     * seats than it has people.
     */
    static int closedList(Map<String, Long> tallies, int seats, double threshold, int listSlots,
            long floor, Checks c) {
        Map<Integer, Long> listBallots = new TreeMap<>();
        long blank = tallies.getOrDefault("selection-blank", 0L);
        for (Map.Entry<String, Long> e : tallies.entrySet()) {
            if (e.getKey().startsWith("selection-list-")) {
                listBallots.put(Integer.parseInt(
                        e.getKey().substring("selection-list-".length())), e.getValue());
            }
        }
        c.ok("the record has lists to count", !listBallots.isEmpty());

        long cast = blank;
        for (long l : listBallots.values()) {
            cast += l;
        }
        c.ok("the list ballots and the declared blank sum to the ballots cast: " + cast, cast > 0);

        // The threshold, applied to the same denominator the open-list count
        // uses: the ballots this channel carried. In a real election it is the
        // owner's, over every channel combined (decision 63.1).
        long bar = (long) Math.ceil(threshold * cast);
        List<ListTally> admitted = new ArrayList<>();
        Map<String, Long> nationwide = new LinkedHashMap<>();
        for (Map.Entry<Integer, Long> e : listBallots.entrySet()) {
            String name = "List " + e.getKey();
            if (e.getValue() >= bar) {
                // A nominal candidate per slot, carrying no counts: the cap of
                // Art. 38 is a LENGTH, and nothing here ranks these.
                List<CandidateTally> nominal = new ArrayList<>();
                for (int slot = 1; slot <= listSlots; slot++) {
                    nominal.add(new CandidateTally(slot, name + " slot " + slot, 0, 0, 0));
                }
                admitted.add(new ListTally(name, e.getKey() + 1, e.getValue(), nominal));
            }
            nationwide.put(name, e.getValue());
        }
        c.ok("at least one list cleared the declared threshold", !admitted.isEmpty());

        Map<String, Integer> won = Apportionment.seats(admitted, seats, nationwide);
        int allocated = won.values().stream().mapToInt(Integer::intValue).sum();
        c.ok(seats + " seats were allocated from the published counts alone", allocated == seats);

        System.out.printf("%-10s %10s %7s %6s%n", "list", "ballots", "share", "seats");
        for (Map.Entry<Integer, Long> e : listBallots.entrySet()) {
            String name = "List " + e.getKey();
            System.out.printf("%-10s %10d %6.2f%% %6s%n", name, e.getValue(),
                    100.0 * e.getValue() / cast,
                    won.containsKey(name) ? String.valueOf(won.get(name)) : "excl.");
        }
        System.out.printf("%-10s %10d   (a cast ballot that chose no list)%n", "blank", blank);
        System.out.println();
        System.out.println("ballots       " + cast + ", threshold " + threshold + " of them = "
                + bar + " ballots, list length " + listSlots + " (all SUPPLIED)");
        floorLine(cast, floor, c);
        Checks.notComputedHere(
                "WHICH PERSON takes a list's seat. A closed list's order is the list's own"
                    + " declaration and is not in the record -- so this names no candidate, and"
                    + " that is the shape of the ballot rather than a limitation of the counter.",
                "a seat. The allocation above is a DEMONSTRATION of the arithmetic over one"
                    + " channel's counts; no seat exists until the owner combines them with the"
                    + " in-person results (decision 63.1).",
                "the seats, the threshold or the list length -- all three were supplied on the"
                    + " command line, because decision 61.1 keeps them out of the record.");
        return c.failures;
    }

    // ---- the floor, which every shape reports the same way -----------------

    private static void floorLine(long cast, long floor, Checks c) {
        c.ok("the anonymity set this count was drawn from is stated: " + cast, cast > 0);
        System.out.println("anonymity set " + cast + ", floor " + floor
                + (cast < floor ? "  -- BELOW IT" : "  -- clears it"));
        if (cast < floor) {
            System.out.println("BELOW THE FLOOR: DISCLOSURE.md section 4 -- a set this small is"
                    + " indefensible, the tally should have been aggregated upward, and in a"
                    + " referendum there is nowhere to aggregate to, because the jurisdiction IS"
                    + " the question (THE-REFERENDUM-DEPLOYMENT.md).");
        }
    }
}
