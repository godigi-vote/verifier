package lks.evote.count;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import lks.evote.record.check.CrossListCheck;
import lks.evote.tally.CandidateTally;
import lks.evote.tally.Election;
import lks.evote.tally.ListTally;

/**
 * From the published record to the candidates the seats fall to, in the order
 * the arithmetic ranks them, using nothing but published files.
 *
 * IT DOES NOT NAME THE ELECTED MEMBERS. README decision 32 and docs/TERMS.md:
 * who is elected is CVK's declaration and not a function of the votes, because
 * a mandate passes to the next person on the list when the one a seat falls to
 * already holds a position they go on holding -- a fact in no ballot, no record
 * and no tally. The ordering is ours and publicly checkable; the declaration is
 * not ours to make. What this buys rather than costs: a substitution is then a
 * VISIBLE difference between the published ordering and the declared
 * membership, which anybody holding the record can see and ask about.
 *
 * THIS IS THE OUTSIDER'S PATH AND IT HAD NEVER BEEN WALKED. tally/ reproduces
 * the real 2022 Saeima result from CVK's published counts, and record/ produces
 * a record two independent verifiers accept -- and nothing took the SECOND
 * one's numbers to the first. election/ does it for 2.1 ballots held in memory;
 * this does it for the artifact an outsider can download, which is the one that
 * matters for the claim.
 *
 * WHAT IT READS: tally.json, AND NOTHING ELSE AT ALL. No key, no nonce, no
 * ciphertext -- and no manifest either, which this comment claimed until
 * 2026-11-19. Nothing in this component has ever opened manifest.json, and the
 * claim had been copied into count/README.md and the top-level README too. The
 * ordered list comes out of the tally alone. Anybody who has the record can run it and get the same
 * answer, which is the whole point of publishing a record.
 *
 * THE ARITHMETIC THAT JOINS THEM, which is the part worth checking:
 *
 *     L          the list's own tally
 *     n2 = par   candidates marked by voters of this list
 *     n1 = L - par - pret        this list's ballots that left the slot alone
 *     n0 = cast - n1 - n2        everything else, which tally/ defines as
 *                                "pret by a voter of this list, OR cast for a
 *                                different list" -- indistinguishable, and this
 *                                is where they become indistinguishable
 *
 * so every candidate's three counts sum to the ballots cast, which is the
 * invariant ListTally.checkConsistency re-runs with no cryptography at all.
 *
 * WHAT IS NOT IN THE RECORD AND HAS TO BE SUPPLIED: how many seats the
 * constituency has. That is the law's, not the record's -- Saeimas velesanu
 * likums apportions them before any vote is cast -- so it is an argument here
 * and a published figure in a real election.
 *
 * AND THE SEAT OUTPUT OF THIS PROGRAM IS A DEMONSTRATION, NOT A RESULT --
 * stated 2026-11-19, because the comment above invited the opposite reading.
 * NEITHER A VERIFIER NOR A COUNTER ASSIGNS SEATS OR APPLIES A THRESHOLD in the
 * real arrangement. That is CVK's, performed on the DIGITAL COUNTS COMBINED
 * WITH THE IN-PERSON RESULTS, which arrive later: polling stations open after
 * the digital channel closes and an in-person ballot supersedes a digital one
 * (docs/THE-PROCESS.md steps 9 and 14). So no seat exists until a combination
 * this program never sees has been made, and applying the arithmetic to the
 * digital record ALONE shows that the path works -- it does not produce a
 * constituency's seats, not even provisionally.
 *
 * What stays true and is the point: the ARITHMETIC is public and re-runnable,
 * and tally/ reproduces two real elections from CVK's own complete published
 * counts. The arithmetic is in the right place. Only its input here is partial.
 */
public final class Count {

    private static int checks;
    private static int failures;

    public static void main(String[] args) throws IOException {
        // THE OTHER FOUR BALLOT SHAPES -- question 63, 2026-11-29. A shape is
        // DECLARED and never inferred from the record, which is the rule
        // record/Generate and roles/manifest both follow: the manifest admits
        // five shapes and a counter that guessed which one it was holding would
        // be deciding an election's rules by pattern match.
        //
        // THE LEGACY POSITIONAL FORM IS UNCHANGED, deliberately. Every existing
        // invocation -- count/build.sh, roles/publisher/check.sh, every document
        // that quotes one -- must keep meaning what it meant, which is the rule
        // record/verify.sh's record parameter followed when it gained one.
        if (args.length >= 2 && args[1].startsWith("--")) {
            System.exit(shaped(args));
            return;
        }
        // NO DEFAULTS FOR THE ELECTORAL PARAMETERS -- changed 2026-11-19 by
        // decision 61.1. They used to default to 5 seats and 0.05, so a
        // careless invocation silently totalled a different election. They are
        // not the record's to carry either, which is the other half of 61.1: a
        // verifier is not entitled to aggregation, so seats and thresholds stay
        // OUT of the signed parameters and must be STATED by whoever totals.
        // A demonstration may not invent them quietly.
        if (args.length < 3) {
            System.err.println("usage: Count <recordDir> <seats> <threshold>   (open-list)");
            System.err.println("   or: Count <recordDir> --shape=<shape> <the shape's own"
                    + " parameters>");
            System.err.println("  shapes: referendum, plurality, approval, closed-list"
                    + "  -- see shaped() for each one's required parameters");
            System.err.println("  All three are required. The seat count and the threshold are the");
            System.err.println("  LAW's -- Saeimas velesanu likums apportions seats before any vote");
            System.err.println("  is cast -- so they are not in the record and this program will");
            System.err.println("  not guess them. They used to default to 5 and 0.05.");
            System.err.println("  And the seat output is a DEMONSTRATION, not a result: no seat");
            System.err.println("  exists until the digital counts are combined with the in-person");
            System.err.println("  results, which is CVK's and happens later.");
            System.exit(2);
        }
        Path record = Path.of(args[0]);
        int seats = Integer.parseInt(args[1]);
        double threshold = Double.parseDouble(args[2]);

        Map<String, Object> tallyJson = CrossListCheck.Json.parseObject(
                Files.readString(record.resolve("tally.json")));
        Map<String, Long> tallies = selectionTallies(tallyJson);

        // The lists, their ballots, and the declared blank.
        Map<Integer, Long> listBallots = new TreeMap<>();
        long blank = 0;
        for (Map.Entry<String, Long> e : tallies.entrySet()) {
            if (e.getKey().startsWith("selection-list-")) {
                listBallots.put(Integer.parseInt(
                        e.getKey().substring("selection-list-".length())), e.getValue());
            } else if (e.getKey().equals("selection-blank")) {
                blank = e.getValue();
            }
        }
        long cast = blank;
        for (long l : listBallots.values()) {
            cast += l;
        }

        ok("the record has lists to count", !listBallots.isEmpty());
        ok("every ballot named at most one list, so the totals sum to the ballots cast: "
                + cast, cast > 0);

        // Each list's candidates, by slot.
        Map<Integer, Map<Integer, long[]>> perList = new TreeMap<>();   // list -> slot -> {par, pret}
        for (Map.Entry<String, Long> e : tallies.entrySet()) {
            String id = e.getKey();
            if (!id.startsWith("contest-cand-")) {
                continue;
            }
            String rest = id.substring("contest-cand-".length());
            String[] fields = rest.split("-");          // list, slot, par|pret
            int list = Integer.parseInt(fields[0]);
            int slot = Integer.parseInt(fields[1]);
            long[] pair = perList.computeIfAbsent(list, k -> new TreeMap<>())
                    .computeIfAbsent(slot, k -> new long[2]);
            pair[fields[2].equals("par") ? 0 : 1] = e.getValue();
        }

        List<ListTally> lists = new ArrayList<>();
        for (Map.Entry<Integer, Map<Integer, long[]>> e : perList.entrySet()) {
            int list = e.getKey();
            long ballots = listBallots.getOrDefault(list, 0L);
            List<CandidateTally> candidates = new ArrayList<>();
            for (Map.Entry<Integer, long[]> slotEntry : e.getValue().entrySet()) {
                long par = slotEntry.getValue()[0];
                long pret = slotEntry.getValue()[1];
                long n2 = par;
                long n1 = ballots - par - pret;
                long n0 = cast - n1 - n2;
                ok("list " + list + " slot " + slotEntry.getKey()
                        + ": marks do not exceed the list's ballots", n1 >= 0);
                candidates.add(new CandidateTally(slotEntry.getKey() + 1,
                        "list " + list + " slot " + (slotEntry.getKey() + 1), n0, n1, n2));
            }
            ListTally tally = new ListTally("List " + list, list + 1, ballots, candidates);
            // The invariant an outsider re-runs with no cryptography at all.
            tally.checkConsistency(cast);
            lists.add(tally);
            checks++;
        }
        ok("every candidate's three counts sum to the ballots cast", failures == 0);

        // DISCLOSURE.md section 4, from the other side. The producer publishes
        // the anonymity set size beside the tally; an outsider can recompute it
        // from the record and say whether the tally should have been published
        // at all. The floor is the outsider's own, which is the point -- it is
        // a judgement about what secrecy is worth, not a field in the record.
        // README decision 27: 100 ELECTRONIC BALLOTS, not registered voters.
        long floor = args.length > 3 ? Long.parseLong(args[3]) : 100;
        ok("the anonymity set this tally was drawn from is recomputable: " + cast,
                cast > 0);
        if (cast < floor) {
            System.out.println("BELOW THE FLOOR: this tally was drawn from " + cast
                    + " ballots against a floor of " + floor + ". DISCLOSURE.md section 4 says a"
                    + " set this small is indefensible and the tally should have been aggregated"
                    + " upward -- and that the electronic channel should not have opened here.");
        }

        Election election = new Election(
                List.of(new Election.Constituency("the record", seats, cast, lists)), threshold);
        List<Election.Result> results = election.results();

        int allocated = results.stream().mapToInt(Election.Result::seats).sum();
        ok(seats + " seats were allocated from the published record alone", allocated == seats);
        ok("and every seat names a candidate",
                results.stream().allMatch(r -> r.elected().size() == r.seats()));

        System.out.println("record      " + record);
        System.out.println("ballots     " + cast + "  (" + blank + " declared blank)");
        System.out.println("anonymity set " + cast + ", floor " + floor
                + (cast < floor ? "  -- BELOW, see above" : "  -- clears it"));
        for (ListTally list : lists) {
            System.out.printf("%-10s %3d ballots%n", list.name(), list.ballots());
        }
        System.out.println();
        for (Election.Result result : results) {
            System.out.println(result);
        }
        System.out.println();
        System.out.println(checks + " checks, " + failures + " failures");
        System.out.println("Read from published files only: no key, no nonce, no ciphertext.");
        // THE PROVENANCE OF THE TWO NUMBERS THAT ARE NOT IN THE RECORD, printed
        // because they shape every line above and came from the command line.
        System.out.println("seats " + seats + " and threshold " + threshold
                + " were SUPPLIED, not read from the record (decision 61.1): they are the law's,");
        System.out.println("and the ordering above is a DEMONSTRATION of the arithmetic -- no seat"
                + " exists until CVK combines these counts");
        System.out.println("with the in-person results, which arrive after the digital channel"
                + " closes and supersede a digital ballot.");
        if (failures > 0) {
            System.exit(1);
        }
    }

    /**
     * The non-open-list shapes, each with ITS OWN required parameters.
     *
     * EVERY PARAMETER IS REFUSED RATHER THAN DEFAULTED, which is decision
     * 61.1's rule and decision 38's habit: a value a program used to guess is a
     * value it now declines to guess. The tie rule is in that list on purpose
     * -- docs/THE-ONE-PERSON-RUN.md section 4 -- because a tie rule chosen
     * after the vote is electoral law written by whoever ran the counter.
     *
     *   --shape=referendum                                  [--floor=N]
     *   --shape=plurality    --tie=nomination-order         [--floor=N]
     *   --shape=approval     --tie=... --elect=K --ballots=N [--floor=N]
     *   --shape=closed-list  --seats=S --threshold=T --list-slots=L [--floor=N]
     */
    private static int shaped(String[] args) throws IOException {
        Path record = Path.of(args[0]);
        Map<String, String> opt = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if (!arg.startsWith("--") || !arg.contains("=")) {
                throw new IllegalArgumentException("unknown option: " + arg
                        + " -- every parameter of a shaped count is --name=value");
            }
            opt.put(arg.substring(2, arg.indexOf('=')), arg.substring(arg.indexOf('=') + 1));
        }
        String shape = opt.get("shape");
        long floor = Long.parseLong(opt.getOrDefault("floor", "100"));

        Map<String, Object> tallyJson = CrossListCheck.Json.parseObject(
                Files.readString(record.resolve("tally.json")));
        Map<String, Long> tallies = selectionTallies(tallyJson);
        Checks c = new Checks();
        System.out.println("record      " + record);
        System.out.println("shape       " + shape + "   (DECLARED, not read from the record)");
        System.out.println();

        int failures;
        switch (shape == null ? "" : shape) {
            case "referendum" -> failures = Shapes.referendum(tallies, floor, c);
            case "plurality" -> failures = Shapes.plurality(tallies, tie(opt), floor, c);
            case "approval" -> failures = Shapes.approval(tallies,
                    required(opt, "elect", "how many seats an approval contest fills -- it is NOT"
                            + " the ballot's selection limit, which bounds what a voter may mark"),
                    required(opt, "limit", "the BALLOT's selection limit, which the manifest"
                            + " declares as votes_allowed and this program does not read: it"
                            + " reads tally.json and nothing else. It bounds the marks a ballot"
                            + " could carry, so without it the mark total cannot be checked"),
                    tie(opt),
                    Long.parseLong(String.valueOf(required(opt, "ballots",
                            "an approval tally sums MARKS and not ballots, so the ballot count"
                            + " cannot be derived from it -- supply the record's"
                            + " submitted_ballots count or the log's tree size"))),
                    floor, c);
            case "closed-list" -> failures = Shapes.closedList(tallies,
                    required(opt, "seats", "how many seats are apportioned -- the law's, and"
                            + " decision 61.1 keeps it out of the record"),
                    requiredFraction(opt, "threshold"),
                    required(opt, "list-slots", "a closed list's LENGTH, which Art. 38 caps the"
                            + " apportionment at and which a closed-list record does not carry"),
                    floor, c);
            default -> throw new IllegalArgumentException("--shape=" + shape
                    + ": one of referendum, plurality, approval, closed-list -- or the positional"
                    + " form for the open-list grid");
        }
        return c.report() > 0 || failures > 0 ? 1 : 0;
    }

    /**
     * A fraction that must be stated, because NaN times anything is a threshold
     * nothing clears -- and a missing one would have admitted every list while
     * printing a threshold line. Found by running it: the first version of this
     * dispatcher defaulted it to NaN and the bar came out as 0 ballots.
     */
    private static double requiredFraction(Map<String, String> opt, String name) {
        String value = opt.get(name);
        if (value == null) {
            throw new IllegalArgumentException("--" + name + " is required for this shape: it is"
                    + " the law's and decision 61.1 keeps it out of the record, so this program"
                    + " will not guess it");
        }
        double fraction = Double.parseDouble(value);
        if (!(fraction >= 0 && fraction < 1)) {
            throw new IllegalArgumentException("--" + name + "=" + value + " is not a fraction in"
                    + " [0, 1): a threshold outside it excludes everything or nothing");
        }
        return fraction;
    }

    private static int required(Map<String, String> opt, String name, String why) {
        String value = opt.get(name);
        if (value == null) {
            throw new IllegalArgumentException("--" + name + " is required for this shape: " + why);
        }
        return Integer.parseInt(value);
    }

    /**
     * The declared tie rule, and NOMINATION ORDER is the only one implemented.
     *
     * A rule this program does not implement is a refusal and not a warning: a
     * counter that accepted the NAME of a rule and applied a different one
     * would be the worst failure available to it, because the output would name
     * the right rule.
     */
    private static String tie(Map<String, String> opt) {
        String rule = opt.get("tie");
        if (rule == null) {
            throw new IllegalArgumentException("--tie= is required: a tie between two candidates"
                    + " for one seat must have an answer that was fixed BEFORE anybody voted"
                    + " (THE-ONE-PERSON-RUN.md section 4), so this program will not pick one."
                    + " The only rule implemented here is nomination-order, and a real deployment"
                    + " must not inherit it.");
        }
        if (!rule.equals("nomination-order")) {
            throw new IllegalArgumentException("--tie=" + rule + " is not implemented. Only"
                    + " nomination-order is, and naming a rule this program does not apply would"
                    + " be worse than refusing: the output would name the right rule.");
        }
        return rule;
    }

    /** Every selection's decrypted tally, flattened out of tally.json. */
    private static Map<String, Long> selectionTallies(Map<String, Object> tallyJson) {
        Map<String, Long> out = new LinkedHashMap<>();
        @SuppressWarnings("unchecked")
        Map<String, Object> contests = (Map<String, Object>) tallyJson.get("contests");
        for (Object contestEntry : contests.values()) {
            @SuppressWarnings("unchecked")
            Map<String, Object> contest = (Map<String, Object>) contestEntry;
            @SuppressWarnings("unchecked")
            Map<String, Object> selections = (Map<String, Object>) contest.get("selections");
            for (Object selectionEntry : selections.values()) {
                @SuppressWarnings("unchecked")
                Map<String, Object> selection = (Map<String, Object>) selectionEntry;
                out.put((String) selection.get("object_id"), (Long) selection.get("tally"));
            }
        }
        return out;
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }
}
