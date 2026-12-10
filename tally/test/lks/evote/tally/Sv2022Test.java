package lks.evote.tally;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * This package, run against a real published election: the 14th Saeima, 1
 * October 2022, from the Central Election Commission's own record
 * (testdata/sv2022.tsv).
 *
 * The point of this test is that nobody here produced the answer. TallyTest's
 * cases are built from the statutory text, which is the right way to test a
 * rule but still leaves the whole implementation checked only against readings
 * of the law made in this repository. Here the inputs are CVK's published
 * counts -- ballot papers per list, valid envelopes per constituency, and each
 * candidate's "par" and "pret" marks -- and the outputs are compared against
 * CVK's published result: 1,829 candidate totals, the admitted lists, the seats
 * each list won in each constituency, and who took them.
 *
 * What the real election does and does not discriminate is recorded in
 * tally/README.md rather than claimed here. In short: it pins the score
 * formula, the odd divisors and the threshold's denominator, and it does NOT
 * exercise the cap at list length, because no list in 2022 was due more seats
 * than it had candidates.
 */
public final class Sv2022Test {

    private static int checks = 0;
    private static int failures = 0;

    /** One row of the C records: a candidate's inputs and CVK's published answer. */
    private static final class Candidate {
        String constituency;
        int list;
        int slot;
        long par;
        long pret;
        long publishedTotal;
        int publishedPlace;
        boolean publishedElected;
        String name;
    }

    /** One row of the L records. */
    private static final class ListRow {
        String constituency;
        int list;
        long ballots;
        int publishedSeats;
        String name;
    }

    /** One row of the A records. */
    private static final class Area {
        String name;
        int seats;
        long validEnvelopes;
        long validPapers;
    }

    private static final List<Area> areas = new ArrayList<>();
    private static final List<ListRow> lists = new ArrayList<>();
    private static final List<Candidate> candidates = new ArrayList<>();

    public static void main(String[] args) throws IOException {
        Path file = Path.of(args.length > 0 ? args[0] : "testdata/sv2022.tsv");
        load(file);

        System.out.println("14th Saeima, 1 October 2022 -- " + areas.size()
                + " constituencies, " + lists.size() + " list entries, "
                + candidates.size() + " candidates");

        theRecordIsInternallyConsistent();
        Election election = build();
        everyCandidateTotalMatchesTheRecord();
        theAdmittedListsMatchTheRecord(election);
        theSeatsMatchTheRecord(election);
        theOrderingMatchesThePublishedColumn(election);
        theBlankAndInvalidPopulationIsDerivable(election);
        theMandateRecordAgreesWithThePublishedColumn();

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the cases -------------------------------------------------------

    /**
     * Before comparing anything, check the inputs against each other, so that a
     * failure below is this package's error and not a transcription error here.
     * Each constituency's list ballots must sum to its published valid ballot
     * papers, and no list may hold more slots than the statute's seats + 5.
     */
    private static void theRecordIsInternallyConsistent() {
        for (Area a : areas) {
            long sum = 0;
            for (ListRow l : lists) {
                if (l.constituency.equals(a.name)) {
                    sum += l.ballots;
                }
            }
            eq("list ballots sum to the published valid papers in " + a.name,
                    a.validPapers, sum);
        }
        for (ListRow l : lists) {
            Area a = area(l.constituency);
            int slots = candidatesOf(l.constituency, l.list).size();
            ok("list " + l.list + " in " + l.constituency + " is within seats + 5",
                    slots <= a.seats + 5);
        }
    }

    /**
     * The three counts, from the published marks.
     *
     * weight2 is the "par" marks and weight1 the list's ballots that left the
     * candidate alone, so weight1 = L - par - pret. weight0 is every other
     * ballot in the constituency: this list's ballots that marked "pret", plus
     * every ballot cast for a different list. The three therefore sum to the
     * constituency's ballots and not to the country's, which is what
     * docs/OPEN-QUESTIONS.md section 33.1 means by a ballot carrying a selection
     * for every slot -- every slot on the voter's own ballot.
     */
    private static Election build() {
        List<Election.Constituency> built = new ArrayList<>();
        for (Area a : areas) {
            List<ListTally> tallies = new ArrayList<>();
            for (ListRow l : lists) {
                if (!l.constituency.equals(a.name)) {
                    continue;
                }
                List<CandidateTally> cs = new ArrayList<>();
                for (Candidate c : candidatesOf(l.constituency, l.list)) {
                    cs.add(new CandidateTally(c.slot, c.name,
                            a.validPapers - l.ballots + c.pret,
                            l.ballots - c.par - c.pret,
                            c.par));
                }
                tallies.add(new ListTally(l.name, l.list, l.ballots, cs));
            }
            built.add(new Election.Constituency(a.name, a.seats, a.validEnvelopes, tallies));
        }
        return new Election(built, 0.05);
    }

    /**
     * CVK publishes each candidate's "Balsis kopa", which is the statute's
     * L + P - A. This package computes n1 + 2*n2 from the three counts and never
     * sees L. All 1,829 of them must agree.
     */
    private static void everyCandidateTotalMatchesTheRecord() {
        int wrong = 0;
        Candidate first = null;
        for (Candidate c : candidates) {
            ListRow l = listRow(c.constituency, c.list);
            Area a = area(c.constituency);
            CandidateTally t = new CandidateTally(c.slot, c.name,
                    a.validPapers - l.ballots + c.pret,
                    l.ballots - c.par - c.pret,
                    c.par);
            if (t.score() != c.publishedTotal) {
                wrong++;
                if (first == null) {
                    first = c;
                }
            }
        }
        eq("all " + candidates.size() + " published candidate totals are reproduced"
                + (first == null ? "" : ", first wrong: " + first.name
                        + " in " + first.constituency), 0, wrong);
    }

    /**
     * Seven lists reached 5% and took part in the distribution. The interesting
     * one is Attistibai/Par!, which did not: 45,452 ballots against a threshold
     * of 45,701.1, so 250 further papers would have admitted it -- and it would
     * have PASSED outright on the other plausible denominator. Saeima Art. 38(1) makes the denominator
     * the valid envelopes (914,022), not the valid ballot papers (903,639), and
     * 5% of the papers is 45,182. So the real 2022 election is a case that
     * separates the two readings, which none of TallyTest's own cases could do
     * from the statute alone.
     */
    private static void theAdmittedListsMatchTheRecord(Election election) {
        Map<String, Boolean> admitted = election.admitted();

        // CVK's record, not ours: a list is admitted if and only if it appears
        // with seats somewhere, since every admitted list in 2022 won at least
        // one. Derived from the published seat column rather than asserted.
        Set<String> wonSeats = new LinkedHashSet<>();
        for (ListRow l : lists) {
            if (l.publishedSeats > 0) {
                wonSeats.add(l.name);
            }
        }
        eq("seven lists won seats", 7, wonSeats.size());

        int wrong = 0;
        for (Map.Entry<String, Boolean> e : admitted.entrySet()) {
            if (e.getValue() != wonSeats.contains(e.getKey())) {
                wrong++;
                System.out.println("    admitted disagrees for " + e.getKey());
            }
        }
        eq("the admitted set is exactly the lists that won seats", 0, wrong);

        long envelopes = 0;
        for (Area a : areas) {
            envelopes += a.validEnvelopes;
        }
        eq("total valid envelopes", 914022L, envelopes);

        long papers = 0;
        for (Area a : areas) {
            papers += a.validPapers;
        }
        long attistibai = nationwide("Attīstībai/Par!");
        ok("Attistibai/Par! is excluded on envelopes", attistibai < 0.05 * envelopes);
        ok("and it would have been admitted on ballot papers",
                attistibai >= 0.05 * papers);
        // At a fixed envelope total it needed 45,702 papers, so 250 more.
        eq("and it needed 250 more ballot papers to reach the threshold",
                250L, (long) Math.floor(0.05 * envelopes) + 1 - attistibai);
    }

    /**
     * The seats each list won in each constituency, against CVK's published
     * distribution. This is where the odd divisors are pinned: 100 seats across
     * five constituencies, and d'Hondt's divisors give a different answer.
     */
    private static void theSeatsMatchTheRecord(Election election) {
        Map<String, Integer> got = new LinkedHashMap<>();
        for (Election.Result r : election.results()) {
            got.put(r.constituency() + "|" + r.list(), r.seats());
        }
        int wrong = 0;
        int total = 0;
        for (ListRow l : lists) {
            int mine = got.getOrDefault(l.constituency + "|" + l.name, 0);
            total += mine;
            if (mine != l.publishedSeats) {
                wrong++;
                System.out.println("    " + l.constituency + " list " + l.list
                        + ": computed " + mine + ", published " + l.publishedSeats
                        + "  (" + l.name + ")");
            }
        }
        eq("every list's seats in every constituency match the record", 0, wrong);
        eq("and they sum to the Saeima's 100", 100, total);
    }

    /**
     * And which candidates the seats fall to, against CVK's own Ievelets column
     * -- the column's real name, and the comparison is what is claimed here,
     * nothing more. Compared as a set per list, because the order within a list
     * is a presentation choice and the membership of the set is what the column
     * records.
     *
     * WHAT THIS DOES NOT ESTABLISH. It is not a check that this package
     * computes who is ELECTED: that is CVK's declaration, and a mandate passes
     * to the next person on the list when the one a seat falls to already holds
     * a position they go on holding (README decision 32, docs/TERMS.md).
     *
     * Question 51 ANSWERED 2026-11-29 (docs/QUESTIONS-DECIDED.md): the column is
     * the ordering the count produces, published once and never amended, so this
     * agreement validated the ARITHMETIC and nothing about the declaration. The
     * case below holds the evidence.
     */
    private static void theOrderingMatchesThePublishedColumn(Election election) {
        int wrong = 0;
        int seated = 0;
        for (Election.Result r : election.results()) {
            ListRow l = listRowByName(r.constituency(), r.list());
            // Compared by SLOT, which is the identifier. By name this would be
            // ambiguous on Riga list 9, where two candidates share one.
            Set<Integer> published = new LinkedHashSet<>();
            for (Candidate c : candidatesOf(r.constituency(), l.list)) {
                if (c.publishedElected) {
                    published.add(c.slot);
                }
            }
            Set<Integer> mine = new LinkedHashSet<>();
            for (CandidateTally c : r.elected()) {
                mine.add(c.slot());
            }
            seated += mine.size();
            if (!mine.equals(published)) {
                wrong++;
                Set<Integer> missing = new LinkedHashSet<>(published);
                missing.removeAll(mine);
                Set<Integer> extra = new LinkedHashSet<>(mine);
                extra.removeAll(published);
                System.out.println("    " + r.constituency() + " " + r.list()
                        + ": missing slots " + missing + ", extra " + extra);
            }
        }
        eq("the candidates the seats fall to match CVK's Ievelets column for every list",
                0, wrong);
        eq("and they fill all 100 seats", 100, seated);

        // CVK also publishes each candidate's place within the list, which is
        // the ranking this package computes. Checked separately from membership
        // because a tie in the score is left to the commission
        // (docs/THE-BALLOT.md section 8) and would show up here and not above.
        //
        // 141 candidates across 42 lists tie on score with someone on their own
        // list, so this is a real test of the tie-break and not an empty one.
        // ranked() leaves equal scores in nomination order, and that reproduces
        // CVK's published place in every one of them -- which is evidence for
        // the default rather than a rule read from law, since the statutes
        // leave a genuine tie to a commission majority.
        int misranked = 0;
        int compared = 0;
        int tied = 0;
        for (ListRow l : lists) {
            List<Candidate> cs = candidatesOf(l.constituency, l.list);
            List<CandidateTally> ts = new ArrayList<>();
            Area a = area(l.constituency);
            for (Candidate c : cs) {
                ts.add(new CandidateTally(c.slot, c.name, a.validPapers - l.ballots + c.pret,
                        l.ballots - c.par - c.pret, c.par));
            }
            List<CandidateTally> ranked = new ListTally(l.name, l.list, l.ballots, ts).ranked();
            for (int i = 0; i < ranked.size(); i++) {
                for (CandidateTally other : ranked) {
                    if (other != ranked.get(i) && other.score() == ranked.get(i).score()) {
                        tied++;
                        break;
                    }
                }
                Candidate c = bySlot(cs, ranked.get(i).slot());
                compared++;
                if (c.publishedPlace != i + 1) {
                    misranked++;
                }
            }
        }
        eq("every candidate sits where CVK prints them", 0, misranked);
        eq("and every one of them was checked", candidates.size(), compared);
        eq("141 of them tie on score with someone on their own list", 141, tied);

        // Riga list 9 nominated two people both named Andrejs Ivanovs. Keyed on
        // names, those two could not be told apart and were the only candidates
        // in 1,829 this test had to skip; keyed on slots they are ordinary.
        // STATUS.md 2026-11-12. A name is display, never an identifier.
        eq("the two candidates who share a name are still distinguishable",
                2, sharedNameCount("Andrejs Ivanovs", "Rīga", 9));
    }

    /** How many candidates on one list carry a given name. */
    private static int sharedNameCount(String name, String constituency, int list) {
        int n = 0;
        for (Candidate c : candidatesOf(constituency, list)) {
            if (c.name.equals(name)) {
                n++;
            }
        }
        return n;
    }

    /**
     * The ballots that named no list: valid envelopes minus valid ballot papers.
     *
     * In the paper channel this is deliberate refusal mixed with error -- empty
     * envelopes, torn papers, two non-identical papers in one envelope
     * (docs/THE-BALLOT.md section 10). The electronic channel's equivalent is
     * `ballots cast - sum of each list's ballots`, and the declared blank of
     * docs/OPEN QUESTIONS section 35 is published as its own tally too, so the
     * two figures must agree. Pinned here because it is the same arithmetic
     * against a real record.
     *
     * It is not a rounding error. These 10,383 envelopes raised the 5% bar by
     * 519 ballot papers, and Attistibai/Par! was excluded by 250.
     */
    private static void theBlankAndInvalidPopulationIsDerivable(Election election) {
        long envelopes = 0;
        long papers = 0;
        for (Area a : areas) {
            envelopes += a.validEnvelopes;
            papers += a.validPapers;
        }
        long listBallots = 0;
        for (ListRow l : lists) {
            listBallots += l.ballots;
        }
        eq("every valid paper belongs to exactly one list", papers, listBallots);
        eq("so the ballots naming no list are derivable, and there were 10,383",
                10383L, envelopes - listBallots);
        eq("which added 519 papers to the 5% bar",
                519L, (long) (0.05 * (envelopes - listBallots)));
        ok("more than the 250 that excluded a list",
                0.05 * (envelopes - listBallots) > 250);

        // And the rate is ordinary rather than anomalous, so this is behaviour
        // the electronic channel has to represent, not an outlier to ignore.
        for (Area a : areas) {
            double rate = (double) (a.validEnvelopes - a.validPapers) / a.validEnvelopes;
            ok(a.name + " is between 0.5% and 2%", rate > 0.005 && rate < 0.02);
        }
    }

    // ---- loading ---------------------------------------------------------

    private static void load(Path file) throws IOException {
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] f = line.split("\t", -1);
            switch (f[0]) {
                case "A" -> {
                    Area a = new Area();
                    a.name = f[1];
                    a.seats = Integer.parseInt(f[2]);
                    a.validEnvelopes = Long.parseLong(f[3]);
                    a.validPapers = Long.parseLong(f[4]);
                    areas.add(a);
                }
                case "L" -> {
                    ListRow l = new ListRow();
                    l.constituency = f[1];
                    l.list = Integer.parseInt(f[2]);
                    l.ballots = Long.parseLong(f[3]);
                    l.publishedSeats = Integer.parseInt(f[4]);
                    l.name = f[5];
                    lists.add(l);
                }
                case "C" -> {
                    Candidate c = new Candidate();
                    c.constituency = f[1];
                    c.list = Integer.parseInt(f[2]);
                    c.slot = Integer.parseInt(f[3]);
                    c.par = Long.parseLong(f[4]);
                    c.pret = Long.parseLong(f[5]);
                    c.publishedTotal = Long.parseLong(f[6]);
                    c.publishedPlace = Integer.parseInt(f[7]);
                    c.publishedElected = f[8].equals("yes");
                    c.name = f[9];
                    candidates.add(c);
                }
                default -> throw new IllegalStateException("unknown record: " + line);
            }
        }
    }

    private static Area area(String name) {
        for (Area a : areas) {
            if (a.name.equals(name)) {
                return a;
            }
        }
        throw new IllegalStateException("no constituency " + name);
    }

    private static ListRow listRow(String constituency, int list) {
        for (ListRow l : lists) {
            if (l.constituency.equals(constituency) && l.list == list) {
                return l;
            }
        }
        throw new IllegalStateException("no list " + list + " in " + constituency);
    }

    private static ListRow listRowByName(String constituency, String name) {
        for (ListRow l : lists) {
            if (l.constituency.equals(constituency) && l.name.equals(name)) {
                return l;
            }
        }
        throw new IllegalStateException("no list " + name + " in " + constituency);
    }

    private static List<Candidate> candidatesOf(String constituency, int list) {
        List<Candidate> out = new ArrayList<>();
        for (Candidate c : candidates) {
            if (c.constituency.equals(constituency) && c.list == list) {
                out.add(c);
            }
        }
        return out;
    }

    private static Candidate bySlot(List<Candidate> cs, int slot) {
        for (Candidate c : cs) {
            if (c.slot == slot) {
                return c;
            }
        }
        throw new IllegalStateException("no slot " + slot);
    }

    private static long nationwide(String listName) {
        long sum = 0;
        for (ListRow l : lists) {
            if (l.name.equals(listName)) {
                sum += l.ballots;
            }
        }
        return sum;
    }

    /**
     * The other half of question 51, and the reason the file beside this one
     * exists: who actually HELD a 14th Saeima mandate, from the Saeima's own
     * record (testdata/sv2022-mandates.tsv), read against the column above.
     *
     * Nothing here re-derives an election. The published columns of the mandate
     * file are the Saeima's; the place and the elected flag in it are this
     * repository's, copied from sv2022.tsv when the file was written -- so the
     * ONE thing that can rot is exactly that copy, and these checks are what
     * notice. If either file is regenerated and they stop agreeing, the figures
     * quoted in docs/QUESTIONS-DECIDED.md section 51 are no longer the data's.
     *
     * The invariant worth more than the counts: every notice of a mandate
     * RESTORED names a deputy inside CVK's 100 (a minister resuming their own
     * seat) and every TEMPORARY or PERMANENT confirmation names somebody below
     * that list's line. A mis-resolved name would have to break that pattern.
     */
    private static void theMandateRecordAgreesWithThePublishedColumn() throws IOException {
        Path file = Path.of("testdata/sv2022-mandates.tsv");
        if (!Files.exists(file)) {
            ok("testdata/sv2022-mandates.tsv is present", false);
            return;
        }
        List<String[]> rows = new ArrayList<>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] f = line.split("\t", -1);
            if (f.length != 10) {
                throw new IllegalStateException("mandate row has " + f.length
                        + " fields, expected 10: " + line);
            }
            rows.add(f);
        }
        eq("the Saeima's record holds 54 mandate decisions and notices", 54, rows.size());

        int unresolved = 0;
        int nameMismatch = 0;
        int voteMismatch = 0;
        int flagMismatch = 0;
        int restoredFromOutsideTheHundred = 0;
        int standInFromInsideTheHundred = 0;
        Set<String> below = new LinkedHashSet<>();
        Set<String> listsUsingAStandIn = new LinkedHashSet<>();
        String earliestBelow = null;
        for (String[] f : rows) {
            String kind = f[2];
            String name = f[4];
            String constituency = f[5];
            int list = Integer.parseInt(f[6]);
            int place = Integer.parseInt(f[7]);
            boolean inTheHundred = f[8].equals("yes");
            long votes = Long.parseLong(f[9]);

            Candidate c = null;
            for (Candidate x : candidatesOf(constituency, list)) {
                if (x.publishedPlace == place) {
                    c = x;
                }
            }
            if (c == null) {
                unresolved++;
                System.out.println("    no candidate at place " + place + " on "
                        + constituency + " list " + list + " (" + name + ")");
                continue;
            }
            if (!c.name.equals(name)) {
                nameMismatch++;
                System.out.println("    " + constituency + " list " + list + " place "
                        + place + ": mandate file says " + name + ", sv2022.tsv says " + c.name);
            }
            if (c.publishedTotal != votes) {
                voteMismatch++;
            }
            if (c.publishedElected != inTheHundred) {
                flagMismatch++;
                System.out.println("    " + name + ": mandate file says in-CVK-elected-100="
                        + f[8] + ", sv2022.tsv says " + (c.publishedElected ? "yes" : "no"));
            }
            if (kind.equals("restored") && !c.publishedElected) {
                restoredFromOutsideTheHundred++;
            }
            if ((kind.equals("temporary") || kind.equals("permanent")) && c.publishedElected) {
                standInFromInsideTheHundred++;
            }
            if (!c.publishedElected) {
                below.add(constituency + "|" + list + "|" + place);
                listsUsingAStandIn.add(constituency + "|" + list);
                if (earliestBelow == null || f[0].compareTo(earliestBelow) < 0) {
                    earliestBelow = f[0];
                }
            }
        }
        eq("every mandate decision resolves to a candidate of the list it names", 0, unresolved);
        eq("and to the same name sv2022.tsv gives that place", 0, nameMismatch);
        eq("and to the same published vote count", 0, voteMismatch);
        eq("the in-CVK-elected-100 column agrees with sv2022.tsv's elected column", 0, flagMismatch);
        eq("every RESTORED mandate belongs to a deputy inside CVK's 100", 0,
                restoredFromOutsideTheHundred);
        eq("and every stand-in comes from below that list's line", 0,
                standInFromInsideTheHundred);

        // The figures section 51 quotes, pinned to the data rather than to the
        // prose: a document saying 34 and a file holding 33 is the failure this
        // repository has caught in its own claims more than once.
        eq("34 people outside CVK's 100 held a mandate", 34, below.size());
        eq("across 25 of the lists that won a seat", 25, listsUsingAStandIn.size());
        ok("the first of them was confirmed on 2022-11-17, after the result was published",
                "2022-11-17".equals(earliestBelow));

        // And the three seats that passed OVER a candidate with more votes,
        // which is the sentence the question existed to establish: Art. 41's
        // "nakamais kandidats" is the next candidate who takes it.
        int skipped = 0;
        for (String key : listsUsingAStandIn) {
            String constituency = key.substring(0, key.indexOf('|'));
            int list = Integer.parseInt(key.substring(key.indexOf('|') + 1));
            int seats = 0;
            int highestUsed = 0;
            for (Candidate c : candidatesOf(constituency, list)) {
                if (c.publishedElected) {
                    seats++;
                }
                if (below.contains(constituency + "|" + list + "|" + c.publishedPlace)
                        && c.publishedPlace > highestUsed) {
                    highestUsed = c.publishedPlace;
                }
            }
            for (int place = seats + 1; place < highestUsed; place++) {
                if (!below.contains(constituency + "|" + list + "|" + place)) {
                    skipped++;
                    // Expected, and counted below: this is the finding, not a
                    // failure. Printed so the three are named in the output.
                    System.out.println("    the seat passed over " + constituency
                            + " list " + list + " place " + place
                            + ", who had more votes than the candidate who took it");
                }
            }
        }
        eq("three seats passed over a candidate with more votes", 3, skipped);
    }

    // ---- assertions ------------------------------------------------------

    private static void eq(String what, long expected, long actual) {
        checks++;
        if (expected != actual) {
            failures++;
            System.out.println("FAIL: " + what + "\n  expected " + expected
                    + "\n  actual   " + actual);
        }
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }
}
