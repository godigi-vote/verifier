package lks.evote.tally;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * This package against a SECOND real published election: the 15th Saeima,
 * 3 October 2026 (testdata/sv2026.tsv).
 *
 * WHY A SECOND ONE IS WORTH MORE THAN A LONGER FIRST ONE. Sv2022Test proves
 * the arithmetic reproduces one record. A record can be reproduced by code that
 * is right for the wrong reason -- fitted, by accident, to one election's
 * shape. 2026 has a different seat distribution (Rīga 38 against 36, Latgale 12
 * against 13, Kurzeme 11 against 12), a different list of parties, and a
 * different turnout, and it was counted under the renamed "par"/"pret" marks.
 *
 * WHAT THIS FIXTURE CANNOT CHECK, said first. CVK's published snapshot carries
 * per-list votes and seats but NO per-candidate counts, so candidate ranking
 * and which candidates the seats fall to are not exercised here -- sv2022.tsv
 * checks those. The
 * candidates built below are placeholders with zero counts, present only
 * because the statute caps a list's quotients at the number of candidates it
 * nominated and that cap is part of the apportionment.
 *
 * AND IT CONFIRMS A FINDING RATHER THAN ASSUMING IT. tally/README records that
 * the threshold's denominator is valid ENVELOPES and not valid ballot papers.
 * CVK's own published percentages for 2026 divide by 804,490 -- the valid
 * envelope count -- to three decimal places for every list. That is a second
 * election agreeing with the reading.
 */
public final class Sv2026Test {

    private static final class Area {
        String name;
        int seats;
        long validEnvelopes;
        long validBallotPapers;
    }

    private static final class ListRow {
        String area;
        int number;
        long ballots;
        int publishedSeats;
        int candidates;
        String shortName;
        String name;
    }

    private static final Map<String, Area> areas = new LinkedHashMap<>();
    private static final List<ListRow> lists = new ArrayList<>();

    private static int checks;
    private static int failures;

    public static void main(String[] args) throws IOException {
        load(Path.of(args.length > 0 ? args[0] : "testdata/sv2026.tsv"));

        System.out.println("15th Saeima, 3 October 2026 -- " + areas.size()
                + " constituencies, " + lists.size() + " list entries");

        theRecordIsInternallyConsistent();
        Election election = build();
        theAdmittedListsMatchTheRecord(election);
        theSeatsMatchTheRecord(election);
        theDenominatorIsValidEnvelopes();

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the cases -------------------------------------------------------

    private static void theRecordIsInternallyConsistent() {
        int seats = 0;
        for (Area area : areas.values()) {
            seats += area.seats;
            ok(area.name + ": valid ballot papers do not exceed valid envelopes",
                    area.validBallotPapers <= area.validEnvelopes);
            long sum = 0;
            for (ListRow row : lists) {
                if (row.area.equals(area.name)) {
                    sum += row.ballots;
                }
            }
            eq(area.name + ": the lists' ballots sum to the published valid ballot papers",
                    area.validBallotPapers, sum);
            // Saeimas velesanu likums: a list may nominate seats + 5.
            for (ListRow row : lists) {
                if (row.area.equals(area.name)) {
                    ok(area.name + " list " + row.number + " nominates at most seats + 5",
                            row.candidates <= area.seats + 5);
                }
            }
        }
        eq("the five constituencies hold 100 seats between them", 100, seats);
    }

    private static Election build() {
        List<Election.Constituency> constituencies = new ArrayList<>();
        for (Area area : areas.values()) {
            List<ListTally> tallies = new ArrayList<>();
            for (ListRow row : lists) {
                if (!row.area.equals(area.name)) {
                    continue;
                }
                // Placeholders: apportionment reads how MANY candidates a list
                // nominated, never their counts. The snapshot publishes the
                // number and not the counts, so this is exactly as much as the
                // published record supports.
                //
                // They carry the constituency's ballot papers as weight 0,
                // which is the only assignment that satisfies the invariant
                // every candidate's three counts sum to the ballots cast --
                // and it makes every score zero, so this fixture asserts
                // nothing whatever about ranking. Sv2022Test is where ranking
                // is checked, against counts CVK published.
                List<CandidateTally> candidates = new ArrayList<>();
                for (int slot = 1; slot <= row.candidates; slot++) {
                    candidates.add(new CandidateTally(slot, row.shortName + " #" + slot,
                            area.validBallotPapers, 0, 0));
                }
                tallies.add(new ListTally(row.shortName, row.number, row.ballots, candidates));
            }
            constituencies.add(new Election.Constituency(area.name, area.seats,
                    area.validEnvelopes, tallies));
        }
        return new Election(constituencies, 0.05);
    }

    private static void theAdmittedListsMatchTheRecord(Election election) {
        Map<String, Boolean> admitted = election.admitted();
        Map<String, Integer> publishedSeats = new LinkedHashMap<>();
        for (ListRow row : lists) {
            publishedSeats.merge(row.shortName, row.publishedSeats, Integer::sum);
        }
        for (Map.Entry<String, Integer> e : publishedSeats.entrySet()) {
            boolean tookSeats = e.getValue() > 0;
            eq("list " + e.getKey() + " is admitted exactly when CVK gave it seats",
                    tookSeats ? 1 : 0, Boolean.TRUE.equals(admitted.get(e.getKey())) ? 1 : 0);
        }
        long admittedCount = admitted.values().stream().filter(Boolean::booleanValue).count();
        eq("six lists passed the 5% threshold", 6, admittedCount);
    }

    private static void theSeatsMatchTheRecord(Election election) {
        Map<String, Integer> computed = new LinkedHashMap<>();
        for (Election.Result result : election.results()) {
            computed.put(result.constituency() + "/" + result.list(), result.seats());
        }
        int total = 0;
        for (ListRow row : lists) {
            String key = row.area + "/" + row.shortName;
            int seats = computed.getOrDefault(key, 0);
            eq(key + " seats", row.publishedSeats, seats);
            total += seats;
        }
        eq("100 seats were allocated", 100, total);
    }

    /**
     * The denominator, checked against CVK's own arithmetic rather than
     * against this project's reading of the statute.
     */
    private static void theDenominatorIsValidEnvelopes() {
        long envelopes = 0;
        long papers = 0;
        for (Area area : areas.values()) {
            envelopes += area.validEnvelopes;
            papers += area.validBallotPapers;
        }
        eq("the national valid envelope count is CVK's published 804,490", 804_490L, envelopes);

        // The list CVK published at 35.288%: 283,892 votes.
        long as = 0;
        for (ListRow row : lists) {
            if (row.shortName.equals("AS")) {
                as += row.ballots;
            }
        }
        eq("and the largest list's national ballots", 283_892L, as);
        ok("35.288% is votes over ENVELOPES, to three decimals",
                Math.abs(100.0 * as / envelopes - 35.288) < 0.0005);
        ok("over ballot papers it would be 35.76%, which CVK did not publish",
                Math.abs(100.0 * as / papers - 35.288) > 0.4);

        // And the honest limit of this particular confirmation.
        long smallestExcluded = 0;
        for (ListRow row : lists) {
            if (row.shortName.equals("ZU")) {
                smallestExcluded += row.ballots;
            }
        }
        ok("in 2026 the nearest excluded list fails under BOTH denominators, so this record"
                + " confirms the arithmetic and not its seat consequence",
                smallestExcluded < 0.05 * envelopes && smallestExcluded < 0.05 * papers);
    }

    // ---- loading ---------------------------------------------------------

    private static void load(Path file) throws IOException {
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] f = line.split("\t");
            switch (f[0]) {
                case "A" -> {
                    Area area = new Area();
                    area.name = f[1];
                    area.seats = Integer.parseInt(f[2]);
                    area.validEnvelopes = Long.parseLong(f[3]);
                    area.validBallotPapers = Long.parseLong(f[4]);
                    areas.put(area.name, area);
                }
                case "L" -> {
                    ListRow row = new ListRow();
                    row.area = f[1];
                    row.number = Integer.parseInt(f[2]);
                    row.ballots = Long.parseLong(f[3]);
                    row.publishedSeats = Integer.parseInt(f[4]);
                    row.candidates = Integer.parseInt(f[5]);
                    row.shortName = f[6];
                    row.name = f[7];
                    lists.add(row);
                }
                default -> throw new IllegalArgumentException("unknown row: " + f[0]);
            }
        }
    }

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
