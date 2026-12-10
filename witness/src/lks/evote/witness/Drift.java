package lks.evote.witness;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * THE ATTRIBUTION. docs/LOG-SPEC.md section 11.5, README decision 37, and the
 * reason {@code n} is five rather than three.
 *
 * Every co-signature carries {@code observedAtMillis} (section 11.1) and every
 * witness recorded a baseline at enrolment (section 11.6), so the PUBLISHED
 * evidence holds FIVE INDEPENDENT OFFSET SERIES over the same heads. For a
 * witness {@code w} and a head {@code i}:
 *
 *     offset_w(i) = observed_w(i) - logTimestamp(i)
 *     shift_w(i)  = offset_w(i) - baseline_w
 *
 * And then:
 *
 *     ALL FIVE SHIFTING TOGETHER means THE LOG'S CLOCK MOVED.  Each witness's
 *       own clock is where it was; the number they are all subtracting from
 *       moved, so every difference moves by the same amount and in the same
 *       direction. A head backdated by an hour makes all five shifts +3600000.
 *
 *     ONE SHIFTING ALONE means THAT WITNESS'S CLOCK MOVED.  The log's timestamp
 *       is the same number for everybody, so a shift that only one series shows
 *       can only have come from that series' own clock.
 *
 * WITH THREE YOU CAN SUSPECT; WITH FIVE YOU CAN ATTRIBUTE. And the arithmetic
 * is over PUBLISHED BYTES -- the log's signed timestamp and each witness's
 * signed observation -- so it trusts nobody: not the log, not the witnesses,
 * not whoever published the files.
 *
 * WHAT IT CANNOT DO, and the class refuses rather than guesses:
 *
 *   - IT CANNOT ATTRIBUTE WHEN THE MIDDLE CASES HAPPEN. Two or three of five
 *     shifting is consistent with several bad clocks AND with a moved log
 *     whose other witnesses were absent. {@link Verdict#INCONCLUSIVE} names
 *     who moved and claims nothing about why.
 *   - IT CANNOT WORK FROM FEWER THAN THREE SERIES. With two, "all moved" and
 *     "one moved" are a single observation apart, and "all" means almost
 *     nothing. {@link Verdict#TOO_FEW_SERIES}.
 *   - IT SAYS NOTHING ABOUT WHETHER A CLOCK IS RIGHT. It detects CHANGE from a
 *     recorded baseline. A baseline that was wrong at enrolment is a wrong
 *     baseline for the whole window, which section 11.6 accepts deliberately
 *     and publishes the spread for instead.
 *   - IT SAYS NOTHING ABOUT A HEAD NO WITNESS SAW. The evidence bounds a head's
 *     existence to the interval the witnesses report, and nothing outside it.
 */
public final class Drift {

    private Drift() {
    }

    public enum Verdict {
        /** Every series is inside tolerance of its own baseline. */
        STEADY,
        /** Every counted series shifted, together: the LOG's clock moved. */
        LOG_CLOCK_MOVED,
        /** One series shifted alone: THAT WITNESS's clock moved. */
        WITNESS_CLOCK_MOVED,
        /** Some but not all shifted. Named, and not attributed. */
        INCONCLUSIVE,
        /** Fewer than three independent series: not enough to attribute. */
        TOO_FEW_SERIES
    }

    /**
     * One head as the published bytes give it: the log's own signed timestamp,
     * and each counted witness's own signed observation.
     */
    public record Observation(long treeSize, long logTimestampMillis,
            Map<String, Long> observedByWitness) {
    }

    /** One head's reading, with the arithmetic that produced it. */
    public record Reading(long treeSize, Verdict verdict, Map<String, Long> shifts,
            Set<String> moved, long commonShiftMillis, String why) {
    }

    /** The minimum number of independent series this will attribute from. */
    public static final int MINIMUM_SERIES = 3;

    /**
     * THE SENSITIVITY IS NOT THE REFUSAL TOLERANCE, and conflating the two
     * would throw away most of what decision 37 bought.
     *
     * Section 11.5's fifteen seconds is what a WITNESS refuses a head on, at
     * the time. This number is what a READER calls a shift worth attributing,
     * afterwards, over bytes that were already published. It has to be SMALLER:
     * a move big enough to be refused never collects a co-signature at all, so
     * an attribution that only fired at fifteen seconds would only ever read
     * heads nobody co-signed. Drift that stays inside the tolerance is co-signed
     * AND recorded, and this is what reads it.
     *
     * One second, because a synchronised host's noise is milliseconds and the
     * attack is seconds to hours. IT IS A PARAMETER, like every threshold here:
     * the number belongs to whoever is checking (section 11.3).
     */
    public static final long NOTICEABLE_MILLIS = 1_000L;

    /**
     * @param baselines       each witness's enrolment offset, by identifier
     * @param observation     one head's published times
     * @param toleranceMillis the reader's sensitivity -- see
     *                        {@link #NOTICEABLE_MILLIS}, and note it is NOT
     *                        section 11.5's refusal tolerance
     */
    public static Reading read(Map<String, Long> baselines, Observation observation,
            long toleranceMillis) {
        Map<String, Long> shifts = new LinkedHashMap<>();
        for (Map.Entry<String, Long> seen : observation.observedByWitness().entrySet()) {
            Long baseline = baselines.get(seen.getKey());
            if (baseline == null) {
                // No baseline means this witness never enrolled as far as the
                // reader can tell, so there is nothing to measure drift from.
                continue;
            }
            long offset = seen.getValue() - observation.logTimestampMillis();
            shifts.put(seen.getKey(), offset - baseline);
        }
        int counted = shifts.size();
        Set<String> moved = new LinkedHashSet<>();
        for (Map.Entry<String, Long> shift : shifts.entrySet()) {
            if (Math.abs(shift.getValue()) > toleranceMillis) {
                moved.add(shift.getKey());
            }
        }
        if (counted < MINIMUM_SERIES) {
            return new Reading(observation.treeSize(), Verdict.TOO_FEW_SERIES, shifts, moved,
                    0L, counted + " independent offset series is fewer than the "
                    + MINIMUM_SERIES + " it takes to tell a moved log from a moved witness");
        }
        if (moved.isEmpty()) {
            return new Reading(observation.treeSize(), Verdict.STEADY, shifts, moved, 0L,
                    "all " + counted + " series are within " + toleranceMillis
                    + " ms of their own enrolment baseline");
        }
        if (moved.size() == counted) {
            long common = shifts.values().iterator().next();
            return new Reading(observation.treeSize(), Verdict.LOG_CLOCK_MOVED, shifts, moved,
                    common, "all " + counted + " series shifted; the one number they all"
                    + " subtract from is the LOG's timestamp, so the log's clock moved");
        }
        if (moved.size() == 1) {
            String who = moved.iterator().next();
            return new Reading(observation.treeSize(), Verdict.WITNESS_CLOCK_MOVED, shifts,
                    moved, shifts.get(who), "witness " + who + " shifted and the other "
                    + (counted - 1) + " did not; the log's timestamp is the same number for"
                    + " all of them, so that witness's own clock moved");
        }
        return new Reading(observation.treeSize(), Verdict.INCONCLUSIVE, shifts, moved, 0L,
                moved.size() + " of " + counted + " series shifted: consistent with several"
                + " bad clocks AND with a moved log whose other witnesses were absent, so"
                + " this attributes nothing");
    }

    public static List<Reading> readAll(Map<String, Long> baselines,
            List<Observation> observations, long toleranceMillis) {
        List<Reading> readings = new ArrayList<>();
        for (Observation observation : observations) {
            readings.add(read(baselines, observation, toleranceMillis));
        }
        return readings;
    }
}
