package lks.evote.count;

/**
 * The counted checks of one count, and nothing else.
 *
 * IT EXISTS BECAUSE THERE ARE FOUR COUNTS NOW -- question 63, 2026-11-29. Count
 * held two static ints and two static methods while the open-list grid was the
 * only thing this component could read; four shapes sharing them through static
 * state is how one count comes to report another's failures.
 */
final class Checks {

    int checks;
    int failures;

    void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }

    /** What this count did NOT compute, printed where a reader cannot miss it. */
    static void notComputedHere(String... lines) {
        System.out.println();
        System.out.println("WHAT THIS COUNT DOES NOT COMPUTE:");
        for (String line : lines) {
            System.out.println("  - " + line);
        }
    }

    int report() {
        System.out.println();
        System.out.println(checks + " checks, " + failures + " failures");
        System.out.println("Read from published files only: no key, no nonce, no ciphertext.");
        return failures;
    }
}
