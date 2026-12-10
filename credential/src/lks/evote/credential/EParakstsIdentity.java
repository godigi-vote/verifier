package lks.evote.credential;

/**
 * The plug that does not exist yet, written down so that what is missing is a
 * list rather than a feeling.
 *
 * docs/EPARAKSTS.md is the reference. What this would do, in the order it would
 * do it:
 *
 *   1. redirect the voter to `eParaksts mobile` as an OpenID Connect relying
 *      party, which requires a REGISTERED relying party -- an agreement with
 *      LVRTC, not an API key;
 *   2. request the narrowest scopes that answer "a live person of voting age",
 *      which EPARAKSTS.md section 6.1 records as RESTRICTED access that must be
 *      asked for early;
 *   3. return the personas kods and the age fact, and nothing else -- no name,
 *      no document number, no session identifier that outlives the call;
 *   4. never sign a ballot. README decision 10: the qualified signature lives
 *      in LVRTC's HSM and never touches a ballot, and the key that signs a
 *      ballot is the credential's, which LVRTC never sees.
 *
 * WHY IT THROWS RATHER THAN SIMULATING. A simulated eParaksts would produce
 * attestations that look evidential and are not, which is the exact failure
 * question 13's answer exists to prevent. The honest implementation of an
 * interface nobody has granted access to is one that says so and names the
 * step.
 */
public final class EParakstsIdentity implements Identity {

    /** What has to be true before this class can be written, not guessed. */
    public static final String MISSING =
            "no registered eParaksts relying party, and the age scopes are restricted access"
                    + " (docs/EPARAKSTS.md section 6.1): ask LVRTC first. The test-persona gap"
                    + " of section 4 is open too, so there is not even a sandbox identity to"
                    + " authenticate as.";

    @Override
    public Attestation authenticate(String session) throws Unavailable {
        throw new Unavailable(MISSING);
    }

    @Override
    public String describe() {
        return "eParaksts mobile -- UNAVAILABLE: " + MISSING;
    }
}
