package lks.evote.credential.wallet;

/**
 * The architecture THE-OBJECTIVE.md section 3.4 calls answer (b): the register
 * issues, and we verify.
 *
 * Instead of our eligibility service ASKING the register about a named person,
 * the register issues the voter an attestation -- "entitled to vote in election
 * X" -- and the voter presents it. We learn that somebody entitled is present
 * and nothing else. That deletes our service from the trust path and is
 * strictly better for the unlinkability this whole design protects.
 *
 * WHAT IT CANNOT DO, AND THIS IS NOT A DETAIL. `Roll.claim` checks AND marks in
 * one inseparable call, which is where one-credential-per-voter is enforced. A
 * bearer attestation carries the check and NOT the mark: nothing in it stops the
 * same attestation being presented twice. So this path needs one of
 *
 *   - a one-shot attestation the register will not reissue, or
 *   - the register marking participation at ISSUANCE rather than at use, or
 *   - a spent-list at our end keyed on something stable about the attestation,
 *     which reintroduces an identifier-shaped object and has to be designed
 *     rather than assumed.
 *
 * NOTHING HERE IS WIRED INTO Roll, deliberately. Choosing among those three is
 * question 17's business and Karlis's decision; this class verifies the
 * attestation and reports, so the architecture can be built and measured before
 * the decision rather than after it.
 */
public final class Eligibility {

    private Eligibility() {
    }

    /** What a verified eligibility attestation says, and where it came from. */
    public record Entitled(boolean entitled, String election, String issuer, boolean evidential,
                           String assurance) {
    }

    /**
     * Verify an eligibility attestation for one election.
     *
     * The election scope id is checked HERE rather than trusted from the token:
     * an attestation for another election is a valid attestation and still the
     * wrong answer, which is the kind of thing that passes a signature check and
     * fails the question.
     */
    public static Entitled verify(String presentation, Anchor anchor, String audience,
            String nonce, String electionScopeId, long now) throws Jws.Invalid {
        SdJwt.Verified v = SdJwt.verify(presentation, anchor.key(),
                new SdJwt.Policy(Request.ELIGIBILITY_VCT, audience, nonce, Request.DECLARED,
                        true, now));
        Object election = v.claims().get(Request.ELECTION_CLAIM);
        if (!electionScopeId.equals(election)) {
            throw new Jws.Invalid("the attestation is for election '" + election
                    + "' and this is '" + electionScopeId + "'");
        }
        Object eligible = v.claims().get(Request.ELIGIBLE_CLAIM);
        if (!(eligible instanceof Boolean)) {
            throw new Jws.Invalid("no " + Request.ELIGIBLE_CLAIM + " claim was disclosed");
        }
        String assurance = "EUDI/SD-JWT VC eligibility, " + anchor.describe()
                + ", key-bound=" + v.keyBound();
        return new Entitled(((Boolean) eligible).booleanValue(), String.valueOf(election),
                v.issuer(), anchor.production(), assurance);
    }
}
