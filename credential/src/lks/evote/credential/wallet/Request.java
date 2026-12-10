package lks.evote.credential.wallet;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What we ask a wallet for -- and the list is the point of this file.
 *
 * ARTICLE 5b(2) AND (3) MAKE THE REQUEST A PUBLISHED ARTIFACT. A registered
 * relying party declares its intended use "including an indication of the data
 * to be requested", and then "shall not request users to provide any data other
 * than that indicated". So DECLARED below is not a convenience constant: it is
 * the thing a registrar would hold, the thing SdJwt refuses to exceed, and the
 * thing a reviewer should be able to read in ten seconds.
 *
 * SCOPE, SET 2026-11-20: NO EXTENSIVE PERSONAL INFORMATION. We ask for two
 * facts and neither of them identifies anybody:
 *
 *   - `age_equal_or_over` -- a threshold fact, not a birth date;
 *   - `nationalities`     -- citizenship, which eligibility turns on.
 *
 * We do NOT request family_name, given_name, birth_date, portrait, or
 * personal_administrative_number. The consequence is deliberate and is written
 * down in WalletIdentity: with no identifier, THIS LAYER CANNOT KEY A REGISTER
 * LOOKUP, which is why THE-OBJECTIVE.md section 3.4's second decision exists and
 * why the eligibility attestation below is the shape we would rather have.
 *
 * UNCONFIRMED, AND IT MATTERS: the current PID rulebook appears to have REMOVED
 * the age attributes, moving over-18 to a separate proof-of-age attestation
 * (THE-OBJECTIVE.md section 3.2). Which instrument removed them was not
 * established. So `age_equal_or_over` is the shape older ARF versions published
 * and the shape this code reads; if the proof-of-age attestation differs, the
 * change lands here and in AGE_CLAIM alone.
 */
public final class Request {

    /** The PID type identifier. National variants exist as urn:eudi:pid:<cc>:1. */
    public static final String PID_VCT = "urn:eudi:pid:1";

    /**
     * Our own eligibility attestation: the shape a register would issue.
     *
     * <p>Re-minted 2026-12-09, from {@code urn:evote:eligibility:1}. SD-JWT VC requires a
     * Collision-Resistant Name (RFC 7515 §2), and a made-up {@code urn:} NID is not one; a name
     * under a domain we control is RFC 7515's own example. An https type also lets Type Metadata
     * be served from it later, at a consumer's discretion -- so the domain is part of this
     * identifier and has to stay ours. docs/TRADEMARKS.md §1.5.
     */
    public static final String ELIGIBILITY_VCT = "https://godigi.vote/credential/eligibility/1";

    public static final String AGE_CLAIM = "age_equal_or_over";
    public static final String NATIONALITIES_CLAIM = "nationalities";
    public static final String ELECTION_CLAIM = "election";
    public static final String ELIGIBLE_CLAIM = "eligible";

    /**
     * Everything we may ever be sent. SdJwt REFUSES anything outside it.
     *
     * NATIONALITIES_CLAIM is absent on purpose -- see the note above. The
     * constant is kept so that a reader looking for it finds the reason rather
     * than a gap.
     */
    public static final Set<String> DECLARED =
            Set.of(AGE_CLAIM, ELECTION_CLAIM, ELIGIBLE_CLAIM);

    private Request() {
    }

    /**
     * The DCQL query for the ONE PID fact we ask for, as an OpenID4VP request
     * would carry it. Built as data rather than as a string so that what we ask for is
     * inspectable by a test -- and so DECLARED and this query cannot drift apart.
     */
    public static Map<String, Object> pidQuery(String nonce, String audience) {
        Map<String, Object> claimAge = new LinkedHashMap<>();
        claimAge.put("path", List.of(AGE_CLAIM));

        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("vct_values", List.of(PID_VCT));

        Map<String, Object> credential = new LinkedHashMap<>();
        credential.put("id", "pid");
        credential.put("format", "dc+sd-jwt");
        credential.put("meta", meta);
        credential.put("claims", List.of(claimAge));

        Map<String, Object> dcql = new LinkedHashMap<>();
        dcql.put("credentials", List.of(credential));

        Map<String, Object> request = new LinkedHashMap<>();
        request.put("response_type", "vp_token");
        request.put("response_mode", "direct_post.jwt");
        request.put("nonce", nonce);
        request.put("client_id", audience);
        request.put("dcql_query", dcql);
        return request;
    }

    /** The same, for the eligibility attestation a register would issue. */
    public static Map<String, Object> eligibilityQuery(String nonce, String audience,
            String electionScopeId) {
        Map<String, Object> claimElection = new LinkedHashMap<>();
        claimElection.put("path", List.of(ELECTION_CLAIM));
        Map<String, Object> claimEligible = new LinkedHashMap<>();
        claimEligible.put("path", List.of(ELIGIBLE_CLAIM));

        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("vct_values", List.of(ELIGIBILITY_VCT));

        Map<String, Object> credential = new LinkedHashMap<>();
        credential.put("id", "eligibility");
        credential.put("format", "dc+sd-jwt");
        credential.put("meta", meta);
        credential.put("claims", List.of(claimElection, claimEligible));

        Map<String, Object> dcql = new LinkedHashMap<>();
        dcql.put("credentials", List.of(credential));

        Map<String, Object> request = new LinkedHashMap<>();
        request.put("response_type", "vp_token");
        request.put("response_mode", "direct_post.jwt");
        request.put("nonce", nonce);
        request.put("client_id", audience);
        request.put("election", electionScopeId);
        request.put("dcql_query", dcql);
        return request;
    }
}
