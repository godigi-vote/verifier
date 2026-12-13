package lks.evote.credential;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import lks.evote.credential.wallet.Anchor;
import lks.evote.credential.wallet.Jws;
import lks.evote.credential.wallet.Request;
import lks.evote.credential.wallet.SdJwt;
import lks.evote.credential.wallet.Status;

/**
 * An identity layer backed by an EU Digital Identity Wallet.
 *
 * THE THIRD IMPLEMENTATION OF Identity, and the first one that can be exercised
 * against something this project did not write. SyntheticIdentity is the campus
 * mock; EParakstsIdentity throws because nobody granted us a relying-party
 * agreement. This one verifies a real presentation format -- SD-JWT VC over
 * OpenID4VP -- and the European Commission publishes an issuer, a verifier and a
 * command-line wallet under Apache-2.0 to test against, with no agreement and no
 * handset. THE-OBJECTIVE.md section 3.4 is the plan this implements.
 *
 * SCOPE, SET 2026-11-20: NO EXTENSIVE PERSONAL INFORMATION. We ask for one fact
 * -- a threshold age assertion -- and Request.DECLARED is the list a registrar
 * would hold. In particular we do NOT request `personal_administrative_number`,
 * and so:
 *
 *   *** THE ATTESTATION THIS RETURNS CARRIES NO personas kods. IT IS null. ***
 *
 * That is not an omission, it is the scope decision, and it has a consequence
 * that must not be discovered at runtime: `Roll.claim(String personasKods)` is
 * keyed on an identifier, so A REGISTER LOOKUP CANNOT BE MADE FROM THIS
 * ATTESTATION. NO_LOOKUP below is the sentence to quote when something tries.
 * Question 17 chose where the identifier lives and for how long; a wallet that
 * need not supply one reopens that choice, and THE-OBJECTIVE.md section 3.4
 * leaves the decision where it belongs.
 *
 * AND THE HARDER HALF, FOUND WHILE WRITING THIS. `Roll.claim` deliberately
 * "checks AND marks, in one call that cannot be split", because question 17
 * forbids the component that sees the identifier from persisting it, so one
 * credential per voter is enforced there. A wallet-held eligibility attestation
 * (Eligibility, the architecture THE-OBJECTIVE 3.4 calls answer (b)) can carry
 * the CHECK and cannot carry the MARK: nothing in a bearer attestation stops a
 * voter presenting it twice. So answer (b) is better for unlinkability AND it
 * removes the enforcement of one-credential-per-voter unless the attestation is
 * issued one-shot or the register does the marking itself. That is an open
 * design problem, it is named here rather than papered over, and it is the real
 * cost of the architecture this project would prefer.
 *
 * WHAT THIS DOES NOT RETAIN, which is the risk section 3.4 flagged. An
 * eParaksts age scope returned a threshold fact with no identifier; a wallet
 * presentation is a signed document. This class holds a nonce per open session
 * and nothing else: the presentation is a local variable, the nonce is removed
 * when used -- which is also the replay check -- and nothing is written
 * anywhere. If that ever stops being true, the unlinkability claim weakens
 * quietly, which is the way it would actually happen.
 */
public final class WalletIdentity implements Identity {

    /** What to say when something tries to key a register lookup on this. */
    public static final String NO_LOOKUP =
            "this attestation carries no personas kods by scope decision 2026-11-20:"
                    + " Roll.claim cannot be called from a wallet identity, and"
                    + " THE-OBJECTIVE.md section 3.4 holds the open decision";

    /** How long an unanswered request stays open. A nonce is not a session. */
    public static final long NONCE_TTL_SECONDS = 300;

    /** Where a presentation comes from. The transport is not this class's business. */
    public interface Presentations {
        /** The vp_token for this session, or null if none has arrived. */
        String forSession(String session) throws Unavailable;
    }

    private final Anchor anchor;
    private final String audience;
    private final int ageThreshold;
    private final Presentations transport;
    private final Status.Lists statusLists;
    private final java.util.function.LongSupplier clock;
    private final SecureRandom random = new SecureRandom();
    private final ConcurrentHashMap<String, long[]> nonceIssued = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> nonces = new ConcurrentHashMap<>();

    /**
     * @param ageThreshold the age this election requires. A PARAMETER and not a
     *                     constant: 18 is a Latvian fact, not a European one,
     *                     and a constant would be a Latvian assumption hiding in
     *                     a generic component.
     */
    public WalletIdentity(Anchor anchor, String audience, int ageThreshold,
            Presentations transport, java.util.function.LongSupplier clock) {
        this(anchor, audience, ageThreshold, transport, clock, null);
    }

    /**
     * The same, with somewhere to read status lists from.
     *
     * A SEPARATE CONSTRUCTOR RATHER THAN A FIELD TO SET, because a status
     * source that can be attached after construction can also be forgotten
     * after construction, and the whole point of the check below is that
     * forgetting it is refused rather than silently skipped.
     *
     * @param statusLists where to read a status list token, or null if there is
     *                    nowhere. Null does NOT mean "do not check": an
     *                    attestation that declares a status list is refused
     *                    when we have no way to read it.
     */
    public WalletIdentity(Anchor anchor, String audience, int ageThreshold,
            Presentations transport, java.util.function.LongSupplier clock,
            Status.Lists statusLists) {
        if (ageThreshold < 1 || ageThreshold > 120) {
            throw new IllegalArgumentException("an age threshold of " + ageThreshold);
        }
        this.anchor = anchor;
        this.audience = audience;
        this.ageThreshold = ageThreshold;
        this.transport = transport;
        this.clock = clock;
        this.statusLists = statusLists;
    }

    /**
     * The request to send to the wallet, with a nonce WE chose.
     *
     * The nonce has to be ours or the key binding proves nothing: a presentation
     * bound to somebody else's nonce is a replay, and SdJwt refuses it.
     */
    public Map<String, Object> requestFor(String session) {
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        nonces.put(session, nonce);
        nonceIssued.put(session, new long[] {clock.getAsLong()});
        prune();
        return Request.pidQuery(nonce, audience);
    }

    @Override
    public Attestation authenticate(String session) throws Unavailable {
        String nonce = nonces.get(session);
        if (nonce == null) {
            throw new Unavailable("no open request for this session: call requestFor first");
        }
        String presentation = transport.forSession(session);
        if (presentation == null) {
            throw new Unavailable("no presentation has arrived for this session");
        }
        long now = clock.getAsLong();
        SdJwt.Verified verified;
        try {
            verified = SdJwt.verify(presentation, anchor.key(),
                    new SdJwt.Policy(Request.PID_VCT, audience, nonce, Request.DECLARED,
                            true, now));
        } catch (Jws.Invalid e) {
            throw new Unavailable("the presentation was not acceptable: " + e.getMessage());
        } finally {
            // One nonce, one presentation. Removing it here is the replay check
            // and the retention policy in the same line.
            nonces.remove(session);
            nonceIssued.remove(session);
        }

        // DUTY 7a: revocation. Every check above is about the moment of
        // issuance; this is the only one that asks what the issuer has since
        // withdrawn. Three outcomes, and the middle one is the whole design:
        // no reference is believed and SAID; a reference we cannot resolve is
        // refused; a reference resolving to anything but VALID is refused.
        String status;
        try {
            Status.Reference reference = Status.referenceIn(verified.claims());
            if (reference == null) {
                status = "none declared";
            } else if (statusLists == null) {
                throw new Jws.Invalid("the attestation declares a status list at "
                        + reference.uri() + " and this verifier has no way to read one:"
                        + " refusing rather than assuming it is still valid");
            } else {
                int state = Status.at(statusLists.forUri(reference.uri()), anchor.key(),
                        reference, now);
                Status.require(state, reference);
                status = "checked, VALID";
            }
        } catch (Jws.Invalid e) {
            throw new Unavailable("the attestation's status could not be established: "
                    + e.getMessage());
        }

        Object age = verified.claims().get(Request.AGE_CLAIM);
        if (!(age instanceof Map)) {
            throw new Unavailable("the wallet disclosed no " + Request.AGE_CLAIM + " fact");
        }
        if (!overThreshold(Json.of(age), ageThreshold)) {
            // NOT a refusal of the person: we cannot ANSWER. A false here would
            // assert "under age", which this presentation does not establish.
            throw new Unavailable("no age assertion at or above " + ageThreshold
                    + " was disclosed, so this layer cannot answer");
        }
        String assurance = "EUDI/SD-JWT VC, " + anchor.describe() + ", age>=" + ageThreshold
                + ", key-bound=" + verified.keyBound() + ", claims=" + verified.disclosures()
                + ", revocation=" + status;
        return new Attestation(null, true, assurance, anchor.production());
    }

    /**
     * Over the threshold if ANY disclosed assertion at or above it is true.
     *
     * Monotonic on purpose: over-21 implies over-18. The reverse is not implied,
     * and an attestation carrying only a LOWER threshold leaves the question
     * unanswered rather than answered no.
     */
    static boolean overThreshold(Map<?, ?> ageMap, int threshold) {
        for (Map.Entry<?, ?> e : ageMap.entrySet()) {
            int at;
            try {
                at = Integer.parseInt(String.valueOf(e.getKey()));
            } catch (NumberFormatException ignored) {
                continue;
            }
            if (at >= threshold && Boolean.TRUE.equals(e.getValue())) {
                return true;
            }
        }
        return false;
    }

    private void prune() {
        long cutoff = clock.getAsLong() - NONCE_TTL_SECONDS;
        nonceIssued.forEach((session, issued) -> {
            if (issued[0] < cutoff) {
                nonceIssued.remove(session);
                nonces.remove(session);
            }
        });
    }

    @Override
    public String describe() {
        return "EUDI wallet identity, " + anchor.describe() + ", requesting only "
                + Request.DECLARED + " (no personas kods: " + NO_LOOKUP + ")";
    }

    /** A cast that says why it is safe, so the class above reads as prose. */
    private static final class Json {
        static Map<?, ?> of(Object o) {
            return (Map<?, ?>) o;
        }
    }
}
