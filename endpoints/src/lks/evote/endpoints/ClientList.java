package lks.evote.endpoints;

import java.security.PublicKey;
import java.util.List;

/**
 * The client's side of ENDPOINT-LIST-SPEC.md section 3.
 *
 * THE CLIENT DOES NOT EXIST YET. roles/client/ says so and the build order puts
 * the phones last; docs/THE-CAMPUS-RUN.md section 7 step 9 builds this now
 * anyway, because section 6.1's invariant is cheap to honour from the start and
 * expensive to impose later. SO THIS CLASS STANDS IN FOR THE VOTING
 * APPLICATION. It is the verifier a client will contain, exercised by checks
 * instead of by a phone, and nothing here has ever run on a device.
 *
 * WHAT IT HOLDS THAT NOBODY CAN CHANGE AT RUN TIME:
 *
 *   1. the public half that checks a served list -- shipped;
 *   2. the election identifier it was built for -- shipped;
 *   3. a baseline list, so the client is never without endpoints -- shipped.
 *
 * The baseline carries no separate signature, and that is deliberate rather
 * than an omission: it ships inside the APK, so whoever could change it could
 * already change the client, and the APK's own signature is what covers it.
 * That is question 41's option (a), which the question says is not exclusive
 * with option (b) -- and it is the reason a refused list is never an outage.
 *
 * WHAT IT HOLDS THAT A SERVED LIST MAY CHANGE: the endpoints, and the version
 * floor. Nothing else. There is no setter here for a key, a threshold or an
 * election identifier, because EndpointList has no field that could carry one.
 *
 * ORDER OF CHECKS IS LOAD-BEARING: THE SIGNATURE IS CHECKED BEFORE THE VERSION.
 * If the floor advanced on an unauthenticated list, an attacker would send one
 * version 2^64 - 1 and the client would refuse every honest list afterwards --
 * a permanent outage bought with no key at all. Only a list that verified may
 * move the floor.
 */
public final class ClientList {

    /** What the client did with an offered list. */
    public enum Verdict {
        /** Adopted: it verified, named this election, and advanced the version. */
        ACCEPTED,
        /** It verified and is byte-identical to the list already held. Nothing changes. */
        ACCEPTED_UNCHANGED,
        /** Not an endpoint list, or not a canonical one. */
        REFUSED_MALFORMED,
        /** Signed for another election. The identifier is checked, never learnt. */
        REFUSED_WRONG_ELECTION,
        /** Not signed by the key that shipped. Checked FIRST, so no floor moves. */
        REFUSED_SIGNATURE,
        /** Older than what is held: an old list replayed over a newer one. */
        REFUSED_ROLLBACK,
        /** Same version, different content: the signer told two stories. */
        REFUSED_EQUIVOCATION
    }

    private final PublicKey shippedKey;
    private final String shippedElectionId;
    private final EndpointList shippedBaseline;

    private EndpointList current;
    private SignedList currentSigned;
    private SignedList equivocationPair;

    public ClientList(PublicKey shippedKey, String shippedElectionId, EndpointList shippedBaseline) {
        if (!shippedElectionId.equals(shippedBaseline.electionId())) {
            // A client built with a baseline for another election would refuse
            // every served list and run on endpoints for the wrong election.
            throw new IllegalArgumentException("the baseline names another election");
        }
        this.shippedKey = shippedKey;
        this.shippedElectionId = shippedElectionId;
        this.shippedBaseline = shippedBaseline;
        this.current = shippedBaseline;
        this.currentSigned = null;
    }

    /** The highest version this client has accepted. Unsigned. */
    public long version() {
        return current.version();
    }

    public EndpointList held() {
        return current;
    }

    /**
     * The endpoints to try for a role, in order.
     *
     * A LIST IS AUTHORITATIVE FOR THE ROLES IT NAMES AND SILENT ABOUT THE REST.
     * A role the held list does not mention falls back to what SHIPPED, never
     * to the previously served list: the shipped value is the one nobody can
     * change, so it is the only safe thing to fall back to. An operator who
     * wants to move one role's endpoints therefore has to republish the whole
     * list, which is the cost of not having a "no change" encoding that an
     * attacker could use to pin a role.
     */
    public List<String> endpointsFor(String role) {
        if (current.names(role)) {
            return current.endpointsFor(role);
        }
        return shippedBaseline.endpointsFor(role);
    }

    /**
     * The pair the last REFUSED_EQUIVOCATION produced, or null.
     *
     * It is only a publishable pair when both halves carry a signature, so it
     * is null when the disagreement was with the baseline that shipped: the
     * other half of that pair is inside the APK, and what a client can say
     * there is "the served list disagrees with the one I was built with", which
     * is a report and not evidence.
     */
    public SignedList equivocationPair() {
        return equivocationPair;
    }

    /**
     * Offer a served list. On any refusal the client KEEPS WHAT IT HAS and goes
     * on using it -- section 3 step 4. A rollback is not an outage and must not
     * be treated as one: the endpoints already held are still the endpoints,
     * and a client that fell back to nothing on a refused list would have
     * handed an attacker an outage for the price of one replayed message.
     */
    public Verdict offer(SignedList offered) {
        // 1. Signature first. Nothing below this line may move the floor.
        if (!offered.verify(shippedKey)) {
            return Verdict.REFUSED_SIGNATURE;
        }
        EndpointList decoded;
        try {
            decoded = Decoder.decode(offered.signedBytes());
        } catch (Decoder.Malformed e) {
            return Verdict.REFUSED_MALFORMED;
        }
        if (!shippedElectionId.equals(decoded.electionId())) {
            return Verdict.REFUSED_WRONG_ELECTION;
        }
        int order = Long.compareUnsigned(decoded.version(), current.version());
        if (order < 0) {
            return Verdict.REFUSED_ROLLBACK;
        }
        if (order == 0) {
            if (decoded.equals(current)) {
                return Verdict.ACCEPTED_UNCHANGED;
            }
            // Canonical encoding makes bytes and lists correspond one to one,
            // so two decoded lists that differ came from bytes that differ.
            equivocationPair = currentSigned;
            return Verdict.REFUSED_EQUIVOCATION;
        }
        current = decoded;
        currentSigned = offered;
        return Verdict.ACCEPTED;
    }
}
