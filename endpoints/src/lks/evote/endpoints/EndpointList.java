package lks.evote.endpoints;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The endpoint list: per role, one or more endpoints a client may try, with a
 * monotonic version. ENDPOINT-LIST-SPEC.md section 2 is normative; if the two
 * disagree, that document is right and this is a bug.
 *
 * THE ONE THING THIS CLASS MUST NOT HAVE IS A FIELD THAT COULD HOLD A KEY, and
 * that is the whole of docs/THE-CAMPUS-RUN.md section 6.1 expressed in a type.
 * Every key a client checks ships inside the APK -- the issuer key per
 * constituency, the log's head-signing key, the witness keys it demands
 * co-signatures from, the election public key -- and is not updatable at run
 * time by anybody. Addresses are the only thing served. A format with a field
 * for a key would make that invariant a matter of client discipline; a format
 * with nowhere to put one makes it a property of the wire. The test asserts it
 * by walking this class's declared members, because a comment saying so is the
 * kind of claim this repository is not allowed to make.
 *
 * A VALUE HERE IS A STRING OF CONFIGURATION AND NOTHING ELSE. This component
 * does not parse an endpoint, does not resolve one and never connects to
 * anything: it signs the string and checks the signature. Decision 26 forbids
 * naming an address-handling API anywhere in this tree, and the component whose
 * subject matter is addresses is the one most likely to trip over it, so the
 * rule is written at the top of the file rather than left to be remembered.
 *
 * THE VERSION IS UNSIGNED 64-BIT and every comparison goes through
 * Long.compareUnsigned. A signed comparison would make 2^63 look older than
 * 2^63 - 1, which is a rollback an attacker can ask for by arithmetic.
 */
public final class EndpointList {

    /** Reserved: "this client has no list". So a floor of zero is representable. */
    public static final long NO_VERSION = 0L;

    public static final int MAX_ROLES = 64;
    public static final int MAX_ENDPOINTS_PER_ROLE = 16;
    public static final int MAX_ROLE_NAME_BYTES = 64;
    public static final int MAX_ENDPOINT_BYTES = 1024;
    public static final int MAX_ELECTION_ID_BYTES = 64;

    private final long version;
    private final String electionId;
    private final Map<String, List<String>> byRole;

    /**
     * @param byRole role name to the endpoints to try, IN THE OPERATOR'S ORDER.
     *               The order within a role is data -- it is the try order --
     *               so it is preserved and never sorted. The roles themselves
     *               are sorted here, which is what makes the encoding canonical.
     */
    public EndpointList(long version, String electionId, Map<String, List<String>> byRole) {
        if (version == NO_VERSION) {
            throw new IllegalArgumentException("version 0 is reserved for 'no list'");
        }
        requireElectionId(electionId);
        if (byRole.isEmpty() || byRole.size() > MAX_ROLES) {
            throw new IllegalArgumentException("a list names 1.." + MAX_ROLES + " roles");
        }
        Map<String, List<String>> sorted = new TreeMap<>(EndpointList::compareUtf8);
        for (Map.Entry<String, List<String>> entry : byRole.entrySet()) {
            requireRoleName(entry.getKey());
            sorted.put(entry.getKey(), copyEndpoints(entry.getValue()));
        }
        if (sorted.size() != byRole.size()) {
            // Two spellings that sort equal cannot both be addressed, so the
            // list would say two things about one role.
            throw new IllegalArgumentException("duplicate role name");
        }
        Map<String, List<String>> fixed = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : sorted.entrySet()) {
            fixed.put(entry.getKey(), entry.getValue());
        }
        this.version = version;
        this.electionId = electionId;
        this.byRole = Collections.unmodifiableMap(fixed);
    }

    public long version() {
        return version;
    }

    /**
     * The election this list is for. A client CHECKS this against the one it
     * shipped with and never learns it from here: a credential is per-election
     * (decision 12) and Credential.castContext binds the election identifier
     * for the same reason. Without it a list signed for one election replays
     * into the next unchanged, and the monotonic version does not help, because
     * the next election's versions start low.
     */
    public String electionId() {
        return electionId;
    }

    /** Role name to endpoints, roles in canonical order, endpoints in try order. */
    public Map<String, List<String>> byRole() {
        return byRole;
    }

    /** Empty when this list says nothing about that role -- which is not the same as unreachable. */
    public List<String> endpointsFor(String role) {
        List<String> found = byRole.get(role);
        return found == null ? List.of() : found;
    }

    public boolean names(String role) {
        return byRole.containsKey(role);
    }

    // ---- the field rules, stated once ------------------------------------

    static void requireElectionId(String electionId) {
        byte[] raw = electionId.getBytes(StandardCharsets.UTF_8);
        if (raw.length < 1 || raw.length > MAX_ELECTION_ID_BYTES) {
            throw new IllegalArgumentException("electionId is 1.." + MAX_ELECTION_ID_BYTES
                    + " bytes, not " + raw.length);
        }
        requirePrintable(raw, "electionId");
    }

    /**
     * Lowercase ASCII and hyphen only, which is how roles/ names its
     * directories. A role name that differed only in case or in surrounding
     * space would be two names for one role, and a client looking one up would
     * silently find nothing -- an outage produced by a spelling.
     */
    static void requireRoleName(String role) {
        byte[] raw = role.getBytes(StandardCharsets.UTF_8);
        if (raw.length < 1 || raw.length > MAX_ROLE_NAME_BYTES) {
            throw new IllegalArgumentException("role name is 1.." + MAX_ROLE_NAME_BYTES
                    + " bytes, not " + raw.length);
        }
        for (byte b : raw) {
            boolean lower = b >= 'a' && b <= 'z';
            if (!lower && b != '-') {
                throw new IllegalArgumentException("role name is [a-z-]+: " + role);
            }
        }
    }

    /**
     * An endpoint is opaque: printable ASCII with no space and no control
     * byte, and nothing here looks inside it. The rule exists so that a list
     * cannot smuggle a newline or a NUL into whatever configuration file or log
     * line a deployment writes it to, not because this component knows what an
     * endpoint means.
     */
    static void requireEndpoint(String endpoint) {
        byte[] raw = endpoint.getBytes(StandardCharsets.UTF_8);
        if (raw.length < 1 || raw.length > MAX_ENDPOINT_BYTES) {
            throw new IllegalArgumentException("an endpoint is 1.." + MAX_ENDPOINT_BYTES
                    + " bytes, not " + raw.length);
        }
        requirePrintable(raw, "endpoint");
    }

    private static void requirePrintable(byte[] raw, String what) {
        for (byte b : raw) {
            if (b < 0x21 || b > 0x7e) {
                throw new IllegalArgumentException(what + " holds a byte outside 0x21..0x7e");
            }
        }
    }

    private static List<String> copyEndpoints(List<String> endpoints) {
        if (endpoints.isEmpty() || endpoints.size() > MAX_ENDPOINTS_PER_ROLE) {
            throw new IllegalArgumentException(
                    "a role names 1.." + MAX_ENDPOINTS_PER_ROLE + " endpoints");
        }
        List<String> copy = new ArrayList<>(endpoints.size());
        for (String endpoint : endpoints) {
            requireEndpoint(endpoint);
            if (copy.contains(endpoint)) {
                // The order is the try order, so a repeat would be a retry
                // policy hidden in the data. Retrying is the client's business.
                throw new IllegalArgumentException("duplicate endpoint for one role");
            }
            copy.add(endpoint);
        }
        return Collections.unmodifiableList(copy);
    }

    /**
     * UTF-8 byte order, spelled out rather than left to String.compareTo, so
     * that an implementer in another language sorts the same way. For the
     * [a-z-] alphabet the two agree; the comparator is the one the
     * specification names.
     */
    static int compareUtf8(String a, String b) {
        byte[] x = a.getBytes(StandardCharsets.UTF_8);
        byte[] y = b.getBytes(StandardCharsets.UTF_8);
        int n = Math.min(x.length, y.length);
        for (int i = 0; i < n; i++) {
            int diff = (x[i] & 0xff) - (y[i] & 0xff);
            if (diff != 0) {
                return diff;
            }
        }
        return x.length - y.length;
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof EndpointList)) {
            return false;
        }
        EndpointList that = (EndpointList) other;
        return version == that.version
                && electionId.equals(that.electionId)
                && byRole.equals(that.byRole);
    }

    @Override
    public int hashCode() {
        return Long.hashCode(version) * 31 + electionId.hashCode() * 7 + byRole.hashCode();
    }

    @Override
    public String toString() {
        return "EndpointList{v=" + Long.toUnsignedString(version)
                + ", election=" + electionId
                + ", roles=" + byRole.keySet() + "}";
    }
}
