package lks.evote.endpoints;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The decoder -- the CLIENT's half of ENDPOINT-LIST-SPEC.md section 2, and it
 * shares no code with Wire. The client never re-encodes a list: it verifies the
 * signature over the bytes it received, so the producer's encoder is not in the
 * client's path at all.
 *
 * IT REJECTS A NON-CANONICAL ENCODING RATHER THAN REPAIRING IT, and the reason
 * is not tidiness. Section 3 step 5 treats two lists at one version with
 * different content as the signer having equivocated, and that comparison is
 * only sound if bytes and lists correspond one to one. If the roles could
 * arrive in any order, one list would have many encodings, and an honest signer
 * re-encoding the same list would look like a signer telling two stories.
 *
 * It also refuses trailing bytes. A signature covers what it covers; a decoder
 * that stops early would let unsigned bytes ride along inside a signed message.
 */
public final class Decoder {

    /** Why a byte string is not an endpoint list. Never "which byte", to the caller. */
    public static final class Malformed extends Exception {
        private static final long serialVersionUID = 1L;

        Malformed(String reason) {
            super(reason);
        }

        Malformed(String reason, Throwable cause) {
            super(reason, cause);
        }
    }

    private Decoder() {
    }

    public static EndpointList decode(byte[] signedBytes) throws Malformed {
        if (signedBytes.length > Wire.MAX_SIGNED_LENGTH) {
            throw new Malformed("over " + Wire.MAX_SIGNED_LENGTH + " bytes");
        }
        ByteBuffer buffer = ByteBuffer.wrap(signedBytes);
        try {
            byte tag = buffer.get();
            if (tag != Wire.TAG) {
                // Domain separation, checked and not assumed: a log head or a
                // witness co-signature offered here stops at the first byte.
                throw new Malformed("tag is 0x" + Integer.toHexString(tag & 0xff)
                        + ", not 0x" + Integer.toHexString(Wire.TAG));
            }
            long version = buffer.getLong();
            if (version == EndpointList.NO_VERSION) {
                throw new Malformed("version 0 is reserved for 'no list'");
            }
            String electionId = utf8(buffer, EndpointList.MAX_ELECTION_ID_BYTES, "electionId");

            int roleCount = unsignedShort(buffer);
            if (roleCount < 1 || roleCount > EndpointList.MAX_ROLES) {
                throw new Malformed("roleCount is " + roleCount);
            }
            Map<String, List<String>> byRole = new LinkedHashMap<>();
            String previous = null;
            for (int i = 0; i < roleCount; i++) {
                String role = utf8(buffer, EndpointList.MAX_ROLE_NAME_BYTES, "role name");
                if (previous != null && EndpointList.compareUtf8(previous, role) >= 0) {
                    // Strictly ascending, so duplicates are caught here too.
                    throw new Malformed("roles are not in ascending UTF-8 order at " + role);
                }
                previous = role;
                int endpointCount = unsignedShort(buffer);
                if (endpointCount < 1 || endpointCount > EndpointList.MAX_ENDPOINTS_PER_ROLE) {
                    throw new Malformed("endpointCount for " + role + " is " + endpointCount);
                }
                List<String> endpoints = new ArrayList<>(endpointCount);
                for (int j = 0; j < endpointCount; j++) {
                    endpoints.add(utf8(buffer, EndpointList.MAX_ENDPOINT_BYTES, "endpoint"));
                }
                byRole.put(role, endpoints);
            }
            if (buffer.hasRemaining()) {
                throw new Malformed(buffer.remaining() + " bytes after the list");
            }
            // The field rules live in the value's constructor, so there is one
            // statement of them rather than two that could drift apart.
            return new EndpointList(version, electionId, byRole);
        } catch (BufferUnderflowException e) {
            throw new Malformed("truncated", e);
        } catch (IllegalArgumentException e) {
            throw new Malformed(e.getMessage(), e);
        }
    }

    private static int unsignedShort(ByteBuffer buffer) {
        return buffer.getShort() & 0xffff;
    }

    /**
     * A length-prefixed string, decoded STRICTLY: a byte sequence that is not
     * valid UTF-8 is refused rather than silently replaced. Lenient decoding
     * maps several byte strings onto one string, which is the same hole as a
     * non-canonical ordering.
     */
    private static String utf8(ByteBuffer buffer, int max, String what) throws Malformed {
        int length = unsignedShort(buffer);
        if (length < 1 || length > max) {
            throw new Malformed(what + " length is " + length);
        }
        byte[] raw = new byte[length];
        buffer.get(raw);
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new Malformed(what + " is not valid UTF-8", e);
        }
    }
}
