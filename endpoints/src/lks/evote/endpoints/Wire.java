package lks.evote.endpoints;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * The encoder -- the OPERATOR's half of ENDPOINT-LIST-SPEC.md section 2.
 *
 * A fixed big-endian layout and not JSON, for the reason log/SignedTreeHead
 * gives for the same choice: a canonicalisation step is a thing to get wrong,
 * and the whole value of this signature is that an independent implementation
 * produces the same bytes from the same list.
 *
 * THE LEADING 0x03 IS LOAD-BEARING. 0x01 is a log's signed tree head
 * (docs/LOG-SPEC.md section 6) and 0x02 is a witness co-signature (section
 * 11.1). An endpoint list is the third thing an Ed25519 key in this design
 * signs, and without a distinct prefix a signature produced for one role could
 * be offered as another. The lengths happen to differ today; the prefix is the
 * discipline, not the length.
 *
 * DECODING LIVES IN Decoder AND SHARES NO CODE WITH THIS CLASS, which is the
 * same rule log/ states for MerkleVerifier against MerkleTree: a verifier that
 * borrows the producer's arithmetic cannot catch the producer's mistakes. The
 * client never re-encodes anything -- it verifies the signature over the bytes
 * it received -- so the two halves genuinely have no shared step.
 */
public final class Wire {

    public static final byte TAG = 0x03;

    /** So a verifier can bound its buffer before it reads a length field. */
    public static final int MAX_SIGNED_LENGTH = 65536;

    private Wire() {
    }

    /** The exact bytes that are signed. */
    public static byte[] encode(EndpointList list) {
        byte[] electionId = list.electionId().getBytes(StandardCharsets.UTF_8);
        Map<String, List<String>> byRole = list.byRole();

        int length = 1 + 8 + 2 + electionId.length + 2;
        for (Map.Entry<String, List<String>> entry : byRole.entrySet()) {
            length += 2 + entry.getKey().getBytes(StandardCharsets.UTF_8).length + 2;
            for (String endpoint : entry.getValue()) {
                length += 2 + endpoint.getBytes(StandardCharsets.UTF_8).length;
            }
        }
        if (length > MAX_SIGNED_LENGTH) {
            throw new IllegalArgumentException(
                    "encoded list is " + length + " bytes, over " + MAX_SIGNED_LENGTH);
        }

        ByteBuffer buffer = ByteBuffer.allocate(length);
        buffer.put(TAG);
        buffer.putLong(list.version());
        putShortPrefixed(buffer, electionId);
        buffer.putShort((short) byRole.size());
        // The iteration order of EndpointList.byRole() is canonical by
        // construction: roles ascending by UTF-8 bytes. Nothing re-sorts here,
        // so a bug in that ordering surfaces as a decode failure rather than
        // being quietly repaired on the way out.
        for (Map.Entry<String, List<String>> entry : byRole.entrySet()) {
            putShortPrefixed(buffer, entry.getKey().getBytes(StandardCharsets.UTF_8));
            buffer.putShort((short) entry.getValue().size());
            for (String endpoint : entry.getValue()) {
                putShortPrefixed(buffer, endpoint.getBytes(StandardCharsets.UTF_8));
            }
        }
        return buffer.array();
    }

    private static void putShortPrefixed(ByteBuffer buffer, byte[] raw) {
        buffer.putShort((short) raw.length);
        buffer.put(raw);
    }
}
