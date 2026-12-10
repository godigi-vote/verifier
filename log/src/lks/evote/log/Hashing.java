package lks.evote.log;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * The hash construction of docs/LOG-SPEC.md section 2, which is RFC 6962's.
 *
 * The prefix bytes are not decoration: without them a leaf could be presented
 * as an interior node, which is the second-preimage attack the domain
 * separation exists to prevent.
 */
public final class Hashing {

    public static final int HASH_LENGTH = 32;

    private Hashing() {
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is mandatory in every Java SE implementation.
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** {@code H()} -- the root of the empty tree. */
    public static byte[] emptyRoot() {
        return sha256().digest();
    }

    /** {@code H(0x00 || data)}. */
    public static byte[] leafHash(byte[] data) {
        MessageDigest digest = sha256();
        digest.update((byte) 0x00);
        digest.update(data);
        return digest.digest();
    }

    /** {@code H(0x01 || left || right)}. */
    public static byte[] nodeHash(byte[] left, byte[] right) {
        requireHash(left);
        requireHash(right);
        MessageDigest digest = sha256();
        digest.update((byte) 0x01);
        digest.update(left);
        digest.update(right);
        return digest.digest();
    }

    /**
     * The largest power of two strictly below {@code n}, which is the split
     * point of every node in the tree.
     */
    public static int largestPowerOfTwoBelow(int n) {
        if (n < 2) {
            throw new IllegalArgumentException("no power of two below " + n);
        }
        return Integer.highestOneBit(n - 1);
    }

    static void requireHash(byte[] h) {
        if (h == null || h.length != HASH_LENGTH) {
            throw new IllegalArgumentException("expected a " + HASH_LENGTH + "-byte hash");
        }
    }

    public static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(Character.forDigit((b >> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    public static byte[] unhex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
