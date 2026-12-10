package lks.evote.verifier;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/**
 * The hash of SPEC-1.91.md section 3, written from the document.
 *
 * WRITTEN FROM THE DOCUMENT AND NOT FROM record/Eg.java, which is the only way
 * this class is worth having: if it were copied it would agree with the producer
 * by construction. Section 4's anchors are what tell the two apart, and
 * VerifierTest checks this implementation against them.
 *
 * AND SECTION 3.1 IS THE REASON THIS IS THE RISKIEST CLASS HERE: the
 * construction is in NO official specification. 1.1 defines H() as plain
 * SHA-256 over a bit string and specifies no delimiter, no type-dependent
 * encoding and no reduction; 2.0 and 2.1 replaced hashing with HMAC entirely.
 * So a reader who went to the official documents would implement something else
 * and verify nothing.
 */
public final class Hash {

    private Hash() {
    }

    /**
     * {@code H(modulus; a1..an) = SHA-256("|" + enc(a1) + "|" + ... + "|") mod modulus}.
     *
     * The element types are section 3's three: a group element as MINIMAL
     * uppercase hex, a counting integer as its decimal string, a string as its
     * own bytes. Anything else is refused rather than guessed at -- a silent
     * toString() here is the bug section 3 warns about.
     */
    public static BigInteger of(BigInteger modulus, Object... parts) {
        StringBuilder sb = new StringBuilder();
        for (Object part : parts) {
            sb.append('|');
            if (part instanceof BigInteger b) {
                sb.append(minimalHex(b));
            } else if (part instanceof Integer i) {
                sb.append(i.toString());
            } else if (part instanceof String s) {
                sb.append(s);
            } else {
                throw new IllegalArgumentException("section 3 defines three element types and "
                        + (part == null ? "null" : part.getClass().getSimpleName()) + " is none");
            }
        }
        sb.append('|');
        return new BigInteger(1, sha256(sb.toString())).mod(modulus);
    }

    /**
     * Section 3: minimal uppercase hex, left-padded with ONE "0" only if the hex
     * has odd length. NOT fixed width -- 1 is "01", 256 is "0100".
     */
    public static String minimalHex(BigInteger x) {
        String s = x.toString(16).toUpperCase(Locale.ROOT);
        return s.length() % 2 == 1 ? "0" + s : s;
    }

    static byte[] sha256(String utf8) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(utf8.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
