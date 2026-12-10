package lks.evote.credential;

import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * EMSA-PSS encoding, RFC 8017 section 9.1.1, with SHA-256 and a 32-byte salt.
 *
 * WHY THIS IS HAND-WRITTEN when the JDK has RSASSA-PSS. A blind signature needs
 * the ENCODED message before the modular exponentiation, because what the
 * issuer exponentiates is that encoding multiplied by a blinding factor. No JCA
 * interface exposes the encoding step -- Signature.sign() does encode-then-
 * exponentiate as one operation -- so the encoding has to exist here.
 *
 * AND THE POINT OF MATCHING RFC 8017 EXACTLY is that the result is an ordinary
 * RSASSA-PSS signature. It is verified in this project by
 * java.security.Signature, which is code nobody here wrote: see
 * BlindSignature.verify. If this encoding were ours in any detail, the verifier
 * would have to be ours too, and a credential checked only by its own author's
 * code is worth much less.
 *
 * This is RFC 9474's RSABSSA construction (RSA Blind Signatures, IETF, 2023) in
 * its randomized variant. The variant matters: the salt is drawn by the voter's
 * device, so two credentials for the same key would not even be the same bytes.
 */
public final class Pss {

    public static final int H_LEN = 32;
    public static final int S_LEN = 32;

    private Pss() {
    }

    /**
     * EMSA-PSS-ENCODE. emBits is the modulus bit length minus one, which is what
     * RFC 8017 section 8.1.1 step 2a specifies and what the JDK's verifier
     * assumes when it recomputes this.
     */
    public static byte[] encode(byte[] message, int emBits, SecureRandom rand) {
        int emLen = (emBits + 7) / 8;
        if (emLen < H_LEN + S_LEN + 2) {
            throw new IllegalArgumentException("modulus too small for SHA-256 PSS with a 32-byte salt");
        }
        byte[] mHash = sha256(message);
        byte[] salt = new byte[S_LEN];
        rand.nextBytes(salt);

        // M' = eight zero bytes || mHash || salt, then H = SHA-256(M').
        byte[] mPrime = new byte[8 + H_LEN + S_LEN];
        System.arraycopy(mHash, 0, mPrime, 8, H_LEN);
        System.arraycopy(salt, 0, mPrime, 8 + H_LEN, S_LEN);
        byte[] h = sha256(mPrime);

        // DB = PS || 0x01 || salt, padded with zeros to emLen - hLen - 1.
        byte[] db = new byte[emLen - H_LEN - 1];
        db[db.length - S_LEN - 1] = 0x01;
        System.arraycopy(salt, 0, db, db.length - S_LEN, S_LEN);

        byte[] mask = mgf1(h, db.length);
        for (int i = 0; i < db.length; i++) {
            db[i] ^= mask[i];
        }
        // Clear the leftmost 8*emLen - emBits bits, so the encoded value is
        // always below the modulus.
        int clear = 8 * emLen - emBits;
        db[0] &= (byte) (0xFF >>> clear);

        byte[] em = new byte[emLen];
        System.arraycopy(db, 0, em, 0, db.length);
        System.arraycopy(h, 0, em, db.length, H_LEN);
        em[emLen - 1] = (byte) 0xBC;
        return em;
    }

    /** MGF1 with SHA-256, RFC 8017 appendix B.2.1. */
    private static byte[] mgf1(byte[] seed, int length) {
        byte[] out = new byte[length];
        byte[] counter = new byte[4];
        int filled = 0;
        for (int c = 0; filled < length; c++) {
            counter[0] = (byte) (c >>> 24);
            counter[1] = (byte) (c >>> 16);
            counter[2] = (byte) (c >>> 8);
            counter[3] = (byte) c;
            byte[] block = sha256(concat(seed, counter));
            int take = Math.min(block.length, length - filled);
            System.arraycopy(block, 0, out, filled, take);
            filled += take;
        }
        return out;
    }

    static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is mandatory in every JRE", e);
        }
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
