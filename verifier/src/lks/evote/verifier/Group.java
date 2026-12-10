package lks.evote.verifier;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Map;

/**
 * The group, READ OUT OF THE RECORD AND CHECKED -- SPEC-1.91.md section 2.
 *
 * THIS CLASS HOLDS NO 4096-BIT LITERAL, and that is deliberate. A verifier that
 * carried its own copy of the parameters would be checking a record against a
 * number somebody typed into a verifier, and section 2 says why that is the
 * wrong shape: a specification that invites a reader to re-type a 1024-hex-digit
 * prime invites a transcription error.
 *
 * So the parameters come from the record's own constants.json, and four things
 * are checked instead:
 *
 *   1. THE PIN. SHA-256 over the four uppercase hex strings concatenated in the
 *      order large_prime, small_prime, cofactor, generator -- section 2's
 *      14DC7550... -- which says THESE ARE THE PARAMETERS THE SPECIFICATION
 *      DESCRIBES.
 *   2. THE IDENTITIES. p-1 == q*r and g^q == 1 mod p, which is the soundness
 *      check and the thing a pin cannot give.
 *   3. THE SHAPE. The bit lengths, because a record could carry a different
 *      group that happened to satisfy (2).
 *   4. THE PRIMALITY of p and q, which section 2 marked [UNVERIFIED] and said a
 *      real verifier should test.
 *
 * AND (4) IS A CHECK ON THE SPECIFICATION RATHER THAN ON THE RECORD, which an
 * earlier version of this comment got wrong and is worth getting right. (1) is
 * SHA-256 over the exact hex strings, so THE PIN ADMITS EXACTLY ONE PARAMETER
 * SET: a record carrying a composite p is refused at the pin and never reaches
 * requirePrimes at all. What (4) establishes is therefore that SECTION 2's OWN
 * PINNED NUMBERS are primes -- a fact about the document, tested here because
 * this is the only place in the program those numbers are in hand. It is not a
 * property of the record being checked, and claiming it caught a composite
 * modulus in a record would be false.
 *
 * It is still worth paying for. Section 2 asserts primality and nothing in this
 * repository tested it; "a real verifier should test it" is section 2's own
 * sentence, and an untested assertion in a specification is exactly what this
 * document keeps finding in other people's.
 *
 * WHAT IS NOT CHECKED, said rather than left to be assumed: that r is of any
 * particular form. Section 2 claims nothing about the cofactor beyond
 * p-1 == q*r, which (2) already checks.
 */
public final class Group {

    /** SPEC-1.91.md section 2's pin, and the only constant of its kind here. */
    public static final String PIN =
            "14DC75506AC200B8A93BE482950755BE93BBD59BD68860D7A2A6663460900BBB";

    /**
     * Certainty passed to BigInteger.isProbablePrime, and NOT a 2^-128 bound.
     *
     * MEASURED ON THIS JDK, because the number is easy to misread: the JDK
     * CLAMPS the round count by bit length, so a 4096-bit candidate gets TWO
     * Miller-Rabin rounds plus one Lucas-Lehmer whether this says 2 or 1024,
     * and a 256-bit one gets fifteen plus Lucas-Lehmer. Certainty 2 and
     * certainty 1024 cost the same to within noise; certainty 0 or negative
     * returns true instantly, which is why requirePrimes refuses those.
     *
     * SO THE HONEST STATEMENT IS BPSW, not a probability. Two random-base
     * Miller-Rabin rounds bound an ADVERSARIALLY chosen composite only at 2^-4,
     * and the Lucas-Lehmer step has no proven bound at all -- only the absence
     * of a known counterexample. That would be far too weak to report as "2^-k"
     * about an attacker's number, and it is overwhelming evidence about a FIXED
     * one. The pin fixes these parameters before this runs, which is the only
     * reason this certainty is enough: see (4) in the class comment.
     */
    public static final int PRIME_CERTAINTY = 128;

    public final BigInteger p;
    public final BigInteger q;
    public final BigInteger r;
    public final BigInteger g;

    private Group(BigInteger p, BigInteger q, BigInteger r, BigInteger g) {
        this.p = p;
        this.q = q;
        this.r = r;
        this.g = g;
    }

    /**
     * Reads constants.json and refuses anything that fails a check. Refusal is
     * an exception rather than a flag: a verifier that carried on with a group
     * it could not verify would report on arithmetic nobody can repeat.
     */
    public static Group from(Object constants) {
        Map<String, Object> c = Json.obj(constants, "constants.json");
        String ph = hex(c, "large_prime");
        String qh = hex(c, "small_prime");
        String rh = hex(c, "cofactor");
        String gh = hex(c, "generator");

        String pinned = sha256Hex(ph + qh + rh + gh);
        if (!pinned.equals(PIN)) {
            throw new IllegalStateException(
                    "THESE ARE NOT THE PARAMETERS THE SPECIFICATION DESCRIBES."
                            + " SPEC-1.91.md section 2 pins " + PIN + " and this record's"
                            + " constants hash to " + pinned);
        }
        BigInteger p = new BigInteger(ph, 16);
        BigInteger q = new BigInteger(qh, 16);
        BigInteger r = new BigInteger(rh, 16);
        BigInteger g = new BigInteger(gh, 16);

        if (!p.subtract(BigInteger.ONE).equals(q.multiply(r))) {
            throw new IllegalStateException("p-1 != q*r: this is not a group of the stated shape");
        }
        if (!g.modPow(q, p).equals(BigInteger.ONE)) {
            throw new IllegalStateException("g^q != 1 mod p: g does not generate the q-order subgroup");
        }
        if (p.bitLength() != 4096 || q.bitLength() != 256) {
            throw new IllegalStateException("p is " + p.bitLength() + " bits and q is "
                    + q.bitLength() + ": section 2 says 4096 and 256");
        }
        requirePrimes(p, q, PRIME_CERTAINTY);
        return new Group(p, q, r, g);
    }

    /**
     * SPEC-1.91.md section 2: p and q are PRIME. Throws if either is composite.
     *
     * PUBLIC AND TAKING ITS ARGUMENTS so VerifierTest can exercise the refusal
     * on small numbers in microseconds. Testing it through from() is not
     * possible without weakening the pin, and a check whose failure path never
     * runs is a check nobody has tested.
     *
     * q IS TESTED FIRST because it is 256 bits and p is 4096: a record carrying
     * a composite q is refused in microseconds rather than after the long test.
     */
    public static void requirePrimes(BigInteger p, BigInteger q, int certainty) {
        // BigInteger.isProbablePrime returns TRUE for certainty <= 0 without
        // testing anything, and TRUE for a negative argument because it ignores
        // the sign. Both would make this a check that cannot fail, which is the
        // one thing worse than not having it.
        if (certainty <= 0) {
            throw new IllegalArgumentException("certainty " + certainty + " disables the test:"
                    + " BigInteger.isProbablePrime answers true without testing anything");
        }
        if (p.signum() <= 0 || q.signum() <= 0) {
            throw new IllegalStateException("p and q must be positive and "
                    + (p.signum() <= 0 ? "p" : "q") + " is not: BigInteger.isProbablePrime"
                    + " ignores the sign and would call it prime");
        }
        if (!q.isProbablePrime(certainty)) {
            throw new IllegalStateException("q IS COMPOSITE: SPEC-1.91.md section 2 says"
                    + " q is prime, and Miller-Rabin says this one is not");
        }
        if (!p.isProbablePrime(certainty)) {
            throw new IllegalStateException("p IS COMPOSITE: SPEC-1.91.md section 2 says"
                    + " p is prime, and Miller-Rabin says this one is not");
        }
    }

    private static String hex(Map<String, Object> c, String key) {
        Object v = c.get(key);
        if (!(v instanceof String s) || s.isEmpty()) {
            throw new IllegalStateException("constants.json has no " + key);
        }
        String up = s.trim().toUpperCase(java.util.Locale.ROOT);
        if (!up.matches("[0-9A-F]+")) {
            throw new IllegalStateException(key + " is not hex");
        }
        return up;
    }

    /** SPEC-1.91.md section 2: 0 <= x < p and x^q mod p == 1. */
    public boolean isResidue(BigInteger x) {
        return x.signum() >= 0 && x.compareTo(p) < 0 && x.modPow(q, p).equals(BigInteger.ONE);
    }

    /** The public generator, for a caller recomputing a proof commitment. */
    public BigInteger generator() {
        return g;
    }

    public BigInteger mulP(BigInteger a, BigInteger b) {
        return a.multiply(b).mod(p);
    }

    public BigInteger powP(BigInteger base, BigInteger exp) {
        return base.modPow(exp, p);
    }

    static String sha256Hex(String utf8) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(utf8.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder(d.length * 2);
            for (byte b : d) {
                out.append(Character.forDigit((b >> 4) & 0xf, 16));
                out.append(Character.forDigit(b & 0xf, 16));
            }
            return out.toString().toUpperCase(java.util.Locale.ROOT);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The four fields in the pin's order, for a caller that wants to show them. */
    public List<Integer> bitLengths() {
        return List.of(p.bitLength(), q.bitLength(), r.bitLength(), g.bitLength());
    }
}
