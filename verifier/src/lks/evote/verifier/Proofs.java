package lks.evote.verifier;

import java.math.BigInteger;

/**
 * The three proof constructions of SPEC-1.91.md section 7.1.
 *
 * WRITTEN FROM SECTION 7.1, which was written from our implementation
 * cross-checked against both third-party verifiers. That is the best provenance
 * available and it is not a specification: section 1.1 records that no 1.91
 * document exists, so where section 7.1 is wrong this class is wrong with it.
 *
 * SECTION 7.1.0 IS WHY THERE ARE NO "VERIFICATION EQUATIONS" FOR TWO OF THE
 * THREE. For the selection and decryption proofs both verifiers RECOMPUTE the
 * commitments from (c, v) and compare only the challenge hash -- the algebra is
 * enforced through the hash preimage. So those two methods recompute and hash,
 * and a method here that tested g^v == a directly would be checking something
 * neither verifier checks. Only the Schnorr proof has a standalone equation.
 *
 * AND THIS CLASS ALSO CHECKS WHAT NOBODY ELSE DOES. Section 7.1.6 lists seven
 * things a record carries that no verifier reads; the stored commitments
 * (items 1 and 2) are compared here against the recomputed ones, which is free
 * once the recomputation has happened, and the guardian key chain (items 3, 4
 * and 5) is checked in Verify. Those are reported separately from conformance,
 * because a record that fails them is still a record both third-party verifiers
 * accept -- and saying otherwise would be the overclaim this project guards
 * against.
 */
public final class Proofs {

    private Proofs() {
    }

    /** Section 7.1.5: the bound a clause should adopt, which AU-HC enforces. */
    public static boolean inZq(Group g, BigInteger x) {
        return x.signum() >= 0 && x.compareTo(g.q) < 0;
    }

    /**
     * SECTION 7.1.1, the Schnorr proof -- and the one with a standalone
     * equation.
     *
     * THE RESPONSE IS u + c*s HERE, which is the PLUS convention and the single
     * place 1.91 diverges from 2.0 (section 6.4). An implementer who picked one
     * convention consistently -- which is what care looks like -- would reject
     * every record this project produces.
     *
     * The challenge covers the two group elements and NOTHING ELSE: no base
     * hash, no domain tag, no guardian or coefficient index. Section 7.1.1.1 is
     * what that costs.
     */
    public static boolean schnorr(Group g, BigInteger publicKey, BigInteger commitment,
            BigInteger challenge, BigInteger response) {
        if (!challenge.equals(Hash.of(g.q, publicKey, commitment))) {
            return false;
        }
        // g^v == h * K^c mod p
        return g.powP(g.g, response).equals(g.mulP(commitment, g.powP(publicKey, challenge)));
    }

    /**
     * SECTION 7.1.2, the disjunctive selection proof.
     *
     * b1's EXPONENT IS v1 - c1 AND b0's IS v0, and that asymmetry is the
     * clause: it is what encodes "of 1" on the one branch. An implementation
     * that made the branches symmetric would be wrong in a way that still looks
     * tidy, so it is written out rather than factored together.
     *
     * Returns the recomputed commitments so the caller can compare them with
     * the stored ones -- section 7.1.6 item 1, which neither verifier does.
     */
    public static BigInteger[] selectionCommitments(Group g, BigInteger k,
            BigInteger alpha, BigInteger beta,
            BigInteger c0, BigInteger v0, BigInteger c1, BigInteger v1) {
        BigInteger a0 = g.mulP(g.powP(g.g, v0), g.powP(alpha, c0));
        BigInteger b0 = g.mulP(g.powP(k, v0), g.powP(beta, c0));
        BigInteger a1 = g.mulP(g.powP(g.g, v1), g.powP(alpha, c1));
        BigInteger w1 = v1.subtract(c1).mod(g.q);
        BigInteger b1 = g.mulP(g.powP(k, w1), g.powP(beta, c1));
        return new BigInteger[] {a0, b0, a1, b1};
    }

    /** Section 7.1.2's challenge: one string then eight group elements, in this order. */
    public static BigInteger selectionChallenge(Group g, BigInteger extendedBaseHash, BigInteger k,
            BigInteger alpha, BigInteger beta, BigInteger[] commitments) {
        return Hash.of(g.q, "21", extendedBaseHash, k, alpha, beta,
                commitments[0], commitments[1], commitments[2], commitments[3]);
    }

    /**
     * SECTION 7.1.3, threshold decryption -- and the challenge is an EIGHT-STEP
     * FOLD rather than one call.
     *
     * Section 6.4.1 item 2: 2.0 computes a single H(H_E; 0x30, K, A, B, a, b, M)
     * and an implementer reading 2.0 and writing one call produces a different
     * challenge even with the right sign and the right primitive. The fold is
     * 1.91's real convention -- our producer and MITRE's step 9C do it
     * independently, with MITRE's flat form sitting commented out.
     *
     * Each step hashes exactly two operands: the previous digest and one group
     * element. "30" is a string; everything folded after it is a group element.
     */
    public static BigInteger decryptionChallenge(Group g, BigInteger extendedBaseHash,
            BigInteger k, BigInteger alpha, BigInteger beta,
            BigInteger a, BigInteger b, BigInteger m) {
        BigInteger h = Hash.of(g.q, "30");
        for (BigInteger operand : new BigInteger[] {extendedBaseHash, k, alpha, beta, a, b, m}) {
            h = Hash.of(g.q, h, operand);
        }
        return h;
    }

    /**
     * Section 7.1.3's recomputation. M is DERIVED from the published beta and
     * the published encoded tally, never read from the record -- so the record's
     * own combined share is not what gets checked, which is section 7.1.6
     * item 2.
     */
    public static BigInteger derivedM(Group g, BigInteger beta, BigInteger encodedTally) {
        return g.mulP(beta, encodedTally.modInverse(g.p));
    }

    /** a = g^v * K^c, b = alpha^v * M^c -- returned for comparison with the stored pair. */
    public static BigInteger[] decryptionCommitments(Group g, BigInteger k, BigInteger alpha,
            BigInteger m, BigInteger challenge, BigInteger response) {
        BigInteger a = g.mulP(g.powP(g.g, response), g.powP(k, challenge));
        BigInteger b = g.mulP(g.powP(alpha, response), g.powP(m, challenge));
        return new BigInteger[] {a, b};
    }
}
