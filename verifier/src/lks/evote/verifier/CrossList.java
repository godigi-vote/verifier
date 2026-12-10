package lks.evote.verifier;

import java.math.BigInteger;
import java.util.List;

/**
 * The cross-list constraint -- docs/CROSS-LIST-PROOF.md, and NOT part of 1.91.
 *
 * WHAT IT PROVES, which no ElectionGuard proof does: a Latvian ballot carries a
 * ciphertext for every slot on every list, because a ballot whose shape depended
 * on the chosen list would leak it. ElectionGuard's own proofs show each
 * selection is 0 or 1 and each contest within its limit -- and never that the
 * marks and the one-hot list choice AGREE. This shows marks on a list exist only
 * if that list was chosen, without decrypting anything.
 *
 * A THIRD INDEPENDENT IMPLEMENTATION, for the reason the rest of this component
 * exists: tools/isolation.py compiles verifier/src ALONE, so this may not reach
 * crosslist/ or record/ and is written from the document instead. If the
 * document is wrong this is wrong with it -- but it cannot be wrong in the same
 * way by sharing a file.
 *
 * TWO THINGS THE DOCUMENT SAYS THAT THE PUBLISHED RECORD DOES NOT DO, and
 * getting either wrong produces a verifier that rejects every real ballot:
 *
 *   1. THE HASH IS 1.91's, NOT THE DOCUMENT'S. docs/CROSS-LIST-PROOF.md section
 *      5.2 specifies HMAC-SHA-256 with fixed-width 512/32-byte encodings,
 *      because the arithmetic is 2.1's. The published proofs use SPEC-1.91.md
 *      section 3's "|"-delimited minimal-hex SHA-256 -- record/README.md: "only
 *      the challenge hash and the serialisation are 1.91's" -- and the part list
 *      is longer than the document's, carrying H_E and K.
 *   2. THE LIST INDEX HASHES AS A GROUP ELEMENT, not as a counting integer. It
 *      goes in as a BigInteger, so index 0 is "00" and index 10 is "0A"; passing
 *      it as an Integer would encode "0" and "10" and silently produce a
 *      different digest. Section 3's two encodings for one number, in the one
 *      place it is easiest to get wrong.
 */
public final class CrossList {

    private CrossList() {
    }

    /**
     * The guard ciphertext, derived homomorphically from the ballot's own
     * selections -- docs/CROSS-LIST-PROOF.md section 3:
     *
     *   A = (alpha*)^(2n) * (product of the list's alphas)^(-1) mod p
     *   B = (beta*)^(2n)  * (product of the list's betas)^(-1)  mod p
     *
     * The starred pair is the ciphertext of the LIST selection itself; the product
     * runs over the 2n candidate selections of that list. The bound is 2n
     * because there are 2n selections each already proven to be 0 or 1.
     *
     * NOTHING IS TAKEN ON TRUST FROM THE PROOF FILE: the guard is recomputed
     * from the ballot, so a proof that carried its own A and B could not
     * substitute them. The published proof carries no group elements at all,
     * which is what makes that impossible rather than merely checked.
     */
    public static BigInteger[] guard(Group g, BigInteger listPad, BigInteger listData,
            List<BigInteger[]> selections) {
        BigInteger bound = BigInteger.valueOf(selections.size());
        BigInteger padProduct = BigInteger.ONE;
        BigInteger dataProduct = BigInteger.ONE;
        for (BigInteger[] ct : selections) {
            padProduct = g.mulP(padProduct, ct[0]);
            dataProduct = g.mulP(dataProduct, ct[1]);
        }
        BigInteger a = g.mulP(g.powP(listPad, bound), padProduct.modInverse(g.p));
        BigInteger b = g.mulP(g.powP(listData, bound), dataProduct.modInverse(g.p));
        return new BigInteger[] {a, b};
    }

    /**
     * The range proof over {0, 1, ..., 2n} -- section 7's (X.2) and (X.3).
     *
     * Every branch is recomputed from its own (c_j, v_j), and b_j's exponent
     * carries the branch index: w_j = (v_j - j*c_j) mod q. At j = 0 that is
     * v_0, which is why the selection proof of SPEC-1.91 section 7.1.2 looks
     * like this one's first two branches -- it IS this proof at 2n = 1.
     */
    public static BigInteger[] branches(Group g, BigInteger k, BigInteger a, BigInteger b,
            List<BigInteger> challenges, List<BigInteger> responses) {
        int branches = challenges.size();
        BigInteger[] out = new BigInteger[2 * branches];
        for (int j = 0; j < branches; j++) {
            BigInteger cj = challenges.get(j);
            BigInteger vj = responses.get(j);
            BigInteger wj = vj.subtract(BigInteger.valueOf(j).multiply(cj)).mod(g.q);
            out[2 * j] = g.mulP(g.powP(g.generator(), vj), g.powP(a, cj));
            out[2 * j + 1] = g.mulP(g.powP(k, wj), g.powP(b, cj));
        }
        return out;
    }

    /**
     * Section 7's (X.4), as the RECORD computes it rather than as the document
     * writes it -- see this class's comment, item 1. One hash call, not a fold.
     *
     *   c = H(q; "90", H_E, K, listIndex, A, B, a_0, b_0, ..., a_2n, b_2n)
     */
    public static BigInteger challenge(Group g, BigInteger extendedBaseHash, BigInteger k,
            int listIndex, BigInteger a, BigInteger b, BigInteger[] branchPairs) {
        return challenge("90", g, extendedBaseHash, k, listIndex, a, b, branchPairs);
    }

    /**
     * THE SAME HASH UNDER ANOTHER SEPARATOR -- the contest selection-limit
     * proof of verifier/SPEC-1.91.md section 6.2, built 2026-11-27 (question
     * 64). "90" is the cross-list guard's and "91" the contest limit's, and the
     * only reason there are two is that a proof made for one position must not
     * verify in the other.
     *
     * THE SEPARATOR IS A PARAMETER HERE AND IN record/CrossList, AND THE TWO
     * READINGS STAY SEPARATE: this class is written from the document and that
     * one is the producer. What they share is a separator string, which is the
     * one thing a document can state unambiguously.
     */
    public static BigInteger challenge(String separator, Group g, BigInteger extendedBaseHash,
            BigInteger k, int index, BigInteger a, BigInteger b, BigInteger[] branchPairs) {
        Object[] parts = new Object[6 + branchPairs.length];
        parts[0] = separator;
        parts[1] = extendedBaseHash;
        parts[2] = k;
        // A GROUP ELEMENT, NOT A COUNTING INTEGER -- see item 2 above.
        parts[3] = BigInteger.valueOf(index);
        parts[4] = a;
        parts[5] = b;
        System.arraycopy(branchPairs, 0, parts, 6, branchPairs.length);
        return Hash.of(g.q, parts);
    }

    /** Section 7's (X.0): the bound the proof's soundness rests on. */
    public static boolean boundFits(Group g, int twoN) {
        return BigInteger.valueOf(2L * twoN).compareTo(g.q) < 0;
    }
}
