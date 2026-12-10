package lks.evote.log;

import java.security.MessageDigest;
import java.util.List;

/**
 * Verification, from docs/LOG-SPEC.md sections 4.1 and 5.1.
 *
 * This class never sees a MerkleTree. It is given a leaf hash, an index, a tree
 * size, a proof and the roots it expects, and nothing else -- which is the
 * situation a third party is in, and the only situation in which a proof means
 * anything.
 *
 * The recursion mirrors the specification's own definition rather than the
 * faster iterative bit-twiddling form. That is deliberate: the shape of the
 * code should be readable against the document it implements, and the document
 * is what someone else will write their verifier from.
 */
public final class MerkleVerifier {

    private MerkleVerifier() {
    }

    /** True if {@code path} proves {@code leafHash} is leaf {@code m} of the tree with {@code root}. */
    public static boolean verifyInclusion(
            byte[] leafHash, int m, int n, List<byte[]> path, byte[] root) {
        if (leafHash == null || root == null || path == null) {
            return false;
        }
        if (n <= 0 || m < 0 || m >= n) {
            return false;
        }
        if (leafHash.length != Hashing.HASH_LENGTH || root.length != Hashing.HASH_LENGTH) {
            return false;
        }
        for (byte[] step : path) {
            if (step == null || step.length != Hashing.HASH_LENGTH) {
                return false;
            }
        }
        int[] pos = {path.size() - 1};
        byte[] computed;
        try {
            computed = recompute(leafHash, m, n, path, pos);
        } catch (IndexOutOfBoundsException tooShort) {
            return false;
        }
        // A path of the wrong length is a failure, not merely a different root.
        if (pos[0] != -1) {
            return false;
        }
        return MessageDigest.isEqual(computed, root);
    }

    private static byte[] recompute(byte[] leafHash, int m, int n, List<byte[]> path, int[] pos) {
        if (n == 1) {
            return leafHash;
        }
        int k = Hashing.largestPowerOfTwoBelow(n);
        byte[] sibling = path.get(pos[0]--);
        if (m < k) {
            return Hashing.nodeHash(recompute(leafHash, m, k, path, pos), sibling);
        }
        return Hashing.nodeHash(sibling, recompute(leafHash, m - k, n - k, path, pos));
    }

    /**
     * True if {@code proof} shows the tree of {@code n} leaves with
     * {@code newRoot} extends the tree of {@code m} leaves with {@code oldRoot}
     * without altering it.
     */
    public static boolean verifyConsistency(
            int m, int n, List<byte[]> proof, byte[] oldRoot, byte[] newRoot) {
        if (proof == null || oldRoot == null || newRoot == null) {
            return false;
        }
        if (m <= 0 || n <= 0 || m > n) {
            return false;
        }
        if (oldRoot.length != Hashing.HASH_LENGTH || newRoot.length != Hashing.HASH_LENGTH) {
            return false;
        }
        for (byte[] step : proof) {
            if (step == null || step.length != Hashing.HASH_LENGTH) {
                return false;
            }
        }
        if (m == n) {
            // Nothing was appended, so the roots must simply agree and no proof is owed.
            return proof.isEmpty() && MessageDigest.isEqual(oldRoot, newRoot);
        }
        int[] pos = {proof.size() - 1};
        byte[][] roots;
        try {
            roots = sub(m, n, proof, pos, true, oldRoot);
        } catch (IndexOutOfBoundsException tooShort) {
            return false;
        }
        if (pos[0] != -1) {
            return false;
        }
        return MessageDigest.isEqual(roots[0], oldRoot)
                && MessageDigest.isEqual(roots[1], newRoot);
    }

    /** Returns {old, new} for the subtree of n leaves whose first m are the old tree. */
    private static byte[][] sub(
            int m, int n, List<byte[]> proof, int[] pos, boolean oldRootKnown, byte[] oldRoot) {
        if (m == n) {
            if (oldRootKnown) {
                return new byte[][] {oldRoot, oldRoot};
            }
            byte[] h = proof.get(pos[0]--);
            return new byte[][] {h, h};
        }
        int k = Hashing.largestPowerOfTwoBelow(n);
        byte[] sibling = proof.get(pos[0]--);
        if (m <= k) {
            byte[][] inner = sub(m, k, proof, pos, oldRootKnown, oldRoot);
            return new byte[][] {inner[0], Hashing.nodeHash(inner[1], sibling)};
        }
        byte[][] inner = sub(m - k, n - k, proof, pos, false, oldRoot);
        return new byte[][] {
            Hashing.nodeHash(sibling, inner[0]), Hashing.nodeHash(sibling, inner[1])
        };
    }

    /**
     * True if {@code rangeLeafHashes} are leaves {@code lo}..{@code lo+size} of
     * the tree of {@code n} leaves whose root is {@code root}, given the
     * frontier hashes of docs/LOG-SPEC.md section 12.
     *
     * THIS IS THE CHECK A VOTER'S CLIENT RUNS (README decision 56). It is given
     * a chunk of leaf hashes, the frontier that surrounds it, the tree size and
     * the root out of a head the client holds a key for -- and nothing else. In
     * particular it is NOT given an inclusion path for the leaf it cares about,
     * because asking for one would name that leaf to whoever answered.
     *
     * A client then finds its own confirmation hash in the chunk by looking,
     * which is a comparison over bytes it already holds and tells nobody
     * anything. Membership of the chunk plus this verdict is inclusion in the
     * signed tree; membership of the chunk alone is only the server's word.
     */
    public static boolean verifyRange(int lo, List<byte[]> rangeLeafHashes, int n,
            List<byte[]> frontier, byte[] root) {
        byte[] computed = rootFromRange(lo, rangeLeafHashes, n, frontier);
        return computed != null && root != null && root.length == Hashing.HASH_LENGTH
                && MessageDigest.isEqual(computed, root);
    }

    /**
     * {@code MTH(D[0:n])} rebuilt from the range and its frontier, or null if
     * the inputs are not a well-formed range proof. Null rather than an
     * exception, because a malformed answer from a mirror is an ordinary event
     * and the caller's next move is the next address, not a stack trace.
     */
    public static byte[] rootFromRange(int lo, List<byte[]> rangeLeafHashes, int n,
            List<byte[]> frontier) {
        if (rangeLeafHashes == null || frontier == null) {
            return null;
        }
        int size = rangeLeafHashes.size();
        if (n <= 0 || lo < 0 || size <= 0 || lo + size > n) {
            return null;
        }
        for (byte[] h : rangeLeafHashes) {
            if (h == null || h.length != Hashing.HASH_LENGTH) {
                return null;
            }
        }
        for (byte[] h : frontier) {
            if (h == null || h.length != Hashing.HASH_LENGTH) {
                return null;
            }
        }
        int[] pos = {0};
        byte[] computed;
        try {
            computed = range(lo, lo + size, 0, n, rangeLeafHashes, lo, frontier, pos);
        } catch (IndexOutOfBoundsException tooShort) {
            return null;
        }
        // A frontier with hashes left over is a failure and not merely a
        // different root: it means the walk this verifier did and the walk the
        // server did were not the same walk, and agreeing by luck on the root
        // would be worse than disagreeing.
        if (pos[0] != frontier.size()) {
            return null;
        }
        return computed;
    }

    /**
     * The same descent MerkleTree.rangeNodes makes, written out independently
     * -- which is this class's whole discipline. Where the prover EMITS a
     * subtree that lies outside the range, this CONSUMES one; where the prover
     * omits a subtree that lies inside, this computes it from the leaves the
     * caller holds.
     */
    private static byte[] range(int lo, int hi, int a, int b, List<byte[]> leaves,
            int leafBase, List<byte[]> frontier, int[] pos) {
        if (b <= lo || a >= hi) {
            return frontier.get(pos[0]++);
        }
        if (a >= lo && b <= hi) {
            return mth(leaves, a - leafBase, b - leafBase);
        }
        int k = Hashing.largestPowerOfTwoBelow(b - a);
        byte[] left = range(lo, hi, a, a + k, leaves, leafBase, frontier, pos);
        byte[] right = range(lo, hi, a + k, b, leaves, leafBase, frontier, pos);
        return Hashing.nodeHash(left, right);
    }

    /**
     * Recomputes the root from the published leaves, which is what a verifier
     * does in step 2 of the specification's section 8. It takes leaf hashes
     * rather than a tree so that nothing of the log's own code is involved.
     */
    public static byte[] rootFromLeafHashes(List<byte[]> leafHashes) {
        return mth(leafHashes, 0, leafHashes.size());
    }

    private static byte[] mth(List<byte[]> leaves, int lo, int hi) {
        int n = hi - lo;
        if (n == 0) {
            return Hashing.emptyRoot();
        }
        if (n == 1) {
            return leaves.get(lo);
        }
        int k = Hashing.largestPowerOfTwoBelow(n);
        return Hashing.nodeHash(mth(leaves, lo, lo + k), mth(leaves, lo + k, hi));
    }
}
