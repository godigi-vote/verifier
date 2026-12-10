package lks.evote.log;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The log's own side: it holds the leaves, computes roots, and produces the
 * proofs of docs/LOG-SPEC.md sections 3 to 5.
 *
 * Nothing here is used to verify a proof. MerkleVerifier is deliberately
 * separate and shares no code with this class, because a verifier that borrows
 * the prover's arithmetic cannot detect the prover's mistakes -- which is the
 * reason the specification exists as a document and not as this file.
 *
 * Recomputation is from first principles on every call rather than cached. At a
 * national electorate's scale that is wasteful and it is also the version whose
 * correctness can be read off the specification, so the cache belongs in a
 * later increment with a test that it agrees with this one.
 */
public final class MerkleTree {

    private final List<byte[]> leafHashes = new ArrayList<>();

    /**
     * A tree over leaf hashes that are already known -- which is what a HASH
     * MIRROR holds and all it holds (README decision 57). Added 2026-11-19.
     *
     * The tree IS a function of its leaf hashes, so this constructs nothing new;
     * what it does is let a party that never saw a ballot serve the frontier of
     * section 6 for a chunk of them. A full mirror could use append() and a hash
     * mirror could not, and the whole point of decision 57 is that the cheap
     * tier is the one every voter talks to.
     *
     * It copies, and it refuses anything that is not a hash: a store that has
     * been truncated mid-line would otherwise become a tree with one short leaf
     * and a plausible wrong root.
     */
    public static MerkleTree overLeafHashes(List<byte[]> hashes) {
        MerkleTree tree = new MerkleTree();
        for (byte[] h : hashes) {
            if (h == null || h.length != Hashing.HASH_LENGTH) {
                throw new IllegalArgumentException(
                        "a leaf hash must be " + Hashing.HASH_LENGTH + " bytes");
            }
            tree.leafHashes.add(Arrays.copyOf(h, h.length));
        }
        return tree;
    }

    /** Appends a leaf and returns its index. */
    public int append(byte[] leafData) {
        leafHashes.add(Hashing.leafHash(leafData));
        return leafHashes.size() - 1;
    }

    public int size() {
        return leafHashes.size();
    }

    public byte[] leafHash(int index) {
        return leafHashes.get(index).clone();
    }

    /** {@code MTH(D[n])} for the whole tree. */
    public byte[] root() {
        return mth(0, leafHashes.size());
    }

    /** {@code MTH(D[0:n])} -- the root the tree had when it held n leaves. */
    public byte[] rootAt(int n) {
        requireRange(n);
        return mth(0, n);
    }

    /** {@code MTH(D[lo:hi])}. */
    private byte[] mth(int lo, int hi) {
        int n = hi - lo;
        if (n == 0) {
            return Hashing.emptyRoot();
        }
        if (n == 1) {
            return leafHashes.get(lo).clone();
        }
        int k = Hashing.largestPowerOfTwoBelow(n);
        return Hashing.nodeHash(mth(lo, lo + k), mth(lo + k, hi));
    }

    /**
     * {@code PATH(m, D[0:n])}. The sibling of the topmost split is last, as the
     * specification requires -- a verifier reads the list back to front.
     */
    public List<byte[]> inclusionPath(int m, int n) {
        requireRange(n);
        if (m < 0 || m >= n) {
            throw new IllegalArgumentException("leaf " + m + " is not in a tree of " + n);
        }
        List<byte[]> path = new ArrayList<>();
        path(m, 0, n, path);
        return path;
    }

    private void path(int m, int lo, int hi, List<byte[]> out) {
        int n = hi - lo;
        if (n == 1) {
            return;
        }
        int k = Hashing.largestPowerOfTwoBelow(n);
        if (m < k) {
            path(m, lo, lo + k, out);
            out.add(mth(lo + k, hi));
        } else {
            path(m - k, lo + k, hi, out);
            out.add(mth(lo, lo + k));
        }
    }

    /** {@code PROOF(m, D[0:n])} -- that the tree of n leaves extends the tree of m. */
    public List<byte[]> consistencyProof(int m, int n) {
        requireRange(n);
        if (m <= 0 || m > n) {
            throw new IllegalArgumentException("no consistency proof for m=" + m + ", n=" + n);
        }
        List<byte[]> proof = new ArrayList<>();
        subproof(m, 0, n, true, proof);
        return proof;
    }

    private void subproof(int m, int lo, int hi, boolean oldRootKnown, List<byte[]> out) {
        int n = hi - lo;
        if (m == n) {
            if (!oldRootKnown) {
                // The verifier does not already hold this subtree's hash, so send it.
                out.add(mth(lo, hi));
            }
            return;
        }
        int k = Hashing.largestPowerOfTwoBelow(n);
        if (m <= k) {
            subproof(m, lo, lo + k, oldRootKnown, out);
            out.add(mth(lo + k, hi));
        } else {
            subproof(m - k, lo + k, hi, false, out);
            out.add(mth(lo, lo + k));
        }
    }

    /**
     * {@code RANGE(lo, hi, D[0:n])} -- the sibling hashes a party that holds
     * only {@code D[lo:hi]} needs in order to rebuild {@code MTH(D[0:n])}.
     * docs/LOG-SPEC.md section 12, added 2026-11-19 for README decision 56.
     *
     * WHY THIS EXISTS AND WHY A PATH WOULD NOT DO. A client checking its own
     * receipt could ask for PATH(m, D[0:n]) and be answered in a few hundred
     * bytes -- and the question itself would tell the server which leaf that
     * client holds, which is a voter-to-ballot link at the network layer
     * (question 56.2). So the client asks for a RANGE it shares with everybody
     * else in it, and this is what makes the range checkable: without these
     * hashes a range proves nothing, because a root cannot be recomputed from a
     * subset of leaves.
     *
     * THE SET IS THE FRONTIER OF THE RANGE: every maximal subtree that lies
     * entirely OUTSIDE [lo, hi). A subtree entirely inside is omitted, because
     * the holder computes it from the leaves it already has. The walk is
     * pre-order, left before right, and MerkleVerifier.rootFromRange consumes
     * it in exactly that order -- the order is part of the format.
     *
     * SIZE: at most one subtree per level per edge, so at most about
     * 2*log2(n) hashes -- about 34 at a tree of ten million, near a kilobyte.
     * That is the whole cost of turning "the mirror says my hash is there" into
     * "the signed root requires my hash to be there".
     */
    public List<byte[]> rangeProof(int lo, int hi, int n) {
        requireRange(n);
        if (lo < 0 || hi > n || lo >= hi) {
            throw new IllegalArgumentException(
                    "range " + lo + ".." + hi + " is not a non-empty range inside 0.." + n);
        }
        List<byte[]> out = new ArrayList<>();
        rangeNodes(lo, hi, 0, n, out);
        return out;
    }

    private void rangeNodes(int lo, int hi, int a, int b, List<byte[]> out) {
        if (b <= lo || a >= hi) {
            // Entirely outside the range: the holder cannot compute it, so send it.
            out.add(mth(a, b));
            return;
        }
        if (a >= lo && b <= hi) {
            // Entirely inside: the holder has the leaves and computes it itself.
            return;
        }
        // A subtree of one leaf is always one of the two cases above, so by here
        // the node straddles an edge of the range and has at least two leaves.
        int k = Hashing.largestPowerOfTwoBelow(b - a);
        rangeNodes(lo, hi, a, a + k, out);
        rangeNodes(lo, hi, a + k, b, out);
    }

    private void requireRange(int n) {
        if (n < 0 || n > leafHashes.size()) {
            throw new IllegalArgumentException(
                    "tree size " + n + " outside 0.." + leafHashes.size());
        }
    }

    /** The leaf hashes, for a verifier that recomputes the root independently. */
    public List<byte[]> leafHashes() {
        List<byte[]> copy = new ArrayList<>(leafHashes.size());
        for (byte[] h : leafHashes) {
            copy.add(Arrays.copyOf(h, h.length));
        }
        return copy;
    }
}
