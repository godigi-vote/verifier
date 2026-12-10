package lks.evote.log;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Tests for the log. No test framework, because the implementation has no
 * dependencies and its tests should not introduce the first one.
 *
 * The anchor hashes in {@link #anchors()} were derived with sha256sum rather
 * than recalled, and are the same five values published in
 * docs/LOG-SPEC.md section 9 so an outside implementer can check their
 * primitives before trusting anything else.
 */
public final class LogTest {

    private static int checks = 0;
    private static int failures = 0;

    public static void main(String[] args) throws Exception {
        anchors();
        rootsOfSmallTrees();
        inclusionProofsForEveryLeaf();
        inclusionProofsRejectTampering();
        consistencyProofsForEveryPrefix();
        consistencyProofsRejectTampering();
        verifierRecomputesRootIndependently();
        treeHeadsSignAndVerify();
        acknowledgementsVerifyEndToEnd();
        rangeProofsForEveryRange();
        rangeOfTheWholeTreeNeedsNoFrontier();
        rangeProofsRejectTampering();
        aChunkPlusMembershipIsInclusion();

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the cases -------------------------------------------------------

    private static void anchors() {
        eq("empty root",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                Hashing.hex(Hashing.emptyRoot()));
        eq("leafHash of empty leaf",
                "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                Hashing.hex(Hashing.leafHash(new byte[0])));
        eq("leafHash d0",
                "c67f9ffe68e0761021341dd516428f42fbdea633731cbdada03bea6b84c652f7",
                Hashing.hex(Hashing.leafHash(bytes("d0"))));
        eq("leafHash d1",
                "49b717e4d6ecdd82f6f6648cf8f86fdf4a912600a4557398e1733186fa952c1d",
                Hashing.hex(Hashing.leafHash(bytes("d1"))));

        MerkleTree tree = new MerkleTree();
        tree.append(bytes("d0"));
        tree.append(bytes("d1"));
        eq("root of {d0,d1}",
                "46c78708413a23175f51faf1c22604bccb44482d553b45943b189130ea8221c8",
                Hashing.hex(tree.root()));
    }

    private static void rootsOfSmallTrees() {
        MerkleTree empty = new MerkleTree();
        ok("empty tree root is H()",
                Arrays.equals(empty.root(), Hashing.emptyRoot()));

        MerkleTree one = new MerkleTree();
        one.append(bytes("only"));
        ok("single-leaf root is its leaf hash",
                Arrays.equals(one.root(), Hashing.leafHash(bytes("only"))));

        // Left-fullness: a three-leaf tree splits 2/1, not 1/2.
        MerkleTree three = treeOf(3);
        byte[] left = Hashing.nodeHash(
                Hashing.leafHash(bytes("leaf-0")), Hashing.leafHash(bytes("leaf-1")));
        byte[] expected = Hashing.nodeHash(left, Hashing.leafHash(bytes("leaf-2")));
        ok("three-leaf tree is left-full", Arrays.equals(three.root(), expected));
    }

    private static void inclusionProofsForEveryLeaf() {
        for (int n = 1; n <= 33; n++) {
            MerkleTree tree = treeOf(n);
            byte[] root = tree.root();
            for (int m = 0; m < n; m++) {
                List<byte[]> path = tree.inclusionPath(m, n);
                ok("inclusion n=" + n + " m=" + m,
                        MerkleVerifier.verifyInclusion(tree.leafHash(m), m, n, path, root));
            }
        }
    }

    private static void inclusionProofsRejectTampering() {
        int n = 11;
        int m = 4;
        MerkleTree tree = treeOf(n);
        byte[] root = tree.root();
        byte[] leaf = tree.leafHash(m);
        List<byte[]> path = tree.inclusionPath(m, n);

        ok("rejects a flipped root",
                !MerkleVerifier.verifyInclusion(leaf, m, n, path, flip(root)));
        ok("rejects a flipped leaf",
                !MerkleVerifier.verifyInclusion(flip(leaf), m, n, path, root));
        ok("rejects a flipped path step",
                !MerkleVerifier.verifyInclusion(leaf, m, n, flipStep(path, 0), root));
        ok("rejects the wrong index",
                !MerkleVerifier.verifyInclusion(leaf, m + 1, n, path, root));
        ok("rejects a truncated path",
                !MerkleVerifier.verifyInclusion(leaf, m, n, path.subList(0, path.size() - 1), root));

        List<byte[]> tooLong = new ArrayList<>(path);
        tooLong.add(root.clone());
        ok("rejects an extended path",
                !MerkleVerifier.verifyInclusion(leaf, m, n, tooLong, root));

        ok("rejects an index outside the tree",
                !MerkleVerifier.verifyInclusion(leaf, n, n, path, root));
        ok("rejects a leaf of another tree",
                !MerkleVerifier.verifyInclusion(
                        Hashing.leafHash(bytes("not in the tree")), m, n, path, root));
    }

    private static void consistencyProofsForEveryPrefix() {
        for (int n = 1; n <= 33; n++) {
            MerkleTree tree = treeOf(n);
            byte[] newRoot = tree.root();
            for (int m = 1; m <= n; m++) {
                List<byte[]> proof = tree.consistencyProof(m, n);
                ok("consistency m=" + m + " n=" + n,
                        MerkleVerifier.verifyConsistency(
                                m, n, proof, tree.rootAt(m), newRoot));
            }
        }
    }

    private static void consistencyProofsRejectTampering() {
        int m = 5;
        int n = 13;
        MerkleTree tree = treeOf(n);
        List<byte[]> proof = tree.consistencyProof(m, n);
        byte[] oldRoot = tree.rootAt(m);
        byte[] newRoot = tree.root();

        ok("rejects a flipped old root",
                !MerkleVerifier.verifyConsistency(m, n, proof, flip(oldRoot), newRoot));
        ok("rejects a flipped new root",
                !MerkleVerifier.verifyConsistency(m, n, proof, oldRoot, flip(newRoot)));
        ok("rejects a flipped proof step",
                !MerkleVerifier.verifyConsistency(m, n, flipStep(proof, 0), oldRoot, newRoot));
        ok("rejects a truncated proof",
                !MerkleVerifier.verifyConsistency(
                        m, n, proof.subList(0, proof.size() - 1), oldRoot, newRoot));
        ok("rejects m=0",
                !MerkleVerifier.verifyConsistency(0, n, proof, oldRoot, newRoot));
        ok("rejects m>n",
                !MerkleVerifier.verifyConsistency(n + 1, n, proof, oldRoot, newRoot));

        // A tree that rewrote an earlier leaf must not be provably consistent.
        MerkleTree forked = treeOf(m - 1);
        forked.append(bytes("rewritten"));
        for (int i = m; i < n; i++) {
            forked.append(bytes("leaf-" + i));
        }
        ok("rejects a rewritten prefix",
                !MerkleVerifier.verifyConsistency(
                        m, n, forked.consistencyProof(m, n), oldRoot, forked.root()));

        ok("accepts m==n with an empty proof",
                MerkleVerifier.verifyConsistency(n, n, List.of(), newRoot, newRoot));
        ok("rejects m==n when the roots differ",
                !MerkleVerifier.verifyConsistency(n, n, List.of(), flip(newRoot), newRoot));
    }

    private static void verifierRecomputesRootIndependently() {
        for (int n : new int[] {1, 2, 3, 7, 8, 9, 16, 31}) {
            MerkleTree tree = treeOf(n);
            ok("verifier recomputes root for n=" + n,
                    Arrays.equals(
                            MerkleVerifier.rootFromLeafHashes(tree.leafHashes()), tree.root()));
        }
        ok("verifier recomputes the empty root",
                Arrays.equals(
                        MerkleVerifier.rootFromLeafHashes(List.of()), Hashing.emptyRoot()));
    }

    private static void treeHeadsSignAndVerify() throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        MerkleTree tree = treeOf(9);

        SignedTreeHead head = SignedTreeHead.sign(9, 1_762_000_000_000L, tree.root(), keys.getPrivate());
        ok("head verifies under its own key", head.verify(keys.getPublic()));
        ok("head fails under another key", !head.verify(other.getPublic()));
        eq("signed bytes are the specified length",
                String.valueOf(SignedTreeHead.SIGNED_LENGTH), String.valueOf(head.signedBytes().length));

        SignedTreeHead altered =
                new SignedTreeHead(9, 1_762_000_000_000L, flip(tree.root()), head.signature());
        ok("a head with a swapped root fails", !altered.verify(keys.getPublic()));

        SignedTreeHead sameSizeDifferentRoot =
                new SignedTreeHead(9, 1_762_000_000_001L, flip(tree.root()), null);
        ok("equivocation is detected",
                SignedTreeHead.isEquivocation(head, sameSizeDifferentRoot));
        ok("a head is not equivocation against itself",
                !SignedTreeHead.isEquivocation(head, head));

        boolean rejectedZero = false;
        try {
            new SignedTreeHead(0, 1L, tree.root(), null);
        } catch (IllegalArgumentException expected) {
            rejectedZero = true;
        }
        ok("a head over an empty tree is refused", rejectedZero);
    }

    private static void acknowledgementsVerifyEndToEnd() throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        TransparencyLog log = new TransparencyLog(keys);

        List<Acknowledgement> receipts = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            receipts.add(log.append(bytes("ballot-" + i), 1_762_000_000_000L + i));
        }

        for (int i = 0; i < receipts.size(); i++) {
            Acknowledgement receipt = receipts.get(i);
            ok("acknowledgement " + i + " verifies", receipt.verify(keys.getPublic()));
            ok("acknowledgement " + i + " fails under another key",
                    !receipt.verify(other.getPublic()));
            ok("acknowledgement " + i + " has the ballot's leaf hash",
                    Arrays.equals(
                            receipt.confirmationHash(), Hashing.leafHash(bytes("ballot-" + i))));
        }

        // The receipt issued at size i must still be checkable against the head
        // it was issued under, after the log has grown past it.
        Acknowledgement early = receipts.get(3);
        ok("an early acknowledgement still verifies after growth",
                early.verify(keys.getPublic()));

        // And the log stays consistent with every size it published.
        for (int m = 1; m <= log.size(); m++) {
            ok("log is consistent with its size " + m,
                    MerkleVerifier.verifyConsistency(
                            m, log.size(), log.consistencyProof(m),
                            log.rootAt(m), log.head(1L).rootHash()));
        }

        ok("a published root recomputes from the published leaves",
                Arrays.equals(
                        MerkleVerifier.rootFromLeafHashes(log.publishedLeafHashes()),
                        log.head(1L).rootHash()));
    }

    // ---- section 6: the chunk a client checks its receipt against --------

    /**
     * EXHAUSTIVE, because this is the arithmetic a voter's verification rests
     * on and the ranges that break Merkle code are the ragged ones -- a range
     * straddling the split of a tree whose size is not a power of two.
     */
    private static void rangeProofsForEveryRange() {
        for (int n = 1; n <= 24; n++) {
            MerkleTree tree = treeOf(n);
            byte[] root = tree.root();
            List<byte[]> all = tree.leafHashes();
            for (int lo = 0; lo < n; lo++) {
                for (int hi = lo + 1; hi <= n; hi++) {
                    List<byte[]> frontier = tree.rangeProof(lo, hi, n);
                    ok("range n=" + n + " [" + lo + "," + hi + ")",
                            MerkleVerifier.verifyRange(
                                    lo, all.subList(lo, hi), n, frontier, root));
                }
            }
        }
    }

    /**
     * The degenerate end of the format, and it is the one a reader should be
     * able to predict: a party holding every leaf needs nothing else, and must
     * reach the same root as the verifier's other entry point. If these two
     * ever disagree, one of them is wrong and the format is undecidable.
     */
    private static void rangeOfTheWholeTreeNeedsNoFrontier() {
        for (int n = 1; n <= 24; n++) {
            MerkleTree tree = treeOf(n);
            List<byte[]> frontier = tree.rangeProof(0, n, n);
            ok("whole tree n=" + n + " needs an empty frontier", frontier.isEmpty());
            ok("whole tree n=" + n + " agrees with rootFromLeafHashes",
                    Arrays.equals(
                            MerkleVerifier.rootFromRange(0, tree.leafHashes(), n, frontier),
                            MerkleVerifier.rootFromLeafHashes(tree.leafHashes())));
        }
    }

    /**
     * A mirror that serves wrong bytes must be caught HERE, in the client, on
     * every one of these -- which is why README decision 55.7 can say a mirror
     * cannot forge and only deny service.
     */
    private static void rangeProofsRejectTampering() {
        int n = 21;
        int lo = 6;
        int hi = 11;
        MerkleTree tree = treeOf(n);
        byte[] root = tree.root();
        List<byte[]> chunk = new ArrayList<>(tree.leafHashes().subList(lo, hi));
        List<byte[]> frontier = tree.rangeProof(lo, hi, n);

        ok("the untampered case passes, so the rejections below mean something",
                MerkleVerifier.verifyRange(lo, chunk, n, frontier, root));
        ok("rejects a flipped root",
                !MerkleVerifier.verifyRange(lo, chunk, n, frontier, flip(root)));
        List<byte[]> badChunk = new ArrayList<>(chunk);
        badChunk.set(2, flip(badChunk.get(2)));
        ok("rejects a flipped leaf inside the chunk",
                !MerkleVerifier.verifyRange(lo, badChunk, n, frontier, root));
        ok("rejects a flipped frontier hash",
                !MerkleVerifier.verifyRange(lo, chunk, n, flipStep(frontier, 0), root));
        List<byte[]> shortFrontier = new ArrayList<>(frontier);
        shortFrontier.remove(shortFrontier.size() - 1);
        ok("rejects a truncated frontier",
                !MerkleVerifier.verifyRange(lo, chunk, n, shortFrontier, root));
        List<byte[]> longFrontier = new ArrayList<>(frontier);
        longFrontier.add(new byte[Hashing.HASH_LENGTH]);
        ok("rejects a frontier with a hash left over",
                !MerkleVerifier.verifyRange(lo, chunk, n, longFrontier, root));
        ok("rejects the chunk offered at the wrong offset",
                !MerkleVerifier.verifyRange(lo + 1, chunk, n, frontier, root));
        ok("rejects a chunk that runs past the tree",
                !MerkleVerifier.verifyRange(n - 2, chunk, n, frontier, root));
        ok("rejects an empty chunk",
                !MerkleVerifier.verifyRange(lo, new ArrayList<byte[]>(), n, frontier, root));
        ok("rejects a chunk of leaves from another tree",
                !MerkleVerifier.verifyRange(
                        lo, treeOf(n).leafHashes().subList(lo + 1, hi + 1), n, frontier, root));
        // The frontier of a DIFFERENT range is the mistake a server makes by
        // off-by-one, and it must not be survivable.
        ok("rejects the frontier of a neighbouring range",
                !MerkleVerifier.verifyRange(lo, chunk, n, tree.rangeProof(lo + 1, hi + 1, n), root));
    }

    /**
     * THE PROPERTY QUESTION 56 ACTUALLY NEEDS, and it is the join between the
     * new primitive and the old one: if a chunk verifies against the signed
     * root AND a client finds its own confirmation hash in it, then that leaf
     * is in the signed tree -- which is what an inclusion path would have told
     * it, without naming the leaf to anybody.
     */
    private static void aChunkPlusMembershipIsInclusion() {
        int n = 19;
        MerkleTree tree = treeOf(n);
        byte[] root = tree.root();
        List<byte[]> all = tree.leafHashes();
        for (int lo = 0; lo + 5 <= n; lo++) {
            int hi = lo + 5;
            List<byte[]> chunk = all.subList(lo, hi);
            boolean chunkVerifies =
                    MerkleVerifier.verifyRange(lo, chunk, n, tree.rangeProof(lo, hi, n), root);
            for (int m = lo; m < hi; m++) {
                boolean found = false;
                for (byte[] h : chunk) {
                    if (Arrays.equals(h, tree.leafHash(m))) {
                        found = true;
                    }
                }
                boolean byPath = MerkleVerifier.verifyInclusion(
                        tree.leafHash(m), m, n, tree.inclusionPath(m, n), root);
                ok("chunk+membership agrees with an inclusion path for leaf " + m,
                        (chunkVerifies && found) == byPath);
            }
        }
    }

    // ---- helpers ---------------------------------------------------------

    private static MerkleTree treeOf(int n) {
        MerkleTree tree = new MerkleTree();
        for (int i = 0; i < n; i++) {
            tree.append(bytes("leaf-" + i));
        }
        return tree;
    }

    private static byte[] bytes(String s) {
        return s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    private static byte[] flip(byte[] in) {
        byte[] out = in.clone();
        out[0] ^= 0x01;
        return out;
    }

    private static List<byte[]> flipStep(List<byte[]> path, int index) {
        List<byte[]> out = new ArrayList<>(path);
        if (out.isEmpty()) {
            out.add(new byte[Hashing.HASH_LENGTH]);
            return out;
        }
        out.set(index, flip(out.get(index)));
        return out;
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }

    private static void eq(String what, String expected, String actual) {
        checks++;
        if (!expected.equals(actual)) {
            failures++;
            System.out.println("FAIL: " + what + "\n  expected " + expected + "\n  actual   " + actual);
        }
    }
}
