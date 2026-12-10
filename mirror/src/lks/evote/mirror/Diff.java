package lks.evote.mirror;

import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleVerifier;
import lks.evote.log.SignedTreeHead;

/**
 * THE DIFF BETWEEN COPIES -- README decision 55.3, Karlis' own form: "if we have
 * double-log, and the quorum mechanism, then we could find a list of receipts
 * that are in one log, and are absent in the other. so this diff is something we
 * may list."
 *
 * AND IT IS NOT THE SPLIT VIEW §6.4 FORBIDS. §6.4 rules out two WRITERS, because
 * two writable replicas are two trees. A mirror signs nothing, so one writer
 * with N mirrors has exactly one tree and two mirrors disagreeing means one of
 * them is behind or has lost data. This program is the thing that says which.
 *
 * WHAT ADJUDICATES IS NOT A MAJORITY. Decision 55.7: every copy is checked
 * against a root a quorum of WITNESSES co-signed, so a mirror is never believed
 * on its word -- not even a unanimous set of them, because all of them could be
 * wrong and the root would still convict them. That is why the mirror count is a
 * replication factor and not a quorum, and it is why this class takes a head
 * rather than a vote.
 *
 * IT REFUSES TO ATTRIBUTE WHEN THE EVIDENCE IS AMBIGUOUS, which is the same
 * discipline the witness drift attribution applies and CheckArchive applies when
 * it prints NOT CHECKED. A program that named the likelier party would be
 * guessing in a document somebody quotes.
 */
public final class Diff {

    /** What a diff established, and only two of these name a culprit. */
    public enum Verdict {
        /** Both copies rebuild the signed root. Nothing is missing from either. */
        AGREE,
        /** The first copy rebuilds the signed root and the second does not. */
        SECOND_IS_WRONG,
        /** The second copy rebuilds the signed root and the first does not. */
        FIRST_IS_WRONG,
        /**
         * NEITHER copy rebuilds the signed root. This attributes nothing: it is
         * consistent with both mirrors being lossy AND with the head being a
         * head no honest mirror ever held.
         */
        NEITHER_IS_THE_SIGNED_TREE,
        /**
         * Two heads at one tree size with different roots: the LOG showed two
         * trees. Not a mirror's failure at all, and the thing witness/ exists
         * to catch.
         */
        LOG_EQUIVOCATED
    }

    /** One leaf the two copies disagree about -- a "receipt in dispute". */
    public record Disputed(int leafIndex, byte[] first, byte[] second) {

        /** Null where a copy simply does not reach this index. */
        public String describe() {
            return "leaf " + leafIndex
                    + " first=" + (first == null ? "MISSING" : Hashing.hex(first))
                    + " second=" + (second == null ? "MISSING" : Hashing.hex(second));
        }
    }

    public record Result(Verdict verdict, List<Disputed> disputed, String why) {
    }

    private Diff() {
    }

    /**
     * Compares two copies against a head whose root a witness quorum co-signed.
     *
     * The head is the authority and the copies are the evidence. The caller is
     * responsible for having checked the head's signature and its
     * co-signatures; this class does the arithmetic over leaves, because a
     * second implementation of a signature check is what question 43 forbids.
     */
    public static Result compare(List<byte[]> first, List<byte[]> second, SignedTreeHead head) {
        int n = (int) head.treeSize();
        boolean firstOk = rebuilds(first, n, head.rootHash());
        boolean secondOk = rebuilds(second, n, head.rootHash());
        List<Disputed> disputed = disputed(first, second, n);
        if (firstOk && secondOk) {
            // Same root over the same size means the same leaves, so a dispute
            // list here would be a contradiction. Asserted rather than assumed.
            return new Result(Verdict.AGREE, List.of(),
                    disputed.isEmpty()
                            ? "both copies rebuild the signed root over " + n + " leaves"
                            : "CONTRADICTION: both copies rebuild the signed root and yet "
                                    + disputed.size() + " leaves differ, which cannot happen"
                                    + " unless this build is wrong");
        }
        if (firstOk) {
            return new Result(Verdict.SECOND_IS_WRONG, disputed,
                    "the first copy rebuilds the signed root and the second does not:"
                            + " the second is behind or has lost leaves");
        }
        if (secondOk) {
            return new Result(Verdict.FIRST_IS_WRONG, disputed,
                    "the second copy rebuilds the signed root and the first does not:"
                            + " the first is behind or has lost leaves");
        }
        return new Result(Verdict.NEITHER_IS_THE_SIGNED_TREE, disputed,
                "NEITHER copy rebuilds the signed root over " + n + " leaves."
                        + " This attributes nothing: it is consistent with both mirrors"
                        + " being lossy AND with a head no honest mirror ever held.");
    }

    /**
     * Two heads at one tree size with different roots. Separated from compare()
     * because it is a finding about the LOG and not about any copy, and because
     * a caller holding two heads has it without reading a single leaf.
     */
    public static Result equivocation(SignedTreeHead a, SignedTreeHead b) {
        if (!SignedTreeHead.isEquivocation(a, b)) {
            throw new IllegalArgumentException(
                    "these two heads are not an equivocation; use compare()");
        }
        return new Result(Verdict.LOG_EQUIVOCATED, List.of(),
                "two heads at tree size " + a.treeSize() + " with different roots:"
                        + " the log showed two trees, which is witness/'s case and not a mirror's");
    }

    /** True if the copy's first n leaves rebuild the expected root. */
    private static boolean rebuilds(List<byte[]> copy, int n, byte[] root) {
        if (copy == null || n < 0 || copy.size() < n) {
            return false;
        }
        byte[] computed = MerkleVerifier.rootFromLeafHashes(copy.subList(0, n));
        return MessageDigest.isEqual(computed, root);
    }

    /**
     * Every leaf index below n where the two copies differ, including where one
     * of them does not reach that far. THE LIST A VOTER CHECKS THEIR OWN RECEIPT
     * AGAINST -- and section 55.4 is what it means: a voter who finds their leaf
     * here RE-CASTS, and goes in person only if the channel has closed. It does
     * not mean their ballot is gone, which is why the word is "disputed".
     */
    public static List<Disputed> disputed(List<byte[]> first, List<byte[]> second, int n) {
        List<Disputed> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            byte[] a = first != null && i < first.size() ? first.get(i) : null;
            byte[] b = second != null && i < second.size() ? second.get(i) : null;
            if (a == null || b == null || !MessageDigest.isEqual(a, b)) {
                out.add(new Disputed(i, a, b));
            }
        }
        return out;
    }

    /**
     * Two hash stores and a head, and it prints the verdict and the dispute
     * list. Exit status is 0 when the copies agree, 1 when one of them is wrong
     * and 2 when nothing could be attributed -- so a caller can tell the three
     * apart without reading prose, and so that "inconclusive" is not silently a
     * success.
     */
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: Diff <storeA> <storeB> <chunkOrHeadFile>");
            System.err.println("  the head is read from a served chunk file,"
                    + " which is the form a mirror publishes one in");
            System.exit(2);
        }
        List<byte[]> a = HashStore.read(Path.of(args[0]));
        List<byte[]> b = HashStore.read(Path.of(args[1]));
        Chunk chunk = Chunk.read(Path.of(args[2]));
        if (chunk == null) {
            System.err.println("could not read a head from " + args[2]);
            System.exit(2);
        }
        Result result = compare(a, b, chunk.head());
        System.out.println(result.verdict() + " -- " + result.why());
        System.out.println(a.size() + " leaves in the first copy, " + b.size()
                + " in the second, head over " + chunk.head().treeSize());
        if (result.disputed().isEmpty()) {
            System.out.println("no leaves in dispute");
        } else {
            System.out.println(result.disputed().size()
                    + " leaves in dispute -- a voter who finds their own leaf index here"
                    + " RE-CASTS while the channel is open (decision 55.4);"
                    + " it does not mean their ballot is gone");
            for (Disputed d : result.disputed()) {
                System.out.println("  " + d.describe());
            }
        }
        System.exit(switch (result.verdict()) {
            case AGREE -> 0;
            case SECOND_IS_WRONG, FIRST_IS_WRONG, LOG_EQUIVOCATED -> 1;
            case NEITHER_IS_THE_SIGNED_TREE -> 2;
        });
    }
}
