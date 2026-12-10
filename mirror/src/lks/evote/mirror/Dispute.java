package lks.evote.mirror;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import lks.evote.log.Hashing;
import lks.evote.log.SignedTreeHead;

/**
 * THE SURVIVING-SET PUBLICATION -- decision 55.3, and the piece README.md has
 * listed as missing since this component was built: "Diff computes the dispute
 * list; nothing publishes it yet."
 *
 * This is the publishing. {@link Diff} does the arithmetic and the adjudication;
 * this renders one file a voter can read and a third party can re-derive.
 *
 * WHAT MAKES IT CHECKABLE RATHER THAN TRUSTED, and it is the reason the file
 * carries no signature: A MIRROR SIGNS NOTHING -- decision 55.7. The authority
 * here is the head this file NAMES, whose root a witness quorum co-signed, plus
 * arithmetic anybody can repeat over the two copies. A signature from a mirror
 * would add a key to custody and nothing to the evidence.
 *
 * AND THE TIME IN IT IS THE LOG'S, NEVER THE MIRROR'S. The only timestamp
 * printed is the one inside the signed head. A mirror's own clock is a claim
 * about time that nothing co-signed, which is decision 53's rule applied one
 * tier down: a copy may say what it holds and never when it is.
 *
 * WHAT IT MUST NOT CONTAIN, and cannot: a voter. A leaf index and a
 * confirmation hash are public by construction -- the hash is what the voter
 * was handed and the index is where it sits -- and the link from either to a
 * person exists in no mirror. So this file is publishable without a disclosure
 * question, which is the one property that makes publishing it the remedy
 * rather than a second harm.
 *
 * THE SURVIVING SET IS THE COMPLEMENT AND IS DELIBERATELY NOT LISTED. Naming it
 * "the surviving-set publication" invites a file containing every surviving
 * leaf hash, which at election scale is the whole store again -- 32 bytes a leaf
 * -- to say what subtraction already says. The counts are here; the set is
 * `head.treeSize()` minus the disputed indices, and a reader with either copy
 * has it.
 */
public final class Dispute {

    /**
     * The shape of a disagreement, which is NOT the same question as who is
     * wrong -- {@link Diff.Verdict} answers that one.
     *
     * WHY IT IS COMPUTED AT ALL, and it is the finding that writing this file
     * produced. A copy that is simply BEHIND disputes every leaf it has not
     * reached yet, so a verbatim voter-facing list would tell everyone who
     * voted in the last minute to re-cast -- an electorate-wide alarm with a
     * benign cause, which is exactly the false-alarm asymmetry decision 55.4
     * weighs. A copy that has LOST or ALTERED a leaf in the middle of its range
     * is a different event with the same verdict.
     *
     * So the shape is published beside the verdict, and WHAT TO DO WITH IT IS
     * THE OPERATOR'S: this class refuses to suppress a list on its own, because
     * a mirror deciding which disputes voters hear about is the shape of the
     * problem the tier exists to prevent.
     */
    public enum Shape {
        /** Nothing is disputed. */
        NONE,
        /**
         * Every disputed index is at the END of a copy's range and missing
         * rather than different: the signature of a copy that is behind.
         */
        TAIL_ONLY,
        /** At least one disputed index is inside a copy's range. */
        INTERIOR
    }

    private Dispute() {
    }

    /** NONE, TAIL_ONLY or INTERIOR -- see {@link Shape}. */
    public static Shape shape(List<Diff.Disputed> disputed, int firstSize, int secondSize) {
        if (disputed.isEmpty()) {
            return Shape.NONE;
        }
        for (Diff.Disputed d : disputed) {
            boolean missingFromFirst = d.first() == null;
            boolean missingFromSecond = d.second() == null;
            if (!missingFromFirst && !missingFromSecond) {
                return Shape.INTERIOR;      // both hold a leaf and they differ
            }
            // A missing leaf inside the range a copy claims to hold is a LOSS,
            // not a lag, and the two must not be reported as one thing.
            if (missingFromFirst && d.leafIndex() < firstSize) {
                return Shape.INTERIOR;
            }
            if (missingFromSecond && d.leafIndex() < secondSize) {
                return Shape.INTERIOR;
            }
        }
        return Shape.TAIL_ONLY;
    }

    /**
     * The artifact, as text.
     *
     * The field format is the one every published file in this project uses --
     * "key value", one per line, comments with #, so that a reader needs no
     * parser and `grep` is a tool. The disputed lines are machine-readable in
     * the same way: a client looking for its own receipt matches on
     * "leaf=<index>" and compares the hash it holds.
     */
    public static String render(Diff.Result result, SignedTreeHead head,
            String firstName, int firstSize, String secondName, int secondSize) {
        Shape shape = shape(result.disputed(), firstSize, secondSize);
        StringBuilder out = new StringBuilder();
        out.append("# THE DISPUTE LIST between two copies of the log -- decision 55.3.\n");
        out.append("#\n");
        out.append("# IF YOUR RECEIPT'S LEAF INDEX IS LISTED BELOW: RE-CAST while the digital\n");
        out.append("# channel is open. That is decision 55.4 and it is the whole remedy. IT DOES\n");
        out.append("# NOT MEAN YOUR BALLOT IS GONE -- a copy that is thirty seconds behind\n");
        out.append("# produces this file too. Re-casting costs one more cast and nothing else:\n");
        out.append("# the later ballot supersedes the earlier by log index, so if the first one\n");
        out.append("# was fine the outcome is identical. GO IN PERSON ONLY if the digital\n");
        out.append("# channel has closed or the retry itself fails -- an in-person ballot\n");
        out.append("# SUPERSEDES your digital one and would erase a vote that may be sound.\n");
        out.append("#\n");
        out.append("# THIS FILE CARRIES NO SIGNATURE AND NEEDS NONE. A mirror signs nothing\n");
        out.append("# (decision 55.7). Its authority is the head named below -- whose root a\n");
        out.append("# witness quorum co-signed -- plus arithmetic anybody can repeat over the\n");
        out.append("# two copies. Re-derive it with lks.evote.mirror.Diff and believe that.\n");
        out.append("#\n");
        out.append("# THE TIME BELOW IS THE LOG'S, out of the signed head. A mirror's own clock\n");
        out.append("# is a claim nothing co-signed, so none is printed.\n");
        out.append("#\n");
        out.append("# IT NAMES NO VOTER AND CANNOT. A leaf index and a confirmation hash are\n");
        out.append("# public; the link from either to a person is in no mirror.\n");
        out.append("#\n");
        out.append("# THE SURVIVING SET IS THE COMPLEMENT and is not listed: it is every index\n");
        out.append("# below the head's tree size that is absent from the lines below, and a\n");
        out.append("# reader holding either copy has it without being handed it again.\n");
        out.append("verdict ").append(result.verdict()).append('\n');
        out.append("verdict_why ").append(result.why()).append('\n');
        out.append("shape ").append(shape).append('\n');
        out.append("shape_means ").append(switch (shape) {
            case NONE -> "nothing is disputed";
            case TAIL_ONLY -> "every disputed index is past the end of one copy, which is what a "
                    + "copy that is BEHIND looks like. Publishing this to voters raises an "
                    + "electorate-wide alarm for a cause that may be benign -- decision 55.4's "
                    + "asymmetry -- and whether to publish it IS THE OPERATOR'S CALL, not this "
                    + "program's";
            case INTERIOR -> "at least one disputed index is INSIDE a copy's own range: a leaf it "
                    + "claims to hold and does not, or two copies holding different leaves at one "
                    + "index. That is loss or alteration rather than lag";
        }).append('\n');
        out.append("head_tree_size ").append(head.treeSize()).append('\n');
        out.append("head_timestamp_millis ").append(head.timestampMillis()).append('\n');
        out.append("head_root_hash ").append(hex(head.rootHash())).append('\n');
        out.append("first_copy ").append(firstName).append('\n');
        out.append("first_copy_leaves ").append(firstSize).append('\n');
        out.append("second_copy ").append(secondName).append('\n');
        out.append("second_copy_leaves ").append(secondSize).append('\n');
        out.append("disputed_count ").append(result.disputed().size()).append('\n');
        int missing = 0;
        int different = 0;
        for (Diff.Disputed d : result.disputed()) {
            if (d.first() == null || d.second() == null) {
                missing++;
            } else {
                different++;
            }
        }
        out.append("disputed_missing ").append(missing).append('\n');
        out.append("disputed_different ").append(different).append('\n');
        out.append("surviving_count ").append(head.treeSize() - result.disputed().size())
                .append('\n');
        out.append("#\n");
        out.append("# One line per disputed leaf. MISSING means that copy does not hold a leaf\n");
        out.append("# at that index at all.\n");
        for (Diff.Disputed d : result.disputed()) {
            out.append("disputed leaf=").append(d.leafIndex())
                    .append(" first=").append(d.first() == null ? "MISSING" : hex(d.first()))
                    .append(" second=").append(d.second() == null ? "MISSING" : hex(d.second()))
                    .append('\n');
        }
        return out.toString();
    }

    private static String hex(byte[] bytes) {
        return Hashing.hex(bytes).toUpperCase(Locale.ROOT);
    }

    /**
     * {@code Dispute <storeA> <storeB> <chunkOrHeadFile> <out.txt>}
     *
     * Exit status is {@link Diff}'s, for the same reason: 0 when the copies
     * agree, 1 when one of them is wrong, 2 when nothing could be attributed --
     * so "inconclusive" is never silently a success. The file is written in
     * every case INCLUDING agreement, because "we compared them and they agree"
     * is a publishable fact and its absence is not.
     */
    public static void main(String[] args) throws IOException {
        if (args.length < 4) {
            System.err.println("usage: Dispute <storeA> <storeB> <chunkOrHeadFile> <out.txt>");
            System.exit(2);
        }
        List<byte[]> a = HashStore.read(Path.of(args[0]));
        List<byte[]> b = HashStore.read(Path.of(args[1]));
        Chunk chunk = Chunk.read(Path.of(args[2]));
        if (chunk == null) {
            System.err.println("could not read a head from " + args[2]);
            System.exit(2);
        }
        Diff.Result result = Diff.compare(a, b, chunk.head());
        String text = render(result, chunk.head(), args[0], a.size(), args[1], b.size());
        Path out = Path.of(args[3]);
        Files.writeString(out, text, StandardCharsets.UTF_8);
        System.out.println("wrote " + out.toAbsolutePath());
        System.out.println(result.verdict() + " / " + shape(result.disputed(), a.size(), b.size())
                + " -- " + result.disputed().size() + " leaves in dispute of "
                + chunk.head().treeSize());
        System.exit(switch (result.verdict()) {
            case AGREE -> 0;
            case SECOND_IS_WRONG, FIRST_IS_WRONG, LOG_EQUIVOCATED -> 1;
            case NEITHER_IS_THE_SIGNED_TREE -> 2;
        });
    }
}
