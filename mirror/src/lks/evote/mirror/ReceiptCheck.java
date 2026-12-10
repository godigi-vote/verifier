package lks.evote.mirror;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleVerifier;
import lks.evote.log.SignedTreeHead;

/**
 * THE CHECK A VOTER'S CLIENT RUNS FOR THEM -- README decision 56, and it is the
 * thing CheckArchive has always printed it could not assert: "NOT CHECKED: that
 * any of these reached a voter, or that a voter checked one. A receipt is a
 * remedy only if somebody holds it."
 *
 * There is no voting client and no phone (question 8), so this is the client's
 * half written as a program. It is not a stand-in for the arithmetic -- the
 * arithmetic is the real thing and lives in lks.evote.log.MerkleVerifier -- it
 * is a stand-in for the CALLER.
 *
 * WHAT IT IS GIVEN: a chunk as a mirror served it, the voter's own leaf index
 * and confirmation hash out of their receipt, and the log's public key -- which
 * THE-CAMPUS-RUN.md section 6.1 ships inside the APK and which is therefore NOT
 * fetched. Nothing else, and in particular no inclusion path: asking for one
 * would name the voter's leaf to whoever answered (question 56.2).
 *
 * WHAT IT RETURNS IS FIVE OUTCOMES AND ONLY ONE OF THEM IS ACTIONABLE, which is
 * the correctness requirement of README decision 55.7 in code: `cannot reach`
 * must never be reported as `receipt absent`. Four of these five mean *ask
 * somewhere else or later*; exactly one means *your ballot is not in the record*.
 * Collapsing them is how an offline mirror would manufacture a false alarm, and
 * section 55.4 is why that matters -- the end of a false alarm is a voter at a
 * polling station erasing a digital ballot that was fine.
 */
public final class ReceiptCheck {

    /** What a client learned, and whether the voter should be told anything. */
    public enum Outcome {
        /** The signed root requires this leaf. Say nothing to the voter. */
        INCLUDED(false),
        /**
         * The chunk verified, it covers this leaf, and the hash there is NOT
         * the receipt's. THE ONLY ACTIONABLE OUTCOME: the voter re-casts
         * (section 55.4), and goes in person only if the channel has closed.
         */
        ABSENT(true),
        /**
         * The head is over fewer leaves than this receipt's index, so this
         * mirror has not caught up. NOT actionable, and this is the outcome a
         * lagging mirror produces for a ballot cast seconds ago.
         */
        HEAD_TOO_OLD(false),
        /** The chunk does not cover this leaf. A wrong request, not a missing ballot. */
        WRONG_CHUNK(false),
        /**
         * Malformed, badly signed, or a frontier that does not rebuild the
         * root. The mirror's answer could not be checked at all, so it
         * establishes nothing -- try the next address.
         */
        UNUSABLE(false);

        private final boolean actionable;

        Outcome(boolean actionable) {
            this.actionable = actionable;
        }

        /** True only for ABSENT. A client may prompt the voter on this and nothing else. */
        public boolean actionable() {
            return actionable;
        }
    }

    private ReceiptCheck() {
    }

    /**
     * @param chunk            as a mirror served it, or null if none could be fetched
     * @param leafIndex        the voter's leaf index, from their own receipt
     * @param confirmationHash the voter's leaf hash, from their own receipt
     * @param logKey           the log's head-signing key, shipped in the client
     */
    public static Outcome check(
            Chunk chunk, int leafIndex, byte[] confirmationHash, PublicKey logKey) {
        // A mirror that could not be reached has told us nothing. This is the
        // case decision 55.7 names explicitly, and it is first so that it
        // cannot fall through into any other branch.
        if (chunk == null || confirmationHash == null || logKey == null
                || confirmationHash.length != Hashing.HASH_LENGTH || leafIndex < 0) {
            return Outcome.UNUSABLE;
        }
        SignedTreeHead head = chunk.head();
        // THE SIGNATURE FIRST, under a key that was not fetched. Everything
        // below is arithmetic over bytes this head commits to, so an unverified
        // head would make every later verdict a statement about nothing.
        if (!head.verify(logKey)) {
            return Outcome.UNUSABLE;
        }
        long n = head.treeSize();
        if (n > Integer.MAX_VALUE) {
            return Outcome.UNUSABLE;
        }
        if (leafIndex >= n) {
            // Not absent: this head is older than the ballot.
            return Outcome.HEAD_TOO_OLD;
        }
        int lo = chunk.firstLeaf();
        int size = chunk.leaves().size();
        if (leafIndex < lo || leafIndex >= lo + size) {
            return Outcome.WRONG_CHUNK;
        }
        // THE RANGE, against the root inside the head whose signature verified.
        // Without this, finding the hash in the chunk would be the mirror's word
        // (LOG-SPEC section 12, and section 56.4's correction).
        if (!MerkleVerifier.verifyRange(
                lo, chunk.leaves(), (int) n, chunk.frontier(), head.rootHash())) {
            return Outcome.UNUSABLE;
        }
        // AND ONLY NOW is a comparison meaningful. It is positional rather than
        // a search: the leaf at this index either is the voter's hash or the
        // tree contains a different leaf at the index their receipt names, and
        // the second of those is the omission publish/ exists to convict.
        byte[] atIndex = chunk.leaves().get(leafIndex - lo);
        return MessageDigest.isEqual(atIndex, confirmationHash)
                ? Outcome.INCLUDED
                : Outcome.ABSENT;
    }

    /**
     * What a client would say. Separated from check() so that the wording is
     * read against the outcome it belongs to, and so that no caller has to
     * invent a sentence for a verdict it does not understand.
     */
    public static String message(Outcome outcome) {
        return switch (outcome) {
            case INCLUDED -> "Your ballot is in the record. Nothing to do.";
            case ABSENT -> "Your ballot is NOT in the record. Cast again while the digital"
                    + " channel is open; if it has closed, vote in person -- an in-person"
                    + " ballot supersedes.";
            case HEAD_TOO_OLD -> "This copy of the record has not caught up with your ballot"
                    + " yet. Nothing is wrong; check again later.";
            case WRONG_CHUNK -> "This copy answered about the wrong part of the record."
                    + " Asking again.";
            case UNUSABLE -> "This copy could not be checked. Asking another one."
                    + " THIS IS NOT A STATEMENT ABOUT YOUR BALLOT.";
        };
    }

    /**
     * A runnable client check, for the phases in which there is no client.
     *
     * Exit status is 0 when the receipt is included, 2 when it is ABSENT -- the
     * one actionable verdict -- and 1 when nothing could be established, so a
     * caller in a script can tell the three apart without parsing prose.
     */
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: ReceiptCheck <chunkFile> <receiptFile> <logKeyBase64>");
            System.err.println("  the receipt file is a published acknowledgement:"
                    + " leaf_index and confirmation_hash lines are read, the rest ignored");
            System.exit(2);
        }
        Chunk chunk = Chunk.read(Path.of(args[0]));
        int leafIndex = -1;
        byte[] confirmation = null;
        for (String raw : Files.readAllLines(Path.of(args[1]), StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.startsWith("leaf_index ")) {
                leafIndex = Integer.parseInt(line.substring("leaf_index ".length()).trim());
            } else if (line.startsWith("confirmation_hash ")) {
                confirmation = Hashing.unhex(line.substring("confirmation_hash ".length()).trim());
            }
        }
        if (leafIndex < 0 || confirmation == null) {
            System.err.println("the receipt carries no leaf_index and confirmation_hash");
            System.exit(1);
        }
        PublicKey logKey = KeyFactory.getInstance(SignedTreeHead.ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(args[2])));
        Outcome outcome = check(chunk, leafIndex, confirmation, logKey);
        System.out.println(outcome + "  leaf " + leafIndex
                + (chunk == null ? "" : " of a tree of " + chunk.head().treeSize()));
        System.out.println(message(outcome));
        System.out.println(outcome.actionable()
                ? "ACTIONABLE: the voter is told to act on this one."
                : "NOT ACTIONABLE: nothing is said to the voter about their ballot.");
        if (outcome == Outcome.INCLUDED) {
            System.exit(0);
        }
        System.exit(outcome == Outcome.ABSENT ? 2 : 1);
    }
}
