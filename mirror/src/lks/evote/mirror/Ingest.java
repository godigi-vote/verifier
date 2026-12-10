package lks.evote.mirror;

import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import lks.evote.log.Dump;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleVerifier;
import lks.evote.log.SignedTreeHead;

/**
 * What a mirror checks before it accepts anything from the log -- README
 * decisions 55 and 57, added 2026-11-19.
 *
 * A MIRROR TRUSTS THE LOG FOR NOTHING, which is the only reason serving it leaf
 * hashes is safe. The log hands over 32 bytes a leaf instead of the 12.3 MB a
 * Rīga ballot serialises to, and that ratio is why the role was split in two --
 * but a hash is only worth having if a wrong one is caught. The catch is here:
 *
 *   1. THE HEAD'S SIGNATURE, under a key the mirror was PROVISIONED with and
 *      did not fetch. A relying party that fetched the signer's key from the
 *      signer would let whoever answers that address choose both the key and
 *      the claim -- the same rule roles/register follows for the identity
 *      provider's key.
 *   2. THE ROOT, recomputed over every hash the mirror now holds and compared
 *      with the root inside that head. **This is what makes fetching hashes
 *      safe rather than trusting them**: a log that sent one wrong hash, or
 *      sent them out of order, or skipped one, produces a different root and is
 *      refused here.
 *   3. THE CONSISTENCY PROOF from the head it held before, so a log cannot
 *      replace history between two fetches. This is the same check a witness
 *      makes (LOG-SPEC.md section 11), and for the same reason.
 *
 * AND WHEN IT REFUSES IT KEEPS THE EVIDENCE, as a witness keeps the convicting
 * pair: a log that fails step 3 has shown two histories, and the two heads are
 * the only proof of it that will ever exist.
 *
 * STEPS 2 AND 3 ARE NOT REDUNDANT, AND WHICH ONE CATCHES A FORK DEPENDS ON HOW
 * THE MIRROR INGESTS. Found 2026-11-19 by a test that expected the wrong one:
 *
 *   - INCREMENTALLY, keeping its own prefix and fetching only the tail: a log
 *     that forks the early history hands back a tail that does not fit what the
 *     mirror holds, so the store matches no tree and STEP 2 refuses. The
 *     consistency proof is never reached.
 *   - ON A FULL RE-FETCH, holding only the head it last accepted: the store it
 *     builds IS the new tree, so step 2 passes and STEP 3 is the only thing
 *     standing between the mirror and a second history.
 *
 * **So incremental is the stronger mode**, because the mirror's own copy of
 * history is what the log gets checked against rather than a proof the log
 * supplies about itself. Both are supported and the difference is written down
 * here so that an operator choosing a mode knows what they are choosing.
 *
 * WHAT IT IS NOT. It verifies no co-signatures. A quorum is the CLIENT's
 * threshold (section 11.3), and a mirror is not a client -- publish/check's
 * CheckArchive is where a quorum is demanded of a published head. A mirror
 * refusing on a quorum would be a mirror deciding what the record is.
 */
public final class Ingest {

    /** What an ingest concluded, and only ACCEPTED writes anything. */
    public enum Verdict {
        /** Checked and accepted. The store may be written. */
        ACCEPTED,
        /** Nothing new: the head is the one already held. */
        UNCHANGED,
        /** The head is not signed by the log this mirror was provisioned for. */
        BAD_SIGNATURE,
        /**
         * The hashes are not the tree this head signs. **The log sent something
         * wrong and this is where it is caught**, which is why the hashes may
         * be served at all.
         */
        ROOT_MISMATCH,
        /**
         * The new head does not extend the one held. **The log has shown two
         * histories**, and the evidence is kept.
         */
        NOT_AN_EXTENSION,
        /** The tree got smaller, which an append-only log cannot do. */
        SHRANK,
        /**
         * A DUMP THAT DOES NOT ABUT WHAT THIS MIRROR HOLDS -- question 69,
         * 2026-12-01. An archive starting past the end of the store would leave
         * a hole, and a store with a hole is a store no root can be recomputed
         * over: the mirror would serve chunks nobody can check. It is a refusal
         * rather than a repair, because the repair is to fetch the archive that
         * covers the gap.
         */
        NOT_CONTIGUOUS
    }

    /** The verdict, the store it would accept, and what to say. */
    public record Result(Verdict verdict, List<byte[]> store, String why) {

        public boolean accepted() {
            return verdict == Verdict.ACCEPTED;
        }
    }

    /** What a dump's ingest concluded. The LEAVES, where {@link Result} carries hashes. */
    public record DumpResult(Verdict verdict, List<byte[]> leaves, String why) {

        public boolean accepted() {
            return verdict == Verdict.ACCEPTED;
        }
    }

    private Ingest() {
    }

    /**
     * THE FULL MIRROR'S INGEST, over an ARCHIVE rather than a fetch -- question
     * 69, decided 2026-12-01.
     *
     * The hash tier is filled from {@code /hashes} and judged by
     * {@link #check}; the full tier holds the LEAVES themselves, and until
     * today nothing could give it any -- the log serves ordered leaf hashes and
     * never a leaf, and a per-leaf route is refused by question 56.2. A
     * periodic signed dump is what question 69 chose, and this is the judge for
     * one.
     *
     * IT IS THE SAME THREE CHECKS AND NOT NEW ONES, which is the point: the
     * leaves are hashed here and handed to {@link #check}, so the signature,
     * the recomputed root and the consistency proof are one implementation
     * rather than two. A second copy of that arithmetic for archives would be
     * the thing THE-CAMPUS-RUN.md section 2.1 forbids.
     *
     * AND THE SOURCE OF THE ARCHIVE IS IRRELEVANT BY CONSTRUCTION. The head
     * inside a dump is signed by the log, and the key here is the PROVISIONED
     * one -- so a dump may arrive from a third party who mirrors archives, from
     * an operator's route, or on a disk, and the verdict is the same. That is
     * what makes question 69's shape (b) acceptable where shape (c), a feed
     * from the operator, was refused: this mirror is a reader of a signed
     * artefact, not a recipient of somebody's bytes.
     *
     * @param heldLeaves the leaves this mirror already holds, in leaf order
     * @param heldHead   the head it accepted last, or null on a first ingest
     * @param dump       the archive, which carries the head it was taken against
     * @param proof      {@code CONSISTENCY} from {@code heldHead}, or null on a first ingest
     * @param logKey     the log's head-signing key, **provisioned, never fetched**
     */
    public static DumpResult checkDump(List<byte[]> heldLeaves, SignedTreeHead heldHead,
            Dump dump, List<byte[]> proof, PublicKey logKey) {
        if (dump == null || logKey == null) {
            return new DumpResult(Verdict.BAD_SIGNATURE, List.of(),
                    "an ingest needs an archive and a provisioned key");
        }
        List<byte[]> held = heldLeaves == null ? List.of() : heldLeaves;
        // THE ARCHIVE MUST ABUT THE STORE. A dump from 40 against a store of 12
        // would leave 28 leaves this mirror has never seen, and a store with a
        // hole supports no root at all -- so the refusal is here, before any
        // arithmetic, and it names the two numbers.
        if (dump.from() != held.size()) {
            return new DumpResult(Verdict.NOT_CONTIGUOUS, List.of(),
                    "this archive begins at leaf " + dump.from() + " and this mirror holds "
                            + held.size() + ": accepting it would leave a HOLE, and a store"
                            + " with a hole is one no root can be recomputed over. Fetch the"
                            + " archive that covers the gap.");
        }
        List<byte[]> heldHashes = new ArrayList<>(held.size());
        for (byte[] leaf : held) {
            heldHashes.add(Hashing.leafHash(leaf));
        }
        List<byte[]> tail = new ArrayList<>(dump.count());
        for (byte[] leaf : dump.leaves()) {
            tail.add(Hashing.leafHash(leaf));
        }
        Result result = check(heldHashes, heldHead, tail, dump.head(), proof, logKey);
        if (!result.accepted()) {
            return new DumpResult(result.verdict(), List.of(), result.why());
        }
        List<byte[]> leaves = new ArrayList<>(held);
        leaves.addAll(dump.leaves());
        return new DumpResult(Verdict.ACCEPTED, leaves,
                result.why() + " -- from an ARCHIVE, whose HEAD was checked rather than its"
                        + " source, which is why a dump may be accepted from anywhere");
    }

    /**
     * @param held       the hashes this mirror already has, in leaf order
     * @param heldHead   the head it accepted last, or null on a first ingest
     * @param tail       the hashes fetched for leaves {@code held.size()}..new size
     * @param newHead    the head the log is now serving
     * @param proof      {@code CONSISTENCY} from {@code heldHead}, or null on a first ingest
     * @param logKey     the log's head-signing key, **provisioned, never fetched**
     */
    public static Result check(List<byte[]> held, SignedTreeHead heldHead, List<byte[]> tail,
            SignedTreeHead newHead, List<byte[]> proof, PublicKey logKey) {
        if (newHead == null || logKey == null || held == null || tail == null) {
            return new Result(Verdict.BAD_SIGNATURE, List.of(),
                    "an ingest needs a head, a provisioned key and two lists");
        }
        // 1. THE SIGNATURE FIRST. Everything below is arithmetic over bytes
        // this head commits to, so an unverified head makes every later step a
        // statement about nothing.
        if (!newHead.verify(logKey)) {
            return new Result(Verdict.BAD_SIGNATURE, List.of(),
                    "the head is not signed by the log this mirror was provisioned for."
                            + " Nothing is accepted and the store is untouched.");
        }
        long size = newHead.treeSize();
        if (size > Integer.MAX_VALUE) {
            return new Result(Verdict.BAD_SIGNATURE, List.of(),
                    "a tree of " + size + " leaves is beyond this implementation");
        }
        if (heldHead != null && size < heldHead.treeSize()) {
            return new Result(Verdict.SHRANK, List.of(),
                    "the log now serves " + size + " leaves and this mirror holds "
                            + heldHead.treeSize() + ": AN APPEND-ONLY LOG CANNOT SHRINK,"
                            + " so one of the two heads is not this log's history.");
        }
        if (heldHead != null && size == heldHead.treeSize()
                && MessageDigest.isEqual(newHead.rootHash(), heldHead.rootHash())) {
            return new Result(Verdict.UNCHANGED, held,
                    "the log is at the head this mirror already holds: " + size + " leaves");
        }
        List<byte[]> store = new ArrayList<>(held);
        store.addAll(tail);
        if (store.size() != size) {
            return new Result(Verdict.ROOT_MISMATCH, List.of(),
                    "this mirror would hold " + store.size() + " hashes and the head is over "
                            + size + ": the fetch is short or long, and a mirror that"
                            + " accepted it would serve chunks nobody can check.");
        }
        for (byte[] h : store) {
            if (h == null || h.length != Hashing.HASH_LENGTH) {
                return new Result(Verdict.ROOT_MISMATCH, List.of(),
                        "a leaf hash of the wrong length arrived; nothing is accepted");
            }
        }
        // 2. THE ROOT. The step that makes serving hashes safe.
        byte[] computed = MerkleVerifier.rootFromLeafHashes(store);
        if (!MessageDigest.isEqual(computed, newHead.rootHash())) {
            return new Result(Verdict.ROOT_MISMATCH, List.of(),
                    "THE HASHES ARE NOT THE TREE THIS HEAD SIGNS. Recomputed "
                            + Hashing.hex(computed) + " and the head says "
                            + Hashing.hex(newHead.rootHash())
                            + ". One hash is wrong, missing, or out of order --"
                            + " and this is the check that lets the log serve hashes at all.");
        }
        // 3. THE CONSISTENCY PROOF, so history cannot be replaced between fetches.
        if (heldHead != null) {
            int old = (int) heldHead.treeSize();
            if (!MerkleVerifier.verifyConsistency(
                    old, (int) size, proof == null ? List.of() : proof,
                    heldHead.rootHash(), newHead.rootHash())) {
                return new Result(Verdict.NOT_AN_EXTENSION, List.of(),
                        "THE NEW HEAD DOES NOT EXTEND THE ONE THIS MIRROR HOLDS. A tree of "
                                + size + " leaves that does not contain the tree of " + old
                                + " is a SECOND HISTORY, not a longer one. Both heads are"
                                + " evidence and must be kept: this is the case witness/"
                                + " exists for, seen from a copy rather than from a witness.");
            }
        }
        return new Result(Verdict.ACCEPTED, store,
                "accepted " + size + " leaves"
                        + (heldHead == null
                                ? " on a first ingest, with no earlier head to extend"
                                : " extending the " + heldHead.treeSize()
                                        + " this mirror held, consistency proved")
                        + ", root recomputed from the hashes rather than trusted");
    }

    /**
     * The verification half of an ingest, over files a shell fetched.
     *
     * THE FETCHING IS NOT HERE AND NOT IN JAVA'S WAY. roles/mirror/ingest.sh
     * curls the log and this program checks what arrived -- the same division
     * roles/verifier/run.sh uses, and the reason is question 43 read the other
     * way round: a shell may move bytes and may not judge them, so the shell
     * fetches and the signature, the root and the consistency proof are checked
     * here.
     *
     * IT WRITES NOTHING UNLESS THE VERDICT IS ACCEPTED. A mirror that wrote a
     * partial store would serve chunks against a head it cannot support, and
     * every client fetching one would get UNUSABLE -- a whole tier failing
     * quietly because one ingest gave up halfway.
     *
     * Exit status: 0 accepted, 3 unchanged, 1 refused. Three values rather than
     * two, because "nothing new" is the ordinary case on a polling loop and a
     * caller must not have to read prose to tell it from a refusal.
     */
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("--dump")) {
            ingestDump(args);
            return;
        }
        if (args.length < 5) {
            System.err.println("usage: Ingest <storeFile> <heldHeadFile> <tailFile>"
                    + " <newHeadFile> <logKeyBase64> [consistencyFile]");
            System.err.println("       Ingest --dump <archive> <leafStoreDir> <heldHeadFile>"
                    + " <logKeyBase64> [consistencyFile]");
            System.err.println("  storeFile and heldHeadFile may be absent: that is a"
                    + " first ingest, and no consistency proof is required of one");
            System.exit(1);
        }
        java.nio.file.Path storeFile = java.nio.file.Path.of(args[0]);
        java.nio.file.Path heldHeadFile = java.nio.file.Path.of(args[1]);
        List<byte[]> held = java.nio.file.Files.exists(storeFile)
                ? HashStore.read(storeFile)
                : List.of();
        SignedTreeHead heldHead = java.nio.file.Files.exists(heldHeadFile)
                ? Cut.head(heldHeadFile)
                : null;
        List<byte[]> tail = HashStore.read(java.nio.file.Path.of(args[2]));
        SignedTreeHead newHead = Cut.head(java.nio.file.Path.of(args[3]));
        PublicKey logKey = java.security.KeyFactory.getInstance(SignedTreeHead.ALGORITHM)
                .generatePublic(new java.security.spec.X509EncodedKeySpec(
                        java.util.Base64.getDecoder().decode(args[4].trim())));
        List<byte[]> proof = args.length > 5
                && java.nio.file.Files.exists(java.nio.file.Path.of(args[5]))
                ? HashStore.read(java.nio.file.Path.of(args[5]))
                : List.of();

        Result result = check(held, heldHead, tail, newHead, proof, logKey);
        System.out.println(result.verdict() + " -- " + result.why());
        if (!result.accepted()) {
            System.out.println("NOTHING WAS WRITTEN. The store this mirror serves is unchanged.");
            System.exit(result.verdict() == Verdict.UNCHANGED ? 3 : 1);
        }
        HashStore.write(storeFile, result.store());
        java.nio.file.Files.copy(java.nio.file.Path.of(args[3]), heldHeadFile,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        System.out.println("wrote " + result.store().size() + " hashes to " + storeFile
                + " and the head to " + heldHeadFile);
        System.out.println("NEXT: lks.evote.mirror.Cut over those two, which is what"
                + " roles/mirror/service serves. Until Cut runs, the chunks are the old ones.");
    }

    /**
     * THE FULL MIRROR'S INGEST, over an archive on disk -- question 69.
     *
     * The shell fetches GET /dump and this judges it, which is the same
     * division the hash path above uses. The head is INSIDE the archive, so
     * unlike that path there is no separate head file to read and no way for a
     * fetcher to hand over leaves and a head that were never together.
     *
     * IT WRITES NOTHING UNLESS THE VERDICT IS ACCEPTED, and on acceptance it
     * writes the WHOLE store rather than appending: LeafStore.write is one file
     * per leaf, and a partial store is one no root can be recomputed over.
     *
     * Exit status: 0 accepted, 3 nothing new, 1 refused -- the same three the
     * hash path uses, so a timer's unit reads the same way for both tiers.
     */
    private static void ingestDump(String[] args) throws Exception {
        if (args.length < 5) {
            System.err.println("usage: Ingest --dump <archive> <leafStoreDir> <heldHeadFile>"
                    + " <logKeyBase64> [consistencyFile]");
            System.exit(1);
        }
        java.nio.file.Path archive = java.nio.file.Path.of(args[1]);
        java.nio.file.Path storeDir = java.nio.file.Path.of(args[2]);
        java.nio.file.Path heldHeadFile = java.nio.file.Path.of(args[3]);
        Dump dump = Dump.read(archive);
        List<byte[]> held = java.nio.file.Files.isDirectory(storeDir)
                ? LeafStore.read(storeDir)
                : List.of();
        SignedTreeHead heldHead = java.nio.file.Files.exists(heldHeadFile)
                ? Cut.head(heldHeadFile)
                : null;
        PublicKey logKey = java.security.KeyFactory.getInstance(SignedTreeHead.ALGORITHM)
                .generatePublic(new java.security.spec.X509EncodedKeySpec(
                        java.util.Base64.getDecoder().decode(args[4].trim())));
        List<byte[]> proof = args.length > 5
                && java.nio.file.Files.exists(java.nio.file.Path.of(args[5]))
                ? HashStore.read(java.nio.file.Path.of(args[5]))
                : List.of();

        System.out.println("archive: " + dump);
        DumpResult result = checkDump(held, heldHead, dump, proof, logKey);
        System.out.println(result.verdict() + " -- " + result.why());
        if (!result.accepted()) {
            System.out.println("NOTHING WAS WRITTEN. The store this mirror holds is unchanged.");
            System.exit(result.verdict() == Verdict.UNCHANGED ? 3 : 1);
        }
        LeafStore.write(storeDir, result.leaves());
        // THE HEAD IS WRITTEN FROM THE ARCHIVE'S OWN COPY, in the format
        // Cut.head reads, so the next ingest can prove consistency from it.
        java.nio.file.Files.writeString(heldHeadFile,
                "# The head this mirror accepted, from the archive that carried it.\n"
                + "tree_size " + dump.head().treeSize() + "\n"
                + "timestamp " + dump.head().timestampMillis() + "\n"
                + "root_hash " + Hashing.hex(dump.head().rootHash()) + "\n"
                + "signature " + Hashing.hex(dump.head().signature()) + "\n");
        System.out.println("wrote " + result.leaves().size() + " leaves to " + storeDir
                + " and the head to " + heldHeadFile);
        System.out.println("NEXT: lks.evote.mirror.Reproduce over those two, which proves the"
                + " store IS the signed tree before any ballot is recovered from it.");
    }
}
