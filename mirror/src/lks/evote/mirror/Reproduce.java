package lks.evote.mirror;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleVerifier;
import lks.evote.log.SignedTreeHead;

/**
 * WHAT IF THE LOG IS GONE -- decision 57's other half, and the question a full
 * mirror exists to answer.
 *
 * Given a {@link LeafStore} and a head a witness quorum co-signed, this proves
 * the store IS the log's tree and then recovers the ballot set from it. Nobody
 * has to ask the log anything, and that is the point: a log that has burned down
 * or gone silent takes the published record's authority with it unless somebody
 * else holds the leaves.
 *
 * WHAT IT RECOVERS AND WHAT IT CANNOT, stated here because the difference is
 * the whole of what "reproduce the record" is worth. It recovers **the ballots,
 * in log order, with their confirmation hashes** -- which is the part only the
 * log ever held. A 1.91 record ALSO needs `constants.json`, `context.json`, the
 * manifest, the guardians' files and a tally, **none of which a mirror has ever
 * seen and none of which it should invent**: those come from the election
 * authority and are published independently. So this writes the ballot set and
 * says, in the file it writes, exactly which record files are still missing.
 *
 * AND IT DOES NOT NAME THE RECORD'S FILENAMES, deliberately. A record names each
 * ballot by the producer's own confirmation code; a leaf is named by its index
 * and its leaf hash. Turning one into the other is the record producer's naming
 * rule, and a mirror asserting it would be reproducing the record's SHAPE from
 * a rule it does not hold. The index this writes carries both numbers so that
 * whoever has the rule can apply it.
 *
 * THE FRAMING IS QUESTION 36'S and this is the only inverse of it in the
 * repository: `Admission.Submission.canonical()` writes
 * `ballot || credential public key || blind_sig || cred_sig`, each preceded by
 * its length as four bytes big-endian. {@link #ballotOf} reads that back, and
 * refuses three ways rather than guessing.
 */
public final class Reproduce {

    /** What a reproduction established. */
    public record Result(boolean isTheSignedTree, int leaves, String why,
                         List<byte[]> ballots, List<byte[]> confirmationHashes) {
    }

    private Reproduce() {
    }

    /**
     * The ballot out of one leaf: the first length-prefixed field.
     *
     * THREE REFUSALS AND NO GUESSES. A length that runs past the end, fewer than
     * four fields, and trailing bytes after the fourth are each an error here --
     * because a parser that accepted any of them would be reading a submission
     * nobody wrote, and the ballot it produced would be a ballot nobody cast.
     */

    /**
     * The framing, read once and used twice -- question 65.
     *
     *   framed(x) = length of x as 4 bytes big-endian || x
     *
     * THREE REFUSALS AND NO GUESSES, which is why this is one function: a
     * length that runs past the end, a length cut short, and trailing bytes are
     * each an error, because a parser that accepted any of them would be
     * reading a submission nobody wrote. The ballot field inside a leaf uses
     * the SAME rule, so it is read by the same code -- which is the reason the
     * cross-list proof was nested rather than added as a fifth top-level field.
     */
    static List<byte[]> framedParts(byte[] bytes, String what) throws IOException {
        List<byte[]> out = new ArrayList<>();
        int at = 0;
        while (at < bytes.length) {
            if (bytes.length - at < 4) {
                throw new IOException(what + "'s part length is cut short at byte " + at
                        + ": this is not question 36's framing");
            }
            long length = ((long) (bytes[at] & 0xFF) << 24) | ((bytes[at + 1] & 0xFF) << 16)
                    | ((bytes[at + 2] & 0xFF) << 8) | (bytes[at + 3] & 0xFF);
            at += 4;
            if (length > bytes.length - at) {
                throw new IOException(what + "'s part at byte " + (at - 4) + " claims "
                        + length + " bytes and only " + (bytes.length - at) + " remain:"
                        + " a length that overruns is refused rather than clamped");
            }
            byte[] field = new byte[(int) length];
            System.arraycopy(bytes, at, field, 0, (int) length);
            out.add(field);
            at += (int) length;
        }
        return out;
    }

    /**
     * The leaf layout's version -- QUESTION 65, decided 2026-11-26.
     *
     * A LOCAL COPY OF credential/Admission.Submission.VERSION AND NOT AN
     * IMPORT, for the same reason this whole reader is a re-implementation
     * rather than a call: README decision 19 gives each component its own build
     * with no shared code, and tools/isolation.py check 5 reports any import
     * that leaves a root. mirror/ declares lks.evote.log and nothing else. So
     * the producer's constant and this one are two statements of one fact, and
     * what keeps them equal is a vector rather than a type:
     * web_client/testdata/java-log-vectors.json is emitted from the Java and
     * read by both this reader's tests and the browser's.
     */
    public static final byte VERSION = 0x01;

    /** All four fields of a submission, in order, after the version byte. */
    public static List<byte[]> fieldsOf(byte[] leaf) throws IOException {
        if (leaf == null) {
            throw new IOException("no leaf");
        }
        if (leaf.length < 1) {
            throw new IOException("an empty leaf has no version byte and no fields");
        }
        // THE VERSION, READ BEFORE ANY FRAMING ASSUMPTION -- question 65,
        // decided 2026-11-26, and this is the clause that makes the next change
        // to the layout cheap. A version carried as the first FRAMED field
        // would have to be parsed by the framing it exists to govern.
        //
        // AND AN UNKNOWN VERSION IS REFUSED BY NAME, which is the whole of what
        // a reader owes the next layout: it says which version it found and
        // which it implements, so an operator holding a leaf from a newer
        // producer learns that rather than "a submission has four fields".
        //
        // 0x00 IS THE OLD LAYOUT AND IS NAMED AS SUCH. Every leaf written
        // before 2026-11-27 began with a four-byte big-endian length, and a
        // ballot shorter than 16 MB makes that first byte 0x00 -- so the
        // commonest wrong leaf a reader will meet is reported as what it is
        // rather than as a corrupt version.
        if (leaf[0] != VERSION) {
            String found = String.format("0x%02X", leaf[0]);
            throw new IOException(leaf[0] == 0
                    ? "this leaf has no version byte: it is the pre-2026-11-27 layout, four"
                            + " framed fields with no cross-list part and no version"
                            + " (question 65). Records produced before that date are read by"
                            + " the code of that date; this reader implements version 0x01"
                    : "this leaf declares layout version " + found + " and this reader"
                            + " implements 0x01 only (question 65): a leaf from a newer"
                            + " producer is refused rather than parsed by a layout it does"
                            + " not describe");
        }
        byte[] body = new byte[leaf.length - 1];
        System.arraycopy(leaf, 1, body, 0, body.length);
        List<byte[]> out = framedParts(body, "a submission");
        if (out.size() != 4) {
            throw new IOException("a submission has four fields -- the ballot field, credential"
                    + " public key, blind signature, credential signature -- and this leaf has "
                    + out.size() + " (question 36, LOG-SPEC section 7)");
        }
        return out;
    }

    /**
     * The ballot field's one or two parts -- QUESTION 65, decided 2026-11-26.
     *
     *   ballotField = framed(ballot) [ || framed(cross-list proof) ]
     *
     * ONE WHEN THE BALLOT FORMAT CARRIES ITS OWN PROOF, two when it cannot:
     * crosslist/'s 2.1-style ballots hold the proof inside the ballot bytes,
     * record/'s 1.91 ballots cannot, which is why this part exists at all.
     *
     * THE SAME FRAMING RULE, APPLIED AGAIN, which is the reason the proof was
     * nested here rather than added as a fifth top-level field: a reader
     * implements one function and uses it twice, and question 36's four fields
     * stay four.
     *
     * AN EMPTY SECOND PART IS REFUSED rather than treated as absent. An empty
     * framed part and an absent one would be two encodings of one thing, so a
     * producer that writes `framed(ballot) || framed(nothing)` is reporting a
     * bug in itself and this says so.
     */
    public static List<byte[]> ballotParts(byte[] ballotField) throws IOException {
        List<byte[]> parts = framedParts(ballotField, "the ballot field");
        if (parts.isEmpty() || parts.size() > 2) {
            throw new IOException("the ballot field holds " + parts.size() + " parts and holds"
                    + " one or two -- the ballot, and a cross-list proof beside it only when"
                    + " the ballot format cannot carry one (question 65)");
        }
        if (parts.size() == 2 && parts.get(1).length == 0) {
            throw new IOException("the ballot field's second part is EMPTY: an empty framed"
                    + " part and an absent one would be two encodings of one thing, so a"
                    + " ballot with no cross-list proof is ONE part (question 65)");
        }
        return parts;
    }

    /** The ballot bytes alone, whichever of the two forms the leaf uses. */
    public static byte[] ballotOf(byte[] leaf) throws IOException {
        return ballotParts(fieldsOf(leaf).get(0)).get(0);
    }

    /**
     * The cross-list proof beside the ballot, or null when the leaf carries
     * none. NULL AND NOT AN EMPTY ARRAY: the two are the same question this
     * layout refuses to ask twice.
     */
    public static byte[] crossListOf(byte[] leaf) throws IOException {
        List<byte[]> parts = ballotParts(fieldsOf(leaf).get(0));
        return parts.size() == 2 ? parts.get(1) : null;
    }

    /**
     * Prove the store is the log's tree, then recover the ballots.
     *
     * THE ORDER IS NOT NEGOTIABLE: the root is checked first, and the ballots
     * are recovered only if it matches. Reproducing a ballot set out of a store
     * that is not the signed tree would produce exactly the artifact this whole
     * tier exists to make impossible -- a plausible election nobody signed.
     */
    public static Result rebuild(Path dir, SignedTreeHead head) throws IOException {
        List<byte[]> leaves = LeafStore.read(dir);
        int n = (int) head.treeSize();
        if (leaves.size() < n) {
            return new Result(false, leaves.size(),
                    "this store holds " + leaves.size() + " leaves and the signed head is over "
                            + n + ": it is behind, and a reproduction from it would be missing "
                            + (n - leaves.size()) + " ballots",
                    List.of(), List.of());
        }
        List<byte[]> hashes = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            hashes.add(Hashing.leafHash(leaves.get(i)));
        }
        byte[] root = MerkleVerifier.rootFromLeafHashes(hashes);
        if (!MessageDigest.isEqual(root, head.rootHash())) {
            // A ROOT CANNOT NAME A LEAF, which is worth saying where somebody
            // would otherwise expect it to: one mismatched hash anywhere changes
            // the root and nothing about the root says where. Diff against a
            // hash mirror's store names the index; this says only that the store
            // is not the tree.
            return new Result(false, leaves.size(),
                    "the root over this store's " + n + " leaves is not the signed root."
                            + " A root cannot say WHICH leaf is wrong -- compare this store's"
                            + " leaf hashes against another copy with lks.evote.mirror.Diff,"
                            + " which names the index",
                    List.of(), List.of());
        }
        List<byte[]> ballots = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            ballots.add(ballotOf(leaves.get(i)));
        }
        return new Result(true, leaves.size(),
                "this store's " + n + " leaves rebuild the signed root, so it IS the log's tree"
                        + (leaves.size() > n ? " and holds " + (leaves.size() - n)
                                + " leaves beyond the head, which this head says nothing about"
                                : ""),
                ballots, hashes);
    }

    /**
     * The ballot set, written out with the statement of what is still missing.
     *
     * The ballots go in leaf order with the index in the name, because the
     * record's own naming rule is the producer's (see this class's header).
     */
    public static void write(Path out, Result result, SignedTreeHead head) throws IOException {
        if (!result.isTheSignedTree()) {
            throw new IOException("refusing to write a ballot set from a store that is not the"
                    + " signed tree: " + result.why());
        }
        Files.createDirectories(out.resolve("ballots"));
        StringBuilder index = new StringBuilder();
        index.append("# THE BALLOT SET, recovered from a full mirror's leaves -- decision 57.\n");
        index.append("#\n");
        index.append("# WHAT THIS PROVES: these ballots came out of leaves whose root is the one\n");
        index.append("# in the head below, which a witness quorum co-signed. The log was not\n");
        index.append("# asked and does not need to exist.\n");
        index.append("#\n");
        index.append("# WHAT IS STILL MISSING, and a mirror has never seen any of it:\n");
        index.append("#   constants.json, context.json, manifest.json, guardians/,\n");
        index.append("#   encrypted_tally.json, tally.json, coefficients.json\n");
        index.append("# Those are the election authority's and are published independently. This\n");
        index.append("# is the half only the log ever held.\n");
        index.append("#\n");
        index.append("# AND THE FILENAMES ARE NOT THE RECORD'S. A record names a ballot by the\n");
        index.append("# producer's confirmation code; these are named by leaf index. Both\n");
        index.append("# numbers are below, so whoever holds the naming rule can apply it.\n");
        index.append("head_tree_size ").append(head.treeSize()).append('\n');
        index.append("head_timestamp_millis ").append(head.timestampMillis()).append('\n');
        index.append("head_root_hash ")
                .append(Hashing.hex(head.rootHash()).toUpperCase(Locale.ROOT)).append('\n');
        index.append("ballots ").append(result.ballots().size()).append('\n');
        index.append("# leaf_index confirmation_hash ballot_bytes file\n");
        for (int i = 0; i < result.ballots().size(); i++) {
            String name = String.format(Locale.ROOT, "ballot-%08d.bin", i);
            Files.write(out.resolve("ballots").resolve(name), result.ballots().get(i));
            index.append(i).append(' ')
                    .append(Hashing.hex(result.confirmationHashes().get(i))
                            .toUpperCase(Locale.ROOT))
                    .append(' ').append(result.ballots().get(i).length)
                    .append(" ballots/").append(name).append('\n');
        }
        Files.writeString(out.resolve("REPRODUCED.txt"), index.toString(),
                StandardCharsets.UTF_8);
    }

    /**
     * {@code Reproduce <leafStoreDir> <chunkOrHeadFile> <outDir>}
     *
     * Exit 0 when the store is the signed tree and the ballots were written, 1
     * when it is not -- so a caller can tell "reproduced" from "this store is
     * not the log's" without reading prose.
     */
    public static void main(String[] args) throws IOException {
        if (args.length < 3) {
            System.err.println("usage: Reproduce <leafStoreDir> <chunkOrHeadFile> <outDir>");
            System.exit(2);
        }
        // EITHER A CHUNK OR A BARE HEAD FILE, and the second case arrived with
        // question 69 on 2026-12-01: a full mirror filled from an ARCHIVE holds
        // a head file (the four lines Cut.head reads, written by
        // Ingest --dump) and no chunk at all -- chunks are the hash tier's.
        // This entry point could only be driven from a chunk, so the dump path
        // ended one command short of the thing decision 57 exists for, and the
        // symptom was "could not read a head" over a file that carries one.
        //
        // WHAT BOTH FILES HAVE IN COMMON IS THE ONLY THING USED HERE: the
        // log's signed head. Nothing else about a chunk matters to a
        // reproduction.
        SignedTreeHead head;
        Chunk chunk = Chunk.read(Path.of(args[1]));
        if (chunk != null) {
            head = chunk.head();
        } else {
            try {
                head = Cut.head(Path.of(args[1]));
            } catch (IOException e) {
                System.err.println("could not read a head from " + args[1]
                        + ": it is neither a chunk nor the four head lines (" + e.getMessage()
                        + ")");
                System.exit(2);
                return;
            }
        }
        Result result = rebuild(Path.of(args[0]), head);
        System.out.println(result.why());
        if (!result.isTheSignedTree()) {
            System.exit(1);
        }
        write(Path.of(args[2]), result, head);
        System.out.println("wrote " + result.ballots().size() + " ballots and REPRODUCED.txt to "
                + Path.of(args[2]).toAbsolutePath());
        System.out.println("WHAT IS STILL MISSING: context.json, the manifest, the guardians'"
                + " files and the tally -- the election authority's half, which no mirror has"
                + " ever seen");
    }
}
