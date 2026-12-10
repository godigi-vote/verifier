package lks.evote.mirror;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleTree;
import lks.evote.log.SignedTreeHead;

/**
 * The file a mirror serves and a client checks -- docs/LOG-SPEC.md section 12.
 *
 * ONE FETCH CARRIES EVERYTHING THE CHECK NEEDS, which is deliberate: a client
 * that had to collect a head from one place and a chunk from another would have
 * two failures to tell apart and two parties to ask. The head is in here with
 * the chunk, and the client verifies its signature itself under the key section
 * 6.1 ships in the APK -- so a mirror that edits the head is caught, and a
 * mirror is never trusted for anything it serves.
 *
 * TEXT, ONE VALUE A LINE, repeated keys for repeated values, uppercase hex --
 * the format publish/ already writes and roles/rehearse.sh already reads. A
 * third party has to be able to implement this from the document, which is why
 * it is not a binary layout with an endianness to argue about.
 *
 *   tree_size   <n>          the tree this chunk was cut from
 *   timestamp   <millis>     the head's own timestamp
 *   root_hash   <HEX>        MTH(D[0:n])
 *   signature   <HEX>        the log's signature over the 49 bytes
 *   chunk       <c>          which chunk, by the boundary in Chunks
 *   first_leaf  <lo>         the leaf index of the first `leaf` line
 *   leaf        <HEX>        one per leaf in the chunk, IN ORDER
 *   frontier    <HEX>        one per frontier hash, in section 12's walk order
 *
 * THE ORDER OF THE `leaf` AND `frontier` LINES IS NORMATIVE. Both are consumed
 * positionally, and a reader that sorted them would compute a different root and
 * report a voter's good receipt as missing.
 */
public final class Chunk {

    private final SignedTreeHead head;
    private final int chunk;
    private final int firstLeaf;
    private final List<byte[]> leaves;
    private final List<byte[]> frontier;

    public Chunk(SignedTreeHead head, int chunk, int firstLeaf,
            List<byte[]> leaves, List<byte[]> frontier) {
        this.head = head;
        this.chunk = chunk;
        this.firstLeaf = firstLeaf;
        this.leaves = List.copyOf(leaves);
        this.frontier = List.copyOf(frontier);
    }

    public SignedTreeHead head() {
        return head;
    }

    public int chunk() {
        return chunk;
    }

    public int firstLeaf() {
        return firstLeaf;
    }

    public List<byte[]> leaves() {
        return leaves;
    }

    public List<byte[]> frontier() {
        return frontier;
    }

    /**
     * Cuts a chunk out of a tree the mirror holds. A HASH MIRROR can do this --
     * MerkleTree.overLeafHashes is what makes the cheap tier able to serve the
     * expensive property (decision 57).
     */
    public static Chunk cut(MerkleTree tree, SignedTreeHead head, Chunks boundary, int chunk) {
        int n = (int) head.treeSize();
        if (n != tree.size()) {
            throw new IllegalArgumentException(
                    "the head is over " + n + " leaves and this mirror holds " + tree.size()
                            + ": a mirror must not serve a chunk against a head it cannot support");
        }
        int lo = boundary.firstLeaf(chunk);
        int hi = boundary.endLeaf(chunk, n);
        if (lo >= hi) {
            throw new IllegalArgumentException(
                    "chunk " + chunk + " is empty in a tree of " + n);
        }
        List<byte[]> leaves = new ArrayList<>(tree.leafHashes().subList(lo, hi));
        return new Chunk(head, chunk, lo, leaves, tree.rangeProof(lo, hi, n));
    }

    /** The served form. */
    public String serialise() {
        StringBuilder out = new StringBuilder();
        out.append("# A chunk of the log's leaf hashes, and the frontier that makes it\n");
        out.append("# checkable -- docs/LOG-SPEC.md section 12. The order of the leaf and\n");
        out.append("# frontier lines is NORMATIVE and both are read positionally.\n");
        out.append("# NOTHING HERE IS TRUSTED BY A CLIENT: it verifies the head's signature\n");
        out.append("# under the key it ships with, then rebuilds the root from these lines.\n");
        out.append("tree_size ").append(head.treeSize()).append('\n');
        out.append("timestamp ").append(head.timestampMillis()).append('\n');
        out.append("root_hash ").append(upper(head.rootHash())).append('\n');
        out.append("signature ").append(upper(head.signature())).append('\n');
        out.append("chunk ").append(chunk).append('\n');
        out.append("first_leaf ").append(firstLeaf).append('\n');
        for (byte[] h : leaves) {
            out.append("leaf ").append(upper(h)).append('\n');
        }
        for (byte[] h : frontier) {
            out.append("frontier ").append(upper(h)).append('\n');
        }
        return out.toString();
    }

    /**
     * UPPERCASE ON THE WAY OUT, because that is what publish/Close and
     * publish/close.sh write and what roles/rehearse.sh greps for -- and
     * Hashing.hex is lowercase. Found 2026-11-19 by this component's own test,
     * which asserted the case this class's comment claimed. Reading is
     * case-insensitive, because Hashing.unhex is.
     */
    private static String upper(byte[] bytes) {
        return Hashing.hex(bytes).toUpperCase(java.util.Locale.ROOT);
    }

    public void write(Path file) throws IOException {
        Files.writeString(file, serialise(), StandardCharsets.UTF_8);
    }

    /**
     * Reads a served chunk. Returns null rather than throwing on anything
     * malformed, because a bad answer from a mirror is an ordinary event whose
     * correct handling is to try the next address -- see ReceiptCheck, and
     * README decision 55.7's rule that `cannot reach` must never be reported as
     * `receipt absent`.
     */
    public static Chunk parse(String text) {
        try {
            long treeSize = -1;
            long timestamp = -1;
            byte[] root = null;
            byte[] signature = null;
            int chunk = -1;
            int firstLeaf = -1;
            List<byte[]> leaves = new ArrayList<>();
            List<byte[]> frontier = new ArrayList<>();
            for (String raw : text.split("\n")) {
                String line = raw.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                int sp = line.indexOf(' ');
                if (sp < 0) {
                    return null;
                }
                String key = line.substring(0, sp);
                String value = line.substring(sp + 1).trim();
                switch (key) {
                    case "tree_size" -> treeSize = Long.parseLong(value);
                    case "timestamp" -> timestamp = Long.parseLong(value);
                    case "root_hash" -> root = hash(value);
                    case "signature" -> signature = Hashing.unhex(value);
                    case "chunk" -> chunk = Integer.parseInt(value);
                    case "first_leaf" -> firstLeaf = Integer.parseInt(value);
                    case "leaf" -> leaves.add(hash(value));
                    case "frontier" -> frontier.add(hash(value));
                    default -> {
                        return null;
                    }
                }
            }
            if (treeSize < 1 || timestamp < 0 || root == null || signature == null
                    || chunk < 0 || firstLeaf < 0 || leaves.isEmpty()) {
                return null;
            }
            return new Chunk(
                    new SignedTreeHead(treeSize, timestamp, root, signature),
                    chunk, firstLeaf, leaves, frontier);
        } catch (RuntimeException malformed) {
            return null;
        }
    }

    /**
     * A hash of exactly the right length, or an exception the caller turns into
     * null. Found 2026-11-19: without this, "leaf ABCD" parsed into a two-byte
     * leaf and the chunk became a tree with one short leaf and a plausible
     * wrong root -- which would have been reported to a voter as UNUSABLE
     * rather than as the malformed file it is. Length is the cheapest place to
     * stop it.
     */
    private static byte[] hash(String hex) {
        if (hex.length() != Hashing.HASH_LENGTH * 2) {
            throw new IllegalArgumentException(
                    "a hash is " + (Hashing.HASH_LENGTH * 2) + " hex characters, not "
                            + hex.length());
        }
        return Hashing.unhex(hex);
    }

    public static Chunk read(Path file) throws IOException {
        return parse(Files.readString(file, StandardCharsets.UTF_8));
    }
}
