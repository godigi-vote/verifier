package lks.evote.mirror;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleTree;
import lks.evote.log.SignedTreeHead;

/**
 * Turns a hash store and a head into the chunk files a mirror serves --
 * docs/LOG-SPEC.md section 12.
 *
 * WHY THIS IS A BATCH PROGRAM AND NOT A REQUEST HANDLER. Question 43 keeps
 * cryptography out of the web tier, and a Merkle frontier is cryptography: it
 * is SHA-256 over subtree hashes. So the arithmetic happens HERE, once per
 * head, and roles/mirror/service serves the resulting files as bytes -- the
 * same arrangement roles/publisher has, where "every hash it serves was
 * computed by a Java program this repository already had".
 *
 * IT IS CHEAP ENOUGH TO DO PER HEAD, which is what makes the arrangement work.
 * A chunk's LEAVES never change once the chunk is full, but its FRONTIER does:
 * the path to the current root grows with the tree. So every chunk file is
 * rewritten when a new head arrives, and the cost is one frontier per chunk --
 * about log2(n) hashes each, so a few thousand hashes for a tree of ten
 * million. The leaves are copied, not recomputed.
 *
 * WHAT IT REFUSES. A head whose root does not match the store (so a mirror
 * cannot serve chunks against a head it cannot support), and a store that is
 * not all hashes. Both would otherwise produce files that look servable and
 * fail in a voter's client, which is the worst place to discover them.
 */
public final class Cut {

    private Cut() {
    }

    /**
     * Writes one file per chunk into {@code outDir}, named {@code chunk-N.txt},
     * and returns how many it wrote.
     */
    public static int all(List<byte[]> leafHashes, SignedTreeHead head, Chunks boundary,
            Path outDir) throws IOException {
        MerkleTree tree = MerkleTree.overLeafHashes(leafHashes);
        if (head.treeSize() != tree.size()) {
            throw new IllegalArgumentException("the head is over " + head.treeSize()
                    + " leaves and this store holds " + tree.size());
        }
        if (!java.security.MessageDigest.isEqual(tree.root(), head.rootHash())) {
            throw new IllegalArgumentException(
                    "THIS STORE IS NOT THE TREE THIS HEAD SIGNS. Root from the store is "
                            + Hashing.hex(tree.root()) + " and the head says "
                            + Hashing.hex(head.rootHash())
                            + ". Serving chunks against it would fail in a voter's client"
                            + " as UNUSABLE, which is the worst place to find this out.");
        }
        Files.createDirectories(outDir);
        int chunks = boundary.chunkCount(tree.size());
        for (int c = 0; c < chunks; c++) {
            Chunk.cut(tree, head, boundary, c).write(outDir.resolve("chunk-" + c + ".txt"));
        }
        // The boundary a client needs in order to know WHICH chunk to ask for.
        // Served rather than assumed, because a client and a mirror that
        // disagree about it would send a voter to the wrong file and the answer
        // would be WRONG_CHUNK -- recoverable, but only if the client can find
        // out. It is not authority: section 12.4 is, and this is a copy.
        Files.writeString(outDir.resolve("boundary.txt"),
                "# The chunk boundary this mirror cut with -- LOG-SPEC.md section 12.4.\n"
                        + "# NOT authority: the specification is. A client that disagrees\n"
                        + "# with this number asks for the wrong chunk and is told so.\n"
                        + "chunk_leaves " + boundary.chunkLeaves() + "\n"
                        + "tree_size " + tree.size() + "\n"
                        + "chunks " + chunks + "\n",
                StandardCharsets.UTF_8);
        return chunks;
    }

    /**
     * Reads a store and a head and writes the chunk files.
     *
     * The head is read from a served chunk file or from any file carrying the
     * four head lines, which is the form the log's own evidence already takes
     * (publish/'s signed_tree_head.txt). Exit status is 0 on success.
     */
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: Cut <hashStore> <headFile> <outDir> [chunkLeaves]");
            System.err.println("  headFile: any file with tree_size, timestamp, root_hash"
                    + " and signature lines");
            System.exit(2);
        }
        List<byte[]> store = HashStore.read(Path.of(args[0]));
        SignedTreeHead head = head(Path.of(args[1]));
        Chunks boundary = args.length > 3
                ? new Chunks(Integer.parseInt(args[3]))
                : new Chunks();
        int chunks = all(store, head, boundary, Path.of(args[2]));
        System.out.println(chunks + " chunk files over " + store.size()
                + " leaves at " + boundary.chunkLeaves() + " leaves a chunk, into " + args[2]);
        System.out.println("root " + Hashing.hex(head.rootHash()).toUpperCase(java.util.Locale.ROOT)
                + " -- recomputed from the store and matched against the head");
        System.out.println("NOTHING HERE IS SIGNED: a mirror holds no key, and every file above"
                + " carries the log's own signature over the head it was cut against.");
    }

    /** The four head lines, from whatever file carries them. */
    static SignedTreeHead head(Path file) throws IOException {
        long treeSize = -1;
        long timestamp = -1;
        byte[] root = null;
        byte[] signature = null;
        for (String raw : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.startsWith("tree_size ")) {
                treeSize = Long.parseLong(line.substring("tree_size ".length()).trim());
            } else if (line.startsWith("timestamp ")) {
                timestamp = Long.parseLong(line.substring("timestamp ".length()).trim());
            } else if (line.startsWith("root_hash ")) {
                root = Hashing.unhex(line.substring("root_hash ".length()).trim());
            } else if (line.startsWith("signature ")) {
                signature = Hashing.unhex(line.substring("signature ".length()).trim());
            }
        }
        if (treeSize < 1 || timestamp < 0 || root == null || signature == null) {
            throw new IOException(file + " does not carry a head: tree_size, timestamp,"
                    + " root_hash and signature are all required");
        }
        return new SignedTreeHead(treeSize, timestamp, root, signature);
    }
}
