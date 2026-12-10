package lks.evote.mirror;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import lks.evote.log.Hashing;

/**
 * What a FULL MIRROR holds, and the half of decision 57 that answers "what if
 * the log is gone" -- README.md has listed this as not implemented since the
 * component was built.
 *
 * THE LEAVES THEMSELVES, not their hashes. {@link HashStore} is the other role's
 * store and the contrast is the whole of decision 57: 32 bytes a leaf against
 * the 12.3 MB a Rīga ballot serialises to, about 400,000 to 1. A hash mirror can
 * serve every receipt check and every diff and can reproduce nothing; a full
 * mirror can reproduce the ballot set and costs four hundred thousand times as
 * much to run.
 *
 * ONE FILE PER LEAF, which is not the choice HashStore made and is right here
 * for the reason that one was: a store of ten million Rīga ballots is 123 TB,
 * so a format that has to be read into memory to be used is unusable at the
 * only scale that matters. The index is in the name, zero-padded so that a
 * directory listing is in leaf order without sorting by number.
 *
 * AND THE STORE CARRIES NO COUNT, for HashStore's own stated reason: a header
 * would be a second place to record a length the directory already has, and a
 * store's meaning is its order and its length. It is checked by recomputing a
 * root and comparing against a head somebody signed -- {@link Reproduce} --
 * never by trusting what it says about itself.
 */
public final class LeafStore {

    /** leaf-00000000.bin -- eight digits reaches 99,999,999 leaves. */
    private static final String NAME = "leaf-%08d.bin";

    private LeafStore() {
    }

    public static Path fileFor(Path dir, int index) {
        return dir.resolve(String.format(Locale.ROOT, NAME, index));
    }

    public static void write(Path dir, List<byte[]> leaves) throws IOException {
        Files.createDirectories(dir);
        for (int i = 0; i < leaves.size(); i++) {
            if (leaves.get(i) == null) {
                throw new IllegalArgumentException("a full mirror stores leaves, not gaps");
            }
            Files.write(fileFor(dir, i), leaves.get(i));
        }
    }

    /**
     * Appends one leaf at the index it must occupy, refusing to overwrite.
     *
     * A FULL MIRROR IS APPEND-ONLY BECAUSE THE LOG IS. Replacing leaf 7 is the
     * one operation that turns a copy into a second opinion, and the store
     * refuses it rather than trusting its caller: an ingest that ran twice is an
     * ordinary event, and an ingest that rewrites history is not.
     */
    public static void append(Path dir, int index, byte[] leaf) throws IOException {
        Files.createDirectories(dir);
        Path file = fileFor(dir, index);
        if (Files.exists(file)) {
            throw new IOException(file + " exists: a full mirror is append-only, and a leaf"
                    + " that arrives twice with different bytes is the log having two trees"
                    + " -- which is witness/'s case and not a store's to resolve");
        }
        Files.write(file, leaf);
    }

    /**
     * The leaves in order, stopping at the first gap.
     *
     * STOPPING RATHER THAN SKIPPING is the behaviour that matters: leaves 0..6
     * and 8 is a store of SEVEN leaves whose eighth is missing, not a store of
     * eight. Returning both of them as a list would silently renumber every
     * leaf after the gap, and every hash after it would then be compared against
     * the wrong index -- the root would fail for a reason nobody could locate.
     */
    public static List<byte[]> read(Path dir) throws IOException {
        List<byte[]> out = new ArrayList<>();
        for (int i = 0; ; i++) {
            Path file = fileFor(dir, i);
            if (!Files.isRegularFile(file)) {
                return out;
            }
            out.add(Files.readAllBytes(file));
        }
    }

    /** How many leaves this store holds before its first gap. */
    public static int size(Path dir) {
        int i = 0;
        while (Files.isRegularFile(fileFor(dir, i))) {
            i++;
        }
        return i;
    }

    /** The leaf hashes of what is stored, which is what a hash mirror would hold. */
    public static List<byte[]> leafHashes(Path dir) throws IOException {
        List<byte[]> out = new ArrayList<>();
        for (byte[] leaf : read(dir)) {
            out.add(Hashing.leafHash(leaf));
        }
        return out;
    }

    /**
     * The index a reader needs to use the directory without parsing a leaf:
     * one line per leaf, its confirmation hash and its length.
     *
     * IT IS DERIVED AND SO IT IS NOT AUTHORITATIVE, which the file says in its
     * own first lines. The leaves are the store; this is a convenience for a
     * reader who wants to find one without hashing 123 TB, and anybody may
     * recompute it. A store whose index disagrees with its leaves is an index
     * that is wrong, never leaves that are.
     */
    public static String index(Path dir) throws IOException {
        StringBuilder out = new StringBuilder();
        out.append("# DERIVED from the leaves in this directory and not authoritative:\n");
        out.append("# recompute it with lks.evote.mirror.LeafStore. If it disagrees with the\n");
        out.append("# leaves, the index is wrong and the leaves are not.\n");
        out.append("# leaf_index confirmation_hash bytes\n");
        List<byte[]> leaves = read(dir);
        for (int i = 0; i < leaves.size(); i++) {
            out.append(i).append(' ')
                    .append(Hashing.hex(Hashing.leafHash(leaves.get(i))).toUpperCase(Locale.ROOT))
                    .append(' ').append(leaves.get(i).length).append('\n');
        }
        return out.toString();
    }

    public static void writeIndex(Path dir, Path file) throws IOException {
        Files.writeString(file, index(dir), StandardCharsets.UTF_8);
    }

    /** Bytes a store occupies, which is the figure §57.1's table contrasts. */
    public static long bytesFor(long leaves, long bytesPerLeaf) {
        return leaves * bytesPerLeaf;
    }
}
