package lks.evote.mirror;

/**
 * The chunk boundary -- the one number this component is organised around, and
 * the one that decides whether question 56's receipt check is private.
 *
 * README decision 56 has a client check its own receipt by fetching a CHUNK of
 * leaf hashes rather than asking about its own leaf, because a per-leaf question
 * tells whoever answers which leaf that client holds. So the chunk is the
 * anonymity set, and its size is a privacy parameter rather than a buffer size.
 *
 * WHY 65,536, AND IT IS ARITHMETIC RATHER THAN TASTE:
 *
 *   - A leaf hash is 32 bytes, served as 64 uppercase hex characters and a
 *     newline, so 65 bytes a line -- the same form publish/ writes hex in, and
 *     text because docs/LOG-SPEC.md has to be implementable by a third party
 *     who should not have to agree with us about byte order.
 *   - 65,536 lines is 4,259,840 bytes, about 4.06 MiB. Karlis' figure for what
 *     a client may fetch was "the resulting 5MB file" (question 57), and this is
 *     the largest power of two under it.
 *   - A POWER OF TWO IS NOT COSMETIC. A chunk aligned to 2^k is a single
 *     subtree of the Merkle tree, so its frontier (LOG-SPEC section 12) is one
 *     hash per level above it -- about log2(n) hashes. An unaligned range of the
 *     same size needs roughly twice that, because both of its edges are ragged.
 *     Alignment halves the proof and makes its size predictable.
 *   - AND IT IS THE ANONYMITY SET: a client fetching chunk c says only "my
 *     ballot is one of these 65,536", which for a Latvian municipality is
 *     plausibly the whole digital channel -- at which point the window stops
 *     being a window, which is what decision 57 was after.
 *
 * It is a declared constant and not a tuning knob: two parties that disagree
 * about the boundary disagree about which chunk a leaf is in, and a client
 * would fetch the wrong file and conclude its receipt was missing. Changing it
 * changes the format, and docs/LOG-SPEC.md section 12 is where that is recorded.
 */
public final class Chunks {

    /** Leaves per chunk. See the class comment: this is a privacy parameter. */
    public static final int CHUNK_LEAVES = 1 << 16;

    private final int chunkLeaves;

    /** The deployed boundary. */
    public Chunks() {
        this(CHUNK_LEAVES);
    }

    /**
     * A boundary for a test, which needs trees smaller than one deployed chunk.
     * Powers of two only, for the reason in the class comment -- a test that
     * used a ragged boundary would be testing a format nothing serves.
     */
    public Chunks(int chunkLeaves) {
        if (chunkLeaves <= 0 || Integer.bitCount(chunkLeaves) != 1) {
            throw new IllegalArgumentException(
                    "a chunk boundary must be a positive power of two, not " + chunkLeaves);
        }
        this.chunkLeaves = chunkLeaves;
    }

    public int chunkLeaves() {
        return chunkLeaves;
    }

    /** The chunk a leaf index falls in. */
    public int chunkOf(int leafIndex) {
        if (leafIndex < 0) {
            throw new IllegalArgumentException("leaf " + leafIndex);
        }
        return leafIndex / chunkLeaves;
    }

    /** The first leaf of a chunk. */
    public int firstLeaf(int chunk) {
        if (chunk < 0) {
            throw new IllegalArgumentException("chunk " + chunk);
        }
        return chunk * chunkLeaves;
    }

    /**
     * One past the last leaf of a chunk in a tree of n leaves -- so the LAST
     * chunk is short, and that is the only chunk that is. A short chunk is still
     * a contiguous range and section 12's frontier handles it; what it is not is
     * an aligned subtree, so its frontier is the larger kind. That is why the
     * figures above are for a full chunk.
     */
    public int endLeaf(int chunk, int treeSize) {
        return Math.min(firstLeaf(chunk) + chunkLeaves, treeSize);
    }

    /** How many chunks a tree of n leaves has, including a short last one. */
    public int chunkCount(int treeSize) {
        if (treeSize < 0) {
            throw new IllegalArgumentException("tree size " + treeSize);
        }
        return (treeSize + chunkLeaves - 1) / chunkLeaves;
    }

    /** True if this chunk is fully occupied, and therefore an aligned subtree. */
    public boolean isFull(int chunk, int treeSize) {
        return endLeaf(chunk, treeSize) - firstLeaf(chunk) == chunkLeaves;
    }
}
