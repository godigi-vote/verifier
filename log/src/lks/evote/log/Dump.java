package lks.evote.log;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;

/**
 * A DUMP OF THE LEAVES -- question 69, decided 2026-12-01, and the thing the
 * full mirror has never been able to obtain.
 *
 * WHY THIS EXISTS AT ALL. Decision 57 split the mirror so one tier could
 * REPRODUCE the record without the log; mirror/LeafStore holds the leaves and
 * mirror/Reproduce proves a store is the signed tree before recovering the
 * ballot set. Both existed and neither could be given anything, because the log
 * serves ordered leaf HASHES and never a leaf. And the obvious route is
 * refused: a per-leaf /leaf/<n> hands whoever answers it a voter-to-ballot link
 * at the network layer, which is question 56.2 and the reason section 12's
 * chunk exists.
 *
 * SO IT IS A DUMP AND NOT A RANGE QUERY, which is question 69's answer: an
 * archive has NO PER-REQUEST GRANULARITY TO CORRELATE -- there is no range for
 * a caller to choose -- and its integrity is checkable against a head this log
 * already signs, so it needs no new trust root. What it costs is staleness up
 * to the interval, which is tolerable because section 8.3's clock is HOURS: a
 * dispute has to reach a voter while stations are still open.
 *
 * AND WHAT A DUMP DISCLOSES IS NOTHING NEW. docs/DISCLOSURE.md section 2
 * already publishes every encrypted ballot. What question 69 was about is
 * timing and granularity, not a new class of thing.
 *
 * AN ARCHIVE THAT DOES NOT NAME ITS HEAD IS NOT EVIDENCE OF ANYTHING, which is
 * the one invariant this class exists to enforce. A dump carries the SIGNED
 * TREE HEAD it was taken against -- the 49 signed bytes and the signature -- so
 * a reader checks the log's own signature over its own tree size and root
 * before it believes a single leaf. A bare list of leaves would be a file
 * anybody could write.
 *
 * ITS DIGEST IS DOMAIN-SEPARATED: 0x00 is a leaf, 0x01 a node, 0x20 a released
 * bundle (Release), and 0x21 a dump. So a dump's digest can never be presented
 * as a leaf, a node or a bundle -- the same discipline, extended rather than
 * reinterpreted.
 *
 * WHAT IT IS NOT. It does not make a mirror an ATTESTER: decision 55 split
 * attestation from reconstruction and this does not rejoin them -- a mirror
 * that holds every leaf still signs nothing. And it is not a replication
 * channel from the log's operator (question 69's refused shape (c)), because
 * anybody at all may serve a dump: the signature inside it is what makes the
 * source irrelevant, which is the whole point of accepting one FROM ANYWHERE.
 */
public final class Dump {

    /** The dump's own layout version, which is a leading byte as everything here is. */
    public static final byte VERSION = 0x01;

    /** The digest separator, after 0x00 leaf, 0x01 node and 0x20 bundle. */
    public static final byte DIGEST_SEPARATOR = 0x21;

    private final SignedTreeHead head;
    private final long from;
    private final List<byte[]> leaves;

    private Dump(SignedTreeHead head, long from, List<byte[]> leaves) {
        this.head = head;
        this.from = from;
        this.leaves = leaves;
    }

    /**
     * A dump over a contiguous run of leaves, taken against a head.
     *
     * REFUSED: a dump with no leaves, and a dump that claims leaves its own
     * head does not cover.
     */
    public static Dump of(SignedTreeHead head, long from, List<byte[]> leaves) {
        if (head == null) {
            throw new IllegalArgumentException("a dump without its head is not evidence of"
                    + " anything: it would be a file anybody could write");
        }
        if (leaves == null || leaves.isEmpty()) {
            // A MIRROR THAT WANTS THE SIZE ASKS /head. A dump exists to carry
            // leaves, and an empty one would be a second way to say what a head
            // already says -- Release refuses an empty bundle for the same
            // reason: a digest over nothing is uncheckable.
            throw new IllegalArgumentException("a dump of no leaves is not a dump");
        }
        if (from < 0) {
            throw new IllegalArgumentException("a dump cannot start before the first leaf");
        }
        if (from + leaves.size() > head.treeSize()) {
            // THE HEAD IS THE BOUND. A dump claiming leaves beyond the tree its
            // own head names is claiming leaves nobody has signed for.
            throw new IllegalArgumentException("a dump of " + leaves.size() + " leaves from "
                    + from + " exceeds the tree of " + head.treeSize() + " its head names");
        }
        List<byte[]> copy = new ArrayList<>(leaves.size());
        for (byte[] leaf : leaves) {
            if (leaf == null || leaf.length == 0) {
                // AN EMPTY LEAF IS NOT A LEAF: question 36's submission has four
                // framed fields and a version byte, so nothing valid is zero
                // bytes, and a zero-length entry in an archive is a reader's
                // ambiguity rather than a record.
                throw new IllegalArgumentException("a leaf of no bytes is not a leaf");
            }
            copy.add(leaf.clone());
        }
        return new Dump(head, from, copy);
    }

    public SignedTreeHead head() {
        return head;
    }

    /** The index of the first leaf in this dump. */
    public long from() {
        return from;
    }

    public int count() {
        return leaves.size();
    }

    public byte[] leaf(int offset) {
        return leaves.get(offset).clone();
    }

    public List<byte[]> leaves() {
        List<byte[]> out = new ArrayList<>(leaves.size());
        for (byte[] leaf : leaves) {
            out.add(leaf.clone());
        }
        return out;
    }

    /** Whether this dump covers the whole tree its head names. */
    public boolean coversWholeTree() {
        return from == 0 && leaves.size() == head.treeSize();
    }

    /**
     * The bytes an archive is, fixed-width and big-endian, as everything signed
     * or framed in this project is:
     *
     *     dump   = 0x01 || from (8) || count (8)
     *                   || signedBytes (49) || framed(signature) || leaf*
     *     leaf   = length (4) || bytes
     *     framed = length (4) || bytes
     *
     * THE HEAD'S OWN SIGNED BYTES ARE EMBEDDED RATHER THAN RE-DERIVED, because
     * a reader must verify the signature over exactly what the log signed. A
     * dump that carried the tree size and root as its own fields would invite a
     * writer to re-encode them, and a re-encoding is a thing to get wrong.
     */
    public byte[] bytes() {
        byte[] signedBytes = head.signedBytes();
        byte[] signature = head.signature();
        if (signature == null) {
            throw new IllegalStateException("a dump may not be written against an unsigned head");
        }
        int length = 1 + 8 + 8 + signedBytes.length + 4 + signature.length;
        for (byte[] leaf : leaves) {
            length += 4 + leaf.length;
        }
        ByteBuffer buffer = ByteBuffer.allocate(length);
        buffer.put(VERSION);
        buffer.putLong(from);
        buffer.putLong(leaves.size());
        buffer.put(signedBytes);
        buffer.putInt(signature.length);
        buffer.put(signature);
        for (byte[] leaf : leaves) {
            buffer.putInt(leaf.length);
            buffer.put(leaf);
        }
        return buffer.array();
    }

    /**
     * The same bytes, read back -- and REFUSING anything it cannot account for.
     *
     * A VERSION IT DOES NOT KNOW IS REFUSED BY NAME, which is the whole reason
     * the layout has a leading byte: mirror/Reproduce.fieldsOf does the same for
     * a leaf, and a reader that guessed would reconstruct a record from bytes it
     * did not understand.
     */
    public static Dump parse(byte[] archive) {
        if (archive == null || archive.length < 1 + 8 + 8 + SignedTreeHead.SIGNED_LENGTH + 4) {
            throw new IllegalArgumentException("not a dump: too short to hold a head");
        }
        ByteBuffer buffer = ByteBuffer.wrap(archive);
        byte version = buffer.get();
        if (version != VERSION) {
            throw new IllegalArgumentException("dump version " + version + " is not "
                    + VERSION + ", and a reader that guessed a layout would reconstruct a"
                    + " record from bytes it did not understand");
        }
        long from = buffer.getLong();
        long count = buffer.getLong();
        if (count <= 0 || count > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("a dump of " + count + " leaves is not a dump");
        }
        byte[] signedBytes = new byte[SignedTreeHead.SIGNED_LENGTH];
        buffer.get(signedBytes);
        byte[] signature = readFramed(buffer, "the head's signature");
        SignedTreeHead head = headFrom(signedBytes, signature);
        List<byte[]> leaves = new ArrayList<>((int) count);
        for (long i = 0; i < count; i++) {
            leaves.add(readFramed(buffer, "leaf " + (from + i)));
        }
        if (buffer.hasRemaining()) {
            // TRAILING BYTES ARE A REFUSAL AND NOT SLACK. An archive with
            // something after its last leaf is an archive whose writer and
            // reader disagree, and accepting it would make the disagreement
            // permanent.
            throw new IllegalArgumentException(buffer.remaining()
                    + " bytes after the last leaf of a dump");
        }
        return of(head, from, leaves);
    }

    private static byte[] readFramed(ByteBuffer buffer, String what) {
        if (buffer.remaining() < 4) {
            throw new IllegalArgumentException("truncated dump: no length for " + what);
        }
        int length = buffer.getInt();
        if (length <= 0 || length > buffer.remaining()) {
            throw new IllegalArgumentException("truncated dump: " + what + " claims "
                    + length + " bytes and " + buffer.remaining() + " remain");
        }
        byte[] out = new byte[length];
        buffer.get(out);
        return out;
    }

    /** The head, rebuilt from the bytes the log signed rather than from fields. */
    private static SignedTreeHead headFrom(byte[] signedBytes, byte[] signature) {
        ByteBuffer buffer = ByteBuffer.wrap(signedBytes);
        byte version = buffer.get();
        if (version != SignedTreeHead.VERSION) {
            throw new IllegalArgumentException("the head in this dump declares version "
                    + version);
        }
        long treeSize = buffer.getLong();
        long timestampMillis = buffer.getLong();
        byte[] root = new byte[Hashing.HASH_LENGTH];
        buffer.get(root);
        return new SignedTreeHead(treeSize, timestampMillis, root, signature);
    }

    /**
     * THE CHECK A READER RUNS BEFORE IT BELIEVES ONE LEAF: the log's own
     * signature over its own tree size and root.
     *
     * This is what makes a dump safe to accept from ANYWHERE -- a third party
     * who mirrors the archive, a USB stick, an operator's own route. The source
     * is irrelevant because the signature is not.
     */
    public boolean headVerifies(PublicKey logKey) {
        return head.verify(logKey);
    }

    /**
     * And the stronger check, available only when a dump covers the WHOLE tree:
     * recompute the root from the leaves themselves and compare it with the
     * root the log signed.
     *
     * A PARTIAL DUMP CANNOT BE CHECKED THIS WAY AND THIS METHOD SAYS SO RATHER
     * THAN RETURNING FALSE -- a false here would read as "these leaves are
     * wrong" when the truth is "this archive is a fragment". Combining a
     * fragment with what a mirror already holds is mirror/Ingest's job, and it
     * is the same recomputation against the same signed head.
     */
    public boolean rebuildsItsOwnRoot() {
        if (!coversWholeTree()) {
            throw new IllegalStateException("a partial dump cannot rebuild the signed root:"
                    + " it holds " + leaves.size() + " of " + head.treeSize()
                    + " leaves from " + from);
        }
        MerkleTree tree = new MerkleTree();
        for (byte[] leaf : leaves) {
            tree.append(leaf);
        }
        return MessageDigest.isEqual(tree.root(), head.rootHash());
    }

    /**
     * The dump's own digest, {@code H(0x21 || bytes)} -- what a publisher names
     * an archive by and what a third party recomputes from the file it fetched.
     */
    public byte[] digest() {
        byte[] archive = bytes();
        MessageDigest digest = sha256();
        digest.update(DIGEST_SEPARATOR);
        digest.update(archive);
        return digest.digest();
    }

    /**
     * THE PRODUCER'S ENTRY POINT -- the shell moves bytes and this builds the
     * archive, which is the division roles/mirror/ingest.sh and
     * roles/verifier/run.sh already use (question 43, read the other way
     * round): a shell may fetch and may not judge.
     *
     * THE HEAD ARRIVES AS ITS FOUR FIELDS AND NOT AS A FILE, deliberately. The
     * log's /head already serves exactly those four, and roles/mirror/ingest.sh
     * already extracts them with sed -- so a new head-file format here would be
     * a third encoding of one thing, and the reader for it would have to live
     * in log/ where mirror/Cut's reader cannot be imported (README decision 19,
     * tools/isolation.py check 5).
     *
     * AND THE LEAVES ARRIVE AS HEX, ONE A LINE, which is the form Postgres
     * hands back (`payload` as hex) and the form the log's own APPEND verb
     * takes. Blank lines are skipped; anything that is not hex is a refusal
     * rather than a warning, because a leaf this program could not read would
     * silently shorten the archive.
     */
    private static void writeFromArguments(String[] args) throws IOException {
        if (args.length < 8) {
            System.err.println("usage: Dump --write <leavesHexFile> <from> <treeSize>"
                    + " <timestampMillis> <rootHex> <signatureHex> <out>");
            System.exit(2);
        }
        Path leavesFile = Path.of(args[1]);
        long from = Long.parseLong(args[2]);
        long treeSize = Long.parseLong(args[3]);
        long timestampMillis = Long.parseLong(args[4]);
        byte[] root = Hashing.unhex(args[5].trim());
        byte[] signature = Hashing.unhex(args[6].trim());
        Path out = Path.of(args[7]);

        List<byte[]> leaves = new ArrayList<>();
        int line = 0;
        for (String text : Files.readAllLines(leavesFile)) {
            line++;
            String hex = text.trim();
            if (hex.isEmpty() || hex.startsWith("#")) {
                continue;
            }
            if (!hex.matches("(?i)[0-9a-f]+") || hex.length() % 2 != 0) {
                throw new IllegalArgumentException(leavesFile + " line " + line
                        + " is not an even number of hex digits, and a leaf this program"
                        + " could not read would silently shorten the archive");
            }
            leaves.add(Hashing.unhex(hex));
        }
        SignedTreeHead head = new SignedTreeHead(treeSize, timestampMillis, root, signature);
        Dump dump = of(head, from, leaves);
        dump.write(out);
        System.out.print(dump.manifest());
        System.out.println("wrote " + out + " -- " + dump.count() + " leaves from " + from
                + " of a tree of " + treeSize);
        if (dump.coversWholeTree()) {
            // THE STRONGEST THING A PRODUCER CAN SAY ABOUT ITS OWN OUTPUT, and
            // it is worth saying at production time rather than only at
            // ingest: a whole-tree archive whose leaves do not rebuild the
            // signed root means THIS HOST's leaves and the signed head
            // disagree, which is a fault here and not in a reader.
            boolean rebuilds = dump.rebuildsItsOwnRoot();
            System.out.println("rebuilds the signed root: " + rebuilds);
            if (!rebuilds) {
                System.err.println("THE LEAVES ON THIS HOST DO NOT REBUILD THE HEAD IT SIGNED."
                        + " The archive was written and must not be published.");
                System.exit(1);
            }
        } else {
            System.out.println("a fragment of " + dump.count() + " leaves, so the root cannot"
                    + " be rebuilt from this file alone -- a reader stitches it to what it holds");
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public void write(Path path) throws IOException {
        Files.write(path, bytes());
    }

    public static Dump read(Path path) throws IOException {
        return parse(Files.readAllBytes(path));
    }

    @Override
    public String toString() {
        return "Dump{from=" + from
                + ", count=" + leaves.size()
                + ", treeSize=" + head.treeSize()
                + ", root=" + Hashing.hex(head.rootHash())
                + "}";
    }

    /**
     * Printable, because a third party has to see WHAT was archived and not
     * only the number that came out -- Release prints its manifest for the same
     * reason. One line per leaf: its index and its leaf hash, which is the
     * voter's own confirmation hash.
     */
    public String manifest() {
        StringBuilder out = new StringBuilder();
        out.append("dump version ").append(VERSION)
                .append(" from ").append(from)
                .append(" count ").append(leaves.size())
                .append(" of tree ").append(head.treeSize())
                .append("\nroot ").append(Hashing.hex(head.rootHash()))
                .append("\ndigest ").append(Hashing.hex(digest()))
                .append('\n');
        for (int i = 0; i < leaves.size(); i++) {
            out.append(from + i).append(' ')
                    .append(Hashing.hex(Hashing.leafHash(leaves.get(i))))
                    .append('\n');
        }
        return out.toString();
    }

    /**
     * An entry point, for the same reason Release has one: a number nobody can
     * reproduce is not evidence. Given a dump file it prints the manifest and
     * says whether the archive rebuilds the root its head names.
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        if (args.length < 1) {
            System.err.println("usage: Dump <archive> [log-public-key-hex]");
            System.err.println("       Dump --write <leavesHexFile> <from> <treeSize>"
                    + " <timestampMillis> <rootHex> <signatureHex> <out>");
            System.exit(2);
        }
        if (args[0].equals("--write")) {
            writeFromArguments(args);
            return;
        }
        Dump dump = read(Path.of(args[0]));
        System.out.print(dump.manifest());
        if (dump.coversWholeTree()) {
            System.out.println("rebuilds its own root: " + dump.rebuildsItsOwnRoot());
        } else {
            System.out.println("a fragment: " + dump.count() + " of " + dump.head().treeSize()
                    + " leaves, so the root cannot be rebuilt from this file alone");
        }
        if (args.length > 1) {
            java.security.KeyFactory factory = java.security.KeyFactory.getInstance(
                    SignedTreeHead.ALGORITHM);
            PublicKey key = factory.generatePublic(new java.security.spec.X509EncodedKeySpec(
                    Hashing.unhex(args[1])));
            System.out.println("head signature verifies: " + dump.headVerifies(key));
        } else {
            System.out.println("NO KEY GIVEN, so the head was not checked -- and an archive whose"
                    + " head is unchecked is a file somebody wrote");
        }
    }
}
