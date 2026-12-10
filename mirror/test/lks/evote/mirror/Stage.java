package lks.evote.mirror;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleTree;
import lks.evote.log.SignedTreeHead;

/**
 * Stages what a mirror ingests, for roles/mirror/check.sh.
 *
 * WHAT IT IS AND IS NOT. It makes a tree, a key and a head, so that the ROLE's
 * behaviour can be checked without a deployed log beside it. **It is not a
 * stand-in for the chain**: the real path -- a deployed log signs a head, five
 * witnesses co-sign it, a mirror ingests it -- is roles/rehearse.sh's job, and
 * this stages none of that. What it buys is that the mirror's own service can
 * be driven in seconds, with no Postgres and no second process.
 *
 * It lives in test/ rather than src/ because nothing in a deployment generates
 * a log's key: a mirror receives heads and never makes one.
 */
public final class Stage {

    private Stage() {
    }

    /** {@code Stage <outDir> <leaves> [chunkLeaves]} */
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: Stage <outDir> <leaves> [chunkLeaves]");
            System.exit(2);
        }
        Path out = Path.of(args[0]);
        int leaves = Integer.parseInt(args[1]);
        Chunks boundary = args.length > 2 ? new Chunks(Integer.parseInt(args[2])) : new Chunks();
        Files.createDirectories(out);

        MerkleTree tree = new MerkleTree();
        for (int i = 0; i < leaves; i++) {
            tree.append(("staged-submission-" + i).getBytes(StandardCharsets.UTF_8));
        }
        KeyPair keys = KeyPairGenerator.getInstance(SignedTreeHead.ALGORITHM).generateKeyPair();
        SignedTreeHead head = SignedTreeHead.sign(
                leaves, System.currentTimeMillis(), tree.root(), keys.getPrivate());

        HashStore.write(out.resolve("hashes.txt"), tree.leafHashes());
        Files.writeString(out.resolve("head.txt"),
                "# A staged head. roles/mirror/check.sh drives the ROLE, not the chain:\n"
                        + "# in a deployment this head comes from the log and carries five\n"
                        + "# witness co-signatures, and this one carries none.\n"
                        + "tree_size " + head.treeSize() + "\n"
                        + "timestamp " + head.timestampMillis() + "\n"
                        + "root_hash " + upper(head.rootHash()) + "\n"
                        + "signature " + upper(head.signature()) + "\n",
                StandardCharsets.UTF_8);
        Files.writeString(out.resolve("logkey.txt"),
                Base64.getEncoder().encodeToString(keys.getPublic().getEncoded()) + "\n",
                StandardCharsets.UTF_8);

        // A receipt for the first leaf of each chunk and for the last leaf, in
        // the published acknowledgement's own format -- which is what a voter
        // holds and what ReceiptCheck reads.
        int chunks = boundary.chunkCount(leaves);
        for (int c = 0; c < chunks; c++) {
            writeReceipt(out, tree, boundary.firstLeaf(c));
        }
        writeReceipt(out, tree, leaves - 1);
        // AND A RECEIPT THE LOG NEVER RECORDED, so the check can stage the one
        // actionable verdict without tampering with anything: the chunk
        // verifies, and the hash at that index is not this one.
        Files.writeString(out.resolve("receipt-absent.txt"),
                "# A receipt for a submission this staged log never recorded.\n"
                        + "leaf_index 0\n"
                        + "confirmation_hash " + upper(Hashing.leafHash(
                                "a submission the log never saw".getBytes(StandardCharsets.UTF_8)))
                        + "\n",
                StandardCharsets.UTF_8);

        System.out.println("staged " + leaves + " leaves, " + chunks + " chunks of "
                + boundary.chunkLeaves() + ", into " + out);
    }

    private static void writeReceipt(Path out, MerkleTree tree, int leaf) throws Exception {
        Files.writeString(out.resolve("receipt-" + leaf + ".txt"),
                "# A voter's receipt, in the published acknowledgement's format.\n"
                        + "leaf_index " + leaf + "\n"
                        + "confirmation_hash " + upper(tree.leafHash(leaf)) + "\n",
                StandardCharsets.UTF_8);
    }

    private static String upper(byte[] bytes) {
        return Hashing.hex(bytes).toUpperCase(java.util.Locale.ROOT);
    }
}
