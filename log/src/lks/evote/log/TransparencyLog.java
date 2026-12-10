package lks.evote.log;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.List;

/**
 * The log: append a ballot, get an acknowledgement.
 *
 * It is in-memory and single-threaded, which is correct for the first increment
 * and not for a deployment. What it is for now is to make the specification
 * executable and the proofs testable; durability, concurrency and the published
 * record's own serialisation are later increments, and the serialisation waits
 * on question 21 because the leaves are whatever a ballot turns out to be.
 *
 * The leaves are opaque to the log on purpose. It never needs to know what a
 * ballot is, which is one fewer component that could learn one.
 */
public final class TransparencyLog {

    private final MerkleTree tree = new MerkleTree();
    private final PrivateKey signingKey;
    private final PublicKey publicKey;

    public TransparencyLog(KeyPair keyPair) {
        this.signingKey = keyPair.getPrivate();
        this.publicKey = keyPair.getPublic();
    }

    public PublicKey publicKey() {
        return publicKey;
    }

    public int size() {
        return tree.size();
    }

    /**
     * Appends a ballot and returns the receipt. The acknowledgement is against
     * the tree head as of this append, so it is valid immediately and does not
     * wait for a batch -- a voter must be able to check before they leave.
     */
    public Acknowledgement append(byte[] ballot, long timestampMillis)
            throws GeneralSecurityException {
        int index = tree.append(ballot);
        int size = tree.size();
        SignedTreeHead head =
                SignedTreeHead.sign(size, timestampMillis, tree.root(), signingKey);
        return new Acknowledgement(
                tree.leafHash(index), index, tree.inclusionPath(index, size), head);
    }

    /**
     * {@code PATH(m, D[n])} for a leaf that is already in the log -- the
     * inclusion proof of docs/LOG-SPEC.md section 4, served on request.
     *
     * ADDED 2026-11-12, because integrating the log with a real election record
     * found it missing: a path came back only from append(), so a voter could
     * check their acknowledgement at the moment of casting and never again. A
     * log that cannot answer "is my ballot still in the tree you published an
     * hour later?" is not doing the job section 1 claims for it, since that
     * question is exactly what inclusion is for.
     */
    public List<byte[]> inclusionPath(int leafIndex, int size) {
        return tree.inclusionPath(leafIndex, size);
    }

    /** A head over the current tree, for publication. */
    public SignedTreeHead head(long timestampMillis) throws GeneralSecurityException {
        return SignedTreeHead.sign(tree.size(), timestampMillis, tree.root(), signingKey);
    }

    /** {@code PROOF(m, D[n])} between an earlier published size and the current one. */
    public List<byte[]> consistencyProof(int oldSize) {
        return tree.consistencyProof(oldSize, tree.size());
    }

    public byte[] rootAt(int size) {
        return tree.rootAt(size);
    }

    /** The leaf hashes, so a third party can recompute the root themselves. */
    public List<byte[]> publishedLeafHashes() {
        return tree.leafHashes();
    }
}
