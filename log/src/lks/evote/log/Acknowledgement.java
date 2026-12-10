package lks.evote.log;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The receipt a voter keeps, from docs/LOG-SPEC.md section 7.
 *
 * This is the completeness half of the design. The log proves that what is in
 * it was not altered; it cannot prove that nothing was dropped, because an
 * omission leaves no trace inside the record. The acknowledgement is held
 * outside the log by the one person who would notice -- so a lost ballot is
 * provable by whoever lost it, and a false claim of twenty lost ballots is
 * refutable by anyone who can count receipts.
 */
public final class Acknowledgement {

    private final byte[] confirmationHash;
    private final int leafIndex;
    private final List<byte[]> path;
    private final SignedTreeHead head;

    public Acknowledgement(
            byte[] confirmationHash, int leafIndex, List<byte[]> path, SignedTreeHead head) {
        Hashing.requireHash(confirmationHash);
        if (leafIndex < 0) {
            throw new IllegalArgumentException("leafIndex must not be negative");
        }
        this.confirmationHash = confirmationHash.clone();
        this.leafIndex = leafIndex;
        List<byte[]> copy = new ArrayList<>(path.size());
        for (byte[] step : path) {
            copy.add(step.clone());
        }
        this.path = Collections.unmodifiableList(copy);
        this.head = head;
    }

    /**
     * The leaf hash. The voter's receipt: it proves presence, never content.
     *
     * Named a hash and not a code or a signature on purpose -- docs/TERMS.md.
     * ElectionGuard's specification calls the same artefact a "confirmation
     * code"; they are the same thing, and the name here says which of the four
     * signature-shaped values in this design it is not.
     */
    public byte[] confirmationHash() {
        return confirmationHash.clone();
    }

    public int leafIndex() {
        return leafIndex;
    }

    public List<byte[]> path() {
        return path;
    }

    public SignedTreeHead head() {
        return head;
    }

    /**
     * Both checks, because either alone is worthless: a valid signature over a
     * tree this ballot is not in, or a valid inclusion proof into a root nobody
     * signed, each prove nothing.
     *
     * A client must run this before telling a voter their ballot was accepted.
     */
    public boolean verify(PublicKey logKey) {
        if (!head.verify(logKey)) {
            return false;
        }
        long size = head.treeSize();
        if (size > Integer.MAX_VALUE) {
            return false;
        }
        return MerkleVerifier.verifyInclusion(
                confirmationHash, leafIndex, (int) size, path, head.rootHash());
    }

    @Override
    public String toString() {
        return "Acknowledgement{hash=" + Hashing.hex(confirmationHash)
                + ", index=" + leafIndex
                + ", " + head
                + "}";
    }
}
