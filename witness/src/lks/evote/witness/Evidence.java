package lks.evote.witness;

import java.security.PublicKey;
import java.util.Arrays;
import lks.evote.log.MerkleVerifier;
import lks.evote.log.SignedTreeHead;

/**
 * What a witness produces when a log misbehaves, and the only artefact in this
 * project that convicts somebody.
 *
 * docs/LOG-SPEC.md section 6: a verifier "must reject two heads with the same
 * treeSize and different rootHash -- that pair is itself the evidence of
 * misbehaviour, and it is the one artefact a witness exists to produce."
 *
 * TWO SHAPES, AND THE DIFFERENCE MATTERS:
 *
 *   EQUIVOCATION  two heads, same size, different roots, both signed by the
 *                 log. Conclusive on its face: no honest log can produce it,
 *                 and anyone holding the log's public key can check it without
 *                 trusting the witness that found it.
 *
 *   INCONSISTENCY a later head that does not contain an earlier one as a
 *                 prefix -- a rollback or a rewrite. Also conclusive, and it
 *                 needs the consistency proof the log itself refused or failed
 *                 to produce, so what is published is the two heads plus the
 *                 absence.
 *
 * WHAT NEITHER SHAPE IS. Evidence that a ballot was dropped. A log can equivocate
 * without dropping anything and drop without equivocating; omission is caught by
 * the voter holding an acknowledgement (publish/), and this catches the log
 * telling two stories. The two gaps are different and each needs its own
 * mechanism.
 */
public record Evidence(Kind kind, SignedTreeHead first, SignedTreeHead second) {

    public enum Kind {
        EQUIVOCATION, INCONSISTENCY
    }

    /**
     * Check the evidence without trusting whoever published it. Everything
     * needed is the log's own public key and the two heads.
     */
    public boolean convicts(PublicKey logKey) {
        if (!first.verify(logKey) || !second.verify(logKey)) {
            return false;                       // not the log's heads at all
        }
        return switch (kind) {
            case EQUIVOCATION -> SignedTreeHead.isEquivocation(first, second);
            case INCONSISTENCY -> first.treeSize() < second.treeSize()
                    && !Arrays.equals(first.rootHash(), second.rootHash());
        };
    }

    /**
     * For an INCONSISTENCY, a third party may still want to see that no
     * consistency proof can join the pair. This checks a proffered one, so a
     * log that claims the witness was wrong has something to produce.
     */
    public boolean refutedBy(java.util.List<byte[]> consistencyProof) {
        return kind == Kind.INCONSISTENCY && MerkleVerifier.verifyConsistency(
                (int) first.treeSize(), (int) second.treeSize(), consistencyProof,
                first.rootHash(), second.rootHash());
    }
}
