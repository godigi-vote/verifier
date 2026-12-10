package lks.evote.log;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;

/**
 * A tree head and its signature, from docs/LOG-SPEC.md section 6.
 *
 * The signed bytes are a fixed 49-byte big-endian layout rather than JSON. A
 * canonicalisation step is a thing to get wrong, and the whole value of this
 * signature is that an independent implementation produces the same bytes.
 */
public final class SignedTreeHead {

    public static final byte VERSION = 0x01;
    public static final int SIGNED_LENGTH = 1 + 8 + 8 + Hashing.HASH_LENGTH;
    public static final String ALGORITHM = "Ed25519";

    private final long treeSize;
    private final long timestampMillis;
    private final byte[] rootHash;
    private final byte[] signature;

    public SignedTreeHead(long treeSize, long timestampMillis, byte[] rootHash, byte[] signature) {
        if (treeSize <= 0) {
            // A head over an empty tree asserts nothing and must not be accepted.
            throw new IllegalArgumentException("treeSize must be positive");
        }
        Hashing.requireHash(rootHash);
        this.treeSize = treeSize;
        this.timestampMillis = timestampMillis;
        this.rootHash = rootHash.clone();
        this.signature = signature == null ? null : signature.clone();
    }

    public long treeSize() {
        return treeSize;
    }

    public long timestampMillis() {
        return timestampMillis;
    }

    public byte[] rootHash() {
        return rootHash.clone();
    }

    public byte[] signature() {
        return signature == null ? null : signature.clone();
    }

    /** The exact bytes that are signed. */
    public byte[] signedBytes() {
        ByteBuffer buffer = ByteBuffer.allocate(SIGNED_LENGTH);
        buffer.put(VERSION);
        buffer.putLong(treeSize);
        buffer.putLong(timestampMillis);
        buffer.put(rootHash);
        return buffer.array();
    }

    public static SignedTreeHead sign(
            long treeSize, long timestampMillis, byte[] rootHash, PrivateKey key)
            throws GeneralSecurityException {
        SignedTreeHead unsigned = new SignedTreeHead(treeSize, timestampMillis, rootHash, null);
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(key);
        signer.update(unsigned.signedBytes());
        return new SignedTreeHead(treeSize, timestampMillis, rootHash, signer.sign());
    }

    public boolean verify(PublicKey key) {
        if (signature == null) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(key);
            verifier.update(signedBytes());
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * THE ENROLMENT STATEMENT'S BYTES -- docs/LOG-SPEC.md section 11.6, README
     * decision 37, 2026-11-17. Section 6's own 49-byte layout, with
     * {@code treeSize = 0} and the root of the EMPTY tree:
     *
     *     0x01 || 0 (8) || timestampMillis (8) || H() (32)
     *
     * THIS IS NOT A HEAD AND CANNOT BECOME ONE, which is the reason these
     * bytes are safe to sign. Section 6 requires every verifier to REJECT a
     * head whose treeSize is 0, and the constructor above refuses to build one
     * -- so a signature over this layout can never be replayed as a head of any
     * tree. It lives here rather than beside the witness because THE LOG is
     * what signs it: it is the log's own tree being named as empty, and a
     * baseline taken from a statement nobody signed would let whoever offered
     * it choose the figure a witness's drift is measured from.
     *
     * What a witness does with it is witness/'s: it records
     * {@code observed - timestampMillis} as the baseline it is held to, and
     * refuses the statement outright once it holds a tree -- which is what
     * dates an enrolment BY ORDERING, with no clock involved.
     */
    public static byte[] emptyTreeBytes(long timestampMillis) {
        ByteBuffer buffer = ByteBuffer.allocate(SIGNED_LENGTH);
        buffer.put(VERSION);
        buffer.putLong(0L);
        buffer.putLong(timestampMillis);
        buffer.put(Hashing.emptyRoot());
        return buffer.array();
    }

    /** The log's signature over {@link #emptyTreeBytes}. */
    public static byte[] signEmptyTree(long timestampMillis, PrivateKey key)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(key);
        signer.update(emptyTreeBytes(timestampMillis));
        return signer.sign();
    }

    /**
     * Two heads of the same size with different roots are the artefact a witness
     * exists to produce: proof that the log showed different records to
     * different people. Specification section 6.
     */
    public static boolean isEquivocation(SignedTreeHead a, SignedTreeHead b) {
        return a.treeSize == b.treeSize && !MessageDigest.isEqual(a.rootHash, b.rootHash);
    }

    @Override
    public String toString() {
        return "STH{size=" + treeSize
                + ", root=" + Hashing.hex(rootHash)
                + ", signed=" + (signature != null)
                + "}";
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof SignedTreeHead)) {
            return false;
        }
        SignedTreeHead that = (SignedTreeHead) other;
        return treeSize == that.treeSize
                && timestampMillis == that.timestampMillis
                && MessageDigest.isEqual(rootHash, that.rootHash)
                && Arrays.equals(signature, that.signature);
    }

    @Override
    public int hashCode() {
        return Long.hashCode(treeSize) * 31 + Arrays.hashCode(rootHash);
    }
}
