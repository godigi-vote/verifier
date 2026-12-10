package lks.evote.endpoints;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;

/**
 * An endpoint list as it travels: the canonical bytes of Wire, and an Ed25519
 * signature over exactly those bytes.
 *
 * WHY THE BYTES TRAVEL AND NOT THE OBJECT. A signature covers bytes. If a
 * client decoded first and re-encoded to check, a disagreement between two
 * encoders would read as a bad signature, and the failure would be
 * indistinguishable from an attack. So the received bytes are kept and are what
 * the signature is checked against.
 */
public final class SignedList {

    public static final String ALGORITHM = "Ed25519";

    private final byte[] signedBytes;
    private final byte[] signature;

    public SignedList(byte[] signedBytes, byte[] signature) {
        this.signedBytes = signedBytes.clone();
        this.signature = signature.clone();
    }

    public byte[] signedBytes() {
        return signedBytes.clone();
    }

    public byte[] signature() {
        return signature.clone();
    }

    /**
     * Verification against the key the CLIENT SHIPPED WITH, which is the only
     * key this method is ever meant to be called with. There is deliberately no
     * overload that takes a key from anywhere else: docs/THE-CAMPUS-RUN.md
     * section 6.1 makes shipped keys the invariant, and an API that made a
     * served key as easy to pass as a shipped one would be the first step in
     * undoing it.
     */
    public boolean verify(PublicKey shippedKey) {
        try {
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(shippedKey);
            verifier.update(signedBytes);
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * Two validly signed lists at one version with different content: the
     * artefact that convicts the signer, and the direct analogue of
     * SignedTreeHead.isEquivocation for a head.
     *
     * CHECKABLE BY ANYBODY HOLDING THE PUBLIC KEY, without trusting the client
     * that found it -- docs/LOG-SPEC.md section 11.4's property, and for the
     * same reason: the evidence is two signatures, not a report.
     *
     * WHAT IT PROVES AND WHAT IT DOES NOT. It proves the key signed two
     * different lists at one version. It does not prove either list was served
     * to anybody, does not say which one is the honest one, and does not prove
     * a ballot went anywhere -- an operator who re-signed a list after a typo
     * without advancing the version produces this artefact too. It is evidence
     * of a protocol violation and not of an attack.
     */
    public static boolean isEquivocation(SignedList a, SignedList b, PublicKey shippedKey) {
        if (!a.verify(shippedKey) || !b.verify(shippedKey)) {
            return false;
        }
        if (Arrays.equals(a.signedBytes, b.signedBytes)) {
            return false;
        }
        try {
            return Decoder.decode(a.signedBytes).version()
                    == Decoder.decode(b.signedBytes).version();
        } catch (Decoder.Malformed e) {
            // A signature over bytes that are not a list is not equivocation
            // about a version, because there is no version to agree on.
            return false;
        }
    }
}
