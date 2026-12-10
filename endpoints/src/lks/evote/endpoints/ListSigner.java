package lks.evote.endpoints;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;

/**
 * The operator's side: encode a list and sign it.
 *
 * WHO MAY RUN THIS IS NOT DECIDED. Question 41 narrows to the bound that makes
 * a served list safe and leaves two things open: whether a client refreshes the
 * list continuously or only on failure, and WHO HOLDS THIS KEY -- which it says
 * is the same question as who runs the log, and therefore sits with question 38.
 * Nothing here answers either. There is no refresh interval in this component
 * and no role serves a list.
 *
 * THE MONOTONICITY CHECK HERE IS A COURTESY AND NOT THE MECHANISM. An operator
 * can be asked not to reuse a version; a client has to assume the operator was
 * captured, because that is the case section 6.1 is written for. So the
 * enforcement that counts is ClientList's, which is where it cannot be switched
 * off by whoever holds this key -- the same reasoning docs/LOG-SPEC.md section
 * 11.3 uses to put the witness threshold in the client and never in the log.
 */
public final class ListSigner {

    private ListSigner() {
    }

    /**
     * @param previousVersion the version this signer last issued, or
     *                        EndpointList.NO_VERSION if it has issued none.
     *                        Persisting it is the operator's problem; this
     *                        method only refuses to be the one that goes
     *                        backwards.
     */
    public static SignedList sign(EndpointList list, PrivateKey key, long previousVersion)
            throws GeneralSecurityException {
        if (Long.compareUnsigned(list.version(), previousVersion) <= 0) {
            throw new IllegalArgumentException("version " + Long.toUnsignedString(list.version())
                    + " does not advance on " + Long.toUnsignedString(previousVersion));
        }
        return signAnyway(list, key);
    }

    /**
     * Sign without the monotonicity courtesy.
     *
     * It exists so the checks can STAGE a signer that reuses a version, which
     * is the equivocation case of section 3 step 5. A mechanism that could only
     * be driven correctly could not be shown to refuse an incorrect driver.
     */
    public static SignedList signAnyway(EndpointList list, PrivateKey key)
            throws GeneralSecurityException {
        byte[] signedBytes = Wire.encode(list);
        Signature signer = Signature.getInstance(SignedList.ALGORITHM);
        signer.initSign(key);
        signer.update(signedBytes);
        return new SignedList(signedBytes, signer.sign());
    }
}
