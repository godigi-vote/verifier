package lks.evote.credential;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.HexFormat;

/**
 * The credential, as it exists on the voter's device.
 *
 * IT IS A KEY PAIR AND NOT A TOKEN, and that is a correction to how the design
 * documents describe it rather than a detail of this implementation.
 * ARCHITECTURE section 7.3 says "the ballot carries only the credential" and
 * question 20's Reading 1 says revoked credentials "go onto a public revocation
 * list of random values". Read literally -- a bearer value published on the
 * bulletin board -- both are broken by copying:
 *
 *   1. anyone reading the published record could put another voter's credential
 *      on their own ballot, and with last-ballot-per-credential (DISCLOSURE
 *      section 3) the copy cast later WINS; and
 *   2. anyone could revoke any credential they had read, which deletes a vote.
 *
 * So what the issuer blind-signs is the PUBLIC HALF of a key pair the device
 * generated, and every later act -- casting, re-voting, revoking -- is signed
 * with the private half. README decision 10 already puts a ballot-signing key
 * on the device and says it composes with question 12(b); this is what that
 * composition has to be for the credential to mean anything.
 *
 * THE FIFTH SIGNATURE-SHAPED VALUE IS THEREFORE cred_sig, registered in
 * docs/TERMS.md under the rule that file states: name it before using it in
 * code, and add it to the table in the same change.
 *
 * WHY P-256 AND NOT Ed25519, which log/ uses: this key has to live in
 * StrongBox on the phone (question 15, minSdk 28), and StrongBox holds EC
 * P-256 and RSA. Android's JCA gained Ed25519 only at API 33 and no keystore
 * holds it. A reference implementation should not demonstrate a primitive the
 * target device cannot hold.
 */
public final class Credential {

    /** The published identifier: SHA-256 of the public key. Random, because the key is. */
    public final byte[] credId;
    /** The public half, X.509 encoded. This is what the issuer blind-signs. */
    public final byte[] publicKey;
    public final String jurisdiction;

    private final KeyPair keys;
    private byte[] blindSig;

    public Credential(String jurisdiction, SecureRandom rand) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"), rand);
        this.keys = gen.generateKeyPair();
        this.publicKey = keys.getPublic().getEncoded();
        this.credId = Pss.sha256(publicKey);
        this.jurisdiction = jurisdiction;
    }

    public void receive(byte[] blindSig) {
        this.blindSig = blindSig;
    }

    public byte[] blindSig() {
        return blindSig;
    }

    public String credIdHex() {
        return HexFormat.of().formatHex(credId);
    }

    /** cred_sig over the bytes a ballot or a revocation is bound to. */
    public byte[] sign(byte[] context) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(keys.getPrivate());
        s.update(context);
        return s.sign();
    }

    public static boolean verifySig(byte[] publicKey, byte[] context, byte[] credSig) {
        try {
            PublicKey pub = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(publicKey));
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(pub);
            s.update(context);
            return s.verify(credSig);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * What a cast is bound to. The election identifier is in here because a
     * credential is per-election (decision 12): without it, a credential and
     * its ballot signature replay into the next election unchanged.
     */
    public static byte[] castContext(String electionId, byte[] ballot) {
        return Pss.concat(("cast:" + electionId + ":").getBytes(StandardCharsets.UTF_8), ballot);
    }
}
