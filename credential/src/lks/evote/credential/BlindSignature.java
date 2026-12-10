package lks.evote.credential;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

/**
 * The blind signature, which docs/ELECTIONGUARD.md section 6 establishes this
 * project has to write: no maintained JVM library provides one, and the
 * credential is the only source of unlinkability in the design
 * (docs/THE-REGISTER.md section 7).
 *
 * THE SCHEME IS CHAUM'S, in the form RFC 9474 standardises as RSABSSA. The
 * voter encodes the message with PSS, multiplies by r^e for a random r, and
 * sends that. The issuer exponentiates it by d. The voter divides by r. What
 * comes out is an ordinary RSASSA-PSS signature over a message the issuer never
 * saw.
 *
 * WHY NOT BLIND SCHNORR, which is the obvious pick for a project already doing
 * discrete-log arithmetic in record/: the ROS attack (Benhamouda, Lepoint,
 * Loss, Orru, Raykova, EUROCRYPT 2021) forges blind Schnorr signatures in
 * subexponential time given enough CONCURRENT signing sessions, and an issuer
 * serving an electorate is exactly a concurrent signer. RSA blind signatures
 * have no such bound.
 *
 * WHY 3072 BITS. docs/STATUS.md 2026-11-11 records that the election group sits
 * at NIST SP 800-57's 128-bit row with q = 256 whatever p is, and that 4096 is
 * ElectionGuard conformance rather than a security level. The issuer key is not
 * in the record format, so conformance does not apply to it, and 3072 is the
 * 128-bit row for RSA. One asymmetry is worth naming: a published ballot's
 * secrecy has to survive forever (THREAT-MODEL section 5), but an issuer key
 * recovered after the election forges nothing that can still be cast and
 * reveals nothing about any ballot -- the signature is over a value that
 * carries no vote. It is the one key here whose exposure is not retrospective.
 *
 * VERIFICATION IS NOT OURS. verify() calls java.security.Signature. A credential
 * this file produced is checked by the JDK's own RSASSA-PSS implementation, so
 * a mistake in Pss shows up as a failure rather than as agreement with itself.
 */
public final class BlindSignature {

    private BlindSignature() {
    }

    /** What the voter's device keeps between sending the blinded value and receiving the signature. */
    public static final class Session {
        public final byte[] message;
        public final BigInteger blinded;
        private final BigInteger rInverse;

        Session(byte[] message, BigInteger blinded, BigInteger rInverse) {
            this.message = message;
            this.blinded = blinded;
            this.rInverse = rInverse;
        }
    }

    public static KeyPair generate(int bits, SecureRandom rand) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(bits, rand);
        return gen.generateKeyPair();
    }

    /**
     * Step one, on the voter's device. The returned Session.blinded is the only
     * thing that leaves it.
     */
    public static Session blind(RSAPublicKey pub, byte[] message, SecureRandom rand) {
        BigInteger n = pub.getModulus();
        BigInteger e = pub.getPublicExponent();
        byte[] em = Pss.encode(message, n.bitLength() - 1, rand);
        BigInteger m = new BigInteger(1, em);
        BigInteger r;
        do {
            r = new BigInteger(n.bitLength(), rand).mod(n);
        } while (r.signum() == 0 || !r.gcd(n).equals(BigInteger.ONE));
        BigInteger blinded = m.multiply(r.modPow(e, n)).mod(n);
        return new Session(message, blinded, r.modInverse(n));
    }

    /**
     * Step two, at the issuer. This is the whole of what the issuer does with
     * the value, and it is why the issuer cannot retain a pair: there is only
     * one half here.
     */
    public static BigInteger signBlinded(RSAPrivateKey priv, BigInteger blinded) {
        return blinded.modPow(priv.getPrivateExponent(), priv.getModulus());
    }

    /** Step three, back on the device. The result is a plain RSASSA-PSS signature. */
    public static byte[] unblind(RSAPublicKey pub, BigInteger blindSig, Session session) {
        BigInteger n = pub.getModulus();
        BigInteger s = blindSig.multiply(session.rInverse).mod(n);
        return toFixedLength(s, (n.bitLength() + 7) / 8);
    }

    /** Verification by code this project did not write. */
    public static boolean verify(RSAPublicKey pub, byte[] message, byte[] signature) {
        try {
            Signature v = Signature.getInstance("RSASSA-PSS");
            v.setParameter(new PSSParameterSpec(
                    "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, Pss.S_LEN, 1));
            v.initVerify(pub);
            v.update(message);
            return v.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * The blinding factor that would make a given transcript produce a given
     * signature. It exists for EVERY pair, because x -> x^e is a bijection on
     * the units mod n, and that is the whole content of "the issuer learns
     * nothing": its view is consistent with every credential in the election.
     *
     * Computing it needs the private key, which is deliberate -- the test uses
     * the ISSUER's own key to show that even the issuer cannot narrow the
     * pairing.
     */
    public static BigInteger consistentBlindingFactor(
            RSAPrivateKey priv, RSAPublicKey pub, BigInteger blinded, byte[] signature) {
        BigInteger n = pub.getModulus();
        BigInteger e = pub.getPublicExponent();
        BigInteger s = new BigInteger(1, signature);
        BigInteger m = s.modPow(e, n);              // the encoded message, public
        BigInteger quotient = blinded.multiply(m.modInverse(n)).mod(n);
        return quotient.modPow(priv.getPrivateExponent(), n);
    }

    static byte[] toFixedLength(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        if (raw.length == length) {
            return raw;
        }
        byte[] out = new byte[length];
        if (raw.length > length) {
            System.arraycopy(raw, raw.length - length, out, 0, length);
        } else {
            System.arraycopy(raw, 0, out, length - raw.length, raw.length);
        }
        return out;
    }
}
