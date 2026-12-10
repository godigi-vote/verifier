package lks.evote.credential.wallet;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Base64;
import java.util.Map;

/**
 * Compact JWS, ES256 only, on the JDK alone.
 *
 * WHY ES256 AND NOTHING ELSE. The EUDI wallet's remote presentation profile is
 * built on ES256 (P-256 with SHA-256), and the JDK has signed and verified it
 * since Java 9 in the one form JWS needs: `SHA256withECDSAinP1363Format`
 * produces and accepts the raw r||s pair rather than the DER sequence that
 * `SHA256withECDSA` gives. That one algorithm name is the entire reason this
 * component can read a wallet presentation with no dependency -- see
 * THE-OBJECTIVE.md section 3.4, where the format choice was made on exactly
 * this evidence.
 *
 * AN ALGORITHM LIST IS A SECURITY DECISION AND NOT A CONVENIENCE. `verify`
 * REFUSES any header `alg` other than ES256, and in particular refuses `none`.
 * Accepting whatever the token names is the oldest JWS defect there is, so the
 * expected algorithm is fixed in code where nobody can configure it away.
 */
public final class Jws {

    public static final String ALG = "ES256";

    private Jws() {
    }

    /** What a verified JWS yields: its header and its payload, both parsed. */
    public record Parts(Map<String, Object> header, Map<String, Object> payload, String signed) {
    }

    public static String b64(byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    public static byte[] unb64(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    public static byte[] sha256(byte[] raw) {
        return hash("SHA-256", raw);
    }

    /**
     * The two `_sd_alg` values we accept, mapped to JDK names.
     *
     * sha3-256 is here because the European Commission's own development PID
     * issuer uses it -- found 2026-11-21 by reading a published PID, which a
     * sha-256-only reader would have refused outright. The JDK has had SHA3
     * since Java 9, so accepting it costs nothing and refusing it would have
     * cost the only real attestation we can test against.
     */
    public static String jdkName(String sdAlg) throws Invalid {
        if (sdAlg == null || "sha-256".equals(sdAlg)) {
            return "SHA-256";
        }
        if ("sha3-256".equals(sdAlg)) {
            return "SHA3-256";
        }
        throw new Invalid("_sd_alg is " + sdAlg + " and only sha-256 and sha3-256 are accepted");
    }

    public static byte[] hash(String jdkName, byte[] raw) {
        try {
            return MessageDigest.getInstance(jdkName).digest(raw);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("a JDK without " + jdkName, e);
        }
    }

    /** The SD-JWT digest of a disclosure: base64url(H(ascii of its base64url)). */
    public static String digest(String base64urlOfDisclosure) {
        return digest(base64urlOfDisclosure, "SHA-256");
    }

    public static String digest(String base64urlOfDisclosure, String jdkName) {
        return b64(hash(jdkName, base64urlOfDisclosure.getBytes(StandardCharsets.US_ASCII)));
    }

    /**
     * The leaf certificate from a compact JWS's `x5c` header, if it has one.
     *
     * THIS IS NOT TRUST AND MUST NOT BE USED AS IF IT WERE. A certificate inside
     * a token is the token's own claim about who signed it; believing it because
     * it is there is the failure Anchor exists to prevent. This method exists so
     * a CALLER can obtain the certificate and then decide -- by chaining it to a
     * trust list, or by pinning its fingerprint as the tests do. The Commission's
     * PID issuer ships its key this way, so a reader that cannot extract it
     * cannot read a real PID at all.
     */
    public static java.security.cert.X509Certificate x5cLeaf(String compact) throws Invalid {
        String[] parts = compact.split("\\.", -1);
        if (parts.length < 2) {
            throw new Invalid("not a compact JWS");
        }
        Map<String, Object> header;
        try {
            header = Json.object(Json.parse(
                    new String(unb64(parts[0]), StandardCharsets.UTF_8)));
        } catch (RuntimeException e) {
            throw new Invalid("header is not JSON");
        }
        Object x5c = header.get("x5c");
        if (!(x5c instanceof java.util.List) || ((java.util.List<?>) x5c).isEmpty()) {
            throw new Invalid("no x5c header");
        }
        String leaf = String.valueOf(((java.util.List<?>) x5c).get(0));
        try {
            byte[] der = java.util.Base64.getDecoder().decode(leaf);
            return (java.security.cert.X509Certificate) java.security.cert.CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(new java.io.ByteArrayInputStream(der));
        } catch (RuntimeException | java.security.cert.CertificateException e) {
            throw new Invalid("x5c leaf is not an X.509 certificate: " + e.getMessage());
        }
    }

    /** SHA-256 of a certificate's DER, for pinning. Hex, uppercase, no separators. */
    public static String fingerprint(java.security.cert.X509Certificate cert) throws Invalid {
        try {
            byte[] d = hash("SHA-256", cert.getEncoded());
            StringBuilder b = new StringBuilder(d.length * 2);
            for (byte x : d) {
                b.append(String.format("%02X", Byte.valueOf(x)));
            }
            return b.toString();
        } catch (java.security.cert.CertificateEncodingException e) {
            throw new Invalid("cannot encode the certificate");
        }
    }

    /**
     * Verify a compact JWS and return its parts.
     *
     * @throws Invalid if the shape is wrong, the algorithm is not ES256, or the
     *                 signature does not verify under this key.
     */
    public static Parts verify(String compact, PublicKey key) throws Invalid {
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3) {
            throw new Invalid("a compact JWS has three parts, this has " + parts.length);
        }
        Map<String, Object> header;
        Map<String, Object> payload;
        try {
            header = Json.object(Json.parse(new String(unb64(parts[0]), StandardCharsets.UTF_8)));
            payload = Json.object(Json.parse(new String(unb64(parts[1]), StandardCharsets.UTF_8)));
        } catch (RuntimeException e) {
            throw new Invalid("header or payload is not JSON: " + e.getMessage());
        }
        Object alg = header.get("alg");
        if (!ALG.equals(alg)) {
            throw new Invalid("alg is " + alg + " and only " + ALG + " is accepted");
        }
        String signed = parts[0] + "." + parts[1];
        byte[] sig;
        try {
            sig = unb64(parts[2]);
        } catch (RuntimeException e) {
            throw new Invalid("signature is not base64url");
        }
        if (sig.length != 64) {
            throw new Invalid("an ES256 signature is 64 bytes, this is " + sig.length);
        }
        try {
            Signature v = Signature.getInstance("SHA256withECDSAinP1363Format");
            v.initVerify(key);
            v.update(signed.getBytes(StandardCharsets.US_ASCII));
            if (!v.verify(sig)) {
                throw new Invalid("the signature does not verify under this key");
            }
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("a JDK without SHA256withECDSAinP1363Format", e);
        } catch (InvalidKeyException | SignatureException e) {
            throw new Invalid("signature check failed: " + e.getMessage());
        }
        return new Parts(header, payload, signed);
    }

    /** Sign a compact JWS. Here so the mock attestor of MockAttestor can exist. */
    public static String sign(Map<String, Object> header, Map<String, Object> payload,
            PrivateKey key) {
        String signed = b64(Json.write(header).getBytes(StandardCharsets.UTF_8)) + "."
                + b64(Json.write(payload).getBytes(StandardCharsets.UTF_8));
        try {
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initSign(key);
            s.update(signed.getBytes(StandardCharsets.US_ASCII));
            return signed + "." + b64(s.sign());
        } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException e) {
            throw new IllegalStateException("cannot sign: " + e.getMessage(), e);
        }
    }

    /** Thrown when a token is not acceptable. Never carries the token itself. */
    public static final class Invalid extends Exception {
        private static final long serialVersionUID = 1L;

        public Invalid(String message) {
            super(message);
        }
    }
}
