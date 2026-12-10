package lks.evote.credential.wallet;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A synthetic issuer and a synthetic holder, so the wallet path can be exercised
 * before anybody grants us anything.
 *
 * WHY THIS EXISTS RATHER THAN A WAIT. THE-OBJECTIVE.md section 3.4 names two
 * answers to the identifier problem, and the one worth having is (b): the
 * register stops being something we ASK and becomes an attestation issuer, so a
 * voter presents "entitled to vote in election X" and our issuer learns nothing
 * else. Nobody can grant that today. This class issues exactly that attestation
 * from a key generated in the test, which means the architecture can be built
 * and checked now and the real issuer substituted later -- the same role
 * SyntheticIdentity plays for the campus run.
 *
 * NOTHING HERE IS EVIDENCE. Every anchor it produces is Anchor.demo, so
 * Identity.Attestation.evidential() is false and the caveat travels. A reader
 * who finds this class in a claim has found a bug in the claim.
 *
 * It is in src/ rather than test/ on purpose: the campus staging needs it, the
 * same way campus/ needs its synthetic roll.
 */
public final class MockAttestor {

    private final KeyPair issuer;
    private final SecureRandom random = new SecureRandom();

    public MockAttestor() {
        this.issuer = p256();
    }

    public Anchor anchor(String name) {
        return Anchor.demo(name, issuer.getPublic());
    }

    public static KeyPair p256() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("no P-256 on this JDK", e);
        }
    }

    /** A PID-shaped attestation carrying ONLY the two facts Request declares. */
    public Issued pid(KeyPair holder, Map<String, Object> ageMap, List<String> nationalities,
            long iat, long exp) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put(Request.AGE_CLAIM, ageMap);
        claims.put(Request.NATIONALITIES_CLAIM, nationalities);
        return issue(Request.PID_VCT, claims, holder, iat, exp);
    }

    /** The attestation a register would issue under THE-OBJECTIVE 3.4 answer (b). */
    public Issued eligibility(KeyPair holder, String electionScopeId, boolean eligible,
            long iat, long exp) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put(Request.ELECTION_CLAIM, electionScopeId);
        claims.put(Request.ELIGIBLE_CLAIM, Boolean.valueOf(eligible));
        return issue(Request.ELIGIBILITY_VCT, claims, holder, iat, exp);
    }

    /** What was issued: the token, and each claim's disclosure, held apart. */
    public record Issued(String token, Map<String, String> disclosures) {

        /** A presentation disclosing the named claims, with no key binding. */
        public String present(String... names) {
            StringBuilder b = new StringBuilder(token);
            for (String n : names) {
                String d = disclosures.get(n);
                if (d == null) {
                    throw new IllegalArgumentException("nothing was issued for '" + n + "'");
                }
                b.append('~').append(d);
            }
            return b.append('~').toString();
        }
    }

    private Issued issue(String vct, Map<String, Object> claims, KeyPair holder, long iat,
            long exp) {
        Map<String, String> disclosures = new LinkedHashMap<>();
        List<Object> digests = new ArrayList<>();
        for (Map.Entry<String, Object> e : claims.entrySet()) {
            byte[] salt = new byte[16];
            random.nextBytes(salt);
            String disclosure = Jws.b64(Json.write(
                    List.of(Jws.b64(salt), e.getKey(), e.getValue()))
                    .getBytes(StandardCharsets.UTF_8));
            disclosures.put(e.getKey(), disclosure);
            digests.add(Jws.digest(disclosure));
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", "https://demo.invalid/issuer");
        payload.put("vct", vct);
        payload.put("iat", Long.valueOf(iat));
        payload.put("exp", Long.valueOf(exp));
        payload.put("_sd_alg", "sha-256");
        payload.put("_sd", digests);
        if (holder != null) {
            payload.put("cnf", Map.of("jwk", jwk((ECPublicKey) holder.getPublic())));
        }

        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", Jws.ALG);
        header.put("typ", "dc+sd-jwt");
        return new Issued(Jws.sign(header, payload, issuer.getPrivate()), disclosures);
    }

    /** The key-binding JWT a holder signs: our nonce, our audience, this presentation. */
    public static String keyBinding(String presentation, KeyPair holder, String nonce,
            String audience, long iat) {
        int cut = presentation.lastIndexOf('~');
        String covered = presentation.substring(0, cut + 1);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("nonce", nonce);
        payload.put("aud", audience);
        payload.put("iat", Long.valueOf(iat));
        payload.put("sd_hash", Jws.b64(Jws.sha256(covered.getBytes(StandardCharsets.US_ASCII))));
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", Jws.ALG);
        header.put("typ", "kb+jwt");
        return covered + Jws.sign(header, payload, holder.getPrivate());
    }

    public static Map<String, Object> jwk(ECPublicKey key) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "EC");
        jwk.put("crv", "P-256");
        jwk.put("x", Jws.b64(coordinate(key.getW().getAffineX())));
        jwk.put("y", Jws.b64(coordinate(key.getW().getAffineY())));
        return jwk;
    }

    private static byte[] coordinate(java.math.BigInteger v) {
        byte[] raw = v.toByteArray();
        if (raw.length == 32) {
            return raw;
        }
        byte[] out = new byte[32];
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }
}
