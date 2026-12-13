package lks.evote.credential.wallet;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * An SD-JWT VC presentation, verified.
 *
 * WHAT THIS IS FOR. A wallet does not hand over a document; it hands over a
 * selectively disclosed one. The issuer signs a token carrying DIGESTS of its
 * claims, and the holder sends back only the claims it chose plus the salts that
 * prove each digest. So verification is three separate questions, and this class
 * keeps them separate because conflating them is how such code goes wrong:
 *
 *   1. did the issuer sign this token, and is it still valid in time;
 *   2. does each disclosure the holder sent actually match a digest in it;
 *   3. did the HOLDER prove possession, to US, for THIS request -- which is the
 *      key-binding JWT, bound to our nonce and our audience.
 *
 * AND A FOURTH, WHICH IS OURS RATHER THAN THE FORMAT'S. Article 5b(3) of the
 * eIDAS Regulation as amended forbids a relying party from requesting data it
 * has not declared. `Policy.declared` is that declared set, and a presentation
 * carrying a claim OUTSIDE it is REFUSED rather than ignored -- see
 * Request.DECLARED. Silently accepting more than we asked for would leave us
 * holding data we have no registered basis for, and the quietest way to breach
 * that article is to be given something and not notice.
 *
 * DISCLOSURES NEST, AND THE FIRST VERSION OF THIS CLASS DID NOT KNOW IT.
 * Reading a published PID on 2026-11-21 showed the shape that matters to us:
 * `age_equal_or_over` is an OBJECT whose only member is its own `_sd`, so the
 * over-18 flag arrives as a separate disclosure NAMED `18` INSIDE it. A flat
 * reconstruction puts `18` at the top level, where it means nothing and where
 * the declared-claim check refuses it. So reconstruction walks the structure and
 * a claim is identified by its PATH -- `age_equal_or_over.18` -- and a declared
 * path covers its descendants. That is not a refinement; without it this
 * component cannot read the attestation it exists to read.
 *
 * WHAT IS DELIBERATELY NOT HERE. No mdoc and no CBOR: THE-OBJECTIVE.md section
 * 3.4 chose the SD-JWT VC path precisely because this component compiles on a
 * JDK alone. No proximity flow. No wallet attestation checking, which belongs to
 * a registered relying party and we are not one.
 */
public final class SdJwt {

    private SdJwt() {
    }

    /** What a verifier insists on before it will believe anything. */
    public record Policy(String vct, String audience, String nonce, Set<String> declared,
                         boolean requireKeyBinding, long nowEpochSeconds) {
    }

    /**
     * What a verified presentation yields.
     *
     * `claims` is the payload with every disclosure merged into its proper
     * place, so a nested claim appears where the issuer put it rather than at the
     * top. `disclosedPaths` is what the holder actually revealed, as dotted
     * paths -- which is the list a relying party should log about itself, and the
     * only list that can be compared with what it declared.
     */
    public record Verified(Map<String, Object> claims, String issuer, boolean keyBound,
                           int disclosures, java.util.List<String> disclosedPaths) {
    }

    /**
     * Verify a presentation against a policy and an issuer key.
     *
     * The issuer key is passed in rather than discovered: resolving an issuer to
     * a key is a trust-list question, and a trust list we do not have yet must
     * not be faked by following whatever the token says. Anchor.of() is where
     * that lives.
     */
    public static Verified verify(String presentation, PublicKey issuerKey, Policy policy)
            throws Jws.Invalid {
        if (presentation == null || presentation.isEmpty()) {
            throw new Jws.Invalid("empty presentation");
        }
        String[] parts = presentation.split("~", -1);
        if (parts.length < 2) {
            throw new Jws.Invalid("an SD-JWT presentation has at least one ~");
        }
        String issued = parts[0];
        String kbJwt = parts[parts.length - 1];
        int lastDisclosure = parts.length - 1;

        Jws.Parts token = Jws.verify(issued, issuerKey);
        Map<String, Object> payload = token.payload();

        Object vct = payload.get("vct");
        if (policy.vct() != null && !policy.vct().equals(vct)) {
            throw new Jws.Invalid("vct is " + vct + ", expected " + policy.vct());
        }
        checkTime(payload, policy.nowEpochSeconds());

        String jdkName = Jws.jdkName(payload.get("_sd_alg") == null ? null
                : String.valueOf(payload.get("_sd_alg")));

        // Index what the holder sent, by digest under the token's own algorithm.
        Map<String, List<Object>> byDigest = new LinkedHashMap<>();
        for (int i = 1; i < lastDisclosure; i++) {
            String encoded = parts[i];
            if (encoded.isEmpty()) {
                continue;
            }
            List<Object> parsed;
            try {
                parsed = Json.array(Json.parse(
                        new String(Jws.unb64(encoded), StandardCharsets.UTF_8)));
            } catch (RuntimeException e) {
                throw new Jws.Invalid("a disclosure is not a JSON array");
            }
            if (parsed.size() != 2 && parsed.size() != 3) {
                throw new Jws.Invalid("a disclosure has " + parsed.size() + " members");
            }
            byDigest.put(Jws.digest(encoded, jdkName), parsed);
        }

        Set<String> used = new LinkedHashSet<>();
        List<String> disclosedPaths = new ArrayList<>();
        Object merged = merge(payload, byDigest, used, "", policy.declared(), disclosedPaths);

        // An unmatched DIGEST is a claim withheld, which is the format working.
        // An unmatched DISCLOSURE is a presentation we cannot account for.
        for (String digest : byDigest.keySet()) {
            if (!used.contains(digest)) {
                throw new Jws.Invalid("a disclosure matches no digest in the token");
            }
        }

        boolean keyBound = false;
        if (!kbJwt.isEmpty()) {
            keyBound = checkKeyBinding(presentation, kbJwt, payload, policy, jdkName);
        } else if (policy.requireKeyBinding()) {
            throw new Jws.Invalid("key binding required and no key-binding JWT was sent");
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> claims = screen((Map<String, Object>) merged, policy.declared());
        return new Verified(claims, String.valueOf(payload.get("iss")), keyBound,
                disclosedPaths.size(), List.copyOf(disclosedPaths));
    }

    /**
     * The claims this relying party is entitled to hold -- question 80, 2026-12-13.
     *
     * UNTIL TODAY THIS CLASS ENFORCED ARTICLE 5b(3) ON DISCLOSED CLAIMS ONLY.
     * `merge` refuses a disclosure outside the declared list, which is the
     * interesting half and is not the whole of it: a token's PLAIN claims --
     * everything the issuer put in the payload rather than behind a digest --
     * were copied through unexamined. Section 2 of IDENTITY-REQUEST-SPEC.md
     * says an implementation "MUST refuse a presentation carrying anything
     * else", and a presentation carrying it in the clear is still carrying it.
     *
     * THREE KINDS OF PLAIN CLAIM, and the middle one is why this is not two
     * lines:
     *
     *   1. PROTOCOL claims -- who issued it, what type it is, when it is valid.
     *      They are the envelope rather than the contents, this verifier needs
     *      every one of them to do its job, and none of them is an attribute of
     *      the person. Kept.
     *   2. EMPTY CONTAINERS. A real PID carries `address` and `place_of_birth`
     *      as objects whose only member is their own `_sd` -- the issuer
     *      committing to attributes the holder then did not disclose. After
     *      reconstruction they are empty, and an empty object is the FORMAT
     *      WORKING rather than data arriving. They are dropped, not refused:
     *      refusing them would refuse the only real PID this project holds.
     *      A container that arrives with anything actually in it is NOT this
     *      case and is refused like any other undeclared claim.
     *   3. Anything else -- refused, by name, the way an undeclared disclosure
     *      is.
     *
     * AND `cnf` IS DROPPED RATHER THAN KEPT, which is the half that is about
     * retention rather than about Article 5b(3). The holder's public key is
     * needed -- key binding cannot be checked without it -- and it is used
     * before this runs. But a wallet that reuses a device-bound key makes that
     * key A STABLE HANDLE LINKING TWO PRESENTATIONS TO EACH OTHER, which is
     * exactly the linkability this design exists to prevent. So it is used and
     * dropped, and never handed to a caller who has no reason for it and every
     * opportunity to log it.
     */
    private static Map<String, Object> screen(Map<String, Object> claims, Set<String> declared)
            throws Jws.Invalid {
        Map<String, Object> kept = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : claims.entrySet()) {
            String name = e.getKey();
            if (HOLDER_KEY.equals(name)) {
                continue;
            }
            if (PROTOCOL.contains(name) || covers(declared, name)) {
                kept.put(name, e.getValue());
                continue;
            }
            if (e.getValue() instanceof Map && ((Map<?, ?>) e.getValue()).isEmpty()) {
                continue;
            }
            throw new Jws.Invalid("presentation carries undeclared claim '" + name
                    + "' in the clear: article 5b(3) allows only what we declared");
        }
        return kept;
    }

    /** The envelope: needed to verify, and not attributes of the person. */
    static final Set<String> PROTOCOL = Set.of("iss", "vct", "iat", "exp", "nbf", "sub", "jti",
            "status");

    /** Used for key binding, then dropped. See screen(). */
    static final String HOLDER_KEY = "cnf";

    /**
     * Rebuild the payload with disclosures put back where the issuer had them.
     *
     * An object's `_sd` holds digests of claims that belong AT THAT LEVEL, so a
     * disclosure found there is inserted there and its own value is walked in
     * turn -- which is how `age_equal_or_over.18` comes out nested rather than
     * loose. An array's withheld elements appear as `{"...": digest}` and are
     * replaced in place or dropped.
     */
    private static Object merge(Object node, Map<String, List<Object>> byDigest, Set<String> used,
            String path, Set<String> declared, List<String> disclosedPaths) throws Jws.Invalid {
        if (node instanceof Map) {
            Map<String, Object> out = new LinkedHashMap<>();
            List<Object> digests = null;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) node).entrySet()) {
                String key = String.valueOf(e.getKey());
                if ("_sd".equals(key)) {
                    digests = e.getValue() instanceof List ? Json.array(e.getValue()) : null;
                    continue;
                }
                if ("_sd_alg".equals(key)) {
                    continue;
                }
                out.put(key, merge(e.getValue(), byDigest, used, child(path, key), declared,
                        disclosedPaths));
            }
            if (digests != null) {
                for (Object d : digests) {
                    String digest = String.valueOf(d);
                    List<Object> disclosure = byDigest.get(digest);
                    if (disclosure == null || disclosure.size() != 3) {
                        continue;
                    }
                    String name = String.valueOf(disclosure.get(1));
                    String full = child(path, name);
                    if (!covers(declared, full)) {
                        throw new Jws.Invalid("presentation carries undeclared claim '" + full
                                + "': article 5b(3) allows only what we declared");
                    }
                    used.add(digest);
                    disclosedPaths.add(full);
                    out.put(name, merge(disclosure.get(2), byDigest, used, full, declared,
                            disclosedPaths));
                }
            }
            return out;
        }
        if (node instanceof List) {
            List<Object> out = new ArrayList<>();
            int index = 0;
            for (Object element : (List<?>) node) {
                if (element instanceof Map && ((Map<?, ?>) element).size() == 1
                        && ((Map<?, ?>) element).containsKey("...")) {
                    String digest = String.valueOf(((Map<?, ?>) element).get("..."));
                    List<Object> disclosure = byDigest.get(digest);
                    if (disclosure != null && disclosure.size() == 2) {
                        used.add(digest);
                        String full = child(path, String.valueOf(index));
                        disclosedPaths.add(full);
                        out.add(merge(disclosure.get(1), byDigest, used, full, declared,
                                disclosedPaths));
                    }
                } else {
                    out.add(merge(element, byDigest, used, child(path, String.valueOf(index)),
                            declared, disclosedPaths));
                }
                index++;
            }
            return out;
        }
        return node;
    }

    private static String child(String path, String name) {
        return path.isEmpty() ? name : path + "." + name;
    }

    /**
     * Declared covers a path itself or any ancestor of it.
     *
     * Public because the rule is worth a test of its own: declaring
     * `age_equal_or_over` must admit `age_equal_or_over.18` and must NOT work in
     * reverse, and that asymmetry is the difference between reading a real PID
     * and refusing one.
     */
    public static boolean covers(Set<String> declared, String path) {
        if (declared.contains(path)) {
            return true;
        }
        for (int cut = path.lastIndexOf('.'); cut > 0; cut = path.lastIndexOf('.', cut - 1)) {
            if (declared.contains(path.substring(0, cut))) {
                return true;
            }
        }
        return false;
    }

    private static void checkTime(Map<String, Object> payload, long now) throws Jws.Invalid {
        Object exp = payload.get("exp");
        if (exp instanceof Number && ((Number) exp).longValue() <= now) {
            throw new Jws.Invalid("the attestation expired");
        }
        Object nbf = payload.get("nbf");
        if (nbf instanceof Number && ((Number) nbf).longValue() > now) {
            throw new Jws.Invalid("the attestation is not yet valid");
        }
    }

    private static void collectDigests(Object node, Set<String> into) {
        if (node instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) node).entrySet()) {
                if ("_sd".equals(e.getKey()) && e.getValue() instanceof List) {
                    for (Object d : (List<?>) e.getValue()) {
                        into.add(String.valueOf(d));
                    }
                } else {
                    collectDigests(e.getValue(), into);
                }
            }
        } else if (node instanceof List) {
            for (Object o : (List<?>) node) {
                collectDigests(o, into);
            }
        }
    }

    private static boolean checkKeyBinding(String presentation, String kbJwt,
            Map<String, Object> payload, Policy policy, String jdkName) throws Jws.Invalid {
        Object cnf = payload.get("cnf");
        if (!(cnf instanceof Map)) {
            throw new Jws.Invalid("a key-binding JWT was sent and the token has no cnf");
        }
        Object jwk = ((Map<?, ?>) cnf).get("jwk");
        if (!(jwk instanceof Map)) {
            throw new Jws.Invalid("cnf carries no jwk");
        }
        PublicKey holder = ecFromJwk(Json.object(jwk));
        Jws.Parts kb = Jws.verify(kbJwt, holder);

        Object typ = kb.header().get("typ");
        if (!"kb+jwt".equals(typ)) {
            throw new Jws.Invalid("key-binding typ is " + typ);
        }
        Map<String, Object> kbp = kb.payload();
        if (policy.nonce() != null && !policy.nonce().equals(kbp.get("nonce"))) {
            throw new Jws.Invalid("key binding is for another nonce: this is a replay");
        }
        if (policy.audience() != null && !policy.audience().equals(kbp.get("aud"))) {
            throw new Jws.Invalid("key binding is addressed to " + kbp.get("aud"));
        }
        // sd_hash covers the presentation up to and including the final ~.
        int cut = presentation.lastIndexOf('~');
        String covered = presentation.substring(0, cut + 1);
        String expected = Jws.b64(Jws.hash(jdkName,
                covered.getBytes(StandardCharsets.US_ASCII)));
        if (!expected.equals(kbp.get("sd_hash"))) {
            throw new Jws.Invalid("sd_hash does not cover this presentation:"
                    + " a disclosure was added or removed after the holder signed");
        }
        return true;
    }

    /** A P-256 public key from a JWK's x and y. The only curve this accepts. */
    public static PublicKey ecFromJwk(Map<String, Object> jwk) throws Jws.Invalid {
        if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) {
            throw new Jws.Invalid("only EC P-256 keys are accepted, got "
                    + jwk.get("kty") + "/" + jwk.get("crv"));
        }
        try {
            BigInteger x = new BigInteger(1, Jws.unb64(String.valueOf(jwk.get("x"))));
            BigInteger y = new BigInteger(1, Jws.unb64(String.valueOf(jwk.get("y"))));
            AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
            p.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = p.getParameterSpec(ECParameterSpec.class);
            return KeyFactory.getInstance("EC")
                    .generatePublic(new ECPublicKeySpec(new ECPoint(x, y), spec));
        } catch (Exception e) {
            throw new Jws.Invalid("cannot read the holder key: " + e.getMessage());
        }
    }
}
