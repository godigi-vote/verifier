package lks.evote.credential;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.List;
import java.util.Map;
import lks.evote.credential.wallet.Anchor;
import lks.evote.credential.wallet.Eligibility;
import lks.evote.credential.wallet.Json;
import lks.evote.credential.wallet.Jws;
import lks.evote.credential.wallet.MockAttestor;
import lks.evote.credential.wallet.Request;
import lks.evote.credential.wallet.SdJwt;

/**
 * The wallet path, checked.
 *
 * WHAT THESE CHECKS ARE WORTH, SAID FIRST, AND IT CHANGED ON 2026-11-21.
 *
 * Most tokens here are issued by MockAttestor from a key generated in this
 * process, and those checks are SELF-REFERENTIAL: they show our verifier accepts
 * what our issuer makes and refuses what it should refuse.
 *
 * `vector()` is not. It reads `testdata/rfc9901-sd-jwt-kb.txt` -- RFC 9901's own
 * example, as published in the EU reference library's test sources -- and
 * verifies it against the issuer key published in RFC 9901 Appendix A.5. THAT
 * TOKEN WAS MADE BY SOMEBODY ELSE'S IMPLEMENTATION AND ITS SIGNATURE CANNOT BE
 * FAKED: if our base64url, JSON reader, digest rule, ES256 verification or
 * sd_hash computation were wrong in any detail, it would not verify. It is the
 * role `tally/testdata/sv2022.tsv` plays for the arithmetic.
 *
 * WHAT IS STILL NOT CHECKED AGAINST ANYBODY ELSE: the PID shape itself. That
 * token carries `typ: example+sd-jwt`, no `vct`, and discloses a name -- so it
 * exercises the FORMAT and not the attestation type we would really read. A real
 * PID vector exists and is unusable here: its `_sd_alg` is `sha3-256` and it
 * expired in 2024. `testdata/README.md` records both.
 *
 * So the checks are grouped by what they would catch: format handling, then the
 * four refusals that matter (replay, wrong audience, tampering, undeclared
 * data), then the two decisions this slice encodes -- no personas kods, and a
 * parameterised age threshold.
 */
public final class WalletTest {

    private static int checks;
    private static int failures;
    private static final long NOW = 1_800_000_000L;
    private static final String AUD = "https://evote.example/relying-party";

    public static void main(String[] args) {
        json();
        jws();
        sdJwt();
        thresholds();
        identity();
        eligibility();
        declared();
        vector();
        realPid();
        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(failures);
        }
    }

    private static void json() {
        Object o = Json.parse("{\"a\":[1,2.5,true,null,\"x\\n\"],\"b\":{\"c\":-3}}");
        Map<String, Object> m = Json.object(o);
        is("json array length", 5, Json.array(m.get("a")).size());
        is("json nested number", Long.valueOf(-3), Json.object(m.get("b")).get("c"));
        is("json string escape", "x\n", Json.array(m.get("a")).get(4));
        is("json round trip", "{\"k\":[1,\"v\"]}", Json.write(Json.parse("{\"k\":[1,\"v\"]}")));
        threw("json refuses trailing data", () -> Json.parse("{} {}"));
        threw("json refuses truncation", () -> Json.parse("{\"a\":"));
    }

    private static void jws() {
        KeyPair k = MockAttestor.p256();
        KeyPair other = MockAttestor.p256();
        String token = Jws.sign(Map.of("alg", "ES256"), Map.of("iss", "x"), k.getPrivate());
        try {
            Jws.Parts p = Jws.verify(token, k.getPublic());
            is("jws payload read", "x", p.payload().get("iss"));
        } catch (Jws.Invalid e) {
            fail("jws verify", e.getMessage());
        }
        invalid("jws refuses another key", () -> Jws.verify(token, other.getPublic()));
        invalid("jws refuses two parts", () -> Jws.verify("a.b", k.getPublic()));
        String none = Jws.b64("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + Jws.b64("{}".getBytes(StandardCharsets.UTF_8)) + ".";
        invalid("jws refuses alg none", () -> Jws.verify(none, k.getPublic()));
        String tampered = token.substring(0, token.indexOf('.') + 1)
                + Jws.b64("{\"iss\":\"y\"}".getBytes(StandardCharsets.UTF_8))
                + token.substring(token.lastIndexOf('.'));
        invalid("jws refuses a swapped payload", () -> Jws.verify(tampered, k.getPublic()));
    }

    private static void sdJwt() {
        MockAttestor issuer = new MockAttestor();
        Anchor anchor = issuer.anchor("demo-pid");
        KeyPair holder = MockAttestor.p256();
        MockAttestor.Issued pid = issuer.pid(holder, Map.of("18", Boolean.TRUE),
                List.of("LV"), NOW - 10, NOW + 3600);

        String bare = pid.present(Request.AGE_CLAIM);
        String bound = MockAttestor.keyBinding(bare, holder, "n-1", AUD, NOW);
        SdJwt.Policy ok = policy("n-1", NOW);

        try {
            SdJwt.Verified v = SdJwt.verify(bound, anchor.key(), ok);
            is("sd-jwt discloses the age fact", Boolean.TRUE,
                    ((Map<?, ?>) v.claims().get(Request.AGE_CLAIM)).get("18"));
            is("sd-jwt counts disclosures", 1, v.disclosures());
            is("sd-jwt reports key binding", Boolean.TRUE, Boolean.valueOf(v.keyBound()));
            is("sd-jwt withholds what was not disclosed", null,
                    v.claims().get(Request.NATIONALITIES_CLAIM));
        } catch (Jws.Invalid e) {
            fail("sd-jwt happy path", e.getMessage());
        }

        invalid("sd-jwt refuses a replayed nonce",
                () -> SdJwt.verify(bound, anchor.key(), policy("n-2", NOW)));
        invalid("sd-jwt refuses another audience", () -> SdJwt.verify(bound, anchor.key(),
                new SdJwt.Policy(Request.PID_VCT, "https://elsewhere.example", "n-1",
                        Request.DECLARED, true, NOW)));
        invalid("sd-jwt refuses an expired attestation",
                () -> SdJwt.verify(bound, anchor.key(), policy("n-1", NOW + 7200)));
        invalid("sd-jwt refuses the wrong vct", () -> SdJwt.verify(bound, anchor.key(),
                new SdJwt.Policy("urn:eudi:other:1", AUD, "n-1", Request.DECLARED, true, NOW)));
        invalid("sd-jwt requires key binding when asked",
                () -> SdJwt.verify(bare, anchor.key(), ok));

        String invented = Jws.b64(Json.write(List.of("salt", "family_name", "Bērziņš"))
                .getBytes(StandardCharsets.UTF_8));
        String withInvented = bare + invented + "~";
        invalid("sd-jwt refuses a disclosure matching no digest",
                () -> SdJwt.verify(withInvented, anchor.key(), ok));

        String stripped = pid.token() + "~" + bound.substring(bound.lastIndexOf('~') + 1);
        invalid("sd-jwt refuses a presentation edited after key binding",
                () -> SdJwt.verify(stripped, anchor.key(), ok));

        MockAttestor.Issued extra = issuer.pid(holder, Map.of("18", Boolean.TRUE),
                List.of("LV"), NOW - 10, NOW + 3600);
        String undeclared = extra.token() + "~" + extra.disclosures()
                .get(Request.NATIONALITIES_CLAIM) + "~";
        invalid("sd-jwt refuses an undeclared claim (article 5b(3))",
                () -> SdJwt.verify(MockAttestor.keyBinding(undeclared, holder, "n-1", AUD, NOW),
                        anchor.key(), ok));
    }

    private static void thresholds() {
        is("over 18 satisfies 18", true,
                WalletIdentity.overThreshold(Map.of("18", Boolean.TRUE), 18));
        is("over 21 satisfies 18", true,
                WalletIdentity.overThreshold(Map.of("21", Boolean.TRUE), 18));
        is("over 16 does not satisfy 18", false,
                WalletIdentity.overThreshold(Map.of("16", Boolean.TRUE), 18));
        is("over 16 satisfies 16", true,
                WalletIdentity.overThreshold(Map.of("16", Boolean.TRUE), 16));
        is("a false assertion satisfies nothing", false,
                WalletIdentity.overThreshold(Map.of("18", Boolean.FALSE), 18));
        is("a non-numeric key is ignored", false,
                WalletIdentity.overThreshold(Map.of("adult", Boolean.TRUE), 18));
    }

    private static void identity() {
        MockAttestor issuer = new MockAttestor();
        Anchor anchor = issuer.anchor("demo-pid");
        KeyPair holder = MockAttestor.p256();
        String[] held = new String[1];
        WalletIdentity id = new WalletIdentity(anchor, AUD, 18, s -> held[0], () -> NOW);

        Map<String, Object> request = id.requestFor("session-1");
        is("the request is a vp_token request", "vp_token", request.get("response_type"));
        is("the request names us as the client", AUD, request.get("client_id"));
        String nonce = String.valueOf(request.get("nonce"));
        is("the nonce is ours and long", true, nonce.length() >= 40);

        MockAttestor.Issued pid = issuer.pid(holder, Map.of("18", Boolean.TRUE),
                List.of("LV"), NOW - 10, NOW + 3600);
        held[0] = MockAttestor.keyBinding(pid.present(Request.AGE_CLAIM), holder, nonce, AUD, NOW);

        try {
            Identity.Attestation a = id.authenticate("session-1");
            is("the age fact comes back", true, a.ofVotingAge());
            is("NO personas kods is carried", null, a.personasKods());
            is("a demo anchor is not evidential", false, a.evidential());
            is("the caveat travels with it", true, a.caveat().contains("SYNTHETIC"));
            is("assurance names the anchor", true, a.assurance().contains("demo-pid"));
            is("assurance records key binding", true, a.assurance().contains("key-bound=true"));
        } catch (Identity.Unavailable e) {
            fail("wallet authenticate", e.getMessage());
        }

        unavailable("a nonce is one-shot, so a replay fails",
                () -> id.authenticate("session-1"));
        unavailable("no request means no authentication",
                () -> id.authenticate("session-never-opened"));

        WalletIdentity strict = new WalletIdentity(anchor, AUD, 21, s -> held[0], () -> NOW);
        Map<String, Object> r2 = strict.requestFor("session-2");
        held[0] = MockAttestor.keyBinding(pid.present(Request.AGE_CLAIM), holder,
                String.valueOf(r2.get("nonce")), AUD, NOW);
        unavailable("an over-18 fact cannot answer an over-21 question",
                () -> strict.authenticate("session-2"));

        is("describe says what it will not do", true, id.describe().contains("no personas kods"));
    }

    private static void eligibility() {
        MockAttestor register = new MockAttestor();
        Anchor anchor = register.anchor("demo-register");
        KeyPair holder = MockAttestor.p256();
        MockAttestor.Issued att = register.eligibility(holder, "election-2026", true,
                NOW - 10, NOW + 3600);
        String bound = MockAttestor.keyBinding(
                att.present(Request.ELECTION_CLAIM, Request.ELIGIBLE_CLAIM), holder, "e-1", AUD,
                NOW);
        try {
            Eligibility.Entitled e = Eligibility.verify(bound, anchor, AUD, "e-1",
                    "election-2026", NOW);
            is("the register's attestation is entitled", true, e.entitled());
            is("it names its election", "election-2026", e.election());
            is("and it is not evidence", false, e.evidential());
        } catch (Jws.Invalid e) {
            fail("eligibility happy path", e.getMessage());
        }
        invalid("an attestation for another election is refused",
                () -> Eligibility.verify(bound, anchor, AUD, "e-1", "election-2030", NOW));

        MockAttestor.Issued no = register.eligibility(holder, "election-2026", false,
                NOW - 10, NOW + 3600);
        String boundNo = MockAttestor.keyBinding(
                no.present(Request.ELECTION_CLAIM, Request.ELIGIBLE_CLAIM), holder, "e-2", AUD,
                NOW);
        try {
            is("a refusal is reported and not thrown", false,
                    Eligibility.verify(boundNo, anchor, AUD, "e-2", "election-2026", NOW)
                            .entitled());
        } catch (Jws.Invalid e) {
            fail("eligibility refusal", e.getMessage());
        }
    }

    private static void declared() {
        is("the age fact is declared", true, Request.DECLARED.contains(Request.AGE_CLAIM));
        is("nationalities is NOT declared, by design", false,
                Request.DECLARED.contains(Request.NATIONALITIES_CLAIM));
        is("no name is declared", false, Request.DECLARED.contains("family_name"));
        is("no identifier is declared", false,
                Request.DECLARED.contains("personal_administrative_number"));
        is("the declared set is three claims", 3, Request.DECLARED.size());
        Map<String, Object> q = Request.pidQuery("n", AUD);
        List<Object> creds = Json.array(Json.object(q.get("dcql_query")).get("credentials"));
        List<Object> claims = Json.array(Json.object(creds.get(0)).get("claims"));
        is("the query asks for one claim", 1, claims.size());
        is("and that claim is the age fact", List.of(Request.AGE_CLAIM),
                Json.object(claims.get(0)).get("path"));
        is("the format is SD-JWT VC, not mdoc", "dc+sd-jwt",
                Json.object(creds.get(0)).get("format"));
    }

/**
     * RFC 9901's example, verified against RFC 9901 Appendix A.5's issuer key.
     *
     * Bytes this project did not produce, read from a file rather than typed
     * into source so that no transcription can alter them -- the md5 and the
     * provenance are in testdata/README.md.
     */
    private static void vector() {
        String presentation;
        try {
            presentation = java.nio.file.Files
                    .readString(java.nio.file.Path.of("testdata/rfc9901-sd-jwt-kb.txt")).trim();
        } catch (java.io.IOException e) {
            fail("the published vector is missing", e.getMessage()
                    + " (run from the component directory, as build.sh does)");
            return;
        }
        is("the vector is the published 1186-character token", 1186, presentation.length());

        // RFC 9901 Appendix A.5, "Elliptic Curve Key Used in the Examples".
        Map<String, Object> issuerJwk = Map.of(
                "kty", "EC", "crv", "P-256",
                "x", "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
                "y", "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8");
        java.security.PublicKey issuer;
        try {
            issuer = SdJwt.ecFromJwk(issuerJwk);
        } catch (Jws.Invalid e) {
            fail("the RFC 9901 A.5 key did not load", e.getMessage());
            return;
        }

        // The example's own nonce and audience, from its key-binding JWT.
        String nonce = "1234567890";
        String audience = "https://verifier.example.org";
        long now = 1_725_400_000L;
        SdJwt.Policy wide = new SdJwt.Policy(null, audience, nonce,
                java.util.Set.of("family_name", "given_name"), true, now);

        try {
            SdJwt.Verified v = SdJwt.verify(presentation, issuer, wide);
            is("a third party's issuer signature verifies", "https://issuer.example.com",
                    v.issuer());
            is("a third party's key binding verifies", Boolean.TRUE,
                    Boolean.valueOf(v.keyBound()));
            is("both of its disclosures match their digests", 2, v.disclosures());
            is("and the disclosed values come out right", "Doe", v.claims().get("family_name"));
            is("the second one too", "John", v.claims().get("given_name"));
        } catch (Jws.Invalid e) {
            fail("the published vector did not verify", e.getMessage());
        }

        // The same bytes, against the list we actually declared: article 5b(3)
        // firing on somebody else's token rather than on our own.
        invalid("the real declared list refuses this vector's name claims",
                () -> SdJwt.verify(presentation, issuer,
                        new SdJwt.Policy(null, audience, nonce, Request.DECLARED, true, now)));

        invalid("a third party's token is refused under another nonce",
                () -> SdJwt.verify(presentation, issuer, new SdJwt.Policy(null, audience,
                        "not-the-nonce", java.util.Set.of("family_name", "given_name"), true,
                        now)));

        String flipped = presentation.substring(0, presentation.length() - 2)
                + (presentation.endsWith("Q") ? "R" : "Q");
        invalid("one altered character in the key-binding signature is caught",
                () -> SdJwt.verify(flipped, issuer, wide));

        int firstTilde = presentation.indexOf('~');
        int lastTilde = presentation.lastIndexOf('~');
        String oneDisclosureDropped = presentation.substring(0, firstTilde + 1)
                + presentation.substring(presentation.indexOf('~', firstTilde + 1) + 1);
        invalid("dropping a disclosure breaks the holder's sd_hash",
                () -> SdJwt.verify(oneDisclosureDropped, issuer, wide));
        is("the vector has a key-binding JWT after its last tilde", true,
                lastTilde < presentation.length() - 1);
    }

/**
     * A real EUDI PID, from the Commission's own development issuer.
     *
     * THIS IS THE VECTOR THAT CHANGED THE CODE. Reading it on 2026-11-21 found
     * three things a sha-256-only, flat, JWK-only reader gets wrong: its
     * `_sd_alg` is sha3-256, its issuer key is an x5c certificate rather than a
     * cnf jwk, and `age_equal_or_over` is an OBJECT whose over-18 flag is a
     * separate nested disclosure. All three are now handled, and this test is
     * what keeps them handled.
     *
     * THE CERTIFICATE IS PINNED, NOT TRUSTED. Its key signs the token, so taking
     * it from the token and believing it would be circular -- Anchor's whole
     * point. Pinning the fingerprint here is a trust decision made in source,
     * where a reader can see it.
     */
    private static void realPid() {
        String presentation;
        try {
            presentation = java.nio.file.Files
                    .readString(java.nio.file.Path.of("testdata/eudi-dev-pid-sdjwtvc.txt")).trim();
        } catch (java.io.IOException e) {
            fail("the PID vector is missing", e.getMessage());
            return;
        }
        java.security.PublicKey issuer;
        try {
            java.security.cert.X509Certificate leaf = Jws.x5cLeaf(presentation.split("~")[0]);
            is("the pinned issuer certificate is the one we read",
                    "1F06B60CEAC6A2B8AA4AC9505B9CC98AB44E1B0F715F8A7C116B6E27784A5DF1",
                    Jws.fingerprint(leaf));
            issuer = leaf.getPublicKey();
        } catch (Jws.Invalid e) {
            fail("the PID's x5c leaf did not load", e.getMessage());
            return;
        }

        // Before its exp of 1735734415 (2024-12-31). A vector cannot be re-issued.
        long now = 1_735_000_000L;
        java.util.Set<String> wide = java.util.Set.of("family_name", "given_name", "birthdate",
                "age_equal_or_over", "age_in_years", "age_birth_year", "birth_family_name",
                "birth_given_name", "place_of_birth", "address", "gender", "nationalities",
                "issuing_authority", "document_number", "administrative_number",
                "issuing_country", "issuing_jurisdiction");
        try {
            SdJwt.Verified v = SdJwt.verify(presentation, issuer, new SdJwt.Policy(
                    "urn:eu.europa.ec.eudi:pid:1", null, null, wide, false, now));
            is("a real PID verifies", "https://dev.issuer-backend.eudiw.dev", v.issuer());
            is("all 23 of its disclosures match under sha3-256", 23, v.disclosures());
            is("the over-18 flag is NESTED where the issuer put it", Boolean.TRUE,
                    ((Map<?, ?>) v.claims().get(Request.AGE_CLAIM)).get("18"));
            is("and the path records the nesting", true,
                    v.disclosedPaths().contains("age_equal_or_over.18"));
            is("a nested address claim lands inside address", true,
                    v.disclosedPaths().contains("address.locality"));
            is("the threshold test reads the real shape", true, WalletIdentity.overThreshold(
                    (Map<?, ?>) v.claims().get(Request.AGE_CLAIM), 18));
            is("an undisclosed digest is simply absent", null, v.claims().get("picture"));
        } catch (Jws.Invalid e) {
            fail("the real PID did not verify", e.getMessage());
        }

        invalid("our own declared list refuses a full PID (article 5b(3))",
                () -> SdJwt.verify(presentation, issuer, new SdJwt.Policy(
                        "urn:eu.europa.ec.eudi:pid:1", null, null, Request.DECLARED, false, now)));
        invalid("an issuance-form PID is refused where key binding is required",
                () -> SdJwt.verify(presentation, issuer, new SdJwt.Policy(
                        "urn:eu.europa.ec.eudi:pid:1", null, null, wide, true, now)));
        invalid("and it is refused once expired",
                () -> SdJwt.verify(presentation, issuer, new SdJwt.Policy(
                        "urn:eu.europa.ec.eudi:pid:1", null, null, wide, false, 1_800_000_000L)));
        invalid("an unknown _sd_alg is refused", () -> Jws.jdkName("sha-512"));
        is("sha3-256 maps to the JDK name", "SHA3-256", jdkNameOf("sha3-256"));
        is("a declared parent covers its descendants", true,
                SdJwt.covers(java.util.Set.of("age_equal_or_over"), "age_equal_or_over.18"));
        is("but a descendant does not cover its parent", false,
                SdJwt.covers(java.util.Set.of("age_equal_or_over.18"), "age_equal_or_over"));
    }

    private static String jdkNameOf(String sdAlg) {
        try {
            return Jws.jdkName(sdAlg);
        } catch (Jws.Invalid e) {
            return "refused";
        }
    }

    private static SdJwt.Policy policy(String nonce, long now) {
        return new SdJwt.Policy(Request.PID_VCT, AUD, nonce, Request.DECLARED, true, now);
    }

    private interface Risky {
        void run() throws Exception;
    }

    private static void is(String what, Object expected, Object got) {
        checks++;
        if (expected == null ? got != null : !expected.equals(got)) {
            failures++;
            System.out.println("FAIL " + what + ": expected " + expected + ", got " + got);
        }
    }

    private static void invalid(String what, Risky r) {
        checks++;
        try {
            r.run();
            failures++;
            System.out.println("FAIL " + what + ": it was accepted");
        } catch (Jws.Invalid expected) {
            // what should happen
        } catch (Exception e) {
            failures++;
            System.out.println("FAIL " + what + ": wrong exception " + e);
        }
    }

    private static void unavailable(String what, Risky r) {
        checks++;
        try {
            r.run();
            failures++;
            System.out.println("FAIL " + what + ": it was accepted");
        } catch (Identity.Unavailable expected) {
            // what should happen
        } catch (Exception e) {
            failures++;
            System.out.println("FAIL " + what + ": wrong exception " + e);
        }
    }

    private static void threw(String what, Runnable r) {
        checks++;
        try {
            r.run();
            failures++;
            System.out.println("FAIL " + what + ": it was accepted");
        } catch (RuntimeException expected) {
            // what should happen
        }
    }

    private static void fail(String what, String why) {
        checks++;
        failures++;
        System.out.println("FAIL " + what + ": " + why);
    }

    private WalletTest() {
    }
}
