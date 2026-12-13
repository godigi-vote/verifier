package lks.evote.credential;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import lks.evote.credential.wallet.Anchor;
import lks.evote.credential.wallet.Eligibility;
import lks.evote.credential.wallet.Json;
import lks.evote.credential.wallet.Jws;
import lks.evote.credential.wallet.MockAttestor;
import lks.evote.credential.wallet.Request;
import lks.evote.credential.wallet.SdJwt;
import lks.evote.credential.wallet.Status;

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
    private static int unrun;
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
        status();
        walletRetains();
        plainClaims();
        System.out.println(checks + " checks, " + failures + " failures"
                + (unrun > 0 ? ", " + unrun + " GROUPS NOT RUN -- ./testdata/fetch.sh" : ""));
        if (unrun > 0) {
            // The check count itself is the signal. This project compares check
            // counts between runs as a matter of course -- "the same check count
            // as 2026-12-01, so the day's work had cost nothing" -- so a smaller
            // number is read here, where a line of prose would not be.
            System.out.println("    NOT RUN means the only checks in this suite that nobody in"
                    + " this repository produced. Everything that passed above passed against"
                    + " bytes we made ourselves.");
        }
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
            missing("RFC 9901's own example", "the SD-JWT format's published token, "
                    + "verified against the issuer key in RFC 9901 Appendix A.5");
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
            missing("the Commission's development PID", "the only real EU Digital Identity "
                    + "credential this project has ever read; it is what found sha3-256, the x5c "
                    + "issuer key and the nested age disclosure");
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

    /**
     * Revocation -- IDENTITY-REQUEST-SPEC.md duty 7a.
     *
     * THE FIRST TWO BLOCKS ARE NOT SELF-REFERENTIAL. The two `lst` strings are
     * the published examples from the IETF Token Status List draft, the
     * document the `status` claim is defined by, and nobody in this repository
     * produced them: if our base64url, our zlib or our bit packing were wrong,
     * the entries would not come out in the order that document states. The
     * mock's own packer is written separately from Status.read (MockAttestor),
     * so these vectors are what settle which of the two is right.
     */
    private static void status() {
        // draft-ietf-oauth-status-list, "Status List in JWT Format": a 1-bit
        // list of 16 entries, and a 2-bit list of 12.
        String oneBit = "eNrbuRgAAhcBXQ";
        String twoBit = "eNo76fITAAPfAgc";
        int[] expectedOne = {1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1};
        int[] expectedTwo = {1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3};
        try {
            byte[] one = Status.inflate(Jws.unb64(oneBit));
            is("the draft's 1-bit list inflates to two bytes", 2, one.length);
            boolean same = true;
            for (int i = 0; i < expectedOne.length; i++) {
                same &= Status.read(one, 1, i) == expectedOne[i];
            }
            is("every 1-bit entry reads as the draft states", true, same);

            byte[] two = Status.inflate(Jws.unb64(twoBit));
            boolean same2 = true;
            for (int i = 0; i < expectedTwo.length; i++) {
                same2 &= Status.read(two, 2, i) == expectedTwo[i];
            }
            is("every 2-bit entry reads as the draft states", true, same2);
            is("a 2-bit list holds SUSPENDED at index 1", Status.SUSPENDED,
                    Status.read(two, 2, 1));
        } catch (Jws.Invalid e) {
            fail("the draft's own vectors", e.getMessage());
        }

        // Reading off the end must not answer VALID, which is what zero means.
        invalid("an index past the end of a list is refused, not read as valid",
                () -> Status.read(new byte[] {0x00, 0x00}, 1, 16));
        invalid("a list that is not zlib data is refused",
                () -> Status.inflate(new byte[] {1, 2, 3, 4}));

        // The reference itself.
        try {
            is("an attestation with no status claim declares none", null,
                    Status.referenceIn(Map.of("vct", "x")));
            Status.Reference r = Status.referenceIn(Map.of("status",
                    Map.of("status_list", Map.of("idx", Integer.valueOf(7), "uri", "https://l"))));
            is("the index is read", 7, r.index());
            is("the uri is read", "https://l", r.uri());
        } catch (Jws.Invalid e) {
            fail("reading a status reference", e.getMessage());
        }
        invalid("a malformed status claim is refused rather than read as absent",
                () -> Status.referenceIn(Map.of("status", Map.of("status_list", "not an object"))));

        // End to end, through the identity layer.
        String uri = "https://demo.invalid/statuslist/1";
        MockAttestor issuer = new MockAttestor();
        Anchor anchor = issuer.anchor("demo-pid");
        int[] states = new int[8];
        states[3] = Status.INVALID;
        states[4] = Status.SUSPENDED;
        String list = issuer.statusList(uri, 2, states, NOW - 60, NOW + 3600);

        is("a VALID entry passes", "checked, VALID", throughStatus(issuer, anchor, uri, 0,
                u -> list));
        is("a REVOKED entry is refused", null, throughStatus(issuer, anchor, uri, 3, u -> list));
        is("a SUSPENDED entry is refused, not softened", null,
                throughStatus(issuer, anchor, uri, 4, u -> list));
        is("a status list for another uri cannot clear this one", null,
                throughStatus(issuer, anchor, uri, 0,
                        u -> issuer.statusList("https://demo.invalid/statuslist/2", 2, states,
                                NOW - 60, NOW + 3600)));
        is("an expired status list cannot answer", null,
                throughStatus(issuer, anchor, uri, 0,
                        u -> issuer.statusList(uri, 2, states, NOW - 7200, NOW - 3600)));
        is("a token typed as something else is not a status list", null,
                throughStatus(issuer, anchor, uri, 0,
                        u -> issuer.mistypedStatusList(uri, NOW - 60, NOW + 3600)));
        is("a status list that cannot be had is a refusal, not a pass", null,
                throughStatus(issuer, anchor, uri, 0, u -> null));

        // THE CASE THAT MATTERS MOST: declaring a status list and having
        // nowhere to read one must refuse, because the alternative is assuming
        // an attestation is still valid because we did not look.
        is("declaring a status list with no source configured is refused", null,
                throughStatus(issuer, anchor, uri, 0, null));
    }

    /**
     * Run one presentation that declares a status list, and say what the
     * assurance recorded -- or null if it was refused.
     */
    private static String throughStatus(MockAttestor issuer, Anchor anchor, String uri, int index,
            Status.Lists lists) {
        KeyPair holder = MockAttestor.p256();
        String[] held = new String[1];
        WalletIdentity id = new WalletIdentity(anchor, AUD, 18, s -> held[0], () -> NOW, lists);
        Map<String, Object> request = id.requestFor("status-session");
        MockAttestor.Issued pid = issuer.pid(holder, Map.of("18", Boolean.TRUE), List.of("LV"),
                NOW - 10, NOW + 3600, uri, index);
        held[0] = MockAttestor.keyBinding(pid.present(Request.AGE_CLAIM), holder,
                String.valueOf(request.get("nonce")), AUD, NOW);
        try {
            String assurance = id.authenticate("status-session").assurance();
            int at = assurance.indexOf("revocation=");
            return at < 0 ? "no revocation field" : assurance.substring(at + "revocation=".length());
        } catch (Identity.Unavailable e) {
            return null;
        }
    }

    /**
     * What `WalletIdentity` still holds once it has answered -- the check the
     * retention audit of 2026-12-13 found had no equivalent anywhere.
     *
     * `CredentialTest.nothingRetainsBothHalves` scans the issuer for KNOWN
     * personas kods STRINGS, which is a check shaped around an identifier. A
     * wallet presentation is not an identifier: it is 1-6 KB of base64url, and
     * every assumption in this repository about what an identity looks like is
     * a charset-and-length assumption that it defeats. So nothing that existed
     * could have caught a presentation being kept.
     *
     * IDENTITY-REQUEST-SPEC.md section 6 is the rule being checked: a
     * presentation MUST NOT outlive the call that verifies it, the nonce MUST
     * be deleted when used, and no part of it may be retained to key anything
     * later. This asserts all three against the object graph rather than
     * against the prose.
     *
     * It says "no part of the presentation appears in any reachable field",
     * which is what a reflective check can honestly say -- the same caveat
     * CredentialTest carries.
     */
    private static void walletRetains() {
        MockAttestor issuer = new MockAttestor();
        Anchor anchor = issuer.anchor("demo-pid");
        KeyPair holder = MockAttestor.p256();
        String[] held = new String[1];
        WalletIdentity id = new WalletIdentity(anchor, AUD, 18, s -> held[0], () -> NOW);

        Map<String, Object> request = id.requestFor("retention-session");
        String nonce = String.valueOf(request.get("nonce"));
        MockAttestor.Issued pid = issuer.pid(holder, Map.of("18", Boolean.TRUE), List.of("LV"),
                NOW - 10, NOW + 3600);
        String presentation = MockAttestor.keyBinding(pid.present(Request.AGE_CLAIM), holder,
                nonce, AUD, NOW);
        held[0] = presentation;

        String assurance;
        try {
            assurance = id.authenticate("retention-session").assurance();
        } catch (Identity.Unavailable e) {
            fail("the retention case must authenticate first", e.getMessage());
            return;
        }
        // The transport still holds it; that is the caller's business and not
        // this object's. Clear it so the scan measures WalletIdentity alone.
        held[0] = null;

        List<String> reachable = new ArrayList<>();
        collect(id, reachable, new java.util.IdentityHashMap<Object, Object>(), 0);

        String issued = presentation.substring(0, 40);
        String binding = presentation.substring(presentation.lastIndexOf('~') + 1,
                presentation.lastIndexOf('~') + 41);
        boolean holdsToken = false;
        boolean holdsNonce = false;
        for (String reached : reachable) {
            holdsToken |= reached.contains(issued) || reached.contains(binding);
            holdsNonce |= reached.contains(nonce);
        }
        is("the presentation does not outlive the call that verified it (" + reachable.size()
                + " strings reached)", false, holdsToken);
        is("the nonce is gone, which is the replay check and the retention rule at once",
                false, holdsNonce);
        is("and the assurance string carries no part of the presentation", false,
                assurance.contains(issued) || assurance.contains(binding));
        is("the assurance says what it DID establish instead", true,
                assurance.contains("key-bound=true") && assurance.contains("revocation="));
    }

    /** Every String reachable from an object, for the retention scan. */
    private static void collect(Object node, List<String> into,
            java.util.IdentityHashMap<Object, Object> seen, int depth) {
        if (node == null || depth > 12 || seen.put(node, node) != null) {
            return;
        }
        if (node instanceof String) {
            into.add((String) node);
            return;
        }
        if (node instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) node).entrySet()) {
                collect(e.getKey(), into, seen, depth + 1);
                collect(e.getValue(), into, seen, depth + 1);
            }
            return;
        }
        if (node instanceof Iterable) {
            for (Object o : (Iterable<?>) node) {
                collect(o, into, seen, depth + 1);
            }
            return;
        }
        if (node instanceof Object[]) {
            for (Object o : (Object[]) node) {
                collect(o, into, seen, depth + 1);
            }
            return;
        }
        Class<?> type = node.getClass();
        if (type.isArray() || type.getName().startsWith("java.")) {
            return;
        }
        for (java.lang.reflect.Field f : type.getDeclaredFields()) {
            if (java.lang.reflect.Modifier.isStatic(f.getModifiers())) {
                continue;
            }
            try {
                f.setAccessible(true);
                collect(f.get(node), into, seen, depth + 1);
            } catch (ReflectiveOperationException | RuntimeException skipped) {
                // A field the JDK refuses to open is skipped, as CredentialTest does.
            }
        }
    }

    /**
     * Question 80: what a verifier does with a claim it did not declare and the
     * holder did not disclose.
     *
     * The three cases are read off the two real vectors rather than invented. A
     * published PID's plain payload is `iss`, `vct`, `iat`, `exp`, `cnf`, and
     * `address`, `age_equal_or_over` and `place_of_birth` as objects whose only
     * member is their own `_sd`. So the envelope is kept, the empty containers
     * are dropped, the holder key is dropped, and anything else is refused.
     */
    private static void plainClaims() {
        MockAttestor issuer = new MockAttestor();
        KeyPair holder = MockAttestor.p256();
        SdJwt.Policy policy = new SdJwt.Policy(Request.PID_VCT, AUD, "n", Request.DECLARED,
                false, NOW);

        // An attribute the issuer put in the clear is still an attribute.
        MockAttestor.Issued leaky = issuer.pidWithPlain(holder, Map.of("18", Boolean.TRUE),
                Map.of("family_name", "Neal"), NOW - 10, NOW + 3600);
        invalid("a plain claim outside the declared list is refused, not ignored",
                () -> SdJwt.verify(leaky.present(Request.AGE_CLAIM), issuer.anchor("a").key(),
                        policy));

        // A container with something actually in it is not the empty case.
        MockAttestor.Issued full = issuer.pidWithPlain(holder, Map.of("18", Boolean.TRUE),
                Map.of("address", Map.of("country", "LV")), NOW - 10, NOW + 3600);
        invalid("a container that arrives non-empty is refused like any other claim",
                () -> SdJwt.verify(full.present(Request.AGE_CLAIM), issuer.anchor("a").key(),
                        policy));

        // The envelope survives; the holder key does not.
        MockAttestor.Issued ordinary = issuer.pidWithPlain(holder, Map.of("18", Boolean.TRUE),
                Map.of("address", Map.of()), NOW - 10, NOW + 3600);
        try {
            SdJwt.Verified v = SdJwt.verify(ordinary.present(Request.AGE_CLAIM),
                    issuer.anchor("a").key(), policy);
            is("the issuer survives screening", true, v.claims().containsKey("iss"));
            is("the type survives screening", true, v.claims().containsKey("vct"));
            is("the declared claim survives screening", true,
                    v.claims().containsKey(Request.AGE_CLAIM));
            is("an empty container is dropped rather than carried", false,
                    v.claims().containsKey("address"));
            is("THE HOLDER KEY IS NOT HANDED TO THE CALLER", false,
                    v.claims().containsKey("cnf"));
        } catch (Jws.Invalid e) {
            fail("an ordinary PID must still verify", e.getMessage());
        }
    }

    /**
     * A third-party vector is not on disk, so its checks did not run.
     *
     * NOT a failure, and NOT silence -- question 81, 2026-12-13. The bytes are
     * fetched rather than committed because they are a presentation and
     * IDENTITY-REQUEST-SPEC.md section 6 rule 1 forbids writing one to a file.
     * A red suite by default would be silenced within a week; a suite that
     * passes without saying what it did not check is the failure this project
     * met twice on 2026-12-12. So it says so, loudly, and the headline check
     * count drops -- which is the part somebody actually notices.
     */
    private static void missing(String what, String whatItIsWorth) {
        unrun++;
        System.out.println("NOT RUN: " + what + " -- " + whatItIsWorth + "."
                + " Run ./testdata/fetch.sh from the component directory.");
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
