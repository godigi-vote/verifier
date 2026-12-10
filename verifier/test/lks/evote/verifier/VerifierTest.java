package lks.evote.verifier;

import java.math.BigInteger;

/**
 * The checks that matter for a verifier: that it agrees with the specification
 * it was written from, and that it refuses what it should.
 *
 * THE ANCHOR CHECKS ARE THE POINT. SPEC-1.91.md section 4's anchors were
 * computed from record/Eg.java. This class recomputes them with Hash.java,
 * which was written from section 3 of the document and shares no code with
 * Eg.java -- so agreement here is TWO IMPLEMENTATIONS AGREEING THROUGH A
 * DOCUMENT, which is the only kind of agreement worth anything. Disagreement
 * would mean section 3 is wrong, and that is exactly what a third
 * implementation is for.
 */
public final class VerifierTest {

    private static int checks = 0;
    private static int failures = 0;

    /** SPEC-1.91.md section 2's q, needed as the hash modulus for the anchors. */
    private static final BigInteger Q = new BigInteger(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43", 16);

    public static void main(String[] args) {
        theEncoding();
        theAnchors();
        theHashRefusesWhatSection3DoesNotDefine();
        jsonReadsAndRefuses();
        thePrimalityCheckRefusesComposites();
        theBallotStateReaderAcceptsBothAndRefusesTheRest();
        theFactLayout();
        theFactReader();

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    /** Section 3's enc table: minimal uppercase hex, not fixed width. */
    private static void theEncoding() {
        eq("enc(0)", "00", Hash.minimalHex(BigInteger.ZERO));
        eq("enc(1)", "01", Hash.minimalHex(BigInteger.ONE));
        eq("enc(255)", "FF", Hash.minimalHex(BigInteger.valueOf(255)));
        eq("enc(256)", "0100", Hash.minimalHex(BigInteger.valueOf(256)));
        eq("enc(4095)", "0FFF", Hash.minimalHex(BigInteger.valueOf(4095)));
    }

    /**
     * Section 4's anchors, recomputed by an implementation written from section
     * 3 rather than from the one that produced them.
     */
    private static void theAnchors() {
        anchor("H(q; \"\")", "565D240F5343E625AE579A4D45A770F1F02C6368B5ED4D06DA4FBE6F47C28866", "");
        anchor("H(q; \"abc\")", "6698EBE04F9AEDDDB293A67840A08DCAE0A70F900C19A83D076B8DC2E6EE7C01", "abc");
        anchor("H(q; counting 1)", "7B75AA6E56F7F0879C2BDCF312ACBA854EEACD8110E8CEFDB9C9BADD5DBA9903",
                Integer.valueOf(1));
        anchor("H(q; element 1)", "59EE7D7870783E711A9207A3F70BDFCA8D7F0E007BB444ABE3E2D28AEFDEDD34",
                BigInteger.ONE);
        anchor("H(q; \"a\", counting 1, element 1)",
                "C9C48CBB71F0FAB7EF4176E4E56849E00BC86942571458504D097BA902BEDB93",
                "a", Integer.valueOf(1), BigInteger.ONE);

        // THE PAIR SECTION 3 WARNS ABOUT, asserted as a difference rather than
        // left implied: the same number, two types, two hashes. An
        // implementation that normalised them would pass everything above and
        // fail this one line.
        ok("the counting integer 1 and the group element 1 hash DIFFERENTLY",
                !Hash.of(Q, Integer.valueOf(1)).equals(Hash.of(Q, BigInteger.ONE)));
    }

    private static void theHashRefusesWhatSection3DoesNotDefine() {
        boolean refused = false;
        try {
            Hash.of(Q, Long.valueOf(1));
        } catch (IllegalArgumentException expected) {
            refused = true;
        }
        ok("a type section 3 does not define is REFUSED rather than toString()ed", refused);
    }

    private static void jsonReadsAndRefuses() {
        Object o = Json.parse("{\"a\":[1,2,{\"b\":\"x\"}],\"c\":true,\"d\":null}");
        eq("a nested object reads back", "x",
                Json.str(Json.arr(Json.get(o, "a"), "a").get(2), "b"));
        ok("an array length is read", Json.arr(Json.get(o, "a"), "a").size() == 3);
        refuses("trailing text", "{} {}");
        refuses("an unterminated string", "{\"a\":\"x}");
        refuses("a missing colon", "{\"a\" 1}");
        refuses("an unterminated object", "{\"a\":1");
        refuses("nothing at all", "");
    }

    /**
     * Section 2's primality, exercised on SMALL numbers in microseconds.
     *
     * THE FAILURE PATH IS WHAT IS BEING TESTED. Group.from cannot reach this
     * with a composite p, because the pin refuses the parameters long before:
     * so the only way to know the refusal works is to call it directly, and a
     * check whose failure path has never run is a check nobody has tested.
     *
     * AND ONE CASE PINS THE ORDER, which the two obvious ones do not: with one
     * composite argument the message names it whichever argument is tested
     * first, so swapping the two tests in requirePrimes would keep those two
     * green. (composite, composite) is the case that fails if q stops being
     * first, and q is first so that a 256-bit refusal costs microseconds rather
     * than waiting out the 4096-bit test.
     */
    private static void thePrimalityCheckRefusesComposites() {
        BigInteger prime = BigInteger.valueOf(2_147_483_647L);      // 2^31 - 1, prime
        BigInteger composite = BigInteger.valueOf(2_147_483_649L);  // 3 * 715827883

        accepts("two primes", prime, prime);
        refusesPrimality("a composite q", prime, composite, "q IS COMPOSITE");
        refusesPrimality("a composite p", composite, prime, "p IS COMPOSITE");
        refusesPrimality("both composite, naming q -- this is the case that pins the order",
                composite, composite, "q IS COMPOSITE");

        // A certainty that disables the test, and a negative input: both are
        // answered "prime" by BigInteger itself, so requirePrimes refuses them
        // rather than reporting a check that cannot fail.
        refusesCertainty("certainty 0", 0);
        refusesCertainty("a negative certainty", -5);
        refusesPrimality("a negative p, which BigInteger would call prime",
                BigInteger.valueOf(-7), prime, "must be positive");

        // The real parameters' q, which section 2 claims is prime: the one place
        // this test touches a number the specification actually pins.
        accepts("section 2's own q", Q, Q);
    }

    private static void accepts(String what, BigInteger p, BigInteger q) {
        boolean accepted = true;
        try {
            Group.requirePrimes(p, q, Group.PRIME_CERTAINTY);
        } catch (RuntimeException unexpected) {
            accepted = false;
        }
        ok("requirePrimes accepts " + what, accepted);
    }

    /**
     * Section 7 item 2's two state encodings, and the values that are neither.
     *
     * THE REFUSALS ARE THE POINT. Both records this project can reach are
     * well-formed, so the only way to know these paths work is to drive them on
     * a JSON string. The UNKNOWN case matters most: before this reader existed
     * the test was state.equals("CAST") with everything else falling through to
     * spoiled, so a ballot with ElectionGuard's BallotBoxState 0 would have been
     * silently excluded from the tally -- losing a vote, in the quiet direction.
     */
    private static void theBallotStateReaderAcceptsBothAndRefusesTheRest() {
        java.nio.file.Path f = java.nio.file.Path.of("ballot.json");

        ok("state \"CAST\" is cast", new Verify().isCast(Json.parse("{\"state\":\"CAST\"}"), f));
        ok("state \"SPOILED\" is spoiled",
                !new Verify().isCast(Json.parse("{\"state\":\"SPOILED\"}"), f));
        ok("state 1 is cast -- AU-HC's own record writes the integer",
                new Verify().isCast(Json.parse("{\"state\":1}"), f));
        ok("state 2 is spoiled", !new Verify().isCast(Json.parse("{\"state\":2}"), f));

        refusesState("state 0, which is ElectionGuard's UNKNOWN", "{\"state\":0}", "neither 1");
        refusesState("state 3", "{\"state\":3}", "neither 1");
        refusesState("state \"cast\" in the wrong case", "{\"state\":\"cast\"}", "neither CAST");
        refusesState("no state field at all", "{\"code\":\"AB\"}", "no usable state field");
        refusesState("a state that is neither string nor number", "{\"state\":true}",
                "no usable state field");

        // One record, one encoding: the same Verify reading both is refused.
        Verify mixed = new Verify();
        mixed.isCast(Json.parse("{\"state\":\"CAST\"}"), f);
        String message = null;
        try {
            mixed.isCast(Json.parse("{\"state\":1}"), f);
        } catch (RuntimeException expected) {
            message = expected.getMessage();
        }
        ok("a record encoding the state BOTH ways is refused",
                message != null && message.contains("BOTH ways"));
    }

    /**
     * docs/eu/VERIFICATION-FACT.md section 6's anchors, writable since section 3.1
     * was settled by the blob principle.
     *
     * THE LAYOUT IS THE THING WORTH PINNING. A signature is over exactly these
     * 250 bytes, so a field at the wrong offset is a fact nobody else can check
     * -- and the offsets are the one part of that format an implementation can
     * get wrong silently.
     */
    private static void theFactLayout() {
        byte[] k = filled((byte) 0x11);
        byte[] soft = filled((byte) 0x22);
        byte[] election = filled((byte) 0x33);
        byte[] logKey = filled((byte) 0x44);
        byte[] root = filled((byte) 0x55);
        byte[] results = filled((byte) 0x66);
        byte[] findings = filled((byte) 0x77);

        byte[] fact = Fact.bytes(k, soft, election, logKey, 14L, root, results, findings,
                27, 0, 0x0102030405060708L);

        ok("a fact is 250 bytes", fact.length == Fact.LENGTH && fact.length == 250);
        ok("byte 0 is the domain tag 0x40", fact[0] == 0x40);
        ok("byte 1 is version 0x01", fact[1] == 0x01);
        ok("verifier_key_hash is at offset 2", fact[2] == 0x11 && fact[33] == 0x11);
        ok("software_hash is at offset 34", fact[34] == 0x22 && fact[65] == 0x22);
        ok("election is at offset 66", fact[66] == 0x33 && fact[97] == 0x33);
        ok("log_key_hash is at offset 98", fact[98] == 0x44 && fact[129] == 0x44);
        ok("tree_size is 8 bytes big-endian at offset 130",
                fact[130] == 0 && fact[136] == 0 && fact[137] == 14);
        ok("root_hash is at offset 138", fact[138] == 0x55 && fact[169] == 0x55);
        ok("results_hash is at offset 170", fact[170] == 0x66 && fact[201] == 0x66);
        ok("findings_hash is at offset 202", fact[202] == 0x77 && fact[233] == 0x77);
        ok("checks is 4 bytes big-endian at offset 234",
                fact[234] == 0 && fact[236] == 0 && fact[237] == 27);
        ok("failures is 4 bytes at offset 238", fact[238] == 0 && fact[241] == 0);
        ok("claimed_at_millis is 8 bytes big-endian at offset 242",
                fact[242] == 0x01 && fact[249] == 0x08);

        // THE REFUSALS. A field of the wrong width would shift everything after
        // it, and more failures than checks is a malformed fact rather than an
        // alarming one -- said in the exception because somebody will hit it.
        refusesFact("a 31-byte digest", () -> Fact.bytes(new byte[31], soft, election, logKey,
                1L, root, results, findings, 1, 0, 0L), "must be 32 bytes");
        refusesFact("more failures than checks", () -> Fact.bytes(k, soft, election, logKey,
                1L, root, results, findings, 2, 3, 0L), "not a possible pair");

        // Section 3.5: the software identity is a digest over a statement, so
        // the same name at a different SOURCE must differ -- that is the field's
        // entire purpose.
        ok("software_hash distinguishes two builds of one version",
                !java.util.Arrays.equals(
                        Fact.softwareHash("v", "0.1.0", "aaaaaaa"),
                        Fact.softwareHash("v", "0.1.0", "bbbbbbb")));
    }

    /**
     * docs/eu/VERIFICATION-FACT.md §4 and §5, the parts testable with no
     * publication and no organisation.
     *
     * THE KEY HERE IS A THROWAWAY, generated in this test and discarded. That
     * proves the READER works; it proves nothing about any fact, because §5a
     * binds a key to a legal person through a qualified certificate and a key
     * made up in a unit test is bound to nobody. The distinction is the whole
     * of §1's warning and is worth keeping even in a test name.
     */
    private static void theFactReader() {
        byte[] a = Fact.bytes(filled((byte) 0x11), filled((byte) 0x22), filled((byte) 0x33),
                filled((byte) 0x44), 14L, filled((byte) 0x55), filled((byte) 0x66),
                filled((byte) 0x77), 27, 0, 1L);

        Facts.Parsed pa = Facts.parse(a);
        ok("a fact round-trips: tree_size", pa.treeSize == 14);
        ok("a fact round-trips: checks and failures", pa.checks == 27 && pa.failures == 0);
        ok("a fact round-trips: the digests land in the right fields",
                pa.election[0] == 0x33 && pa.rootHash[0] == 0x55 && pa.resultsHash[0] == 0x66);

        // §4's three cases, and the ordering that matters.
        byte[] sameInputsOtherParty = Fact.bytes(filled((byte) 0xAA), filled((byte) 0xBB),
                filled((byte) 0x33), filled((byte) 0x44), 14L, filled((byte) 0x55),
                filled((byte) 0x66), filled((byte) 0x77), 13, 0, 99L);
        ok("§4: a different party, different software and a different CHECK COUNT over the same"
                + " inputs AGREE -- because honest verifiers check different things (§6.5)",
                Facts.compare(pa, Facts.parse(sameInputsOtherParty)) == Facts.Relation.AGREE);

        byte[] otherFindings = Fact.bytes(filled((byte) 0xAA), filled((byte) 0xBB),
                filled((byte) 0x33), filled((byte) 0x44), 14L, filled((byte) 0x55),
                filled((byte) 0x66), filled((byte) 0x88), 13, 1, 99L);
        ok("§4: the five agree and the findings do not -- FINDINGS_DIFFER, a finding to publish",
                Facts.compare(pa, Facts.parse(otherFindings))
                        == Facts.Relation.FINDINGS_DIFFER);

        byte[] otherRecord = Fact.bytes(filled((byte) 0x11), filled((byte) 0x22),
                filled((byte) 0x99), filled((byte) 0x44), 14L, filled((byte) 0x55),
                filled((byte) 0x66), filled((byte) 0x77), 27, 0, 1L);
        ok("§4: a different election digest is DIFFERENT_PUBLICATION and NOT a disagreement --"
                + " checked BEFORE the findings, because the other order raises the more alarming"
                + " of the two conclusions and the wrong one",
                Facts.compare(pa, Facts.parse(otherRecord))
                        == Facts.Relation.DIFFERENT_PUBLICATION);

        // §2 read strictly.
        refusesFact("a fact of the wrong length",
                () -> Facts.parse(new byte[249]), "refused rather than interpreted");
        byte[] wrongDomain = a.clone();
        wrongDomain[0] = 0x41;
        refusesFact("a wrong domain tag", () -> Facts.parse(wrongDomain), "is 0x40");

        // §5 duty 2, with a key bound to nobody.
        try {
            java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("Ed25519");
            java.security.KeyPair kp = g.generateKeyPair();
            byte[] spki = kp.getPublic().getEncoded();
            java.security.Signature ed = java.security.Signature.getInstance("Ed25519");
            ed.initSign(kp.getPrivate());
            ed.update(a);
            byte[] sig = ed.sign();

            ok("§5 duty 2: a correct signature over exactly the 250 bytes verifies",
                    Facts.signedBy(pa, spki, sig));

            byte[] flipped = a.clone();
            flipped[200] ^= 0x01;
            ok("and one flipped byte of the fact breaks it, which is what signing the WHOLE"
                    + " layout buys", !Facts.signedBy(Facts.parse(flipped), spki, sig));

            byte[] named = Fact.bytes(
                    java.security.MessageDigest.getInstance("SHA-256").digest(spki),
                    filled((byte) 0x22), filled((byte) 0x33), filled((byte) 0x44), 14L,
                    filled((byte) 0x55), filled((byte) 0x66), filled((byte) 0x77), 27, 0, 1L);
            ok("and the key that signed must be the key the fact NAMES",
                    Facts.keyHashMatches(Facts.parse(named), spki)
                            && !Facts.keyHashMatches(pa, spki));
        } catch (java.security.GeneralSecurityException e) {
            ok("Ed25519 is available on this JDK", false);
        }
    }

    private static byte[] filled(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static void refusesFact(String what, Runnable call, String names) {
        String message = null;
        try {
            call.run();
        } catch (RuntimeException expected) {
            message = expected.getMessage();
        }
        ok("a fact refuses " + what, message != null && message.contains(names));
    }

    private static void refusesState(String what, String json, String names) {
        String message = null;
        try {
            new Verify().isCast(Json.parse(json), java.nio.file.Path.of("ballot.json"));
        } catch (RuntimeException expected) {
            message = expected.getMessage();
        }
        ok("the state reader refuses " + what + " rather than counting it spoiled",
                message != null && message.contains(names));
    }

    private static void refusesCertainty(String what, int certainty) {
        String message = null;
        try {
            Group.requirePrimes(BigInteger.valueOf(2_147_483_649L), Q, certainty);
        } catch (RuntimeException expected) {
            message = expected.getMessage();
        }
        ok("requirePrimes refuses " + what + " rather than reporting a check that cannot fail",
                message != null && message.contains("disables the test"));
    }

    private static void refusesPrimality(String what, BigInteger p, BigInteger q, String names) {
        String message = null;
        try {
            Group.requirePrimes(p, q, Group.PRIME_CERTAINTY);
        } catch (RuntimeException expected) {
            message = expected.getMessage();
        }
        ok("requirePrimes refuses " + what + ", and the message names \"" + names + "\"",
                message != null && message.contains(names));
    }

    private static void refuses(String what, String text) {
        boolean refused = false;
        try {
            Json.parse(text);
        } catch (RuntimeException expected) {
            refused = true;
        }
        ok("Json refuses " + what + " rather than guessing", refused);
    }

    private static void anchor(String what, String expected, Object... parts) {
        eq(what, expected, Hash.of(Q, parts).toString(16).toUpperCase(java.util.Locale.ROOT));
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }

    private static void eq(String what, String expected, String actual) {
        checks++;
        if (!expected.equals(actual)) {
            failures++;
            System.out.println("FAIL: " + what + "\n  expected " + expected
                    + "\n  actual   " + actual);
        }
    }
}
