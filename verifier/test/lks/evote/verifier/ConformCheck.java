package lks.evote.verifier;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Our sections 2 and 3 against hash vectors THIS PROJECT DID NOT WRITE.
 *
 * WHAT IT IS WORTH, STATED BEFORE WHAT IT DOES, because the first version of
 * this file overclaimed and the overclaim is the defect that matters here.
 *
 * It does NOT take section 4 out of [UNVERIFIED], and section 7 item 6 is NOT
 * done by it. Item 6 asks for section 4's ANCHORS cross-checked against BOTH
 * verifiers' vectors; this checks neither. The five anchors are different
 * inputs with different digests, and this reads one verifier's file.
 *
 * AND THE VECTORS CANNOT SEE THE ERROR SECTION 3.1 CALLS THE RISKIEST ONE.
 * Every group element appearing in them -- ver, p, q, g, H_P, H_M and the
 * manifest hash -- has an even, multiple-of-64 hex length, so minimalHex's
 * odd-length branch is never taken, enc(0) is never reached, and no digest here
 * exceeds q so the reduction is never exercised. A FIXED-WIDTH encoding, which
 * is exactly what section 3.1 says a reader of the official documents would
 * write, PASSES ALL FIVE. Distinguishing minimal from fixed-width hex is what
 * section 4's anchors exist to do, and only they do it.
 *
 * SO WHAT THIS ESTABLISHES, exactly: the construction in Hash agrees with a
 * third party's values on the element types those values exercise -- the "|"
 * delimiter, the split between a counting integer's decimal string and a group
 * element's hex (H(q; 12) would fail if 12 were encoded as 0C), and chaining a
 * digest back in as an element. That is real evidence about section 3 and it is
 * narrower than conformance.
 *
 * PROVENANCE, AS FAR AS IT GOES. The header of AU-HC's test/hash_test.go reads
 * "Tests provided by MITRE" and cites MITRE-EG-CP-requirements.pdf. Nothing
 * here fetches or hashes that PDF, so the defensible claim is A THIRD PARTY'S
 * FILE THAT ATTRIBUTES THESE VALUES TO MITRE -- not "MITRE's vectors" at first
 * hand. It is still a third place: if section 3 were wrong because AU-HC's
 * verifier was misread, these would not reproduce.
 *
 * NOTHING IS TRANSCRIBED INTO THIS REPOSITORY. The values are read out of the
 * fetched checkout at run time, for the reason record/verify.sh fetches the
 * verifiers rather than vendoring them, and for section 2's own reason about
 * re-typing long numbers.
 *
 * THE PARSE VALIDATES ITSELF rather than trusting a line number: exactly ten
 * quoted hex literals of 32 characters or more, the first three required to be
 * p, q and g as read from the election record beside them, and MITRE's own
 * collision used as a positional fingerprint on the rest. If AU-HC reformats or
 * reorders that file this refuses, because a conformance check that silently
 * matched zero vectors, or matched the wrong ones and blamed our hash, is worse
 * than no check.
 */
public final class ConformCheck {

    /** The same default record/verify.sh uses; check.sh passes it explicitly. */
    private static final String AU_DEFAULT = "/tmp/eg-verifier-go";

    private static final Pattern HEX = Pattern.compile("\"([0-9a-fA-F]{32,})\"");

    /**
     * SPEC-1.91.md section 2.1: the H_P constant ElectionGuard 2.0 PUBLISHES at
     * section 3.1.2 page 16 of spec/EG_Spec_2_0.pdf.
     *
     * THIS IS THE ONLY NUMBER IN THIS PROJECT TAKEN FROM AN OFFICIAL DOCUMENT
     * AND CHECKED BY ARITHMETIC. Section 2's pin is our own hash of four
     * strings in an order we chose; it says "these are the parameters this
     * document describes". This says "these are the parameters ElectionGuard
     * 2.0 published", and the record's own constants.json has to reproduce it.
     */
    private static final String EG_2_0_H_P =
            "2B3B025E50E09C119CBA7E9448ACD1CABC9447EF39BF06327D81C665CDD86296";

    /**
     * 2.0's version string, and section 2.1 records why this spelling.
     *
     * 2.0 CONTRADICTS ITSELF: section 3.1.2 and Verification 1.F give
     * 0x76322E302E30 || b(0,27) -- "v2.0.0" plus 27 zeros, 33 bytes, while the
     * text says 32 -- and the section 5.5.1 table drops the leading 0x76. Only
     * the spelling WITH the "v" reproduces the published H_P, so the table is
     * the typo; the 32-versus-33 discrepancy is a second typo that does not
     * matter, because HMAC zero-pads a key shorter than 64 bytes.
     */
    private static final byte[] EG_2_0_VER = buildVer();

    private static byte[] buildVer() {
        byte[] ver = new byte[32];
        byte[] text = "v2.0.0".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(text, 0, ver, 0, text.length);
        return ver;
    }

    private static int checks = 0;
    private static int failures = 0;
    private static int vectors = 0;

    public static void main(String[] args) {
        Path au = Path.of(args.length >= 1 ? args[0] : AU_DEFAULT);
        Path vectorFile = au.resolve("test/hash_test.go");
        Path constants = au.resolve("data/nov_2023/election_record/constants.json");
        Path context = au.resolve("data/nov_2023/election_record/context.json");

        System.out.println("SPEC-1.91.md sections 2 and 3 against a third party's hash vectors");
        System.out.println("source " + vectorFile.toAbsolutePath());
        System.out.println();

        if (!Files.isReadable(vectorFile) || !Files.isReadable(constants)
                || !Files.isReadable(context)) {
            System.out.println("  git clone --depth 1"
                    + " https://github.com/AU-HC/electionguard-verifier-go.git " + AU_DEFAULT);
            System.out.println();
            System.out.println("0 vectors checked. NOT RUN: this needs AU-HC's checkout, which is"
                    + " fetched rather than vendored -- the point is values we do not control, so"
                    + " a copy in this tree would defeat it. EXIT 2, which is neither a pass nor"
                    + " a failure of our code: it is work not done, and it is a failing step in"
                    + " ../check.sh on purpose.");
            System.exit(2);
        }

        // A refusal is a counted FAIL and a printed footer, not a stack trace:
        // the two idioms were mixed here, and the exception path printed no FAIL
        // line at all.
        try {
            run(constants, context, vectorFile);
        } catch (RuntimeException | java.io.IOException refused) {
            checks++;
            failures++;
            System.out.println("FAIL the check refused to run: " + refused.getMessage());
        }

        System.out.println();
        System.out.println(checks + " checks, " + failures + " failures, "
                + vectors + " of 5 vectors checked");
        System.out.println("SECTION 4 STAYS [UNVERIFIED] and section 7 item 6 is NOT done by this:"
                + " these vectors cannot tell minimal hex from fixed-width, and the proofs"
                + " (section 7 item 1) are untouched.");
        if (failures > 0) {
            System.exit(1);
        }
    }

    private static void run(Path constants, Path context, Path vectorFile)
            throws java.io.IOException {
        // ---- the group, out of a record this project did not produce --------
        Group group = Group.from(Json.read(constants));
        ok("AU-HC's own nov_2023 record carries the parameters section 2 pins -- a record we"
                + " did not produce, so the pin is not a statement about ours only", true);
        BigInteger q = group.q;

        // ---- 2.0's own published H_P, from the record's own parameters ------
        // SPEC-1.91.md section 2.1. 2.0 section 5.1 fixes the widths: an element
        // mod p is 512 bytes big-endian, one mod q is 32, and H is HMAC-SHA-256
        // keyed on the first argument (section 5.2 equation 105). So
        // H_P = H(ver; 0x00, p, q, g) is one HMAC over 1057 bytes.
        //
        // IT USES 2.0's HASH AND 2.0's ENCODINGS, NOT SECTION 3's, and therefore
        // says nothing about section 3 -- it anchors the PARAMETERS. Said here
        // because a check whose reach is not stated gets quoted for more than it
        // did.
        byte[] message = new byte[1 + 512 + 32 + 512];
        message[0] = 0x00;
        fixedWidth(group.p, message, 1, 512);
        fixedWidth(q, message, 1 + 512, 32);
        fixedWidth(group.g, message, 1 + 512 + 32, 512);
        ok("THE RECORD'S PARAMETERS REPRODUCE ELECTIONGUARD 2.0's OWN PUBLISHED H_P"
                + " (spec/EG_Spec_2_0.pdf section 3.1.2 page 16) -- an official document's"
                + " number, checked by arithmetic rather than by reading its prose",
                hmacSha256Hex(EG_2_0_VER, message).equals(EG_2_0_H_P));

        // ---- the values, read rather than re-typed --------------------------
        List<String> raw = new ArrayList<>();
        List<BigInteger> hex = new ArrayList<>();
        Matcher m = HEX.matcher(Files.readString(vectorFile));
        while (m.find()) {
            raw.add(m.group(1));
            hex.add(new BigInteger(m.group(1), 16));
        }
        if (hex.size() != 10) {
            throw new IllegalStateException("expected 10 hex literals in " + vectorFile
                    + " and found " + hex.size() + ": that file has changed shape, and this"
                    + " refuses rather than match the wrong ones");
        }
        if (!hex.get(0).equals(group.p) || !hex.get(1).equals(q) || !hex.get(2).equals(group.g)) {
            throw new IllegalStateException("the first three literals in " + vectorFile
                    + " are not p, q, g as the record beside them states: the order this check"
                    + " relies on no longer holds");
        }
        // THE POSITIONAL FINGERPRINT. Indices 3-9 are positions in a third
        // party's file and nothing above pins them. MITRE supplies H(q; 1, 2, 3)
        // and H(q; 1, "2|3") with the SAME digest, so literals 4 and 6 must be
        // equal: that is a free check that the five test functions are still in
        // the order this reads them in. Without it, a reordering would compare
        // the right digest against the wrong input and print FAIL against our
        // hash for a parse fault.
        if (!hex.get(4).equals(hex.get(6))) {
            throw new IllegalStateException("literals 4 and 6 of " + vectorFile + " differ, and"
                    + " the collision MITRE supplies says they must not: the test functions have"
                    + " been reordered and the positions below would be wrong");
        }
        ok("the parse is in order: ten literals, p/q/g where stated, and the supplied"
                + " collision where it must be", true);

        // ---- section 3, against the five ------------------------------------
        eqVector("H(q; \"hello world\")", raw.get(3), hex.get(3), Hash.of(q, "hello world"));
        eqVector("H(q; 1, 2, 3)", raw.get(4), hex.get(4), Hash.of(q, 1, 2, 3));
        eqVector("H(q; 12)", raw.get(5), hex.get(5), Hash.of(q, 12));
        eqVector("H(q; 1, \"2|3\")", raw.get(6), hex.get(6), Hash.of(q, 1, "2|3"));

        // THE DELIMITER COLLIDES, AND IT IS A FACT ABOUT THEIR FILE. The two
        // vectors above are supplied with one expected digest, so section 3's
        // "|" is not escaped and a counting integer is its decimal string. An
        // implementation that escaped the delimiter would be more prudent and
        // would fail those two vectors. Asserting that OUR hash collides with
        // itself would prove nothing -- both calls build "|1|2|3|" by
        // construction -- so this asserts only the third party's equality, and
        // the two eqVector lines above are what tie our hash to it.
        ok("their two vectors are supplied with ONE digest, so section 3's \"|\" is not"
                + " escaped -- a property of 1.91's hash, not an accident of these two",
                hex.get(4).equals(hex.get(6)));

        // ---- the chain, which no clause in this project defines -------------
        // NO SECTION OF SPEC-1.91.md SPECIFIES THIS. There is no clause for
        // H_P/H_M/H_Q, none for the "00"/"01"/"02" separators, and none for
        // where n and k sit. It is transcribed from AU-HC's test, cited as such,
        // and it is the only check here that exercises 4096-bit elements and
        // chaining -- so it is kept and the missing clause is section 7 item 2's
        // gap, which Verify already prints as NOT IMPLEMENTED.
        BigInteger version = hex.get(7);
        BigInteger manifestHash = hex.get(8);
        BigInteger wantedQ = hex.get(9);
        Object ctx = Json.read(context);
        // n and k come from the record, not from a literal: AU-HC's test hardcodes
        // 5 and 3, and reading them back means a different election's record does
        // not fail blaming our hash.
        int guardians = Json.intOf(ctx, "number_of_guardians");
        int quorum = Json.intOf(ctx, "quorum");

        BigInteger hashP = Hash.of(q, version, "00", group.p, q, group.g);
        BigInteger hashM = Hash.of(q, hashP, "01", manifestHash);
        BigInteger hashQ = Hash.of(q, hashP, "02", guardians, quorum, hashM);
        eqVector("the chained base hash H_P -> H_M -> H_Q, with n=" + guardians
                + " and k=" + quorum + " read from the record", raw.get(9), wantedQ, hashQ);

        // AND THE SAME NUMBER IS THE RECORD'S OWN crypto_base_hash. Compared
        // against OUR computed hashQ rather than against their expected value:
        // their file agreeing with their record is a statement about them.
        BigInteger recorded = new BigInteger(Json.str(ctx, "crypto_base_hash"), 16);
        ok("and OUR computed base hash is the crypto_base_hash in AU-HC's record: the"
                + " vector and the record are not two readings of one file",
                recorded.equals(hashQ));

        // The manifest hash the chain consumed is the record's own, which is
        // what makes the line above a chain over real inputs.
        ok("the manifest hash the chain consumed is the record's manifest_hash",
                manifestHash.equals(new BigInteger(Json.str(ctx, "manifest_hash"), 16)));
    }

    /**
     * 2.0 section 5.1's b(x, n): big-endian, zero-padded on the LEFT to exactly
     * n bytes. Refuses a value too large rather than truncating it.
     */
    private static void fixedWidth(BigInteger x, byte[] out, int offset, int width) {
        byte[] be = x.toByteArray();
        int from = 0;
        while (from < be.length - 1 && be[from] == 0) {
            from++;              // BigInteger's sign byte
        }
        int len = be.length - from;
        if (len > width) {
            throw new IllegalStateException("a value needs " + len + " bytes and 2.0 section 5.1"
                    + " allows " + width + ": truncating it would produce a hash of something else");
        }
        System.arraycopy(be, from, out, offset + width - len, len);
    }

    private static String hmacSha256Hex(byte[] key, byte[] message) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            byte[] d = mac.doFinal(message);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) {
                sb.append(Character.forDigit((b >> 4) & 0xf, 16));
                sb.append(Character.forDigit(b & 0xf, 16));
            }
            return sb.toString().toUpperCase(java.util.Locale.ROOT);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A vector: prints the expected value AS IT APPEARS in the file it was read from. */
    private static void eqVector(String what, String expectedAsWritten,
            BigInteger expected, BigInteger actual) {
        checks++;
        vectors++;
        if (expected.equals(actual)) {
            System.out.println("ok   " + what);
        } else {
            failures++;
            System.out.println("FAIL " + what
                    + "\n  theirs " + expectedAsWritten
                    + "\n  ours   " + Hash.minimalHex(actual));
        }
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (condition) {
            System.out.println("ok   " + what);
        } else {
            failures++;
            System.out.println("FAIL " + what);
        }
    }
}
