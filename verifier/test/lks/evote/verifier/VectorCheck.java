package lks.evote.verifier;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Run a vector FILE against this implementation. VECTORS.md is the format.
 *
 * WHY A FILE AND NOT MORE LITERALS IN VerifierTest. SPEC-1.91.md section 4's
 * anchors are hard-wired in VerifierTest, which is the right place for them --
 * they are the cross-check that proves Hash was written from the document. But a
 * literal in our test suite is not an artifact anybody else can run. A file with
 * a declared format is, and that difference is the whole of what publishing a
 * vector set buys: THE-OBJECTIVE.md section 1 says the verifier today "consumes
 * AU-HC's five hash vectors and publishes none."
 *
 * THIS PROGRAM IS NOT THE PRODUCT AND IS NOT EVIDENCE OF ANYTHING ON ITS OWN.
 * It computes with Hash and Group and compares, so passing proves only that the
 * file agrees with the implementation it was emitted beside. The evidence is
 * recorded per file in "agreed_by": two implementations that share no code
 * agreeing THROUGH the document. A reader who wants a third opinion runs their
 * own implementation against the file, which is why the file is the artifact and
 * this is one consumer of it.
 *
 * IT REFUSES RATHER THAN SKIPS. An unknown case kind, an unknown modulus name,
 * an unknown element type and a format string it does not recognise are all
 * failures, not passes -- ../check.sh reports a zero exit as "ok", and "ok" over
 * cases nobody checked is the outcome verifier/check.sh's own comment calls the
 * worst one available.
 *
 *   java -cp out/classes lks.evote.verifier.VectorCheck vectors/eg-1.91-vectors.json
 *
 * Exit status: 0 checked and agreed, 1 a real disagreement, 2 not run.
 */
public final class VectorCheck {

    private static final String FORMAT = "godigi.vote/vectors/1";

    private static int checks = 0;
    private static int failures = 0;

    /** Case id to the value THIS implementation computed, for same/distinct. */
    private static final Map<String, BigInteger> computed = new HashMap<>();

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("usage: VectorCheck <vectors.json>");
            System.exit(2);
        }
        Path file = Path.of(args[0]);
        if (!Files.isReadable(file)) {
            System.out.println("no vector file at " + file + ": NOTHING WAS CHECKED");
            System.exit(2);
        }
        Object root;
        try {
            root = Json.read(file);
        } catch (IOException e) {
            System.out.println("the vector file cannot be read: " + e.getMessage()
                    + ": NOTHING WAS CHECKED");
            System.exit(2);
            return;
        }

        Map<String, Object> doc = Json.obj(root, file.toString());
        String format = Json.str(doc, "format");
        if (!FORMAT.equals(format)) {
            System.out.println("FAIL: the format is \"" + format + "\" and this program reads \""
                    + FORMAT + "\" -- refusing rather than guessing which fields mean what");
            System.out.println("1 checks, 1 failures");
            System.exit(1);
        }

        Map<String, Object> moduli = Json.obj(Json.get(doc, "moduli"), "moduli");
        Map<String, Object> parameters = Json.obj(Json.get(doc, "parameters"), "parameters");

        for (Object c : Json.arr(Json.get(doc, "cases"), "cases")) {
            Map<String, Object> kase = Json.obj(c, "a case");
            String id = Json.str(kase, "id");
            String kind = Json.str(kase, "kind");
            switch (kind) {
                case "enc" -> enc(id, kase);
                case "hash" -> hash(id, kase, moduli);
                case "digest" -> digest(id, kase);
                case "same" -> relation(id, kase, true);
                case "distinct" -> relation(id, kase, false);
                case "parameters" -> parameters(id, kase, parameters);
                default -> fail(id, "kind \"" + kind + "\" is not one this program knows,"
                        + " and an unknown kind is a FAILURE rather than a case skipped");
            }
        }

        System.out.println(checks + " checks, " + failures + " failures");
        System.out.println(failures == 0
                ? "the file agrees with this implementation; what that is worth is VECTORS.md"
                    + " section 5"
                : "A DISAGREEMENT. Either the file is wrong or section 3 is, and which one it is"
                    + " cannot be decided by running this again");
        System.exit(failures == 0 ? 0 : 1);
    }

    /** Section 3's enc, compared as a STRING: the shape is the whole point. */
    private static void enc(String id, Map<String, Object> kase) {
        BigInteger value = new BigInteger(Json.str(kase, "value"));
        eq(id, Json.str(kase, "expect"), Hash.minimalHex(value));
    }

    /** Section 3's H, compared as an INTEGER: leading zeros are not the claim. */
    private static void hash(String id, Map<String, Object> kase, Map<String, Object> moduli) {
        String name = Json.str(kase, "modulus");
        Object m = moduli.get(name);
        if (m == null) {
            fail(id, "modulus \"" + name + "\" is not declared in \"moduli\"");
            return;
        }
        BigInteger modulus = new BigInteger((String) m, 16);
        List<Object> parts = Json.arr(Json.get(kase, "parts"), "parts");
        Object[] decoded = new Object[parts.size()];
        for (int i = 0; i < parts.size(); i++) {
            Map<String, Object> part = Json.obj(parts.get(i), "a part");
            String type = Json.str(part, "type");
            String value = Json.str(part, "value");
            switch (type) {
                case "element" -> decoded[i] = new BigInteger(value);
                case "counting" -> decoded[i] = Integer.valueOf(value);
                case "string" -> decoded[i] = value;
                default -> {
                    fail(id, "element type \"" + type + "\" is not one of section 3's three");
                    return;
                }
            }
        }
        BigInteger got = Hash.of(modulus, decoded);
        computed.put(id, got);
        eq(id, new BigInteger(Json.str(kase, "expect"), 16), got);
    }

    /**
     * SHA-256 over the delimited bytes, UNREDUCED.
     *
     * It is in the format for one reason: it makes the reduction's invisibility at
     * q executable. VECTORS.md section 4 has the arithmetic, and without this kind
     * that section would be an argument a reader has to take on trust.
     */
    private static void digest(String id, Map<String, Object> kase) {
        byte[] d = Hash.sha256(Json.str(kase, "bytes"));
        BigInteger got = new BigInteger(1, d);
        computed.put(id, got);
        eq(id, new BigInteger(Json.str(kase, "expect"), 16), got);
    }

    /** same: these cases collide. distinct: they must not. Over COMPUTED values. */
    private static void relation(String id, Map<String, Object> kase, boolean same) {
        List<Object> named = Json.arr(Json.get(kase, "cases"), "cases");
        BigInteger first = null;
        for (Object n : named) {
            String ref = (String) n;
            BigInteger value = computed.get(ref);
            if (value == null) {
                fail(id, "names case \"" + ref + "\", which this program has not computed --"
                        + " a relation must appear AFTER the cases it relates");
                return;
            }
            if (first == null) {
                first = value;
            } else if (same != first.equals(value)) {
                fail(id, same
                        ? "these cases are declared to collide and they do not: " + ref
                        : "these cases are declared to differ and they do not: " + ref);
                return;
            }
        }
        checks++;
    }

    /**
     * Section 2's parameters, three ways, because the file carrying them is the
     * only reason it is self-contained.
     *
     * The pin is checked against Group.PIN as well as against the file's own
     * "expect", and that is the part that matters: a file could carry a
     * consistent pin over the WRONG parameters, and then every hash case in it
     * would be checking section 3 against a group section 2 does not describe.
     */
    private static void parameters(String id, Map<String, Object> kase,
                                   Map<String, Object> parameters) {
        StringBuilder cat = new StringBuilder();
        for (String key : new String[] {"p", "q", "r", "g"}) {
            String hex = Json.str(parameters, key);
            cat.append(hex);
            eq(id + ": " + key + " is carried as enc(" + key + ") and not padded",
                    hex, Hash.minimalHex(new BigInteger(hex, 16)));
        }
        String pin = hex(Hash.sha256(cat.toString()));
        eq(id, Json.str(kase, "expect"), pin);
        eq(id + ": and it is SPEC-1.91.md section 2's own pin", Group.PIN, pin);
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format(Locale.ROOT, "%02X", b));
        }
        return sb.toString();
    }

    private static void eq(String id, String expected, String actual) {
        checks++;
        if (!expected.equals(actual)) {
            failures++;
            System.out.println("FAIL: " + id + "\n  expected " + expected
                    + "\n  computed " + actual);
        }
    }

    private static void eq(String id, BigInteger expected, BigInteger actual) {
        checks++;
        if (!expected.equals(actual)) {
            failures++;
            System.out.println("FAIL: " + id
                    + "\n  expected " + expected.toString(16).toUpperCase(Locale.ROOT)
                    + "\n  computed " + actual.toString(16).toUpperCase(Locale.ROOT));
        }
    }

    private static void fail(String id, String why) {
        checks++;
        failures++;
        System.out.println("FAIL: " + id + "\n  " + why);
    }

    private VectorCheck() {
    }
}
