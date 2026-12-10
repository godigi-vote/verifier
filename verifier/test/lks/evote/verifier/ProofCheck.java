package lks.evote.verifier;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * SPEC-1.91.md section 7.1's proof vectors, run against Proofs.java.
 *
 * THE SAME ARGUMENT AS VectorCheck AND ONE DEGREE HARDER. Section 4's anchors
 * pin the hash; these pin the three CONSTRUCTIONS, which is where section 7.1
 * says an implementer goes wrong in ways that still look tidy: the PLUS sign on
 * the Schnorr response, b1's exponent of v1 - c1 against b0's of v0, and a
 * challenge that is an eight-step fold rather than one call.
 *
 * TWO READERS ARE MODELLED, NOT ONE, and that is the point of the verdicts. A
 * CONFORMING reader does what both third-party verifiers do: recompute the
 * commitments from (c, v) and compare the challenge hash -- section 7.1.0's
 * finding that "verification equation" is the wrong frame for two of the three.
 * OUR reader also compares the STORED commitments with the recomputed ones,
 * which section 7.1.6 items 1 and 2 record that NEITHER verifier does. So a
 * case can be accepted by every conforming reader and refused by ours, and
 * selection-stored-b1-symmetric is exactly that case. Reporting it as a plain
 * failure would be the overclaim this repository guards against.
 *
 * THE GROUP COMES FROM THE FILE AND IS VALIDATED, not trusted: Group.from
 * re-runs section 2's pin, p-1 == q*r, g^q == 1 and the primality of p and q
 * over the parameters the file carries. A proof vector over the wrong group
 * would otherwise check section 7.1 against arithmetic section 2 does not
 * describe.
 *
 *   java -cp out/classes lks.evote.verifier.ProofCheck vectors/eg-1.91-proof-vectors.json
 *
 * Exit status: 0 agreed, 1 a disagreement, 2 not run.
 */
public final class ProofCheck {

    private static final String FORMAT = "godigi.vote/proofs/1";

    private static int checks = 0;
    private static int failures = 0;
    private static final Map<String, Map<String, Object>> byId = new HashMap<>();

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("usage: ProofCheck <proof-vectors.json>");
            System.exit(2);
        }
        Path file = Path.of(args[0]);
        if (!Files.isReadable(file)) {
            System.out.println("no proof vector file at " + file + ": NOTHING WAS CHECKED");
            System.exit(2);
        }
        Object root;
        try {
            root = Json.read(file);
        } catch (IOException e) {
            System.out.println("the proof vector file cannot be read: " + e.getMessage()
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

        Group group = group(Json.obj(Json.get(doc, "group"), "group"));

        for (Object c : Json.arr(Json.get(doc, "cases"), "cases")) {
            Map<String, Object> kase = Json.obj(c, "a case");
            String id = Json.str(kase, "id");
            Map<String, Object> resolved = resolve(id, kase);
            if (resolved == null) {
                continue;
            }
            byId.put(id, resolved);
            String kind = Json.str(kase, "kind");
            String verdict = Json.str(kase, "verdict");
            switch (kind) {
                case "schnorr" -> judge(id, verdict, schnorr(group, resolved));
                case "selection" -> judge(id, verdict, selection(group, resolved));
                case "decryption" -> judge(id, verdict, decryption(group, resolved));
                default -> fail(id, "kind \"" + kind + "\" is not one this program knows,"
                        + " and an unknown kind is a FAILURE rather than a case skipped");
            }
        }

        System.out.println(checks + " checks, " + failures + " failures");
        System.out.println(failures == 0
                ? "the proof vectors agree with Proofs.java, which was written from section 7.1"
                : "A DISAGREEMENT. Either the file is wrong or section 7.1 is, and running this"
                    + " again does not decide which");
        System.exit(failures == 0 ? 0 : 1);
    }

    /**
     * THREE READERS ARE MODELLED SINCE 2026-11-24, not two.
     *
     * `conforming` is what BOTH third-party verifiers do: recompute the
     * commitments from (c, v) and compare the challenge hash. `inRange` is
     * section 7.1.5's bound, which AU-HC enforces and MITRE does not (section
     * 6.7) -- so it is the axis that tells the two of them apart, and it earned
     * its own field when the record experiment MEASURED that split rather than
     * reading it. `storedOk` is section 7.1.6's comparison of the PUBLISHED
     * commitments, which neither of them makes.
     *
     * OUR OWN READER IS ALL THREE: ours accepts only when every one holds.
     */
    private record Outcome(boolean conforming, boolean inRange, boolean storedOk,
                           String detail) {
        boolean ours() {
            return conforming && inRange && storedOk;
        }
    }

    /**
     * Section 2's parameters, re-validated from the file through Group.from so a
     * vector over the wrong group cannot pass quietly.
     */
    private static Group group(Map<String, Object> g) {
        Map<String, Object> constants = new LinkedHashMap<>();
        constants.put("large_prime", Json.str(g, "p"));
        constants.put("small_prime", Json.str(g, "q"));
        constants.put("cofactor", Json.str(g, "r"));
        constants.put("generator", Json.str(g, "g"));
        return Group.from(constants);
    }

    /**
     * A case with derived_from inherits every field of its base and then applies
     * override. The base must appear FIRST, for VectorCheck's reason: a forward
     * reference would make the file's order meaningless.
     */
    private static Map<String, Object> resolve(String id, Map<String, Object> kase) {
        Object from = kase.get("derived_from");
        if (from == null) {
            return kase;
        }
        Map<String, Object> base = byId.get((String) from);
        if (base == null) {
            fail(id, "derived_from names \"" + from + "\", which has not been read yet --"
                    + " a derived case must appear AFTER the case it derives from");
            return null;
        }
        Map<String, Object> merged = new LinkedHashMap<>(base);
        merged.putAll(kase);
        merged.remove("derived_from");
        Object override = kase.get("override");
        if (override == null) {
            fail(id, "derived_from without override, so the case is a duplicate of its base");
            return null;
        }
        merged.putAll(Json.obj(override, "override"));
        return merged;
    }

    private static BigInteger hex(Map<String, Object> m, String key) {
        return new BigInteger(Json.str(m, key), 16);
    }

    /** Section 7.1.1: the one construction with a standalone equation. */
    private static Outcome schnorr(Group g, Map<String, Object> c) {
        boolean ok = Proofs.schnorr(g, hex(c, "public_key"), hex(c, "commitment"),
                hex(c, "challenge"), hex(c, "response"));
        boolean inRange = Proofs.inZq(g, hex(c, "challenge"))
                && Proofs.inZq(g, hex(c, "response"));
        return new Outcome(ok, inRange, true,
                !ok ? "refused by section 7.1.1's two checks"
                        : inRange ? "accepted" : "a scalar is outside Z_q");
    }

    /**
     * Section 7.1.2. A conforming reader recomputes the four commitments and
     * compares (c0 + c1) mod q against the challenge over the RECOMPUTED ones;
     * ours also compares the stored four, which is section 7.1.6 item 1.
     */
    private static Outcome selection(Group g, Map<String, Object> c) {
        BigInteger c0 = hex(c, "c0");
        BigInteger c1 = hex(c, "c1");
        BigInteger[] recomputed = Proofs.selectionCommitments(g, hex(c, "election_key"),
                hex(c, "alpha"), hex(c, "beta"), c0, hex(c, "v0"), c1, hex(c, "v1"));
        BigInteger challenge = Proofs.selectionChallenge(g, hex(c, "extended_base_hash"),
                hex(c, "election_key"), hex(c, "alpha"), hex(c, "beta"), recomputed);
        boolean conforming = c0.add(c1).mod(g.q).equals(challenge);

        String[] names = {"a0", "b0", "a1", "b1"};
        String stored = null;
        for (int i = 0; i < names.length; i++) {
            if (!hex(c, names[i]).equals(recomputed[i])) {
                stored = names[i];
                break;
            }
        }
        // THE DETAIL NAMES THE STRONGEST FAILURE. When both readers refuse, saying
        // only that a stored commitment differs under-reports it: the conforming
        // check is the one every verifier performs.
        boolean inRange = Proofs.inZq(g, c0) && Proofs.inZq(g, c1)
                && Proofs.inZq(g, hex(c, "v0")) && Proofs.inZq(g, hex(c, "v1"));
        return new Outcome(conforming, inRange, stored == null,
                !conforming ? "the challenge sum does not match the recomputed commitments"
                        : !inRange ? "a scalar is outside Z_q"
                        : stored == null ? "accepted"
                        : "the stored " + stored + " is not the recomputed one");
    }

    /**
     * Section 7.1.3. M is DERIVED from beta and the encoded tally, never read --
     * so a conforming reader never looks at the record's own combined share, and
     * ours compares it, which is section 7.1.6 item 2.
     */
    private static Outcome decryption(Group g, Map<String, Object> c) {
        BigInteger beta = hex(c, "beta");
        BigInteger derived = Proofs.derivedM(g, beta, hex(c, "encoded_tally"));
        BigInteger challenge = hex(c, "challenge");
        BigInteger[] recomputed = Proofs.decryptionCommitments(g, hex(c, "election_key"),
                hex(c, "alpha"), derived, challenge, hex(c, "response"));
        BigInteger fold = Proofs.decryptionChallenge(g, hex(c, "extended_base_hash"),
                hex(c, "election_key"), hex(c, "alpha"), beta,
                recomputed[0], recomputed[1], derived);
        boolean conforming = challenge.equals(fold);

        String stored = null;
        if (!hex(c, "m").equals(derived)) {
            stored = "m, the combined share, is not beta * T^-1";
        } else if (!hex(c, "a").equals(recomputed[0])) {
            stored = "a is not the recomputed g^v * K^c";
        } else if (!hex(c, "b").equals(recomputed[1])) {
            stored = "b is not the recomputed alpha^v * M^c";
        }
        boolean inRange = Proofs.inZq(g, challenge) && Proofs.inZq(g, hex(c, "response"));
        return new Outcome(conforming, inRange, stored == null,
                !conforming ? "the folded challenge does not match the stored one"
                        : !inRange ? "a scalar is outside Z_q"
                        : stored == null ? "accepted" : "the stored " + stored);
    }

    /**
     * The verdict is an assertion about BOTH readers, and the third value is why
     * this program exists: a case both third-party verifiers accept and ours
     * refuses is a divergence to record, not a proof to fix.
     */
    private static void judge(String id, String verdict, Outcome o) {
        checks++;
        switch (verdict) {
            case "valid" -> {
                if (!o.conforming() || !o.ours()) {
                    failures++;
                    System.out.println("FAIL: " + id + " is declared valid and was refused\n  "
                            + o.detail());
                }
            }
            case "rejected" -> {
                if (o.conforming()) {
                    failures++;
                    System.out.println("FAIL: " + id + " is declared rejected and a conforming"
                            + " reader ACCEPTED it");
                }
            }
            case "rejected_by_bound_only" -> {
                // EVERY EQUATION HOLDS and only section 7.1.5's bound objects --
                // which is the axis AU-HC and MITRE differ on, measured over a
                // record on 2026-11-24. Both halves are asserted: a case that
                // failed the equations would be an ordinary rejection wearing
                // this verdict, and a case inside Z_q would make the verdict
                // meaningless.
                if (!o.conforming()) {
                    failures++;
                    System.out.println("FAIL: " + id + " is declared to fail only on the Z_q"
                            + " bound, and the construction itself does not verify\n  "
                            + o.detail());
                } else if (o.inRange()) {
                    failures++;
                    System.out.println("FAIL: " + id + " is declared outside Z_q and every"
                            + " scalar in it is inside -- the bound check is not running");
                }
            }
            case "rejected_by_us_only" -> {
                if (!o.conforming()) {
                    failures++;
                    System.out.println("FAIL: " + id + " is declared to be accepted by both"
                            + " third-party verifiers and a conforming reader refused it\n  "
                            + o.detail());
                } else if (o.ours()) {
                    failures++;
                    System.out.println("FAIL: " + id + " is declared to be refused by OUR reader"
                            + " and ours accepted it -- the check in section 7.1.6 is not running");
                }
            }
            default -> fail(id, "verdict \"" + verdict + "\" is not one of valid, rejected,"
                    + " rejected_by_us_only or rejected_by_bound_only");
        }
    }

    private static void fail(String id, String why) {
        checks++;
        failures++;
        System.out.println("FAIL: " + id + "\n  " + why);
    }

    private ProofCheck() {
    }
}
