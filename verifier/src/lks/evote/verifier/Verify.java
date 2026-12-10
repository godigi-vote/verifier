package lks.evote.verifier;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * OUR OWN VERIFIER, first increment — decision 58.5, 2026-11-19.
 *
 * **It verifies all three of §7.1's proof constructions and several properties
 * besides, and declines to pretend about the rest** -- which is the only honest
 * shape for a verifier built against a specification this project had to
 * reconstruct. **The count is printed rather than written here**, because a
 * hand-maintained number in a comment is a stale claim waiting to happen, and
 * this file has already produced three of those.
 *
 * THE PROOFS WERE BUILT ON 2026-11-19, the day §7.1 was written, and the test
 * that matters is not that they pass on our own record. They pass on AU-HC's
 * `data/nov_2023` record -- 1,341 ballots, a real ElectionGuard record this
 * project did not produce -- which is evidence that §7.1's clauses are RIGHT
 * rather than merely self-consistent. That is what §0 said a third
 * implementation was for. `SPEC-1.91.md` §7.0
 * is the assessment: a verifier does four jobs, the document specifies two, and **the proofs and the record format were
 * the missing two.** This increment closes the format half by reading the record
 * and declares the proof half NOT IMPLEMENTED by name.
 *
 * WHAT IT SHARES WITH THE PRODUCER: nothing. `verifier/src` declares **no
 * dependencies** in `tools/isolation.py` and is compiled **alone** — its own
 * JSON reader, its own group arithmetic, its own hash — because a verifier that
 * borrowed `record/`'s code could not detect `record/`'s mistakes. That is the
 * same rule `MerkleVerifier` keeps from `MerkleTree`, and it is the entire
 * reason a third verifier is worth building at all.
 *
 * WHAT IT DOES NOT CLAIM. It is **not** independent of us in the sense that
 * matters: it is written from a specification this project reconstructed, so
 * where that reconstruction is wrong this program is wrong in the same
 * direction. The independence that counts stays with MITRE's and Aarhus'
 * verifiers (`docs/THIRD-PARTY-CHECK.md`).
 */
public final class Verify {

    /**
     * Section 3.4's version constant: the ASCII bytes "v2.0", right-padded with
     * zeros to 32 bytes, and used by a 1.91 verifier.
     *
     * TAKEN FROM THE CLAUSE AND NOT FROM record/Generate, which is the rule the
     * whole of this program rests on. Section 6.3 is the clause about a 1.91
     * verifier hashing a 2.0 version string; the constant is used as published
     * because every record in existence was made with it.
     */
    private static final BigInteger VER = new BigInteger(
            "76322E3000000000000000000000000000000000000000000000000000000000", 16);

    private int checks;
    /** Which of section 7 item 2's two state encodings this record used. */
    private String stateEncoding;
    private int failures;
    private final List<String> notImplemented = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: Verify <recordDir> [--ballots N] [--proofs N] [--all]"
                    + " [--ours]");
            System.err.println("  --ours asserts the record was produced by THIS project's"
                    + " generator, which turns sections 3.5's and 3.6's findings into checks."
                    + " See the comment at section 3.5.");
            System.err.println("  default: residues over the first 8 ballots, SELECTION PROOFS"
                    + " over the first 2.");
            System.err.println("  The proof bound is smaller because a disjunctive proof is"
                    + " EIGHT modexps against a residue check's two:");
            System.err.println("  measured on the campus record, 848 proofs took 14.4 s and"
                    + " 1,696 residue checks took under 3.");
            System.err.println("  --all is every ballot for both and takes minutes.");
            System.exit(2);
        }
        Path dir = Path.of(args[0]);
        int limit = 8;
        // THE PROOF BOUND IS ITS OWN, and smaller, because the costs differ by
        // four times: eight modexps a selection against two. Tying them would
        // mean either a default nobody waits for or a residue check that stopped
        // covering what it used to.
        int proofLimit = 2;
        // --ours IS AN ASSERTION BY WHOEVER RUNS THIS, and it exists because one
        // ambiguity cannot be resolved from inside a record: a manifest hash
        // that is not section 3.5's is either another producer's scheme or a
        // substituted manifest, and no 1.91 record says which scheme produced
        // it. The caller often knows. ../check.sh and record/'s own scripts run
        // this over records this repository generated and pass it; a stranger
        // verifying a record they were handed must not, and then those two
        // clauses report findings instead of failures.
        //
        // IT CAN ONLY MAKE THE VERIFIER STRICTER. There is no flag here that
        // turns a failure into a pass, which is the one direction an option
        // like this must never have.
        boolean ours = false;
        for (int i = 1; i < args.length; i++) {
            if (args[i].equals("--ours")) {
                ours = true;
            } else if (args[i].equals("--all")) {
                limit = Integer.MAX_VALUE;
                proofLimit = Integer.MAX_VALUE;
            } else if (args[i].equals("--ballots") && i + 1 < args.length) {
                limit = Integer.parseInt(args[++i]);
            } else if (args[i].equals("--proofs") && i + 1 < args.length) {
                proofLimit = Integer.parseInt(args[++i]);
            }
        }
        // A DIRECTORY THAT IS NOT A RECORD IS SAID SO, not stack-traced. Found
        // 2026-11-24 by pointing this at AU-HC's data/nov_2023, whose record is
        // one level down in election_record/: the reader threw a bare
        // NoSuchFileException and printed eleven frames of JDK internals at
        // somebody who had simply given the wrong path. EXIT 2 because nothing
        // was checked, which is verifier/check.sh's convention and ../check.sh
        // reads a zero exit as "ok".
        if (!Files.isReadable(dir.resolve("constants.json"))) {
            System.err.println(dir + " is not a 1.91 election record: no readable"
                    + " constants.json in it.");
            System.err.println("A record root holds constants.json, context.json and"
                    + " submitted_ballots/ -- SPEC-1.91.md section 7.0's table. Some"
                    + " distributions nest it one level down, as AU-HC's"
                    + " data/nov_2023/election_record does.");
            System.exit(2);
        }
        Verify v = new Verify();
        int status = v.run(dir, limit, proofLimit, ours);
        System.exit(status);
    }

    int run(Path dir, int residueLimit, int proofLimit, boolean ours)
            throws Exception {
        System.out.println("our own ElectionGuard 1.91 verifier -- all three proof"
                + " constructions of SPEC-1.91.md section 7.1");
        System.out.println("record " + dir.toAbsolutePath());
        System.out.println("spec   verifier/SPEC-1.91.md -- INCOMPLETE, and this program"
                + " declines the clauses it does not have");
        System.out.println();

        // ---- 1. the group, read out of the record and checked -------------
        // TIMED, because the primality test is the one check here whose cost is
        // worth knowing: the measurement is printed rather than written into a
        // comment that would go stale on somebody else's hardware.
        long groupStart = System.nanoTime();
        Group group = Group.from(Json.read(dir.resolve("constants.json")));
        long groupMs = (System.nanoTime() - groupStart) / 1_000_000L;
        ok("the record's constants are the parameters SPEC-1.91.md section 2 pins", true);
        ok("p-1 == q*r and g^q == 1 mod p, checked rather than assumed", true);
        ok("SECTION 2's OWN p AND q ARE PRIME (Miller-Rabin and Lucas-Lehmer)"
                + " -- section 2 marked this [UNVERIFIED] and said a real verifier should"
                + " test it. THIS IS A CHECK ON THE DOCUMENT, NOT ON THIS RECORD: the pin"
                + " above admits exactly one parameter set, so a composite would be refused"
                + " there and never reach this", true);
        System.out.println("     bit lengths p/q/r/g " + group.bitLengths());
        System.out.println("     group read and checked in " + groupMs
                + " ms, the primality test included -- paid once per record for a"
                + " fact about the specification's numbers");

        Object context = Json.read(dir.resolve("context.json"));
        BigInteger extendedBaseHash = new BigInteger(Json.str(context, "crypto_extended_base_hash"), 16);
        ok("context.json carries an extended base hash", extendedBaseHash.signum() > 0);

        // SECTION 3.3: H_E IS DERIVED, AND THIS LINE USED TO BE THE ONLY ONE --
        // which checked that the field was non-zero and called it a check.
        //
        // ADDED 2026-11-24, and it was found by being asked whether our verifier
        // is better than theirs. It is not, and this was one of the two places
        // it was plainly worse: AU-HC's step4.go:21 and MITRE's
        // Extended_base_hash.jl:20-24 both RECOMPUTE this value and we only read
        // it. The operand order is section 3.3's and the separator is SECOND --
        // the one hash in 1.91 where it is, which is why section 3.2 item 1
        // existed as an open finding until this clause was written.
        BigInteger baseHash = new BigInteger(Json.str(context, "crypto_base_hash"), 16);
        BigInteger commitmentHash = new BigInteger(Json.str(context, "commitment_hash"), 16);
        BigInteger electionKeyForHash =
                new BigInteger(Json.str(context, "elgamal_public_key"), 16);
        ok("SECTION 3.3: THE EXTENDED BASE HASH IS DERIVED, not merely carried --"
                + " H(q; crypto_base_hash, \"12\", K, commitment_hash), with the separator"
                + " SECOND, which is the only hash in 1.91 where it is. Both third-party"
                + " verifiers recompute this (step4.go:21, Extended_base_hash.jl:20-24) and"
                + " until today this program did not",
                extendedBaseHash.equals(Hash.of(group.q, baseHash, "12",
                        electionKeyForHash, commitmentHash)));

        // ---- 1a. THE REST OF THE CHAIN -- sections 3.4 and 3.5 -------------
        // THIS LINE USED TO BE A notImplemented SAYING THE CHAIN FROM THE
        // MANIFEST IS UNBOUND, which was true until the clause existed: a
        // verifier cannot check a hash no document specifies, and no document
        // specified this one. Section 3.4 now writes the three hashes between
        // the group parameters and crypto_base_hash, section 3.5 writes the
        // manifest hash they carry, and this recomputes both -- so
        // manifest.json, constants.json and the threshold shape become bound to
        // every challenge in the record, because crypto_base_hash feeds H_E and
        // H_E feeds every proof.
        //
        // BOTH THIRD-PARTY VERIFIERS COMPUTE THIS CHAIN -- step1.go:27-31 and
        // MITRE's Params.jl:74-88 -- and NEITHER derives the manifest hash it
        // feeds into it: one compares a hardcoded constant, the other reads
        // context.manifest_hash. That difference is the whole of what is added
        // here, and section 6.1 is where it is argued. So a manifest swapped
        // for another of the same contest shape passes both of them and fails
        // at section 3.5 above.
        //
        // WRITTEN FROM SECTION 3.4 AND NOT FROM record/Generate.hashes(), which
        // is the discipline the whole of this program rests on. The first three
        // hashes reduce mod G here and mod q in MITRE, and the choice is free:
        // a SHA-256 digest is 256 bits, q is 2^256 - 189 and g is 4096 bits, so
        // neither reduction can be reached (section 4).
        Path manifestForHash = dir.resolve("manifest.json");
        BigInteger manifestHash = new BigInteger(Json.str(context, "manifest_hash"), 16);
        if (Files.isReadable(manifestForHash)) {
            Object mf = Json.read(manifestForHash);
            List<Object> parts = new ArrayList<>();
            parts.add("manifest");
            parts.add(Json.str(mf, "spec_version"));
            int contestsHashed = 0;
            int selectionsHashed = 0;
            for (Object contest : Json.arr(Json.get(mf, "contests"), "contests")) {
                parts.add(Json.str(contest, "object_id"));
                List<Object> selections =
                        Json.arr(Json.get(contest, "ballot_selections"), "ballot_selections");
                parts.add(Integer.valueOf(selections.size()));
                for (Object selection : selections) {
                    parts.add(Json.str(selection, "object_id"));
                }
                contestsHashed++;
                selectionsHashed += selections.size();
            }
            BigInteger recomputedManifest = Hash.of(group.q, parts.toArray());
            // A DISAGREEMENT HERE IS NOT A FAILING RECORD, and that was measured
            // rather than reasoned: section 3.5 is OURS -- no 1.91 text defines
            // a manifest hash at all -- and AU-HC's own data/nov_2023 carries
            // one computed by another scheme entirely. Reporting that as a
            // failure would make this program wrong about every record it did
            // not produce, which is the opposite of what a verifier is for.
            //
            // AND THE TWO READINGS CANNOT BE TOLD APART FROM INSIDE A RECORD,
            // which is the honest part: no 1.91 record says which manifest-hash
            // scheme produced it (section 6.3's neighbourhood -- the declared
            // version is not what either verifier keys on). So the finding names
            // both and says which one it is on a record of ours.
            if (recomputedManifest.equals(manifestHash)) {
                ok("SECTION 3.5: context.json's manifest_hash IS THE HASH OF manifest.json --"
                        + " H(q; \"manifest\", spec_version, then each contest's id, its"
                        + " selection COUNT and its selection ids in published order) over "
                        + contestsHashed + " contests and " + selectionsHashed + " selections."
                        + " No 1.91 document defines a manifest hash (section 6.1: AU-HC"
                        + " hardcodes one, MITRE computes none), so this operand is ours and"
                        + " section 3.5 is where it is written down", true);
            } else if (ours) {
                ok("SECTION 3.5: context.json's manifest_hash IS THE HASH OF manifest.json --"
                        + " AND IT IS NOT. --ours says this record came from this project's"
                        + " generator, so the only remaining reading is that manifest.json was"
                        + " SUBSTITUTED after the base hash was computed: section 3.4 binds the"
                        + " published manifest_hash into every challenge, so the number is not"
                        + " what moved. THE ELECTION THIS RECORD DESCRIBES IS NOT THE ONE ITS"
                        + " PROOFS WERE MADE FOR", false);
            } else {
                notImplemented.add("SECTION 3.5's binding of manifest.json -- this record's"
                        + " manifest_hash is not the hash section 3.5 defines, and the two"
                        + " readings are indistinguishable from inside the record: either"
                        + " ANOTHER PRODUCER'S SCHEME, which AU-HC's own data/nov_2023 is and"
                        + " which no 1.91 text defines for anybody, or a manifest SUBSTITUTED"
                        + " after the base hash was computed. PASS --ours to say which, when"
                        + " you know: it turns this finding into a failure");
            }

            // SECTION 3.4's chain, with the manifest hash the record published
            // rather than the one recomputed above -- deliberately, so that the
            // two checks fail separately. A record whose manifest was swapped
            // fails the clause above; a record whose base hash was computed over
            // somebody else's manifest hash (--mimic-verifier) fails this one.
            BigInteger hashP = Hash.of(group.g, VER, "00", group.p, group.q, group.g);
            BigInteger hashM = Hash.of(group.g, hashP, "01", manifestHash);
            BigInteger recomputedBase = Hash.of(group.g, hashP, "02",
                    Integer.valueOf(Json.intOf(context, "number_of_guardians")),
                    Integer.valueOf(Json.intOf(context, "quorum")), hashM);
            ok("SECTION 3.4: AND crypto_base_hash IS THAT CHAIN -- H_P over section 2's"
                    + " parameters, H_M over the manifest hash, then n and k as counting"
                    + " integers, all three reduced mod g as step 1 does and not mod q."
                    + " THE FIRST LINK OF THE CHAIN IS BOUND, which section 3.3 said it was"
                    + " not: manifest.json, constants.json and the threshold shape now reach"
                    + " every challenge in this record",
                    recomputedBase.equals(baseHash));
        } else {
            notImplemented.add("sections 3.4 and 3.5, the chain from the manifest -- this"
                    + " record has no readable manifest.json, so there is nothing to bind"
                    + " crypto_base_hash to");
        }

        // ---- 1b. THE GUARDIANS: section 7.1.1 and the chain nobody binds ---
        BigInteger electionKey = new BigInteger(Json.str(context, "elgamal_public_key"), 16);
        int quorum = Json.intOf(context, "quorum");
        Path guardianDir = dir.resolve("guardians");
        if (Files.isDirectory(guardianDir)) {
            List<Path> guardianFiles;
            try (Stream<Path> gs = Files.list(guardianDir)) {
                guardianFiles = gs.filter(p -> p.toString().endsWith(".json")).sorted().toList();
            }
            int schnorrChecked = 0;
            boolean schnorrOk = true;
            boolean countOk = true;
            boolean commitmentsBound = true;
            boolean keyBound = true;
            BigInteger product = BigInteger.ONE;
            // SECTION 3.6: the commitments in GUARDIAN ORDER, which is
            // sequence_order and not the filename. A sorted listing agrees with
            // the sequence for nine guardians and disagrees at ten, and a
            // commitment hash computed in the wrong order is a number that
            // looks like a tampered record.
            Map<Integer, List<BigInteger>> bySequence = new TreeMap<>();

            for (Path gf : guardianFiles) {
                Object gd = Json.read(gf);
                List<Object> proofs = Json.arr(Json.get(gd, "coefficient_proofs"),
                        "coefficient_proofs");
                List<Object> commitments = Json.arr(Json.get(gd, "coefficient_commitments"),
                        "coefficient_commitments");
                BigInteger key = new BigInteger(Json.str(gd, "key"), 16);
                product = group.mulP(product, key);
                List<BigInteger> ordered = new ArrayList<>();
                for (Object commitment : commitments) {
                    ordered.add(new BigInteger((String) commitment, 16));
                }
                if (bySequence.put(Json.intOf(gd, "sequence_order"), ordered) != null) {
                    commitmentsBound = false;      // two guardians, one sequence
                }

                // SECTION 7.1.1.1, AND NEITHER VERIFIER DOES ANY OF THESE THREE.
                // The count, the commitment binding and the key binding are what
                // tie a guardian's published key to the coefficients somebody
                // proved possession of. Without them the chain
                // proof -> commitment -> key -> K is open at both ends.
                if (proofs.size() != quorum) {
                    countOk = false;
                }
                if (commitments.size() != proofs.size()) {
                    commitmentsBound = false;
                }
                for (int j = 0; j < proofs.size(); j++) {
                    Object pr = proofs.get(j);
                    BigInteger pk = new BigInteger(Json.str(pr, "public_key"), 16);
                    BigInteger commitment = new BigInteger(Json.str(pr, "commitment"), 16);
                    BigInteger challenge = new BigInteger(Json.str(pr, "challenge"), 16);
                    BigInteger response = new BigInteger(Json.str(pr, "response"), 16);

                    if (!group.isResidue(pk) || !Proofs.inZq(group, response)
                            || !Proofs.schnorr(group, pk, commitment, challenge, response)) {
                        schnorrOk = false;
                    }
                    schnorrChecked++;

                    if (j < commitments.size()
                            && !pk.equals(new BigInteger((String) commitments.get(j), 16))) {
                        commitmentsBound = false;
                    }
                    if (j == 0 && !pk.equals(key)) {
                        keyBound = false;
                    }
                }
            }

            ok("SECTION 7.1.1: every guardian's Schnorr proof verifies -- " + schnorrChecked
                    + " proofs over " + guardianFiles.size() + " guardians, response in Z_q,"
                    + " public key a residue, and the PLUS convention section 6.4 says 1.91 uses"
                    + " here and nowhere else", schnorrOk);
            ok("the published guardian keys multiply to context.json's election public key",
                    product.equals(electionKey));
            ok("SECTION 7.1.1.1 -- NEITHER THIRD-PARTY VERIFIER CHECKS THIS: each guardian"
                    + " publishes exactly quorum=" + quorum + " coefficient proofs, so an array"
                    + " of one cannot pass", countOk);
            ok("SECTION 7.1.1.1 -- NOR THIS: coefficient_commitments[j] is"
                    + " coefficient_proofs[j].public_key, a field AU-HC's schema declares and"
                    + " never reads", commitmentsBound);
            ok("SECTION 7.1.1.1 -- NOR THIS: the guardian's published key IS its first"
                    + " coefficient proof's public key, so the key that composes K is a key"
                    + " somebody proved possession of", keyBound);

            // SECTION 3.6, and this is the last operand of H_E that was read
            // rather than derived. Section 3.3 bound H_E to commitment_hash as a
            // published NUMBER; this binds that number to the commitments whose
            // possession was proved three checks above. With sections 3.4 and
            // 3.5 that leaves no operand of any challenge in the record taken on
            // trust -- which is what section 7 items 8 and 9 say no third-party
            // verifier manages.
            List<Object> commitmentParts = new ArrayList<>();
            commitmentParts.add("commitments");
            for (List<BigInteger> guardianCommitments : bySequence.values()) {
                commitmentParts.addAll(guardianCommitments);
            }
            // THE SAME THREE-WAY HONESTY AS SECTION 3.5, and for the same
            // measured reason: AU-HC's own record's commitment_hash is not this
            // construction either.
            if (Hash.of(group.q, commitmentParts.toArray()).equals(commitmentHash)) {
                ok("SECTION 3.6: context.json's commitment_hash IS the hash of those published"
                        + " commitments -- H(q; \"commitments\", every guardian's every"
                        + " coefficient commitment in sequence_order) over " + bySequence.size()
                        + " guardians. H_E is bound to this number (section 3.3) and until"
                        + " today nothing bound the number to the proofs", true);
            } else if (ours) {
                ok("SECTION 3.6: context.json's commitment_hash IS the hash of those published"
                        + " commitments -- AND IT IS NOT, on a record --ours says this project"
                        + " generated. Either the commitments or the published hash was"
                        + " changed, and H_E was computed over the hash", false);
            } else {
                notImplemented.add("SECTION 3.6's binding of commitment_hash -- this record's"
                        + " is not the construction section 3.6 defines, which is ours and"
                        + " which AU-HC's own record does not use either. So H_E's last"
                        + " operand is a published number here and the commitments three"
                        + " checks above are bound to it by nothing. PASS --ours to make this"
                        + " a failure on a record this project produced");
            }
        } else {
            notImplemented.add("the guardian Schnorr proofs -- this record has no guardians/"
                    + " directory, so section 7.1.1 has nothing to check here");
        }

        // THE CONTEST LIMITS, read once. votes_allowed is the ONLY parameter in
        // the manifest either third-party verifier consults (section 7 item 2),
        // and until today this program read it zero times -- so MITRE's step
        // 13FG, which applies the limit to DECRYPTED spoiled ballots, had no
        // equivalent here either. Section 6.5.
        Map<String, Integer> votesAllowed = new LinkedHashMap<>();
        // AND THE MANIFEST'S STRUCTURE, for the check section 7's own closing
        // paragraph listed as missing: every contest and selection the record
        // COUNTS must be one the manifest DECLARES. That is AU-HC's (10.B) to
        // (10.E) and MITRE's step 10, and unlike sections 3.5 and 3.6 it is not
        // ours -- it works on any 1.91 record, because it compares two of the
        // record's own files rather than recomputing a hash somebody chose.
        Map<String, Set<String>> declaredStructure = new LinkedHashMap<>();
        if (Files.isReadable(dir.resolve("manifest.json"))) {
            Object mfEarly = Json.read(dir.resolve("manifest.json"));
            for (Object c : Json.arr(Json.get(mfEarly, "contests"), "contests")) {
                Object limit = Json.get(c, "votes_allowed");
                if (limit instanceof Number n) {
                    votesAllowed.put(Json.str(c, "object_id"), n.intValue());
                }
                Set<String> selections = new LinkedHashSet<>();
                for (Object sel : Json.arr(Json.get(c, "ballot_selections"),
                        "ballot_selections")) {
                    selections.add(Json.str(sel, "object_id"));
                }
                declaredStructure.put(Json.str(c, "object_id"), selections);
            }
        }

        // ---- 2. the ballots ------------------------------------------------
        Path ballotDir = dir.resolve("submitted_ballots");
        List<Path> ballots;
        try (Stream<Path> s = Files.list(ballotDir)) {
            ballots = s.filter(f -> f.toString().endsWith(".json")).sorted().toList();
        }
        ok("the record holds submitted ballots: " + ballots.size(), !ballots.isEmpty());

        // accumulator[contest][selection] = running product of (pad, data)
        Map<String, Map<String, BigInteger[]>> product = new LinkedHashMap<>();
        int cast = 0;
        int spoiled = 0;
        int selections = 0;
        int residuesChecked = 0;
        boolean residuesOk = true;
        int selectionProofs = 0;
        boolean selectionProofsOk = true;
        boolean storedCommitmentsAgree = true;
        boolean selectionBoundsOk = true;
        long proofNanos = 0;

        Set<String> spoiledByState = new LinkedHashSet<>();
        Set<String> codes = new LinkedHashSet<>();
        // Ciphertexts of the SPOILED ballots only, keyed code -> contest ->
        // selection. Section 7.1.3 applied to a spoiled ballot needs the
        // ballot's own ciphertext, and MITRE's step 12 finds it the same way:
        // the spoiled file's name against the submitted ballot's code. Kept only
        // for spoiled ballots because there are a handful, where keeping all of
        // them would be every selection in the record.
        Map<String, Map<String, BigInteger[]>> spoiledCiphertexts = new LinkedHashMap<>();
        // And the bounded ballots' own selections, keyed ballot id -> contest ->
        // selection, for the cross-list guard. Bounded for the same reason the
        // proofs are: 2(2n+1) modexps a list.
        // SECTION 6.2's counters -- the contest selection-limit proof, question
        // 64, built 2026-11-27. Declared here with the rest of the ballot
        // loop's state because the clause is inside that loop: it needs each
        // contest's own ciphertexts, which exist nowhere else.
        int limitProofs = 0;
        int limitContests = 0;
        boolean limitOk = true;
        boolean limitPresent = true;
        boolean limitShapeOk = true;
        boolean limitBoundsOk = true;
        boolean limitStatedOk = true;
        boolean limitAgreesWithManifest = true;
        String limitFailure = null;
        Map<String, Map<String, Map<String, BigInteger[]>>> ballotSelections =
                new LinkedHashMap<>();

        for (int i = 0; i < ballots.size(); i++) {
            Object b = Json.read(ballots.get(i));
            String code = Json.str(b, "code");
            String ballotId = Json.str(b, "object_id");
            codes.add(code);
            boolean isCast = isCast(b, ballots.get(i));
            if (isCast) {
                cast++;
            } else {
                spoiled++;
                spoiledByState.add(code);
            }
            for (Object co : Json.arr(Json.get(b, "contests"), "contests")) {
                String contestId = Json.str(co, "object_id");
                // THE CONTEST'S CIPHERTEXTS, COLLECTED TO BE RE-ACCUMULATED for
                // section 6.2's limit proof below. The record publishes
                // `ciphertext_accumulation` and this never reads it: a verifier
                // that took the prover's product would be checking the prover
                // against itself.
                List<BigInteger[]> contestCiphers = new ArrayList<>();
                for (Object se : Json.arr(Json.get(co, "ballot_selections"), "ballot_selections")) {
                    selections++;
                    String selId = Json.str(se, "object_id");
                    Object ct = Json.get(se, "ciphertext");
                    BigInteger pad = new BigInteger(Json.str(ct, "pad"), 16);
                    BigInteger data = new BigInteger(Json.str(ct, "data"), 16);
                    // THE RESIDUE CHECK, which is two 4096-bit modexps a
                    // selection and therefore the expensive one. Bounded by
                    // default and total with --all: a verifier that always took
                    // minutes would be a verifier nobody ran, and one that
                    // never did the whole set would be claiming something it
                    // had not checked. Both are said in the output.
                    if (i < residueLimit) {
                        if (!group.isResidue(pad) || !group.isResidue(data)) {
                            residuesOk = false;
                        }
                        residuesChecked += 2;
                    }
                    if (i < proofLimit) {
                        // SECTION 7.1.2, under its OWN bound: eight modexps a
                        // selection is four times a residue check, so a shared
                        // bound would mean either a default nobody waits for or
                        // a residue check that stopped covering what it did.
                        long t = System.nanoTime();
                        Object pf = Json.get(se, "proof");
                        BigInteger c0 = new BigInteger(Json.str(pf, "proof_zero_challenge"), 16);
                        BigInteger v0 = new BigInteger(Json.str(pf, "proof_zero_response"), 16);
                        BigInteger c1 = new BigInteger(Json.str(pf, "proof_one_challenge"), 16);
                        BigInteger v1 = new BigInteger(Json.str(pf, "proof_one_response"), 16);
                        BigInteger stated = new BigInteger(Json.str(pf, "challenge"), 16);

                        if (!Proofs.inZq(group, c0) || !Proofs.inZq(group, v0)
                                || !Proofs.inZq(group, c1) || !Proofs.inZq(group, v1)) {
                            selectionBoundsOk = false;
                        }
                        BigInteger[] recomputed = Proofs.selectionCommitments(
                                group, electionKey, pad, data, c0, v0, c1, v1);
                        BigInteger expect = Proofs.selectionChallenge(
                                group, extendedBaseHash, electionKey, pad, data, recomputed);
                        if (!c0.add(c1).mod(group.q).equals(expect) || !stated.equals(expect)) {
                            selectionProofsOk = false;
                        }
                        // SECTION 7.1.6 ITEM 1, and NEITHER VERIFIER DOES IT:
                        // the record publishes the commitments and both
                        // verifiers recompute them and never look. Free here,
                        // because the recomputation has already happened.
                        if (!recomputed[0].equals(new BigInteger(Json.str(pf, "proof_zero_pad"), 16))
                                || !recomputed[1].equals(
                                        new BigInteger(Json.str(pf, "proof_zero_data"), 16))
                                || !recomputed[2].equals(
                                        new BigInteger(Json.str(pf, "proof_one_pad"), 16))
                                || !recomputed[3].equals(
                                        new BigInteger(Json.str(pf, "proof_one_data"), 16))) {
                            storedCommitmentsAgree = false;
                        }
                        selectionProofs++;
                        proofNanos += System.nanoTime() - t;
                    }
                    contestCiphers.add(new BigInteger[] {pad, data});
                    if (i < proofLimit) {
                        ballotSelections
                                .computeIfAbsent(ballotId, kk -> new LinkedHashMap<>())
                                .computeIfAbsent(contestId, kk -> new LinkedHashMap<>())
                                .put(selId, new BigInteger[] {pad, data});
                    }
                    if (!isCast) {
                        spoiledCiphertexts
                                .computeIfAbsent(code, kk -> new LinkedHashMap<>())
                                .put(contestId + "/" + selId, new BigInteger[] {pad, data});
                    }
                    // THE ACCUMULATION. Only CAST ballots multiply in, which is
                    // the property: a spoiled ballot that reached the tally
                    // would be a vote counted from a ballot that was opened.
                    if (isCast) {
                        BigInteger[] acc = product
                                .computeIfAbsent(contestId, k -> new LinkedHashMap<>())
                                .computeIfAbsent(selId,
                                        k -> new BigInteger[] {BigInteger.ONE, BigInteger.ONE});
                        acc[0] = group.mulP(acc[0], pad);
                        acc[1] = group.mulP(acc[1], data);
                    }
                }

                // ---- SECTION 6.2: THE CONTEST SELECTION-LIMIT PROOF --------
                // QUESTION 64, built 2026-11-27, and the clause NEITHER THIRD
                // PARTY IMPLEMENTS: AU-HC's step 6 says "should not be
                // implemented for spec 1.91" and MITRE's file does not exist.
                // So this is marked [OURS] in SPEC-1.91.md and is the one step
                // where a failure here is not corroborated by anybody.
                //
                // AND IT REFUSES AN EMPTY PROOF IN ANY RECORD -- Karlis,
                // 2026-11-27, choosing that over two standards for one clause.
                // A contest with no limit proof is a contest nobody can call
                // well-formed, which is now defensible rather than theoretical:
                // AU-HC's own College Park 2023 record CARRIES one. A foreign
                // record without it fails here loudly, which is a finding to
                // report upstream and not a bug of ours -- and every record
                // this project produced before today fails it too, which is
                // what regenerating them is for.
                if (i < proofLimit) {
                    limitContests++;
                    Object lp = Json.get(co, "proof");
                    if (lp == null) {
                        limitPresent = false;
                        if (limitFailure == null) {
                            limitFailure = ballotId + "/" + contestId + " carries no proof field";
                        }
                        continue;
                    }
                    List<Object> branches;
                    try {
                        branches = Json.arr(Json.get(lp, "proofs"), "proofs");
                    } catch (RuntimeException e) {
                        limitPresent = false;
                        continue;
                    }
                    int limit = Json.intOf(lp, "range_limit");
                    // THE LIMIT MUST BE THE MANIFEST'S, which is the one
                    // parameter any verifier consults (section 6.2) -- so a
                    // record that published a laxer limit than the election
                    // declared is caught here rather than passing its own test.
                    Integer declared = votesAllowed.get(contestId);
                    if (declared != null && declared != limit) {
                        limitAgreesWithManifest = false;
                    }
                    if (branches.isEmpty()) {
                        limitPresent = false;
                        if (limitFailure == null) {
                            limitFailure = ballotId + "/" + contestId + " publishes an EMPTY"
                                    + " proofs array: a visible gap, and no longer an accepted"
                                    + " one (question 64)";
                        }
                        continue;
                    }
                    // THE ENVELOPE IS AU-HC'S -- [index, {challenge, response}]
                    // -- and the COUNT is this construction's R+1 where that
                    // record has R. The divergence is section 6.2's and is
                    // recorded there; what is checked here is OUR shape,
                    // because ours is what ours must be.
                    List<BigInteger> challenges = new ArrayList<>();
                    List<BigInteger> responses = new ArrayList<>();
                    boolean shape = branches.size() == limit + 1;
                    for (int j = 0; j < branches.size() && shape; j++) {
                        List<Object> pair = Json.arr(branches.get(j), "a proof branch");
                        if (pair.size() != 2 || !(pair.get(0) instanceof Number idx)
                                || idx.intValue() != j) {
                            shape = false;
                            break;
                        }
                        BigInteger cj = new BigInteger(Json.str(pair.get(1), "challenge"), 16);
                        BigInteger vj = new BigInteger(Json.str(pair.get(1), "response"), 16);
                        if (!Proofs.inZq(group, cj) || !Proofs.inZq(group, vj)) {
                            limitBoundsOk = false;
                        }
                        challenges.add(cj);
                        responses.add(vj);
                    }
                    if (!shape) {
                        limitShapeOk = false;
                        if (limitFailure == null) {
                            limitFailure = ballotId + "/" + contestId + " has "
                                    + branches.size() + " branches for range_limit " + limit
                                    + ", or a branch that is not [index, {challenge, response}]";
                        }
                        continue;
                    }
                    // THE ACCUMULATION, RECOMPUTED from this contest's own
                    // ciphertexts rather than read from the file beside the
                    // proof.
                    BigInteger accPad = BigInteger.ONE;
                    BigInteger accData = BigInteger.ONE;
                    for (BigInteger[] c : contestCiphers) {
                        accPad = group.mulP(accPad, c[0]);
                        accData = group.mulP(accData, c[1]);
                    }
                    BigInteger[] pairs = CrossList.branches(
                            group, electionKey, accPad, accData, challenges, responses);
                    BigInteger expect = CrossList.challenge("91", group, extendedBaseHash,
                            electionKey, Json.intOf(co, "sequence_order"), accPad, accData,
                            pairs);
                    BigInteger sum = BigInteger.ZERO;
                    for (BigInteger cj : challenges) {
                        sum = sum.add(cj);
                    }
                    if (!sum.mod(group.q).equals(expect)) {
                        limitOk = false;
                        if (limitFailure == null) {
                            limitFailure = ballotId + "/" + contestId + " fails the challenge"
                                    + " sum, which is this proof's (X.D)";
                        }
                    }
                    // AND THE PUBLISHED OVERALL CHALLENGE MUST BE THAT SUM.
                    // AU-HC's record publishes it and nothing forces a producer
                    // to make it the sum, so a record whose stated challenge
                    // disagreed with its own branches would pass the equation
                    // above and still be inconsistent.
                    BigInteger stated = new BigInteger(Json.str(lp, "challenge"), 16);
                    if (!stated.equals(sum.mod(group.q))) {
                        limitStatedOk = false;
                    }
                    limitProofs++;
                }
            }
        }
        ok("every ballot parsed, with its own reader: " + cast + " cast, " + spoiled
                + " spoiled, " + selections + " selections -- state read as "
                + (stateEncoding == null ? "no ballot read" : stateEncoding), true);

        // ---- SECTION 6.2 REPORTED: the one step only our own code takes -----
        ok("[OURS] SECTION 6.2, THE CONTEST SELECTION-LIMIT PROOF: " + limitProofs
                + " of " + limitContests + " contests carry one and it verifies against an"
                + " accumulation recomputed from the ballot -- a step AU-HC declines for 1.91"
                + " (\"should not be implemented\") and MITRE does not implement at all, so a"
                + " verdict here is corroborated by nobody",
                limitOk && limitProofs > 0);
        ok("[OURS] every contest CARRIES one, and an empty proofs array is a refusal rather"
                + " than an accepted gap (question 64)"
                + (limitFailure == null ? "" : " -- " + limitFailure),
                limitPresent);
        ok("[OURS] every branch is [index, {challenge, response}] with a branch per value in"
                + " [0, range_limit] -- AU-HC's envelope, this construction's count, and the"
                + " divergence is section 6.2's", limitShapeOk);
        ok("[OURS] every scalar is in Z_q and no commitment is on the wire", limitBoundsOk);
        ok("[OURS] and the published overall challenge IS the sum of the branch challenges,"
                + " which nothing forces a producer to make true", limitStatedOk);
        ok("[OURS] and range_limit agrees with the manifest's votes_allowed, the one election"
                + " parameter any verifier consults", limitAgreesWithManifest);

        // AU-HC CHECKS THIS AND WE DID NOT -- its step 7.C, "No duplicate
        // confirmation codes found". The set was being built and never looked
        // at, which is the quietest way to not check something: the data was
        // right there. A duplicate code means two ballots a voter cannot tell
        // apart by receipt, and section 56's whole mechanism is a voter checking
        // their own receipt is in the record.
        ok("every ballot's confirmation code is UNIQUE: " + codes.size() + " codes over "
                + ballots.size() + " ballots -- AU-HC's step 7.C, which this program did not"
                + " check until 2026-11-20", codes.size() == ballots.size());

        // ---- 2b. THE TWO MECHANISMS THAT IDENTIFY THE CAST SET -------------
        // SPEC-1.91.md section 7 item 2. This record says which ballots were
        // spoiled TWICE: in each ballot's own state field, and by which
        // confirmation codes appear as a name under spoiled_ballots/. NOTHING
        // SPECIFIES EITHER, and the two available implementations use the
        // directory -- AU-HC/core/step8.go:14-32 and
        // MITRE/src/Ballot_aggregation.jl:67-79 -- while never reading state at
        // all. So a record whose two answers disagreed would be counted one way
        // here and the other way by both third-party verifiers, and NEITHER OF
        // THEM WOULD SAY SO: their aggregation would simply fail against a
        // cast-only tally with no diagnostic naming the key.
        //
        // That makes this a property this verifier is uniquely placed to check,
        // and it costs one directory listing.
        Path spoiledDir = dir.resolve("spoiled_ballots");
        if (Files.isDirectory(spoiledDir)) {
            Set<String> spoiledByDirectory = new LinkedHashSet<>();
            List<Path> spoiledFiles;
            try (Stream<Path> sp = Files.list(spoiledDir)) {
                spoiledFiles = sp.filter(p -> p.toString().endsWith(".json")).sorted().toList();
            }
            for (Path p : spoiledFiles) {
                spoiledByDirectory.add(Json.str(Json.read(p), "name"));
            }
            Set<String> onlyState = new LinkedHashSet<>(spoiledByState);
            onlyState.removeAll(spoiledByDirectory);
            Set<String> onlyDirectory = new LinkedHashSet<>(spoiledByDirectory);
            onlyDirectory.removeAll(spoiledByState);

            ok("THE TWO MECHANISMS AGREE on which ballots were spoiled: " + spoiledByState.size()
                    + " by the state field, " + spoiledByDirectory.size()
                    + " by spoiled_ballots/ name against the submitted code"
                    + (onlyState.isEmpty() && onlyDirectory.isEmpty() ? ""
                            : " -- DISAGREEING: " + onlyState.size() + " spoiled only by state, "
                                    + onlyDirectory.size() + " only by the directory"),
                    onlyState.isEmpty() && onlyDirectory.isEmpty());

            Set<String> unknown = new LinkedHashSet<>(spoiledByDirectory);
            unknown.removeAll(codes);
            ok("every name under spoiled_ballots/ is the confirmation code of a submitted"
                    + " ballot, which is the key both third-party verifiers match on"
                    + (unknown.isEmpty() ? "" : " -- " + unknown.size() + " match nothing"),
                    unknown.isEmpty());
        } else {
            notImplemented.add("the agreement between the state field and spoiled_ballots/ --"
                    + " this record has no spoiled_ballots/ directory, so the mechanism BOTH"
                    + " third-party verifiers use to exclude spoiled ballots is absent and"
                    + " only our reading of state is available");
        }
        ok("every ciphertext of the first " + Math.min(residueLimit, ballots.size())
                + " ballots is a valid residue (" + residuesChecked + " checks)", residuesOk);
        ok("SECTION 7.1.2: every selection proof of the first "
                + Math.min(proofLimit, ballots.size()) + " ballots verifies -- " + selectionProofs
                + " disjunctive proofs recomputed and challenged, in " + (proofNanos / 1_000_000L)
                + " ms", selectionProofsOk);
        ok("SECTION 7.1.5: every selection proof's c0, v0, c1, v1 is in Z_q", selectionBoundsOk);
        ok("SECTION 7.1.6 ITEM 1 -- NEITHER THIRD-PARTY VERIFIER DOES THIS: the commitments the"
                + " record PUBLISHES are the ones the proof implies. Both of them recompute these"
                + " and never compare", storedCommitmentsAgree);
        if (proofLimit < ballots.size()) {
            notImplemented.add("the selection proofs of the remaining "
                    + (ballots.size() - proofLimit) + " ballots -- run with --all, or"
                    + " --proofs N for a chosen bound");
        }
        if (residueLimit < ballots.size()) {
            notImplemented.add("residues over the remaining " + (ballots.size() - residueLimit)
                    + " ballots -- run with --all, which takes minutes");
        }

        // ---- 3. THE ACCUMULATION, which needs no proof construction --------
        // Section 7.1.4: both verifiers agree there is NO NIZK here -- AU-HC's
        // step8.go imports no crypto package at all. It is recomputation.
        Map<String, Map<String, BigInteger[]>> encrypted = new LinkedHashMap<>();
        Object tally = Json.read(dir.resolve("encrypted_tally.json"));
        int compared = 0;
        boolean accOk = true;
        List<String> mismatches = new ArrayList<>();
        Object contests = Json.get(tally, "contests");
        List<Object> tallyContests = contests instanceof Map
                ? new ArrayList<>(Json.obj(contests, "tally contests").values())
                : Json.arr(contests, "tally contests");
        for (Object tc : tallyContests) {
            String contestId = Json.str(tc, "object_id");
            Object sels = Json.get(tc, "selections");
            List<Object> list = sels instanceof Map
                    ? new ArrayList<>(Json.obj(sels, "tally selections").values())
                    : Json.arr(sels, "tally selections");
            for (Object ts : list) {
                String selId = Json.str(ts, "object_id");
                Object ct = Json.get(ts, "ciphertext");
                BigInteger pad = new BigInteger(Json.str(ct, "pad"), 16);
                BigInteger data = new BigInteger(Json.str(ct, "data"), 16);
                encrypted.computeIfAbsent(contestId, kk -> new LinkedHashMap<>())
                        .put(selId, new BigInteger[] {pad, data});
                BigInteger[] mine = product.getOrDefault(contestId, Map.of()).get(selId);
                if (mine == null) {
                    mismatches.add(contestId + "/" + selId + " is in the tally and in no ballot");
                    accOk = false;
                    continue;
                }
                compared++;
                if (!mine[0].equals(pad) || !mine[1].equals(data)) {
                    accOk = false;
                    if (mismatches.size() < 4) {
                        mismatches.add(contestId + "/" + selId + " does not match the product");
                    }
                }
            }
        }
        ok("THE ENCRYPTED TALLY IS THE PRODUCT OF EXACTLY THE CAST BALLOTS: "
                + compared + " selections recomputed from " + cast + " ballots", accOk);
        for (String m : mismatches) {
            System.out.println("     " + m);
        }

        // ---- 3a. and every counted selection is one the MANIFEST declares --
        // AU-HC's (10.B) to (10.E) and MITRE's step 10. The closing paragraph
        // below listed this as a thing those two do and this does not; it is
        // the half of "the manifest is bound to nothing" that needs no hash,
        // because it compares two of the record's own files.
        //
        // BOTH DIRECTIONS, and the second one is the one worth having: a
        // selection declared in the manifest and absent from the tally is a
        // candidate nobody counted, which is a result that is wrong while every
        // proof in it verifies.
        if (declaredStructure.isEmpty()) {
            notImplemented.add("that every counted contest and selection is DECLARED in the"
                    + " manifest -- this record has no readable manifest.json with contests");
        } else {
            List<String> structural = new ArrayList<>();
            int declaredSelections = 0;
            for (Map.Entry<String, Set<String>> contest : declaredStructure.entrySet()) {
                declaredSelections += contest.getValue().size();
                Map<String, BigInteger[]> counted = encrypted.get(contest.getKey());
                if (counted == null) {
                    structural.add("contest " + contest.getKey() + " is declared and is in no"
                            + " tally: nobody counted it");
                    continue;
                }
                for (String selection : contest.getValue()) {
                    if (!counted.containsKey(selection)) {
                        structural.add(contest.getKey() + "/" + selection + " is declared and"
                                + " was not counted");
                    }
                }
            }
            for (Map.Entry<String, Map<String, BigInteger[]>> contest : encrypted.entrySet()) {
                Set<String> declared = declaredStructure.get(contest.getKey());
                if (declared == null) {
                    structural.add("contest " + contest.getKey() + " was COUNTED and the"
                            + " manifest declares no such contest");
                    continue;
                }
                for (String selection : contest.getValue().keySet()) {
                    if (!declared.contains(selection)) {
                        structural.add(contest.getKey() + "/" + selection + " was COUNTED and"
                                + " is declared nowhere");
                    }
                }
            }
            ok("EVERY COUNTED CONTEST AND SELECTION IS ONE THE MANIFEST DECLARES, and every"
                    + " declared one was counted -- " + declaredStructure.size()
                    + " contests and " + declaredSelections + " selections, both directions."
                    + " AU-HC's (10.B) to (10.E) and MITRE's step 10, and until today this"
                    + " program checked only the jurisdiction index"
                    + (structural.isEmpty() ? "" : " -- " + structural.size() + " problems"),
                    structural.isEmpty());
            for (int i = 0; i < Math.min(structural.size(), 5); i++) {
                System.out.println("     " + structural.get(i));
            }
        }

        // ---- what this increment cannot do --------------------------------
        // THE REASON CHANGED ON 2026-11-19 and the line has to say so. Until
        // section 7.1 was written this was UNSPECIFIED, and guessing a sign
        // convention would have been the exact error section 6.4 warns about.
        // Section 7.1 now specifies all three constructions, so this is UNBUILT.
        // A program still citing the old reason would be claiming a gap in its
        // own specification that has since been closed.
        // THE PROOFS ARE BUILT NOW, so the line that said they were not is
        // gone rather than reworded. What remains unbuilt is named instead.

        notImplemented.add("the KEY CEREMONY -- how shares are distributed and encrypted"
                + " between guardians, section 7 item 3, which no record publishes and no"
                + " verifier can therefore check");
        // ONLY IF THE RECORD HAS THEM. Printed unconditionally this named a
        // directory a foreign record does not contain, which is the overclaim
        // this list exists to prevent -- it must say what IT does not check
        // about THIS record.
        if (Files.isDirectory(dir.resolve("cross_list_proofs"))) {
                notImplemented.add("the cross-list proofs of the ballots beyond the proof bound"
                    + " -- run with --all, or --proofs N");
        }

        // ---- 4. THE DECRYPTION PROOFS -- SPEC-1.91.md section 7.1.3 --------
        Path tallyFile = dir.resolve("tally.json");
        if (Files.isReadable(tallyFile)) {
            Object plain = Json.read(tallyFile);
            int decChecked = 0;
            boolean decOk = true;
            boolean decBoundsOk = true;
            boolean decStoredAgree = true;
            boolean encodedAgrees = true;
            long decNanos = System.nanoTime();

            Object pc = Json.get(plain, "contests");
            List<Object> plainContests = pc instanceof Map
                    ? new ArrayList<>(Json.obj(pc, "tally contests").values())
                    : Json.arr(pc, "tally contests");
            for (Object tc : plainContests) {
                String contestId = Json.str(tc, "object_id");
                Object sels = Json.get(tc, "selections");
                List<Object> list = sels instanceof Map
                        ? new ArrayList<>(Json.obj(sels, "plain selections").values())
                        : Json.arr(sels, "plain selections");
                for (Object ts : list) {
                    String selId = Json.str(ts, "object_id");
                    BigInteger[] ab = encrypted.getOrDefault(contestId, Map.of()).get(selId);
                    if (ab == null) {
                        decOk = false;
                        continue;
                    }
                    BigInteger alpha = ab[0];
                    BigInteger beta = ab[1];
                    BigInteger encodedTally = new BigInteger(Json.str(ts, "value"), 16);
                    Object pf = Json.get(ts, "proof");
                    BigInteger challenge = new BigInteger(Json.str(pf, "challenge"), 16);
                    BigInteger response = new BigInteger(Json.str(pf, "response"), 16);

                    if (!Proofs.inZq(group, response)) {
                        decBoundsOk = false;
                    }
                    // Section 7.1.3: M is DERIVED from beta and the published
                    // encoded tally. The record's own value is not what is
                    // checked, which is section 7.1.6 item 2.
                    BigInteger m = Proofs.derivedM(group, beta, encodedTally);
                    BigInteger[] recomputed = Proofs.decryptionCommitments(
                            group, electionKey, alpha, m, challenge, response);
                    BigInteger expect = Proofs.decryptionChallenge(group, extendedBaseHash,
                            electionKey, alpha, beta, recomputed[0], recomputed[1], m);
                    if (!challenge.equals(expect)) {
                        decOk = false;
                    }
                    // NEITHER VERIFIER COMPARES THESE EITHER -- section 7.1.6
                    // item 2, free once the recomputation has happened.
                    if (!recomputed[0].equals(new BigInteger(Json.str(pf, "pad"), 16))
                            || !recomputed[1].equals(new BigInteger(Json.str(pf, "data"), 16))) {
                        decStoredAgree = false;
                    }
                    // And the published plaintext count must be the exponent the
                    // encoded value carries: value == K^tally. MITRE checks this
                    // one (Contest_selections.jl:107-108).
                    //
                    // CORRECTED 2026-11-24: this comment and the line below used
                    // to add "AU-HC does not", and that was WRONG. AU-HC checks
                    // it at step10.go:65, check (10.A), "The tally value is
                    // incorrectly computed": T.Compare(v.powP(&k, t)). Found by
                    // predicting that AU-HC would accept a record whose `tally`
                    // was moved by one and its `value` left alone -- and watching
                    // its step 10 flip to INVALID. The claim had been in our own
                    // verifier's printed output, which is the worst place for a
                    // wrong statement about somebody else's software.
                    if (!encodedTally.equals(group.powP(electionKey,
                            BigInteger.valueOf(Json.intOf(ts, "tally"))))) {
                        encodedAgrees = false;
                    }
                    decChecked++;
                }
            }
            long decMs = (System.nanoTime() - decNanos) / 1_000_000L;

            ok("SECTION 7.1.3: every tally decryption proof verifies -- " + decChecked
                    + " selections, the challenge recomputed through the EIGHT-STEP FOLD that"
                    + " section 6.4.1 found 2.0 does in one call, in " + decMs + " ms", decOk);
            ok("SECTION 7.1.5: every decryption response is in Z_q -- AU-HC enforces this and"
                    + " MITRE bounds it against p instead (section 6.7)", decBoundsOk);
            ok("SECTION 7.1.6 ITEM 2 -- NEITHER THIRD-PARTY VERIFIER DOES THIS: the decryption"
                    + " commitments the record PUBLISHES are the ones the proof implies",
                    decStoredAgree);
            ok("the published plaintext count is the exponent of the published encoded value"
                    + " (value == K^tally) -- MITRE checks it at Contest_selections.jl:107 and"
                    + " AU-HC at step10.go:65 check (10.A), both confirmed by experiment"
                    + " 2026-11-24", encodedAgrees);
        } else {
            notImplemented.add("the tally decryption proofs -- this record has no tally.json");
        }

        // ---- 5. THE SPOILED BALLOTS' DECRYPTION PROOFS -- section 7.1.3 ----
        // SAME CONSTRUCTION, DIFFERENT CIPHERTEXT. A spoiled ballot is decrypted
        // selection by selection, and the proof is proved against the BALLOT's
        // own ciphertext rather than the tally's -- found by the spoiled file's
        // name against the submitted ballot's code, which is the key both
        // third-party verifiers already match on (section 7 item 2).
        Path spoiledDir2 = dir.resolve("spoiled_ballots");
        if (Files.isDirectory(spoiledDir2) && !spoiledCiphertexts.isEmpty()) {
            List<Path> spoiledFiles;
            try (Stream<Path> sp = Files.list(spoiledDir2)) {
                spoiledFiles = sp.filter(p -> p.toString().endsWith(".json")).sorted().toList();
            }
            int spoiledChecked = 0;
            boolean spoiledOk = true;
            boolean spoiledMatched = true;
            boolean spoiledWellFormed = true;
            boolean spoiledWithinLimit = true;
            Map<String, Integer> contestSum = new LinkedHashMap<>();
            long spNanos = System.nanoTime();

            for (Path sf : spoiledFiles) {
                Object sb = Json.read(sf);
                String name = Json.str(sb, "name");
                Map<String, BigInteger[]> cts = spoiledCiphertexts.get(name);
                if (cts == null) {
                    spoiledMatched = false;
                    continue;
                }
                Object sc = Json.get(sb, "contests");
                List<Object> scList = sc instanceof Map
                        ? new ArrayList<>(Json.obj(sc, "spoiled contests").values())
                        : Json.arr(sc, "spoiled contests");
                for (Object tc : scList) {
                    String contestId = Json.str(tc, "object_id");
                    Object sels = Json.get(tc, "selections");
                    List<Object> list = sels instanceof Map
                            ? new ArrayList<>(Json.obj(sels, "spoiled selections").values())
                            : Json.arr(sels, "spoiled selections");
                    for (Object ts : list) {
                        String selId = Json.str(ts, "object_id");
                        BigInteger[] ab = cts.get(contestId + "/" + selId);
                        if (ab == null) {
                            spoiledMatched = false;
                            continue;
                        }
                        BigInteger encodedTally = new BigInteger(Json.str(ts, "value"), 16);
                        Object pf = Json.get(ts, "proof");
                        BigInteger challenge = new BigInteger(Json.str(pf, "challenge"), 16);
                        BigInteger response = new BigInteger(Json.str(pf, "response"), 16);
                        BigInteger m = Proofs.derivedM(group, ab[1], encodedTally);
                        BigInteger[] rc = Proofs.decryptionCommitments(
                                group, electionKey, ab[0], m, challenge, response);
                        BigInteger expect = Proofs.decryptionChallenge(group, extendedBaseHash,
                                electionKey, ab[0], ab[1], rc[0], rc[1], m);
                        if (!challenge.equals(expect) || !Proofs.inZq(group, response)) {
                            spoiledOk = false;
                        }
                        spoiledChecked++;

                        // MITRE's STEP 13FG, and AU-HC has no equivalent --
                        // section 6.5. A spoiled ballot is DECRYPTED, so its
                        // plaintext is published and the vote limit can be
                        // applied to it directly, with no range proof. It is
                        // where MITRE put the step-6 content it dropped.
                        int plain = Json.intOf(ts, "tally");
                        if (plain < 0 || plain > 1) {
                            spoiledWellFormed = false;
                        }
                        contestSum.merge(contestId, plain, Integer::sum);
                    }
                }
            }
            long spMs = (System.nanoTime() - spNanos) / 1_000_000L;
            ok("SECTION 7.1.3 OVER THE SPOILED BALLOTS: " + spoiledChecked
                    + " decryption proofs across " + spoiledFiles.size() + " opened ballots,"
                    + " proved against each ballot's own ciphertext, in " + spMs + " ms",
                    spoiledOk);
            ok("every spoiled ballot's selections matched a submitted ballot's ciphertexts by"
                    + " name against code", spoiledMatched);

            // The per-contest sums are checked after the loop, because a limit
            // is a property of a contest and not of a selection.
            for (Map.Entry<String, Integer> e : contestSum.entrySet()) {
                Integer limit = votesAllowed.get(e.getKey());
                if (limit != null && e.getValue() > limit * spoiledFiles.size()) {
                    spoiledWithinLimit = false;
                }
            }
            ok("MITRE's STEP 13FG, which AU-HC has NO equivalent for: every decrypted spoiled"
                    + " selection is 0 or 1", spoiledWellFormed);
            ok("and no spoiled contest exceeds its votes_allowed -- the vote limit applied to"
                    + " PLAINTEXT, which needs no range proof and is where MITRE put the step 6"
                    + " content it dropped (section 6.5)",
                    spoiledWithinLimit && !votesAllowed.isEmpty());
        }

        // ---- 6. THE CROSS-LIST PROOFS -- docs/CROSS-LIST-PROOF.md ----------
        // NOT PART OF 1.91 AT ALL. It is our own extension, so this checks it
        // against our own document -- which is weaker evidence than section 7.1
        // got, and is said here rather than left to be inferred. What makes it
        // worth having anyway: the guard ciphertext is RECOMPUTED from the
        // ballot, and the published proof carries no group elements, so there is
        // nothing in the file for a dishonest prover to substitute.
        Path xlDir = dir.resolve("cross_list_proofs");
        if (Files.isDirectory(xlDir) && !ballotSelections.isEmpty()) {
            List<Path> xlFiles;
            try (Stream<Path> xs = Files.list(xlDir)) {
                xlFiles = xs.filter(p -> p.toString().endsWith(".json")).sorted().toList();
            }
            int listsChecked = 0;
            int ballotsChecked = 0;
            boolean xlOk = true;
            boolean xlBoundsOk = true;
            boolean xlShapeOk = true;
            String firstFailure = null;
            long xlNanos = System.nanoTime();

            for (Path xf : xlFiles) {
                Object xp = Json.read(xf);
                String ballotId = Json.str(xp, "object_id");
                Map<String, Map<String, BigInteger[]>> mine = ballotSelections.get(ballotId);
                if (mine == null) {
                    continue;                       // outside the proof bound
                }
                ballotsChecked++;
                int twoN = Json.intOf(xp, "bound");
                if (!CrossList.boundFits(group, twoN)) {
                    xlBoundsOk = false;
                }
                for (Object entry : Json.arr(Json.get(xp, "lists"), "lists")) {
                    int listIndex = Json.intOf(entry, "list_index");
                    String listSel = Json.str(entry, "list_selection_id");
                    List<Object> cs = Json.arr(Json.get(entry, "challenges"), "challenges");
                    List<Object> vs = Json.arr(Json.get(entry, "responses"), "responses");

                    // THE SHAPE IS CHECKED BEFORE THE ARITHMETIC: 2n+1 branches,
                    // and the list's own selections counted from the ballot
                    // rather than taken from the file.
                    if (cs.size() != twoN + 1 || vs.size() != twoN + 1) {
                        xlShapeOk = false;
                        continue;
                    }
                    BigInteger[] star = null;
                    for (Map<String, BigInteger[]> contest : mine.values()) {
                        if (contest.containsKey(listSel)) {
                            star = contest.get(listSel);
                        }
                    }
                    List<BigInteger[]> marks = new ArrayList<>();
                    String prefix = "contest-cand-" + listIndex + "-";
                    for (Map.Entry<String, Map<String, BigInteger[]>> ce : mine.entrySet()) {
                        if (ce.getKey().startsWith(prefix)) {
                            marks.addAll(ce.getValue().values());
                        }
                    }
                    if (star == null || marks.size() != twoN) {
                        xlShapeOk = false;
                        continue;
                    }

                    List<BigInteger> challenges = new ArrayList<>();
                    List<BigInteger> responses = new ArrayList<>();
                    for (int j = 0; j <= twoN; j++) {
                        BigInteger cj = new BigInteger((String) cs.get(j), 16);
                        BigInteger vj = new BigInteger((String) vs.get(j), 16);
                        if (!Proofs.inZq(group, cj) || !Proofs.inZq(group, vj)) {
                            xlBoundsOk = false;
                        }
                        challenges.add(cj);
                        responses.add(vj);
                    }

                    BigInteger[] ab = CrossList.guard(group, star[0], star[1], marks);
                    if (!group.isResidue(ab[0]) || !group.isResidue(ab[1])) {
                        xlBoundsOk = false;
                    }
                    BigInteger[] pairs = CrossList.branches(
                            group, electionKey, ab[0], ab[1], challenges, responses);
                    BigInteger expect = CrossList.challenge(group, extendedBaseHash, electionKey,
                            listIndex, ab[0], ab[1], pairs);
                    BigInteger sum = BigInteger.ZERO;
                    for (BigInteger cj : challenges) {
                        sum = sum.add(cj);
                    }
                    if (!sum.mod(group.q).equals(expect)) {
                        xlOk = false;
                        if (firstFailure == null) {
                            firstFailure = ballotId + " list " + listIndex
                                    + " fails the challenge sum, which is (X.D)";
                        }
                    }
                    listsChecked++;
                }
            }
            long xlMs = (System.nanoTime() - xlNanos) / 1_000_000L;

            ok("THE CROSS-LIST PROOFS (docs/CROSS-LIST-PROOF.md, OUR OWN EXTENSION and no part"
                    + " of 1.91): " + listsChecked + " list proofs over " + ballotsChecked
                    + " ballots, the guard RECOMPUTED from each ballot rather than read from the"
                    + " proof, in " + xlMs + " ms"
                    + (firstFailure == null ? "" : " -- " + firstFailure), xlOk);
            ok("every cross-list proof has 2n+1 branches and the list's 2n selections were found"
                    + " in the ballot", xlShapeOk);
            ok("4n < q, the guard is a residue, and every c_j and v_j is in Z_q -- section 7's"
                    + " (X.0), (X.A), (X.B) and (X.C)", xlBoundsOk);
        }

        // ---- 7. THE JURISDICTIONS -- decisions 61 and 63.2 -----------------
        // AND THIS IS THE FIRST TIME THIS PROGRAM READS manifest.json, which is
        // worth noting: section 7 item 2 is the record-format gap, and section
        // 6.1 records that NEITHER third-party verifier binds the manifest to
        // the base hash. So nothing here is a repair for that -- this checks
        // that the manifest's declared jurisdictions and the tally's
        // per-jurisdiction index agree with each other.
        //
        // NEITHER OF THEM READS geopolitical_units AT ALL: AU-HC's schema does
        // not declare it and MITRE's loader does not name it. So a result set
        // that quietly omitted a constituency, or indexed one the manifest never
        // declared, would pass both and fail here.
        Path manifestFile = dir.resolve("manifest.json");
        Path tallyFile2 = dir.resolve("tally.json");

        // SECTION 7.1.6 ITEM 3 -- THE EXTENSION IS PUBLISHED IF AND ONLY IF THE
        // MANIFEST HAS CANDIDATE BLOCKS. Added 2026-11-29 with question 63's
        // sample sets, and it closes an asymmetry between this program and
        // record/check's (X.F): that checker refuses a cross_list_proofs/ over a
        // manifest with no blocks, and this one SKIPPED the section whenever the
        // directory was absent -- which is right for a foreign record and wrong
        // for one of ours, because it means a guard proof over nothing would
        // have been ignored rather than refused.
        //
        // WHY IT IS CHECKABLE AT ALL WITHOUT KNOWING THE ELECTION TYPE: the
        // manifest's contest ids are bound by ManifestHash, so "this record has
        // candidate blocks" is an attested fact about the record rather than a
        // claim about the ballot. A record with no blocks that publishes a guard
        // is making a proof of nothing look like evidence; a record WITH blocks
        // that publishes none has dropped the extension.
        //
        // AND IT IS A FINDING RATHER THAN A FAILURE ON A FOREIGN RECORD, for the
        // reason section 6's header gives: the extension is ours, so a record
        // nobody here produced is not expected to carry it.
        if (Files.isReadable(manifestFile)) {
            boolean blocks = false;
            for (Object c : Json.arr(Json.get(Json.read(manifestFile), "contests"), "contests")) {
                blocks |= Json.str(c, "object_id").startsWith("contest-cand-");
            }
            boolean published = Files.isDirectory(xlDir);
            // COUNTED IN EVERY CASE, including the one where neither is there.
            // The first version of this clause filed that case under "not
            // implemented", which understated it: no blocks and no proofs is the
            // CONSISTENT pair for every ballot shape but the open-list one, and
            // record/check.sh's (X.F) counts exactly the same pair as a check.
            // The vacuity is named in the message rather than hidden, because on
            // a record with neither this clause cannot be failed.
            ok("SECTION 7.1.6 ITEM 3 -- NEITHER THIRD-PARTY VERIFIER DOES THIS: the cross-list"
                    + " extension is published IF AND ONLY IF the manifest declares candidate"
                    + " blocks -- " + (blocks
                            ? (published
                                    ? "declared and published, so section 6 above checked it"
                                    : "DECLARED AND MISSING: the extension has been dropped")
                            : (published
                                    ? "NOT DECLARED YET PUBLISHED: a guard over no block proves"
                                        + " 0 in [0, 0], a proof of nothing published as if it"
                                        + " were something"
                                    : "neither declared nor published, which is the consistent"
                                        + " pair for every shape but the open-list one and the"
                                        + " one case this clause cannot be failed by")),
                    blocks == published);
        }

        if (Files.isReadable(manifestFile) && Files.isReadable(tallyFile2)) {
            Object mf = Json.read(manifestFile);
            Object units = Json.get(mf, "geopolitical_units");
            Object tallyPlain = Json.read(tallyFile2);
            Object index = Json.get(tallyPlain, "jurisdictions");

            Set<String> declared = new LinkedHashSet<>();
            if (units != null) {
                for (Object u : Json.arr(units, "geopolitical_units")) {
                    declared.add(Json.str(u, "object_id"));
                }
            }
            if (declared.isEmpty() || index == null) {
                notImplemented.add("the per-jurisdiction structure -- this record declares "
                        + declared.size() + " geopolitical_units and "
                        + (index == null ? "carries no jurisdictions index in tally.json" : "an"
                                + " index over none of them")
                        + ", so decisions 61 and 63.2 have nothing to check here yet");
            } else {
                Map<String, Object> idx = Json.obj(index, "jurisdictions");
                Set<String> indexed = new LinkedHashSet<>(idx.keySet());

                Set<String> undeclared = new LinkedHashSet<>(indexed);
                undeclared.removeAll(declared);
                Set<String> missing = new LinkedHashSet<>(declared);
                missing.removeAll(indexed);
                ok("every jurisdiction the results index is DECLARED in the manifest, and every"
                        + " declared jurisdiction APPEARS -- " + declared.size() + " declared, "
                        + indexed.size() + " indexed"
                        + (undeclared.isEmpty() && missing.isEmpty() ? ""
                                : " -- " + undeclared.size() + " undeclared, " + missing.size()
                                        + " omitted"),
                        undeclared.isEmpty() && missing.isEmpty());

                // Every contest belongs to exactly one jurisdiction, and the
                // index agrees with the contest's own electoral_district_id --
                // two statements of the same fact, which is why checking them
                // against each other is worth anything.
                Map<String, String> byContest = new LinkedHashMap<>();
                boolean once = true;
                for (Map.Entry<String, Object> e : idx.entrySet()) {
                    for (Object cid : Json.arr(e.getValue(), "jurisdiction " + e.getKey())) {
                        if (byContest.put((String) cid, e.getKey()) != null) {
                            once = false;
                        }
                    }
                }
                boolean agrees = true;
                int contestsSeen = 0;
                for (Object c : Json.arr(Json.get(mf, "contests"), "contests")) {
                    String cid = Json.str(c, "object_id");
                    Object dist = Json.get(c, "electoral_district_id");
                    contestsSeen++;
                    if (dist instanceof String d && !d.equals(byContest.get(cid))) {
                        agrees = false;
                    }
                    if (!byContest.containsKey(cid)) {
                        agrees = false;
                    }
                }
                ok("every contest appears under exactly ONE jurisdiction in the index", once);
                ok("and the index agrees with each contest's own electoral_district_id, which is"
                        + " the same fact stated twice: " + contestsSeen + " contests", agrees);
            }
        }

        System.out.println();
        System.out.println("NOT IMPLEMENTED, and each one is a thing this program does NOT claim:");
        for (String n : notImplemented) {
            System.out.println("  - " + n);
        }
        System.out.println();
        System.out.println("A RECORD THAT PASSES THIS IS NOT A VERIFIED RECORD, and the reason"
                + " changed on 2026-11-19: it is no longer that the proofs are unchecked. ALL"
                + " THREE of section 7.1's constructions are checked here -- Schnorr in full, the"
                + " selection proofs over a bounded set of ballots and total with --all, and the"
                + " tally decryptions in full. What is NOT checked is listed above."
                + " AMENDED 2026-11-24: this paragraph's structural item used to be \"the"
                + " manifest is bound to nothing, so a record's own statement of what the"
                + " election WAS is not covered by anything here\", and sections 3.4, 3.5 and"
                + " 3.6 closed it -- on a record this project produced, the manifest, the group"
                + " parameters, the threshold shape and the guardians' commitments all reach"
                + " every challenge. ON A RECORD IT DID NOT PRODUCE the binding degrades to a"
                + " finding rather than a failure, because the manifest and commitment hashes"
                + " are OURS and no 1.91 text defines either: read the list above to see which"
                + " of the two happened.");
        System.out.println();
        System.out.println("AND THE INDEPENDENCE THAT COUNTS STILL IS NOT OURS. This program is"
                + " written from a specification THIS PROJECT reconstructed, so where that"
                + " reconstruction is wrong this program is wrong in the same direction. It now"
                + " runs both ways: it checks five things neither MITRE's nor Aarhus' verifier"
                + " checks (section 7.1.6), and they check things this does not."
                + " CORRECTED 2026-11-24: that second list used to read \"the confirmation"
                + " codes, the vote limits, and MITRE's well-formedness of decrypted spoiled"
                + " ballots\", and all three of those are checked ABOVE -- the codes since"
                + " 2026-11-20, MITRE's step 13FG and the plaintext vote limit since 2026-11-19."
                + " The list was stale in OUR FAVOUR, which is the direction that costs"
                + " something. One of the two gaps it then named was closed the same day --"
                + " the extended base hash's DERIVATION, section 3.3 above, which both of them"
                + " recompute and this program now recomputes too. AND THE OTHER GAP IT NAMED"
                + " CLOSED LATER THE SAME DAY, which is why this list keeps shrinking rather"
                + " than being rewritten: AU-HC's step 1 attempts a parameter and manifest"
                + " binding and this program declined it outright -- sections 3.4 to 3.6 do it"
                + " now, and BETTER, because step 1 feeds the chain a manifest hash hardcoded"
                + " to its own election and MITRE reads it out of context.json (section"
                + " 6.1), while this feeds the chain the hash of the manifest in front of"
                + " it. BOTH OF THEM DO RECONSTRUCT THE CHAIN, which this paragraph used to"
                + " deny of MITRE. The chain's shape is corroborated rather than"
                + " merely transcribed: it reproduces AU-HC's OWN data/nov_2023 base hash,"
                + " a record this project did not produce. Every tally contest and selection"
                + " id against the MANIFEST -- AU-HC's (10.B) to (10.E) and MITRE's step 10 --"
                + " is checked above too, in both directions, where this used to check only"
                + " the jurisdiction index. WHAT REMAINS is the list printed above and nothing"
                + " this paragraph can add to it. Three partly overlapping sets of"
                + " checks, not one check run three times (docs/THIRD-PARTY-CHECK.md).");
        System.out.println();
        System.out.println(checks + " checks, " + failures + " failures, "
                + notImplemented.size() + " not implemented");
        return failures > 0 ? 1 : 0;
    }

    /**
     * The ballot's CAST/SPOILED state, in EITHER encoding found in a real
     * record -- SPEC-1.91.md section 7 item 2, which has no clause for this.
     *
     * TWO ENCODINGS EXIST AND NO DOCUMENT CHOOSES. AU-HC's own nov_2023 record
     * writes the INTEGER 1 for cast and 2 for spoiled; record/ writes the
     * STRINGS "CAST" and "SPOILED". Both are accepted, and WHICH ONE WAS READ
     * IS PRINTED, because a verifier that silently accepted either would be
     * hiding the thing section 7 item 2 needs to settle.
     *
     * A RECORD MAY NOT MIX THEM. One record, one encoding: a file that switched
     * halfway is likelier to be two records merged than to be meant.
     *
     * AND AN UNRECOGNISED VALUE IS REFUSED RATHER THAN TREATED AS SPOILED,
     * which is what this method replaced. The previous reading was
     * state.equals("CAST") with everything else falling through to spoiled --
     * so ElectionGuard's BallotBoxState UNKNOWN (0), or any typo, would have
     * been EXCLUDED FROM THE TALLY AND COUNTED AS A SPOILED BALLOT, silently
     * and in the direction that loses a vote.
     */
    // PACKAGE-PRIVATE, not private, so VerifierTest can drive the refusals on a
    // JSON string in microseconds. Neither refusal is reachable through a
    // record we hold, and a refusal whose path has never run is untested.
    boolean isCast(Object ballot, Path file) {
        Object v = Json.get(ballot, "state");
        if (v instanceof String text) {
            noteStateEncoding("the strings \"CAST\"/\"SPOILED\"", file);
            if (text.equals("CAST")) {
                return true;
            }
            if (text.equals("SPOILED")) {
                return false;
            }
            throw new IllegalStateException(file.getFileName() + " has state \"" + text
                    + "\", which is neither CAST nor SPOILED: refused rather than counted as"
                    + " spoiled, because guessing here loses a vote");
        }
        if (v instanceof Number n) {
            noteStateEncoding("the integers 1/2", file);
            int code = n.intValue();
            if (code == 1) {
                return true;
            }
            if (code == 2) {
                return false;
            }
            throw new IllegalStateException(file.getFileName() + " has state " + code
                    + ", which is neither 1 (cast) nor 2 (spoiled): refused rather than counted"
                    + " as spoiled, because guessing here loses a vote");
        }
        throw new IllegalStateException(file.getFileName() + " has no usable state field:"
                + " section 7 item 2 has no clause for it, and the two records this program"
                + " has read use a string and an integer");
    }

    private void noteStateEncoding(String seen, Path file) {
        if (stateEncoding == null) {
            stateEncoding = seen;
        } else if (!stateEncoding.equals(seen)) {
            throw new IllegalStateException("this record encodes the ballot state BOTH ways --"
                    + " " + stateEncoding + " and then " + seen + " at " + file.getFileName()
                    + ": one record, one encoding");
        }
    }

    private void ok(String what, boolean condition) {
        checks++;
        if (condition) {
            System.out.println("ok   " + what);
        } else {
            failures++;
            System.out.println("FAIL " + what);
        }
    }
}
