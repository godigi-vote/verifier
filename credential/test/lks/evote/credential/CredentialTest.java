package lks.evote.credential;

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tests for the credential. No test framework, because the implementation has
 * no dependencies and its tests should not introduce the first one.
 *
 * The checks here are chosen so that each one FAILS if a specific claim in the
 * documents stops being true of the code -- not so that they pass. The two
 * that matter most are the ones nothing else in this project can state:
 * that the issuer's view is consistent with every credential in the election
 * (so there is no pair to retain), and that a credential copied off the
 * bulletin board is worthless (so publishing it is safe).
 */
public final class CredentialTest {

    private static final String ELECTION = "pasvaldibu-2029-test";
    private static final List<String> JURISDICTIONS = List.of("Riga", "Daugavpils", "Ventspils");

    private static int checks = 0;
    private static int failures = 0;

    private static final SecureRandom RAND = new SecureRandom();

    // The scenario, built once: a register, an issuer, and the credentials of
    // everyone the register was willing to serve.
    private static Register register;
    private static Issuer issuer;
    private static final Map<String, Credential> credentials = new LinkedHashMap<>();
    private static final Map<String, Roll.Refusal> refusals = new LinkedHashMap<>();

    public static void main(String[] args) throws Exception {
        long t0 = System.currentTimeMillis();
        buildTheElection();

        entitlementIsTheRegistersAnswer();
        credentialsVerifyUnderTheJdksOwnVerifier();
        theIssuerNeverSeesTheCredential();
        theIssuersViewIsConsistentWithEveryCredential();
        nothingRetainsBothHalves();
        forgedCredentialsAreRefused();
        theJurisdictionIsBoundByWhichKeySigned();
        aCopiedCredentialIsWorthless();
        theLastBallotPerCredentialCounts();
        aMalformedBallotCannotEraseAValidOne();
        revocationNeedsTheVotersOwnKey();
        theIssuerPublishesOnlyCounts();
        issuanceCarriesNoClock();
        whatACredentialCosts();
        theIdentityLayerHasTwoPlugsAndOneWorks();
        theRollIsSwappableWithoutChangingTheCredential();
        oneReissuancePerWithdrawal();

        System.out.println(checks + " checks, " + failures + " failures, "
                + (System.currentTimeMillis() - t0) + " ms");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the scenario ----------------------------------------------------

    /**
     * Issuance happens here, in its own phase, and casting happens later in the
     * checks below. That separation is THREAT-MODEL section 7.2's mechanism and
     * not a convenience of the test: credentials issued at the opening of the
     * digital window and used at any point inside it is what collapses the
     * "authenticated at 10:03:17, ballot at 10:03:19" pairing.
     */
    private static void buildTheElection() throws Exception {
        register = new Register();
        // Entitled voters, three jurisdictions.
        register.add(new Register.Person("010180-11111", 46, true, true, "Riga"));
        register.add(new Register.Person("020275-22222", 51, true, true, "Riga"));
        register.add(new Register.Person("030390-33333", 36, true, true, "Riga"));
        register.add(new Register.Person("040400-44444", 26, true, true, "Riga"));
        register.add(new Register.Person("050560-55555", 66, true, true, "Riga"));
        register.add(new Register.Person("060688-66666", 38, true, true, "Daugavpils"));
        register.add(new Register.Person("070795-77777", 31, true, true, "Daugavpils"));
        register.add(new Register.Person("080802-88888", 24, true, true, "Daugavpils"));
        register.add(new Register.Person("090955-99999", 71, true, true, "Ventspils"));
        register.add(new Register.Person("101070-10101", 56, true, true, "Ventspils"));
        // Refused, one per reason the law gives.
        register.add(new Register.Person("111112-12121", 14, true, true, "Riga"));
        register.add(new Register.Person("121265-13131", 61, true, false, "Riga"));
        register.add(new Register.Person("131385-14141", 41, false, true, "Riga"));

        issuer = new Issuer(register, JURISDICTIONS, 3072, RAND);

        for (String kods : List.of(
                "010180-11111", "020275-22222", "030390-33333", "040400-44444", "050560-55555",
                "060688-66666", "070795-77777", "080802-88888", "090955-99999", "101070-10101",
                "111112-12121", "121265-13131", "131385-14141", "999999-00000")) {
            issueFor(kods);
        }
    }

    /** The whole protocol, from the device's side. */
    private static void issueFor(String kods) throws Exception {
        String jurisdiction = jurisdictionOf(kods);
        Credential cred = new Credential(jurisdiction == null ? "Riga" : jurisdiction, RAND);
        RSAPublicKey issuerKey = issuer.publicKeys().get(cred.jurisdiction);
        BlindSignature.Session session = BlindSignature.blind(issuerKey, cred.publicKey, RAND);
        transcripts.put(kods, session.blinded);
        try {
            BigInteger blindSig = issuer.issue(kods, session.blinded);
            cred.receive(BlindSignature.unblind(issuerKey, blindSig, session));
            credentials.put(kods, cred);
            refusals.put(kods, Roll.Refusal.NONE);
        } catch (Issuer.Refused refused) {
            refusals.put(kods, refused.reason);
        }
    }

    private static final Map<String, BigInteger> transcripts = new LinkedHashMap<>();

    private static String jurisdictionOf(String kods) {
        if (kods.startsWith("06") || kods.startsWith("07") || kods.startsWith("08")) {
            return "Daugavpils";
        }
        if (kods.startsWith("09") || kods.startsWith("10")) {
            return "Ventspils";
        }
        if (kods.startsWith("99")) {
            return null;
        }
        return "Riga";
    }

    // ---- the cases -------------------------------------------------------

    /**
     * Question 60, decided 2026-11-30: `issued` becomes a small state machine
     * and a withdrawal buys exactly one re-issuance.
     *
     * IT USES ITS OWN REGISTER rather than the shared fixture, because the
     * point of the case is a sequence of claims for ONE person and the shared
     * counters are asserted against by other cases.
     *
     * The check that matters is the third one. A withdrawal that is not owed
     * must be refused: a party able to call recordWithdrawal twice could
     * otherwise mint a second credential for a voter who withdrew once, and
     * then the one rule this component exists to enforce is enforced nowhere.
     */
    private static void oneReissuancePerWithdrawal() {
        Register r = new Register();
        r.add(new Register.Person("010180-11111", 46, true, true, "Riga"));

        eq("first claim is served", Roll.Refusal.NONE, r.claim("010180-11111").refusal());
        eq("a second claim while one is outstanding is refused",
                Roll.Refusal.ALREADY_ISSUED, r.claim("010180-11111").refusal());

        ok("a withdrawal that IS owed is recorded", r.recordWithdrawal("010180-11111"));
        ok("a second withdrawal with nothing outstanding is REFUSED",
                !r.recordWithdrawal("010180-11111"));

        eq("after the withdrawal the voter is served again",
                Roll.Refusal.NONE, r.claim("010180-11111").refusal());
        eq("and then refused again, because one withdrawal buys one credential",
                Roll.Refusal.ALREADY_ISSUED, r.claim("010180-11111").refusal());

        ok("two credentials were issued to one person", r.issuedCount() == 2);
        ok("one of them is outstanding", r.liveCount() == 1);
        ok("one withdrawal is attested", r.withdrawalCount() == 1);
        ok("and the person counts as served", r.wasIssued("010180-11111"));

        // A roll that cannot attest a withdrawal cannot permit re-issuance.
        // The default refuses, which is why it is a default and not abstract.
        Roll cannotAttest = new Roll() {
            @Override
            public Entitlement claim(String kods) {
                return new Entitlement(Refusal.NONE, "Riga");
            }

            @Override
            public String describe() {
                return "a roll with no party able to attest a withdrawal";
            }
        };
        ok("a roll with no escrow refuses to record a withdrawal at all",
                !cannotAttest.recordWithdrawal("010180-11111"));

        // Nothing in the register learned a credential on the way.
        ok("the register still exposes no credential of any kind",
                Arrays.stream(Register.class.getDeclaredFields())
                        .noneMatch(f -> f.getType() == byte[].class
                                || f.getName().toLowerCase().contains("cred")));
    }

    private static void entitlementIsTheRegistersAnswer() throws Exception {
        eq("underage refused", Roll.Refusal.UNDERAGE, refusals.get("111112-12121"));
        eq("no legal capacity refused", Roll.Refusal.NO_CAPACITY, refusals.get("121265-13131"));
        eq("not entitled refused", Roll.Refusal.NOT_ENTITLED, refusals.get("131385-14141"));
        eq("unknown person refused", Roll.Refusal.UNKNOWN_PERSON, refusals.get("999999-00000"));
        ok("ten entitled voters served", credentials.size() == 10);

        // One credential per voter per election. The rule lives in the register
        // because the issuer is not allowed to remember anyone.
        int before = register.issuedCount();
        issueFor("010180-11111");
        eq("a second request for the same person is refused",
                Roll.Refusal.ALREADY_ISSUED, refusals.get("010180-11111"));
        ok("and the register's count did not move", register.issuedCount() == before);
        // Put the first credential back: issueFor overwrote nothing, but the
        // refusal map now says ALREADY_ISSUED for this person.
        refusals.put("010180-11111", Roll.Refusal.NONE);
    }

    private static void credentialsVerifyUnderTheJdksOwnVerifier() {
        for (Map.Entry<String, Credential> e : credentials.entrySet()) {
            Credential c = e.getValue();
            RSAPublicKey key = issuer.publicKeys().get(c.jurisdiction);
            ok("credential for " + e.getKey() + " verifies (java.security.Signature)",
                    BlindSignature.verify(key, c.publicKey, c.blindSig()));
        }
    }

    private static void theIssuerNeverSeesTheCredential() {
        for (Map.Entry<String, Credential> e : credentials.entrySet()) {
            BigInteger blinded = transcripts.get(e.getKey());
            BigInteger signature = new BigInteger(1, e.getValue().blindSig());
            ok("what the issuer received is not the credential's signature for " + e.getKey(),
                    !blinded.equals(signature));
            RSAPublicKey key = issuer.publicKeys().get(e.getValue().jurisdiction);
            BigInteger encoded = signature.modPow(key.getPublicExponent(), key.getModulus());
            ok("nor the encoded message it signed, for " + e.getKey(), !blinded.equals(encoded));
        }
    }

    /**
     * The claim decision 13 exists for, as something checkable rather than
     * asserted: for EVERY transcript and EVERY credential there is a blinding
     * factor that makes that transcript produce that credential. So the
     * issuer's view does not narrow the pairing at all -- all n! pairings are
     * equally consistent with what it saw.
     *
     * The factor is computed with the ISSUER's private key, which is the point:
     * the party that holds the secret is the party being shown to learn
     * nothing. The key here is the test's own, because Issuer does not expose
     * its keys to anything, including this file.
     */
    private static void theIssuersViewIsConsistentWithEveryCredential() throws Exception {
        int n = 8;
        KeyPair kp = BlindSignature.generate(3072, RAND);
        RSAPublicKey pub = (RSAPublicKey) kp.getPublic();
        RSAPrivateKey priv = (RSAPrivateKey) kp.getPrivate();

        List<BigInteger> seen = new ArrayList<>();
        List<byte[]> issued = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Credential c = new Credential("Riga", RAND);
            BlindSignature.Session s = BlindSignature.blind(pub, c.publicKey, RAND);
            seen.add(s.blinded);
            issued.add(BlindSignature.unblind(pub, BlindSignature.signBlinded(priv, s.blinded), s));
        }

        int consistent = 0;
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                BigInteger r = BlindSignature.consistentBlindingFactor(
                        priv, pub, seen.get(i), issued.get(j));
                BigInteger m = new BigInteger(1, issued.get(j))
                        .modPow(pub.getPublicExponent(), pub.getModulus());
                BigInteger reconstructed = m.multiply(r.modPow(pub.getPublicExponent(),
                        pub.getModulus())).mod(pub.getModulus());
                boolean unit = r.gcd(pub.getModulus()).equals(BigInteger.ONE) && r.signum() != 0;
                if (unit && reconstructed.equals(seen.get(i))) {
                    consistent++;
                }
            }
        }
        ok("all " + (n * n) + " transcript-credential pairings are consistent, so the issuer's "
                + "view excludes none of the " + n + "! of them", consistent == n * n);
    }

    /**
     * Question 17's two rules, as a mechanism rather than a promise: the
     * component that sees the personas kods retains none of it, and the
     * component that holds entitlement holds no credential.
     *
     * Fields the JDK refuses to open are skipped and counted, so this says "no
     * credential material appears in any reachable field", which is what a
     * reflective check can honestly say.
     */
    private static void nothingRetainsBothHalves() {
        List<byte[]> credentialMaterial = new ArrayList<>();
        List<String> identities = new ArrayList<>(credentials.keySet());
        for (Credential c : credentials.values()) {
            credentialMaterial.add(c.credId);
            credentialMaterial.add(c.publicKey);
            credentialMaterial.add(c.blindSig());
        }

        // The scan stops at the register. In a deployment those are two
        // services and the boundary is a network call; in one process the
        // issuer holds a reference, so this is the same kind of caveat
        // record/README.md carries about shares summed in one process -- the
        // separation is real in the design and unprovable from inside a single
        // JVM. What is checked here is that the issuer retains nothing OF ITS
        // OWN.
        Scan issuerScan = scan(issuer, register);
        ok("the issuer retains no personas kods of its own (" + issuerScan.strings
                + " strings reached, " + issuerScan.skipped + " fields not openable)",
                !issuerScan.containsAny(identities));
        ok("the issuer retains no credential material (" + issuerScan.blobs + " byte arrays reached)",
                !issuerScan.containsAnyBytes(credentialMaterial));

        Scan registerScan = scan(register, null);
        ok("the register holds no credential material",
                !registerScan.containsAnyBytes(credentialMaterial));
        ok("and the register does hold the identities, which is where they belong",
                registerScan.containsAny(identities));
    }

    private static void forgedCredentialsAreRefused() throws Exception {
        Credential c = credentials.get("020275-22222");
        RSAPublicKey key = issuer.publicKeys().get("Riga");

        byte[] random = new byte[c.blindSig().length];
        RAND.nextBytes(random);
        ok("a random value is not a credential", !BlindSignature.verify(key, c.publicKey, random));

        byte[] flipped = c.blindSig().clone();
        flipped[200] ^= 0x01;
        ok("one flipped bit in blind_sig is refused",
                !BlindSignature.verify(key, c.publicKey, flipped));

        byte[] otherKey = c.publicKey.clone();
        otherKey[otherKey.length - 1] ^= 0x01;
        ok("the signature does not transfer to a different public key",
                !BlindSignature.verify(key, otherKey, c.blindSig()));

        // A recompiled client minting its own: it can produce a perfectly valid
        // signature under a key it generated, and the election does not know
        // that key. THREAT-MODEL section 9.1.
        KeyPair mine = BlindSignature.generate(3072, RAND);
        Credential forged = new Credential("Riga", RAND);
        BlindSignature.Session s = BlindSignature.blind((RSAPublicKey) mine.getPublic(),
                forged.publicKey, RAND);
        forged.receive(BlindSignature.unblind((RSAPublicKey) mine.getPublic(),
                BlindSignature.signBlinded((RSAPrivateKey) mine.getPrivate(), s.blinded), s));
        ok("a client's self-issued credential verifies under its own key",
                BlindSignature.verify((RSAPublicKey) mine.getPublic(), forged.publicKey,
                        forged.blindSig()));
        ok("and is refused by the election",
                !BlindSignature.verify(key, forged.publicKey, forged.blindSig()));
    }

    private static void theJurisdictionIsBoundByWhichKeySigned() throws Exception {
        Credential riga = credentials.get("030390-33333");
        Admission.Submission wrong = cast(riga, "Daugavpils", 1, "a ballot cast in the wrong city");
        Admission.Result r = Admission.run(issuer.publicKeys(), new Revocation(ELECTION),
                ELECTION, List.of(wrong), WELL_FORMED);
        ok("a Riga credential is refused on a Daugavpils ballot", r.counted().isEmpty());
        eq("and the reason names the attribute", Admission.Exclusion.WRONG_JURISDICTION,
                r.excluded().get(0).reason());

        Admission.Submission right = cast(riga, "Riga", 2, "a ballot cast at home");
        ok("and accepted at home", Admission.run(issuer.publicKeys(), new Revocation(ELECTION),
                ELECTION, List.of(right), WELL_FORMED).counted().size() == 1);
    }

    /**
     * The replay the key pair exists to stop. Everything on the bulletin board
     * is public, so an attacker has a legitimate voter's credential and
     * blind_sig in full -- and it buys them nothing.
     */
    private static void aCopiedCredentialIsWorthless() throws Exception {
        Credential victim = credentials.get("040400-44444");
        Admission.Submission honest = cast(victim, "Riga", 10, "the voter's own ballot");

        // The attacker copies both published values onto a ballot of their own,
        // at a later log index, which is what would win under rule 4.
        Credential attacker = credentials.get("050560-55555");
        byte[] theirBallot = "a ballot the attacker prefers".getBytes(StandardCharsets.UTF_8);
        Admission.Submission copied = new Admission.Submission(
                11, "Riga", theirBallot, honest.publicKey(), honest.blindSig(),
                attacker.sign(Credential.castContext(ELECTION, theirBallot)));

        Admission.Result r = Admission.run(issuer.publicKeys(), new Revocation(ELECTION),
                ELECTION, List.of(honest, copied), WELL_FORMED);
        ok("the copy is excluded", r.counted().size() == 1);
        eq("because cred_sig does not verify under the copied key",
                Admission.Exclusion.BAD_CRED_SIG, r.excluded().get(0).reason());
        ok("and the voter's own ballot still counts",
                Arrays.equals(r.counted().get(0).ballot(), honest.ballot()));

        // The same ballot bytes altered after signing.
        byte[] tampered = honest.ballot().clone();
        tampered[0] ^= 0x01;
        Admission.Submission edited = new Admission.Submission(12, "Riga", tampered,
                honest.publicKey(), honest.blindSig(), honest.credSig());
        Admission.Result r2 = Admission.run(issuer.publicKeys(), new Revocation(ELECTION),
                ELECTION, List.of(edited), WELL_FORMED);
        ok("a ballot edited after signing is excluded", r2.counted().isEmpty());
    }

    /**
     * Art. 20(5)'s first half, with no identity anywhere: the last ballot per
     * credential counts, ordered by the transparency log's leaf index.
     */
    private static void theLastBallotPerCredentialCounts() throws Exception {
        Credential c = credentials.get("060688-66666");
        Admission.Submission first = cast(c, "Daugavpils", 4, "first thoughts");
        Admission.Submission second = cast(c, "Daugavpils", 17, "second thoughts");
        Admission.Submission third = cast(c, "Daugavpils", 31, "final answer");

        // Presented out of order on purpose: the log index decides, not arrival.
        Admission.Result r = Admission.run(issuer.publicKeys(), new Revocation(ELECTION),
                ELECTION, List.of(second, third, first), WELL_FORMED);
        ok("one ballot counts for one credential", r.counted().size() == 1);
        eq("and it is the one with the greatest log index", 31L, r.counted().get(0).logIndex());
        ok("the other two are excluded as superseded", r.excluded().size() == 2
                && r.excluded().stream().allMatch(e -> e.reason() == Admission.Exclusion.SUPERSEDED));
    }

    private static void revocationNeedsTheVotersOwnKey() throws Exception {
        Credential c = credentials.get("070795-77777");
        Revocation list = new Revocation(ELECTION);

        // An attacker who read the bulletin board has the credential's public
        // key and tries to withdraw somebody else's vote.
        Credential attacker = credentials.get("080802-88888");
        byte[] forged = attacker.sign(Revocation.statement(ELECTION, c.credId));
        ok("a revocation signed by anyone else is refused", !list.submit(c.publicKey, forged));
        ok("so the list stays empty", list.size() == 0);

        byte[] genuine = c.sign(Revocation.statement(ELECTION, c.credId));
        ok("the holder's own revocation is accepted", list.submit(c.publicKey, genuine));
        ok("and the list publishes a random value and a proof, no identity", list.size() == 1);

        Admission.Submission ballot = cast(c, "Daugavpils", 40, "cast before going in person");
        Admission.Result r = Admission.run(issuer.publicKeys(), list, ELECTION, List.of(ballot),
                WELL_FORMED);
        ok("a revoked credential's ballot is not counted", r.counted().isEmpty());
        eq("for the stated reason", Admission.Exclusion.REVOKED, r.excluded().get(0).reason());

        // The backstop: ETVR already marks participation, so the station can
        // see that this person voted electronically and refuse until they
        // revoke. That is the register's mark, not ours.
        register.markVotedInPerson("070795-77777");
        ok("the station's refusal rests on a mark the register already makes",
                register.votedInPerson("070795-77777") && register.wasIssued("070795-77777"));
    }

    /**
     * The ordering rule, found by election/ and not by anything here: a
     * malformed later ballot must NOT displace a valid earlier one, or a
     * compromised or broken client erases its own voter's vote and the record
     * shows nothing wrong.
     */
    private static void aMalformedBallotCannotEraseAValidOne() throws Exception {
        Credential c = credentials.get("090955-99999");
        Admission.Submission good = cast(c, "Ventspils", 60, "a well-formed ballot");
        Admission.Submission rubbish = cast(c, "Ventspils", 61, "Xmalformed, and later");

        Admission.Result r = Admission.run(issuer.publicKeys(), new Revocation(ELECTION),
                ELECTION, List.of(good, rubbish), WELL_FORMED);
        ok("the valid earlier ballot still counts", r.counted().size() == 1
                && r.counted().get(0).logIndex() == 60L);
        eq("and the malformed later one is excluded for being malformed",
                Admission.Exclusion.MALFORMED, r.excluded().get(0).reason());

        // The same pair under a predicate that judges nothing: the erasure.
        Admission.Result unchecked = Admission.run(issuer.publicKeys(), new Revocation(ELECTION),
                ELECTION, List.of(good, rubbish), Admission.VERIFIED_ELSEWHERE);
        ok("whereas with no well-formedness test the malformed ballot supersedes the good one",
                unchecked.counted().size() == 1 && unchecked.counted().get(0).logIndex() == 61L);
    }

    private static void theIssuerPublishesOnlyCounts() {
        Map<String, Integer> published = issuer.publishedCounts();
        eq("Riga's issued count", 5, published.get("Riga"));
        eq("Daugavpils' issued count", 3, published.get("Daugavpils"));
        eq("Ventspils' issued count", 2, published.get("Ventspils"));
        int total = published.values().stream().mapToInt(Integer::intValue).sum();
        eq("and the national total matches the register's", register.issuedCount(), total);
        ok("the issuer publishes nothing per credential",
                published.size() == JURISDICTIONS.size());
    }

    /**
     * THREAT-MODEL section 7.2 asks for credentials that are usable later
     * rather than immediately. That is only worth anything if the credential
     * itself carries no issuance time -- otherwise the pairing comes back from
     * the artifact instead of from the network.
     *
     * The issuer's half is a pure function of the blinded value and the key: the
     * same input signed twice gives identical bytes. There is no nonce, no
     * counter and no clock in what it returns, so nothing the voter carries can
     * place them in the issuance queue.
     */
    private static void issuanceCarriesNoClock() throws Exception {
        KeyPair kp = BlindSignature.generate(3072, RAND);
        Credential c = new Credential("Riga", RAND);
        BlindSignature.Session s = BlindSignature.blind((RSAPublicKey) kp.getPublic(),
                c.publicKey, RAND);
        BigInteger once = BlindSignature.signBlinded((RSAPrivateKey) kp.getPrivate(), s.blinded);
        Thread.yield();
        BigInteger twice = BlindSignature.signBlinded((RSAPrivateKey) kp.getPrivate(), s.blinded);
        ok("the issuer's output is a pure function of what it was given", once.equals(twice));

        // And the device's half is not: two credentials for the same key would
        // not even be the same bytes, because the PSS salt is drawn here.
        BlindSignature.Session again = BlindSignature.blind((RSAPublicKey) kp.getPublic(),
                c.publicKey, RAND);
        ok("while the device's blinding differs every time",
                !again.blinded.equals(s.blinded));
    }

    /**
     * A size, printed because it is the one number this component adds to a
     * ballot. cred_sig is DER and its length varies between 69 and 72 bytes
     * with the ECDSA values, so the total is 544-547 and not a constant.
     */
    private static void whatACredentialCosts() throws Exception {
        Credential c = credentials.get("090955-99999");
        byte[] sig = c.sign(Credential.castContext(ELECTION, new byte[32]));
        int total = c.publicKey.length + c.blindSig().length + sig.length;
        ok("a credential carries " + c.publicKey.length + " bytes of public key, "
                + c.blindSig().length + " of blind_sig and " + sig.length + " of cred_sig = "
                + total + " bytes per ballot", total < 1024);
        System.out.println("  per ballot: " + total + " bytes of credential against the "
                + "12.30 MB a Riga ballot serialises to (record/README.md) = "
                + String.format("%.4f%%", 100.0 * total / (12.30 * 1024 * 1024)));
    }

    /**
     * Question 13's answer, as a boundary rather than a sentence: eParaksts in
     * one configuration and synthetic identities in another, with no claim
     * made from a synthetic run.
     */
    private static void theIdentityLayerHasTwoPlugsAndOneWorks() throws Exception {
        SyntheticIdentity synthetic = new SyntheticIdentity();
        synthetic.add("session-1", "010180-11111", true);
        synthetic.add("session-2", "111112-12121", false);

        Identity.Attestation adult = synthetic.authenticate("session-1");
        ok("a synthetic attestation carries the kods and the age fact",
                adult.personasKods().equals("010180-11111") && adult.ofVotingAge());
        ok("an underage person's attestation says so",
                !synthetic.authenticate("session-2").ofVotingAge());
        ok("and it is marked as evidence about code and nothing else",
                !adult.evidential() && adult.caveat().contains("SYNTHETIC"));

        // The age fact and the entitlement come from different authorities, and
        // conflating them would enfranchise the wrong people (question 17).
        ok("the attestation says nothing about entitlement, which only the register has",
                Identity.Attestation.class.getRecordComponents().length == 4);

        checks++;
        try {
            new EParakstsIdentity().authenticate("session-1");
            failures++;
            System.out.println("FAIL: eParaksts authenticated without a relying party");
        } catch (Identity.Unavailable expected) {
            ok("the eParaksts plug names what is missing rather than simulating it",
                    expected.getMessage().contains("relying party"));
        }
    }

    /**
     * Decision 20's property, checked rather than asserted: the eligibility
     * service is ours, built so the state register could replace it WITHOUT
     * CHANGING WHAT A BALLOT CARRIES.
     */
    private static void theRollIsSwappableWithoutChangingTheCredential() throws Exception {
        // A second Roll that is not a Register at all, answering from a set.
        Roll elsewhere = new Roll() {
            private final java.util.Set<String> served = new java.util.HashSet<>();

            @Override
            public Entitlement claim(String kods) {
                if (!kods.startsWith("55")) {
                    return new Entitlement(Refusal.UNKNOWN_PERSON, null);
                }
                return served.add(kods)
                        ? new Entitlement(Refusal.NONE, "Riga")
                        : new Entitlement(Refusal.ALREADY_ISSUED, "Riga");
            }

            @Override
            public String describe() {
                return "a stand-in for question 17 option (b)";
            }
        };

        Issuer other = new Issuer(elsewhere, List.of("Riga"), 3072, RAND);
        Credential credential = new Credential("Riga", RAND);
        var key = other.publicKeys().get("Riga");
        var session = BlindSignature.blind(key, credential.publicKey, RAND);
        credential.receive(BlindSignature.unblind(key,
                other.issue("550101-00001", session.blinded), session));

        Credential ours = credentials.get("020275-22222");
        ok("a credential from another Roll verifies by the same path",
                BlindSignature.verify(key, credential.publicKey, credential.blindSig()));
        eq("and is the same size, so nothing downstream can tell which answered",
                ours.blindSig().length, credential.blindSig().length);
        eq("the same public key length too", ours.publicKey.length, credential.publicKey.length);

        // And the one that cannot answer says why instead of guessing.
        checks++;
        try {
            new StateRegisterRoll().claim("010180-11111");
            failures++;
            System.out.println("FAIL: the state register answered without statutory access");
        } catch (UnsupportedOperationException expected) {
            ok("the state register plug names what is missing",
                    expected.getMessage().contains("no statutory access"));
        }
    }

    // ---- helpers ---------------------------------------------------------

    /**
     * A stand-in for a proof system. credential/ cannot judge a ballot's
     * contents -- crosslist/ does that, and election/ joins them -- so the
     * tests use a marker byte, which is enough to exercise the ordering rule.
     */
    private static final java.util.function.Predicate<Admission.Submission> WELL_FORMED =
            s -> s.ballot().length == 0 || s.ballot()[0] != (byte) 'X';

    private static Admission.Submission cast(Credential c, String jurisdiction, long logIndex,
                                             String ballotText) throws Exception {
        byte[] ballot = ballotText.getBytes(StandardCharsets.UTF_8);
        return new Admission.Submission(logIndex, jurisdiction, ballot, c.publicKey, c.blindSig(),
                c.sign(Credential.castContext(ELECTION, ballot)));
    }

    /** A reflective walk, used to check retention rather than to trust it. */
    private static final class Scan {
        final List<String> texts = new ArrayList<>();
        final List<byte[]> bytes = new ArrayList<>();
        int strings;
        int blobs;
        int skipped;

        boolean containsAny(List<String> needles) {
            for (String t : texts) {
                for (String needle : needles) {
                    if (t.contains(needle)) {
                        return true;
                    }
                }
            }
            return false;
        }

        boolean containsAnyBytes(List<byte[]> needles) {
            for (byte[] b : bytes) {
                for (byte[] needle : needles) {
                    if (indexOf(b, needle) >= 0) {
                        return true;
                    }
                }
            }
            return false;
        }

        private static int indexOf(byte[] haystack, byte[] needle) {
            if (needle.length == 0 || haystack.length < needle.length) {
                return -1;
            }
            outer:
            for (int i = 0; i <= haystack.length - needle.length; i++) {
                for (int j = 0; j < needle.length; j++) {
                    if (haystack[i + j] != needle[j]) {
                        continue outer;
                    }
                }
                return i;
            }
            return -1;
        }
    }

    private static Scan scan(Object root, Object stopAt) {
        Scan scan = new Scan();
        IdentityHashMap<Object, Boolean> seen = new IdentityHashMap<>();
        if (stopAt != null) {
            seen.put(stopAt, Boolean.TRUE);
        }
        walk(root, scan, seen, 0);
        return scan;
    }

    private static void walk(Object o, Scan scan, IdentityHashMap<Object, Boolean> seen, int depth) {
        if (o == null || depth > 12 || seen.put(o, Boolean.TRUE) != null) {
            return;
        }
        if (o instanceof String s) {
            scan.texts.add(s);
            scan.strings++;
            return;
        }
        if (o instanceof byte[] b) {
            scan.bytes.add(b);
            scan.blobs++;
            return;
        }
        if (o instanceof BigInteger b) {
            scan.bytes.add(b.toByteArray());
            scan.blobs++;
            return;
        }
        if (o instanceof Number || o instanceof Boolean || o instanceof Character) {
            return;
        }
        if (o instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                walk(e.getKey(), scan, seen, depth + 1);
                walk(e.getValue(), scan, seen, depth + 1);
            }
            return;
        }
        if (o instanceof Collection<?> collection) {
            for (Object item : collection) {
                walk(item, scan, seen, depth + 1);
            }
            return;
        }
        if (o.getClass().isArray()) {
            for (int i = 0; i < Array.getLength(o); i++) {
                walk(Array.get(o, i), scan, seen, depth + 1);
            }
            return;
        }
        for (Class<?> c = o.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                try {
                    f.setAccessible(true);
                    walk(f.get(o), scan, seen, depth + 1);
                } catch (RuntimeException | IllegalAccessException e) {
                    scan.skipped++;
                }
            }
        }
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }

    private static void eq(String what, Object expected, Object actual) {
        checks++;
        if (!java.util.Objects.equals(expected, actual)) {
            failures++;
            System.out.println("FAIL: " + what + "\n  expected " + expected + "\n  actual   " + actual);
        }
    }
}
