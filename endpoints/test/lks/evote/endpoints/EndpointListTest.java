package lks.evote.endpoints;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The endpoint list, checked. No test framework, for the same reason log/,
 * witness/ and crosslist/ have none.
 *
 * The cases that justify the component are the three section 6.1 rests on: a
 * list signed by the wrong key is refused, an OLDER list cannot be replayed
 * over a newer one, and a tampered list is refused even when the only thing
 * changed is an endpoint. The fourth -- that a client following a HOSTILE list
 * still refuses forged credentials, heads and co-signatures -- needs log/,
 * witness/ and credential/, so it lives in gate/Asymmetry.java and runs from
 * asymmetry.sh.
 *
 * The signing key is read from a keystore (question 46) whose path arrives as
 * an argument. THE PASSWORD ARRIVES AS A PATH AND NOT AS A VALUE, because
 * /proc/PID/cmdline is world-readable.
 */
public final class EndpointListTest {

    private static final String ELECTION = "kampuss-2026";

    private static int checks = 0;
    private static int failures = 0;

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: EndpointListTest <keystore> <alias> <passwordFile>");
            System.exit(2);
        }
        Path keystore = Path.of(args[0]);
        String alias = args[1];
        Path passwordFile = Path.of(args[2]);

        theCanonicalEncodingRoundTrips();
        theComparatorIsTheOneTheSpecificationNames();
        theFieldRulesAreEnforced();
        nonCanonicalEncodingsAreRefused();
        aForeignTagIsRefused();
        theKeyIsReachedThroughAKeystore(keystore, alias, passwordFile);
        aListSignedByTheWrongKeyIsRefused();
        anUnsignedHighVersionDoesNotMoveTheFloor();
        anOlderListCannotBeReplayedOverANewerOne();
        theVersionIsComparedUnsigned();
        aTamperedListIsRefused();
        changingOnlyAnEndpointIsRefused();
        twoListsAtOneVersionAreEquivocation();
        anIdenticalListChangesNothing();
        aListForAnotherElectionIsRefused();
        aRoleTheListDoesNotNameFallsBackToWhatShipped();
        theSignerRefusesToGoBackwards();
        theFormatHasNowhereToPutAKey();

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the format ------------------------------------------------------

    private static void theCanonicalEncodingRoundTrips() throws Exception {
        // Supplied deliberately out of order, to show the roles are sorted and
        // the endpoints within a role are not.
        Map<String, List<String>> given = new LinkedHashMap<>();
        given.put("witness", List.of("w1.example", "w2.example", "w3.example"));
        given.put("issuer", List.of("issuer-a.example", "issuer-b.example"));
        given.put("log", List.of("log-a.example"));
        EndpointList list = new EndpointList(7L, ELECTION, given);

        ok("roles come out in ascending UTF-8 order",
                new ArrayList<>(list.byRole().keySet()).equals(List.of("issuer", "log", "witness")));
        ok("and the try order inside a role is preserved exactly",
                list.endpointsFor("witness").equals(List.of("w1.example", "w2.example", "w3.example")));

        byte[] bytes = Wire.encode(list);
        ok("the first byte is the 0x03 domain separator", bytes[0] == Wire.TAG);
        ok("the version is the next eight bytes, big-endian",
                java.nio.ByteBuffer.wrap(bytes, 1, 8).getLong() == 7L);

        EndpointList back = Decoder.decode(bytes);
        ok("the list decodes to the same value", back.equals(list));
        ok("and re-encodes to the same bytes", Arrays.equals(Wire.encode(back), bytes));
        ok("a role the list does not name yields no endpoints, which is not 'unreachable'",
                list.endpointsFor("manifest").isEmpty() && !list.names("manifest"));
    }

    private static void theComparatorIsTheOneTheSpecificationNames() {
        // Hand-computed, because a comparator checked only against itself would
        // agree with a consistently wrong order. '-' is 0x2d, below every
        // lowercase letter, so a hyphenated prefix sorts before a longer name.
        ok("'issuer' < 'log'", EndpointList.compareUtf8("issuer", "log") < 0);
        ok("'log' < 'log-mirror'", EndpointList.compareUtf8("log", "log-mirror") < 0);
        ok("'log-mirror' < 'logger'", EndpointList.compareUtf8("log-mirror", "logger") < 0);
        ok("a name equals itself", EndpointList.compareUtf8("witness", "witness") == 0);
    }

    private static void theFieldRulesAreEnforced() {
        ok("version 0 is reserved", refuses(() -> new EndpointList(0L, ELECTION, one("log"))));
        ok("a role with no endpoints is refused",
                refuses(() -> new EndpointList(1L, ELECTION, Map.of("log", List.of()))));
        ok("a repeated endpoint for one role is refused, because the order is the try order",
                refuses(() -> new EndpointList(1L, ELECTION,
                        Map.of("log", List.of("a.example", "a.example")))));
        ok("an uppercase role name is refused",
                refuses(() -> new EndpointList(1L, ELECTION, one("Log"))));
        ok("an endpoint holding a newline is refused",
                refuses(() -> new EndpointList(1L, ELECTION, Map.of("log", List.of("a\n.example")))));
        ok("an endpoint holding a space is refused",
                refuses(() -> new EndpointList(1L, ELECTION, Map.of("log", List.of("a .example")))));
        ok("an empty election identifier is refused",
                refuses(() -> new EndpointList(1L, "", one("log"))));
        ok("a list naming no role at all is refused",
                refuses(() -> new EndpointList(1L, ELECTION, new LinkedHashMap<>())));

        List<String> tooMany = new ArrayList<>();
        for (int i = 0; i <= EndpointList.MAX_ENDPOINTS_PER_ROLE; i++) {
            tooMany.add("e" + i + ".example");
        }
        List<String> fixed = List.copyOf(tooMany);
        ok("more than " + EndpointList.MAX_ENDPOINTS_PER_ROLE + " endpoints for one role is refused",
                refuses(() -> new EndpointList(1L, ELECTION, Map.of("log", fixed))));
    }

    private static void nonCanonicalEncodingsAreRefused() throws Exception {
        EndpointList list = new EndpointList(3L, ELECTION, two());
        byte[] good = Wire.encode(list);

        ok("the canonical encoding decodes", Decoder.decode(good) != null);
        ok("a truncated encoding is refused", malformed(Arrays.copyOf(good, good.length - 1)));
        ok("trailing bytes after the list are refused, so nothing unsigned rides along",
                malformed(Arrays.copyOf(good, good.length + 1)));

        // Roles written out in descending order: one list, two encodings, which
        // is what would make the equivocation check unsound.
        byte[] swapped = encodeRolesInGivenOrder(3L, ELECTION, List.of(
                entry("witness", List.of("w.example")),
                entry("issuer", List.of("i.example"))));
        ok("roles out of ascending order are refused rather than re-sorted", malformed(swapped));

        byte[] duplicated = encodeRolesInGivenOrder(3L, ELECTION, List.of(
                entry("log", List.of("a.example")),
                entry("log", List.of("b.example"))));
        ok("a duplicate role name is refused", malformed(duplicated));

        byte[] zeroVersion = good.clone();
        for (int i = 1; i <= 8; i++) {
            zeroVersion[i] = 0;
        }
        ok("version 0 on the wire is refused", malformed(zeroVersion));

        byte[] badUtf8 = encodeRolesInGivenOrder(3L, ELECTION, List.of(
                entry("log", List.of("ok.example"))));
        badUtf8[badUtf8.length - 1] = (byte) 0xc3;
        ok("an endpoint that is not valid UTF-8 is refused, so one byte string means one list",
                malformed(badUtf8));
    }

    private static void aForeignTagIsRefused() throws Exception {
        // A log's signed tree head is 0x01 || ... and a witness co-signature is
        // 0x02 || ...; gate/Asymmetry.java offers the real ones. This is the
        // shape, checked where log/ is not on the classpath.
        byte[] head = new byte[49];
        head[0] = 0x01;
        ok("a 0x01 head is not an endpoint list", malformed(head));
        byte[] co = new byte[58];
        co[0] = 0x02;
        ok("a 0x02 co-signature is not an endpoint list", malformed(co));
    }

    // ---- the key, and where it lives -------------------------------------

    private static void theKeyIsReachedThroughAKeystore(Path keystore, String alias, Path password)
            throws Exception {
        PrivateKey signing = KeystoreHandle.signingKey(keystore, "PKCS12", alias, password);
        PublicKey shipped = KeystoreHandle.shippedKey(keystore, "PKCS12", alias, password);
        ok("question 46: the signing key is reached by alias from a keystore", signing != null);
        // The JDK reports a key read back from a PKCS12 entry as "EdDSA", not
        // "Ed25519": the keystore stores the curve in the algorithm parameters
        // and the JCA names the family. Worth checking rather than assuming,
        // because a deployment that pinned the string "Ed25519" would reject
        // its own key after a round trip through its keystore.
        ok("the keystore names the key family rather than the curve",
                "EdDSA".equals(signing.getAlgorithm())
                        && "EdDSA".equals(shipped.getAlgorithm()));

        EndpointList list = new EndpointList(1L, ELECTION, two());
        SignedList signed = ListSigner.sign(list, signing, EndpointList.NO_VERSION);
        ok("a list signed through the handle verifies under the half exported from the keystore",
                signed.verify(shipped));

        boolean wrongAlias = false;
        try {
            KeystoreHandle.signingKey(keystore, "PKCS12", alias + "-not-this-one", password);
        } catch (Exception e) {
            wrongAlias = true;
        }
        ok("an alias with no key entry fails rather than returning null", wrongAlias);

        Path wrongPassword = keystore.resolveSibling("wrong-password.txt");
        Files.writeString(wrongPassword, "not-the-password\n", StandardCharsets.UTF_8);
        boolean wrong = false;
        try {
            KeystoreHandle.signingKey(keystore, "PKCS12", alias, wrongPassword);
        } catch (Exception e) {
            wrong = true;
        }
        ok("the wrong password file fails", wrong);

        Path empty = keystore.resolveSibling("empty-password.txt");
        Files.writeString(empty, "\n", StandardCharsets.UTF_8);
        boolean refusedEmpty = false;
        try {
            KeystoreHandle.signingKey(keystore, "PKCS12", alias, empty);
        } catch (Exception e) {
            refusedEmpty = true;
        }
        ok("an empty password file is refused rather than tried", refusedEmpty);
    }

    // ---- what a client refuses -------------------------------------------

    private static void aListSignedByTheWrongKeyIsRefused() throws Exception {
        KeyPair shipped = ed25519();
        KeyPair attacker = ed25519();
        ClientList client = clientWith(shipped.getPublic(), 1L);

        SignedList forged = ListSigner.signAnyway(
                new EndpointList(9L, ELECTION, attackersEndpoints()), attacker.getPrivate());
        ok("a list signed by a key the client was not built with is refused",
                client.offer(forged) == ClientList.Verdict.REFUSED_SIGNATURE);
        ok("and the client is still on the list it shipped with", client.version() == 1L);
        ok("whose endpoints are unchanged",
                client.endpointsFor("log").equals(List.of("log-shipped.example")));
        ok("the same bytes verify under the attacker's own key, so the material is well formed "
                + "and the only thing refusing it is the shipped key",
                forged.verify(attacker.getPublic()));
    }

    private static void anUnsignedHighVersionDoesNotMoveTheFloor() throws Exception {
        KeyPair shipped = ed25519();
        ClientList client = clientWith(shipped.getPublic(), 1L);

        byte[] bytes = Wire.encode(new EndpointList(-1L, ELECTION, attackersEndpoints()));
        SignedList garbage = new SignedList(bytes, new byte[64]);
        ok("a list at version 2^64-1 with no valid signature is refused",
                client.offer(garbage) == ClientList.Verdict.REFUSED_SIGNATURE);
        ok("and the floor did not move, so the honest operator's next list is still accepted",
                client.version() == 1L);

        SignedList honest = ListSigner.signAnyway(
                new EndpointList(2L, ELECTION, honestEndpoints("log-two.example")),
                shipped.getPrivate());
        ok("the honest list at version 2 is accepted",
                client.offer(honest) == ClientList.Verdict.ACCEPTED);
    }

    private static void anOlderListCannotBeReplayedOverANewerOne() throws Exception {
        KeyPair shipped = ed25519();
        ClientList client = clientWith(shipped.getPublic(), 1L);

        SignedList five = ListSigner.signAnyway(
                new EndpointList(5L, ELECTION, honestEndpoints("log-five.example")),
                shipped.getPrivate());
        SignedList four = ListSigner.signAnyway(
                new EndpointList(4L, ELECTION, honestEndpoints("log-four.example")),
                shipped.getPrivate());

        ok("version 5 is accepted", client.offer(five) == ClientList.Verdict.ACCEPTED);
        ok("version 4, validly signed, is refused as a rollback",
                client.offer(four) == ClientList.Verdict.REFUSED_ROLLBACK);
        // WHAT A CLIENT DOES WITH A ROLLBACK, which is the half a refusal alone
        // does not state: it keeps the newer list and goes on using it. A
        // client that fell back to nothing would hand an attacker an outage for
        // the price of one replayed message.
        ok("the client still holds version 5", client.version() == 5L);
        ok("and still sends to version 5's endpoint",
                client.endpointsFor("log").equals(List.of("log-five.example")));
        ok("the replay is refused again, so it is not a one-time window",
                client.offer(four) == ClientList.Verdict.REFUSED_ROLLBACK);
        ok("and version 6 is still accepted afterwards -- a rollback attempt is not an outage",
                client.offer(ListSigner.signAnyway(
                        new EndpointList(6L, ELECTION, honestEndpoints("log-six.example")),
                        shipped.getPrivate())) == ClientList.Verdict.ACCEPTED);
    }

    private static void theVersionIsComparedUnsigned() throws Exception {
        KeyPair shipped = ed25519();
        // 2^63 - 1 and 2^63. Signed arithmetic makes the second NEGATIVE, so a
        // client comparing with < would read it as a rollback and an attacker
        // could pin a client below half the version space.
        ClientList client = clientWith(shipped.getPublic(), Long.MAX_VALUE);
        SignedList beyond = ListSigner.signAnyway(
                new EndpointList(Long.MIN_VALUE, ELECTION, honestEndpoints("log-beyond.example")),
                shipped.getPrivate());
        ok("version 2^63 is newer than 2^63-1, because the version is unsigned",
                client.offer(beyond) == ClientList.Verdict.ACCEPTED);
        ok("and 2^63-1 is then a rollback",
                client.offer(ListSigner.signAnyway(
                        new EndpointList(Long.MAX_VALUE, ELECTION, honestEndpoints("back.example")),
                        shipped.getPrivate())) == ClientList.Verdict.REFUSED_ROLLBACK);
    }

    private static void aTamperedListIsRefused() throws Exception {
        KeyPair shipped = ed25519();
        SignedList signed = ListSigner.signAnyway(
                new EndpointList(4L, ELECTION, two()), shipped.getPrivate());
        byte[] bytes = signed.signedBytes();

        int refused = 0;
        for (int i = 0; i < bytes.length; i++) {
            byte[] flipped = bytes.clone();
            flipped[i] ^= 0x01;
            ClientList client = clientWith(shipped.getPublic(), 1L);
            if (client.offer(new SignedList(flipped, signed.signature()))
                    == ClientList.Verdict.REFUSED_SIGNATURE) {
                refused++;
            }
        }
        ok("every one of the " + bytes.length + " single-bit flips in the signed bytes is refused",
                refused == bytes.length);

        byte[] badSignature = signed.signature();
        badSignature[0] ^= 0x01;
        ClientList client = clientWith(shipped.getPublic(), 1L);
        ok("a flipped bit in the signature is refused too",
                client.offer(new SignedList(bytes, badSignature))
                        == ClientList.Verdict.REFUSED_SIGNATURE);
    }

    private static void changingOnlyAnEndpointIsRefused() throws Exception {
        KeyPair shipped = ed25519();
        EndpointList honest = new EndpointList(4L, ELECTION,
                Map.of("log", List.of("honest-log.example")));
        EndpointList altered = new EndpointList(4L, ELECTION,
                Map.of("log", List.of("wicked-log.example")));
        SignedList signed = ListSigner.signAnyway(honest, shipped.getPrivate());

        byte[] honestBytes = Wire.encode(honest);
        byte[] alteredBytes = Wire.encode(altered);
        ok("the two encodings are the same length, so the change is an endpoint and nothing else",
                honestBytes.length == alteredBytes.length);
        ok("and the altered bytes are a well-formed list on their own",
                Decoder.decode(alteredBytes).endpointsFor("log").equals(List.of("wicked-log.example")));

        ClientList client = clientWith(shipped.getPublic(), 1L);
        ok("the altered list under the honest signature is refused -- the signature does the "
                + "work, not the parser",
                client.offer(new SignedList(alteredBytes, signed.signature()))
                        == ClientList.Verdict.REFUSED_SIGNATURE);
        ok("the honest list is accepted", client.offer(signed) == ClientList.Verdict.ACCEPTED);
        ok("and the client sends to the honest endpoint",
                client.endpointsFor("log").equals(List.of("honest-log.example")));
    }

    private static void twoListsAtOneVersionAreEquivocation() throws Exception {
        KeyPair shipped = ed25519();
        ClientList client = clientWith(shipped.getPublic(), 1L);

        SignedList first = ListSigner.signAnyway(
                new EndpointList(3L, ELECTION, honestEndpoints("log-a.example")),
                shipped.getPrivate());
        SignedList second = ListSigner.signAnyway(
                new EndpointList(3L, ELECTION, honestEndpoints("log-b.example")),
                shipped.getPrivate());

        ok("the first list at version 3 is accepted",
                client.offer(first) == ClientList.Verdict.ACCEPTED);
        ok("a different list at version 3 is refused as equivocation",
                client.offer(second) == ClientList.Verdict.REFUSED_EQUIVOCATION);
        ok("the client keeps the first one", client.endpointsFor("log")
                .equals(List.of("log-a.example")));
        ok("the pair is the publishable artefact",
                client.equivocationPair() != null);
        // Checkable by anybody holding only the public half, without trusting
        // the client that found it -- LOG-SPEC section 11.4's property.
        ok("and a third party holding only the shipped public key can check the pair",
                SignedList.isEquivocation(client.equivocationPair(), second, shipped.getPublic()));
        ok("it is not equivocation under some other key",
                !SignedList.isEquivocation(first, second, ed25519().getPublic()));
        ok("nor between two lists at different versions",
                !SignedList.isEquivocation(first, ListSigner.signAnyway(
                        new EndpointList(4L, ELECTION, honestEndpoints("log-c.example")),
                        shipped.getPrivate()), shipped.getPublic()));
    }

    private static void anIdenticalListChangesNothing() throws Exception {
        KeyPair shipped = ed25519();
        ClientList client = clientWith(shipped.getPublic(), 1L);
        SignedList three = ListSigner.signAnyway(
                new EndpointList(3L, ELECTION, honestEndpoints("log-a.example")),
                shipped.getPrivate());
        ok("accepted once", client.offer(three) == ClientList.Verdict.ACCEPTED);
        ok("offered again, the same list is accepted and changes nothing",
                client.offer(three) == ClientList.Verdict.ACCEPTED_UNCHANGED);
        ok("so a client that refreshes is not punished for refreshing -- whether it refreshes "
                + "continuously or only on failure is question 41 and open",
                client.version() == 3L);
    }

    private static void aListForAnotherElectionIsRefused() throws Exception {
        KeyPair shipped = ed25519();
        ClientList client = clientWith(shipped.getPublic(), 1L);
        SignedList other = ListSigner.signAnyway(
                new EndpointList(99L, "kampuss-2027", honestEndpoints("next.example")),
                shipped.getPrivate());
        ok("a validly signed, much newer list for another election is refused",
                client.offer(other) == ClientList.Verdict.REFUSED_WRONG_ELECTION);
        ok("and the floor did not move, so one election's list cannot pin the next client",
                client.version() == 1L);
    }

    private static void aRoleTheListDoesNotNameFallsBackToWhatShipped() throws Exception {
        KeyPair shipped = ed25519();
        ClientList client = clientWith(shipped.getPublic(), 1L);
        ok("the shipped baseline names the issuer",
                client.endpointsFor("issuer").equals(List.of("issuer-shipped.example")));

        SignedList logOnly = ListSigner.signAnyway(
                new EndpointList(2L, ELECTION, Map.of("log", List.of("log-moved.example"))),
                shipped.getPrivate());
        ok("a served list naming only the log is accepted",
                client.offer(logOnly) == ClientList.Verdict.ACCEPTED);
        ok("the log moves", client.endpointsFor("log").equals(List.of("log-moved.example")));
        ok("and the issuer falls back to what SHIPPED, not to the previous served list",
                client.endpointsFor("issuer").equals(List.of("issuer-shipped.example")));
    }

    private static void theSignerRefusesToGoBackwards() throws Exception {
        KeyPair shipped = ed25519();
        EndpointList list = new EndpointList(4L, ELECTION, two());
        ok("the signer refuses a version that does not advance",
                refuses(() -> {
                    try {
                        ListSigner.sign(list, shipped.getPrivate(), 4L);
                    } catch (Exception e) {
                        throw new IllegalArgumentException(e);
                    }
                }));
        ok("but signAnyway exists, so a captured signer can be STAGED rather than described",
                ListSigner.signAnyway(list, shipped.getPrivate()).verify(shipped.getPublic()));
    }

    // ---- the invariant, as a property of the type ------------------------

    /**
     * Section 6.1 says every key the client checks ships in the APK and is not
     * updatable at run time by anybody. The strongest enforcement available to
     * a format is to have NOWHERE TO PUT A KEY, so that is asserted here by
     * walking the type rather than claimed in a comment.
     */
    private static void theFormatHasNowhereToPutAKey() {
        for (Field field : EndpointList.class.getDeclaredFields()) {
            ok("EndpointList." + field.getName() + " cannot hold a key or a certificate",
                    !Key.class.isAssignableFrom(field.getType())
                            && !Certificate.class.isAssignableFrom(field.getType()));
        }
        for (Method method : EndpointList.class.getDeclaredMethods()) {
            ok("EndpointList." + method.getName() + "() cannot return a key or a certificate",
                    !Key.class.isAssignableFrom(method.getReturnType())
                            && !Certificate.class.isAssignableFrom(method.getReturnType()));
        }
        // And the client's keys are constructor arguments only: no method on
        // the stand-in client accepts or returns one, so there is no run-time
        // path that replaces a shipped key.
        for (Method method : ClientList.class.getDeclaredMethods()) {
            boolean takesKey = false;
            for (Class<?> parameter : method.getParameterTypes()) {
                takesKey |= Key.class.isAssignableFrom(parameter);
            }
            ok("ClientList." + method.getName() + "() neither takes nor returns a key",
                    !takesKey && !Key.class.isAssignableFrom(method.getReturnType()));
        }
    }

    // ---- helpers ---------------------------------------------------------

    private static KeyPair ed25519() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    private static ClientList clientWith(PublicKey shipped, long baselineVersion) {
        Map<String, List<String>> baseline = new LinkedHashMap<>();
        baseline.put("issuer", List.of("issuer-shipped.example"));
        baseline.put("log", List.of("log-shipped.example"));
        return new ClientList(shipped, ELECTION, new EndpointList(baselineVersion, ELECTION, baseline));
    }

    private static Map<String, List<String>> one(String role) {
        return Map.of(role, List.of("only.example"));
    }

    private static Map<String, List<String>> two() {
        Map<String, List<String>> given = new LinkedHashMap<>();
        given.put("issuer", List.of("issuer-a.example", "issuer-b.example"));
        given.put("witness", List.of("w.example"));
        return given;
    }

    private static Map<String, List<String>> honestEndpoints(String logEndpoint) {
        Map<String, List<String>> given = new LinkedHashMap<>();
        given.put("issuer", List.of("issuer-shipped.example"));
        given.put("log", List.of(logEndpoint));
        return given;
    }

    private static Map<String, List<String>> attackersEndpoints() {
        Map<String, List<String>> given = new LinkedHashMap<>();
        given.put("issuer", List.of("issuer-hostile.example"));
        given.put("log", List.of("wicked-log.example"));
        return given;
    }

    private static Map.Entry<String, List<String>> entry(String role, List<String> endpoints) {
        return Map.entry(role, endpoints);
    }

    /**
     * An encoder that writes the roles in the order it is given, so a
     * non-canonical byte string can be produced at all. Wire cannot write one:
     * EndpointList sorts. This is the only place in the component that lays out
     * the format twice, and it exists so the decoder's strictness is tested
     * against bytes an honest encoder will not emit.
     */
    private static byte[] encodeRolesInGivenOrder(
            long version, String electionId, List<Map.Entry<String, List<String>>> roles) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        out.write(Wire.TAG);
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.write((int) ((version >>> shift) & 0xff));
        }
        writeShortPrefixed(out, electionId.getBytes(StandardCharsets.UTF_8));
        writeShort(out, roles.size());
        for (Map.Entry<String, List<String>> role : roles) {
            writeShortPrefixed(out, role.getKey().getBytes(StandardCharsets.UTF_8));
            writeShort(out, role.getValue().size());
            for (String endpoint : role.getValue()) {
                writeShortPrefixed(out, endpoint.getBytes(StandardCharsets.UTF_8));
            }
        }
        return out.toByteArray();
    }

    private static void writeShort(java.io.ByteArrayOutputStream out, int value) {
        out.write((value >>> 8) & 0xff);
        out.write(value & 0xff);
    }

    private static void writeShortPrefixed(java.io.ByteArrayOutputStream out, byte[] raw) {
        writeShort(out, raw.length);
        out.write(raw, 0, raw.length);
    }

    private static boolean malformed(byte[] bytes) {
        try {
            Decoder.decode(bytes);
            return false;
        } catch (Decoder.Malformed e) {
            return true;
        }
    }

    private static boolean refuses(Runnable action) {
        try {
            action.run();
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }
}
