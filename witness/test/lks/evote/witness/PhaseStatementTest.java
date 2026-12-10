package lks.evote.witness;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import lks.evote.log.Hashing;
import lks.evote.witness.PhaseStatement.Window;

/**
 * The phase statement format, and the SUPERSESSION built 2026-12-03 from
 * docs/PHASE-STATEMENT.md section 7.
 *
 * THIS FORMAT HAD NO UNIT TEST UNTIL TODAY, which is worth saying plainly: it
 * was exercised only by roles/witness/check.sh (which needs the Postgres
 * cluster) and by the rehearsal (which is 24 minutes and was on hold for two
 * weeks). So the first thing below is a REGRESSION check that the close's 107
 * bytes are unchanged -- the supersession adds a second layout to a format every
 * deployed service reads, and the cheapest way for that to go wrong is quietly.
 *
 * A SECOND ENTRY POINT rather than more of WitnessTest, the way log/ has three:
 * no shared fixture, runnable alone, and both must pass for build.sh to.
 */
public final class PhaseStatementTest {

    private static int checks = 0;
    private static int failures = 0;

    /** A window, and the one the extension moves it to. */
    private static final Window SEALED = new Window(1_764_000_000_000L,
            1_764_100_000_000L, 1_764_200_000_000L);
    private static final Window EXTENDED = new Window(1_764_000_000_000L,
            1_764_100_000_000L, 1_764_209_999_999L);

    public static void main(String[] args) throws Exception {
        long t0 = System.currentTimeMillis();

        theCloseIsUnchanged();
        aSupersessionCarriesWhatSectionSevenRequires();
        itRefusesWhatIsNotAnExtension();
        theRecordRefusesAMismatchedShape();
        theFileRoundTripsAndRefusesTheWrongKeys();
        theChainApplies();
        theChainRefusesAForkAGapAndAReversal();
        aWitnessIsDemandedAndItsMeaningIsStated();
        theClockRuleRefusesMovingWhatHasPassed();
        theDocumentsOwnVECTORVerifies();

        System.out.println(checks + " checks, " + failures + " failures, "
                + (System.currentTimeMillis() - t0) + " ms");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the cases -------------------------------------------------------

    /**
     * THE REGRESSION THAT MATTERS MOST: a close's signed bytes are the same 107
     * they were before a second layout existed, field for field.
     */
    private static void theCloseIsUnchanged() throws Exception {
        byte[] bytes = PhaseStatement.signedBytes(PhaseStatement.Phase.DIGITAL_CLOSED,
                14, root(1), root(2), root(3));
        ok("a close is 107 bytes", bytes.length == 107);
        ok("and PhaseStatement says so for that phase",
                PhaseStatement.signedLengthFor(PhaseStatement.Phase.DIGITAL_CLOSED) == 107);
        ByteBuffer buffer = ByteBuffer.wrap(bytes);
        ok("the authority prefix is 0x10", buffer.get() == PhaseStatement.AUTHORITY_PREFIX);
        ok("the version is 0x01", buffer.get() == PhaseStatement.VERSION);
        ok("the phase code is 0x03", buffer.get() == 0x03);
        ok("then the tree size", buffer.getLong() == 14);
        // AND THE SHORT ENTRY POINT REFUSES THE ONE PHASE IT CANNOT WRITE, which
        // is what stops a supersession being signed with no window in it.
        ok("signedBytes REFUSES a supersession: it has its own layout",
                refuses(() -> PhaseStatement.signedBytes(
                        PhaseStatement.Phase.WINDOW_SUPERSEDED, 14, root(1), root(2), root(3))));
    }

    private static void aSupersessionCarriesWhatSectionSevenRequires() throws Exception {
        byte[] previous = PhaseStatement.sha256("the sealed window's declared bytes"
                .getBytes(StandardCharsets.UTF_8));
        byte[] bytes = PhaseStatement.supersessionBytes(14, root(1), root(2), root(3),
                SEALED, EXTENDED, previous);
        ok("a supersession is 187 bytes", bytes.length == 187);
        ok("and PhaseStatement says so for that phase",
                PhaseStatement.signedLengthFor(
                        PhaseStatement.Phase.WINDOW_SUPERSEDED) == 187);

        ByteBuffer buffer = ByteBuffer.wrap(bytes);
        buffer.get();
        buffer.get();
        ok("THE PHASE IS AT A FIXED OFFSET BEFORE EVERY VARIABLE PART, which is what"
                + " lets one format carry two layouts", buffer.get() == 0x05);
        ok("the tree size follows, as it does in a close", buffer.getLong() == 14);
        buffer.position(buffer.position() + 96);
        ok("then the SUPERSEDED window, so a reader sees what moved",
                buffer.getLong() == SEALED.issuanceOpensAt()
                        && buffer.getLong() == SEALED.castingOpensAt()
                        && buffer.getLong() == SEALED.digitalClosesAt());
        ok("then the new one", buffer.getLong() == EXTENDED.issuanceOpensAt()
                && buffer.getLong() == EXTENDED.castingOpensAt()
                && buffer.getLong() == EXTENDED.digitalClosesAt());
        byte[] chain = new byte[32];
        buffer.get(chain);
        ok("and the chain link last", Arrays.equals(chain, previous));
        ok("nothing is left over", !buffer.hasRemaining());

        // The signature and one co-signature, over the 187 bytes.
        KeyPair authority = key();
        KeyPair witness = key();
        byte[] signature = PhaseStatement.signSupersession(authority.getPrivate(), 14,
                root(1), root(2), root(3), SEALED, EXTENDED, previous);
        PhaseStatement statement = supersession(authority, signature, previous, EXTENDED, 14);
        ok("the authority's signature verifies over a supersession",
                statement.verifyAuthority(authority.getPublic()));
        byte[] witnessId = CoSignature.identifierOf(witness.getPublic());
        PhaseStatement.Co co = PhaseStatement.coSign(witness.getPrivate(), witnessId,
                statement);
        // THE CO-SIGNED BYTES ARE SIZED TO THE STATEMENT, not to a constant: this
        // was 1 + 8 + 107 until today and would have thrown on a supersession.
        ok("a witness co-signs 1 + 8 + 187 bytes",
                PhaseStatement.coSignedBytes(witnessId, statement.signedBytes()).length
                        == 1 + 8 + 187);
        PhaseStatement withCo = new PhaseStatement(statement.phase(), statement.treeSize(),
                statement.rootHash(), statement.election(), statement.logKeyHash(),
                statement.authority(), statement.authorityKey(),
                statement.authoritySignature(), List.of(co),
                Map.of(HexOf(witnessId), witness.getPublic()),
                SEALED, EXTENDED, previous);
        ok("and the co-signature verifies against the witness's own key",
                withCo.validCoSignatures(Map.of(HexOf(witnessId), witness.getPublic())) == 1);
    }

    private static void itRefusesWhatIsNotAnExtension() {
        // EACH INSTANT, SEPARATELY, because a rule that holds for one field and
        // not another is the kind of gap a single case hides.
        ok("moving issuance EARLIER is not an extension",
                Window.whyNotAnExtension(SEALED, new Window(SEALED.issuanceOpensAt() - 1,
                        SEALED.castingOpensAt(), SEALED.digitalClosesAt())) != null);
        ok("moving casting EARLIER is not an extension",
                Window.whyNotAnExtension(SEALED, new Window(SEALED.issuanceOpensAt(),
                        SEALED.castingOpensAt() - 1, SEALED.digitalClosesAt())) != null);
        ok("moving the close EARLIER is not an extension -- it would invalidate acts"
                + " already permitted",
                Window.whyNotAnExtension(SEALED, new Window(SEALED.issuanceOpensAt(),
                        SEALED.castingOpensAt(), SEALED.digitalClosesAt() - 1)) != null);
        ok("MOVING NOTHING is refused too: a link in the chain with no content",
                Window.whyNotAnExtension(SEALED, SEALED) != null);
        ok("and moving the close later IS one",
                Window.whyNotAnExtension(SEALED, EXTENDED) == null);
        // The window's own order is the schema's two CHECKs.
        ok("a window whose casting opens before issuance is not a window",
                refuses(() -> new Window(2, 1, 3)));
        ok("nor one that closes before casting opens", refuses(() -> new Window(1, 3, 2)));
        ok("nor one with an instant at zero", refuses(() -> new Window(0, 1, 2)));
        // And a non-extension cannot be SIGNED, which is the point: a signature
        // over one exists afterwards and every reader has to refuse it.
        ok("signSupersession REFUSES a retroactive shortening rather than signing it",
                refuses(() -> {
                    try {
                        PhaseStatement.signSupersession(key().getPrivate(), 14, root(1),
                                root(2), root(3), EXTENDED, SEALED, root(4));
                    } catch (Exception e) {
                        throw new IllegalArgumentException(e);
                    }
                }));
    }

    private static void theRecordRefusesAMismatchedShape() throws Exception {
        KeyPair authority = key();
        ok("a supersession with no window is refused",
                refuses(() -> new PhaseStatement(PhaseStatement.Phase.WINDOW_SUPERSEDED, 14,
                        root(1), root(2), root(3), "commission", authority.getPublic(),
                        new byte[64], List.of(), Map.of(), null, null, null)));
        ok("a supersession with no chain link is refused",
                refuses(() -> new PhaseStatement(PhaseStatement.Phase.WINDOW_SUPERSEDED, 14,
                        root(1), root(2), root(3), "commission", authority.getPublic(),
                        new byte[64], List.of(), Map.of(), SEALED, EXTENDED, null)));
        ok("a 31-byte chain link is refused",
                refuses(() -> new PhaseStatement(PhaseStatement.Phase.WINDOW_SUPERSEDED, 14,
                        root(1), root(2), root(3), "commission", authority.getPublic(),
                        new byte[64], List.of(), Map.of(), SEALED, EXTENDED, new byte[31])));
        ok("A CLOSE CARRYING A WINDOW IS REFUSED, because only one phase has one",
                refuses(() -> new PhaseStatement(PhaseStatement.Phase.DIGITAL_CLOSED, 14,
                        root(1), root(2), root(3), "commission", authority.getPublic(),
                        new byte[64], List.of(), Map.of(), SEALED, EXTENDED, root(4))));
        ok("and the record refuses a retroactive shortening at construction",
                refuses(() -> new PhaseStatement(PhaseStatement.Phase.WINDOW_SUPERSEDED, 14,
                        root(1), root(2), root(3), "commission", authority.getPublic(),
                        new byte[64], List.of(), Map.of(), EXTENDED, SEALED, root(4))));
    }

    private static void theFileRoundTripsAndRefusesTheWrongKeys() throws Exception {
        KeyPair authority = key();
        byte[] previous = root(9);
        byte[] signature = PhaseStatement.signSupersession(authority.getPrivate(), 14,
                root(1), root(2), root(3), SEALED, EXTENDED, previous);
        PhaseStatement statement = supersession(authority, signature, previous, EXTENDED, 14);

        Path file = Files.createTempFile("supersession", ".txt");
        Files.writeString(file, statement.render("a test vector, not an election"),
                StandardCharsets.UTF_8);
        PhaseStatement back = PhaseStatement.parse(file);

        ok("the file round-trips the superseded window",
                back.supersededWindow().equals(SEALED));
        ok("and the new one", back.extendedWindow().equals(EXTENDED));
        ok("and the chain link", Arrays.equals(back.supersedes(), previous));
        ok("so the signature still verifies over bytes rebuilt from the file",
                back.verifyAuthority(authority.getPublic()));
        ok("the file says what the quorum means here, which is weaker than a close's",
                Files.readString(file).contains("NO\n# EARLIER THAN tree size 14"));

        // A close with a window_was line: refused, because those bytes are
        // outside what the authority signed.
        String close = Files.readString(file)
                .replace("phase               window_superseded", "phase               digital_closed");
        Path bent = Files.createTempFile("bent", ".txt");
        Files.writeString(bent, close, StandardCharsets.UTF_8);
        ok("A CLOSE WITH A WINDOW IN THE FILE IS REFUSED: those lines would be outside"
                + " the signed bytes",
                refuses(() -> {
                    try {
                        PhaseStatement.parse(bent);
                    } catch (Exception e) {
                        throw new IllegalArgumentException(e);
                    }
                }));

        // And a supersession missing one of the three.
        String short3 = Files.readString(file).lines()
                .filter(l -> !l.startsWith("window_now"))
                .reduce("", (a, b) -> a + b + "\n");
        Path missing = Files.createTempFile("missing", ".txt");
        Files.writeString(missing, short3, StandardCharsets.UTF_8);
        ok("and a supersession missing window_now cannot be read at all",
                refuses(() -> {
                    try {
                        PhaseStatement.parse(missing);
                    } catch (Exception e) {
                        throw new IllegalArgumentException(e);
                    }
                }));
        Files.deleteIfExists(file);
        Files.deleteIfExists(bent);
        Files.deleteIfExists(missing);
    }

    private static void theChainApplies() throws Exception {
        KeyPair authority = key();
        byte[] sealedHash = PhaseStatement.sha256("declared".getBytes(StandardCharsets.UTF_8));

        PhaseStatement first = signed(authority, 14, SEALED, EXTENDED, sealedHash);
        ok("the sealed window with no supersession is the sealed window",
                PhaseStatement.effectiveWindow(SEALED, sealedHash, List.of()).equals(SEALED));
        ok("one extension applies", PhaseStatement.effectiveWindow(SEALED, sealedHash,
                List.of(first)).equals(EXTENDED));

        // A SECOND EXTENSION OF THE FIRST, naming the first statement's bytes.
        Window third = new Window(EXTENDED.issuanceOpensAt(), EXTENDED.castingOpensAt(),
                EXTENDED.digitalClosesAt() + 3_600_000L);
        PhaseStatement second = signed(authority, 20, EXTENDED, third,
                PhaseStatement.sha256(first.signedBytes()));
        ok("a chain of two applies in chain order and not in list order",
                PhaseStatement.effectiveWindow(SEALED, sealedHash, List.of(second, first))
                        .equals(third));
    }

    private static void theChainRefusesAForkAGapAndAReversal() throws Exception {
        KeyPair authority = key();
        byte[] sealedHash = PhaseStatement.sha256("declared".getBytes(StandardCharsets.UTF_8));
        PhaseStatement first = signed(authority, 14, SEALED, EXTENDED, sealedHash);

        // A FORK: two statements naming the sealed window. Section 7's "two
        // unrelated extensions of one window is the failure this prevents".
        Window rival = new Window(SEALED.issuanceOpensAt(), SEALED.castingOpensAt(),
                SEALED.digitalClosesAt() + 7_200_000L);
        PhaseStatement other = signed(authority, 15, SEALED, rival, sealedHash);
        ok("TWO EXTENSIONS OF ONE WINDOW ARE RIVALS AND NOT A CHAIN: neither is applied",
                refuses(() -> PhaseStatement.effectiveWindow(SEALED, sealedHash,
                        List.of(first, other))));

        // A GAP: a statement whose predecessor nobody holds.
        PhaseStatement orphan = signed(authority, 14, SEALED, EXTENDED, root(7));
        ok("an extension of an artefact this reader does not hold is refused",
                refuses(() -> PhaseStatement.effectiveWindow(SEALED, sealedHash,
                        List.of(orphan))));

        // A TREE SIZE GOING BACKWARDS along the chain.
        Window third = new Window(EXTENDED.issuanceOpensAt(), EXTENDED.castingOpensAt(),
                EXTENDED.digitalClosesAt() + 3_600_000L);
        PhaseStatement backwards = signed(authority, 13, EXTENDED, third,
                PhaseStatement.sha256(first.signedBytes()));
        ok("a later extension issued at an EARLIER tree size is refused: the chain is"
                + " an order and the sizes it names must be one too",
                refuses(() -> PhaseStatement.effectiveWindow(SEALED, sealedHash,
                        List.of(first, backwards))));

        // A HASH THAT MATCHES AN ARTEFACT WHOSE CONTENTS DO NOT: the statement
        // names the sealed window's hash and claims it superseded another one.
        PhaseStatement lying = signed(authority, 14, EXTENDED, third, sealedHash);
        ok("and a statement whose named predecessor's CONTENTS disagree is refused",
                refuses(() -> PhaseStatement.effectiveWindow(SEALED, sealedHash,
                        List.of(lying))));

        // Only a supersession may be offered to it at all.
        PhaseStatement close = PhaseStatement.of(PhaseStatement.Phase.DIGITAL_CLOSED, 14,
                root(1), root(2), root(3), "commission", authority.getPublic(),
                new byte[64], List.of(), Map.of());
        ok("a close offered as a supersession is refused by name",
                refuses(() -> PhaseStatement.effectiveWindow(SEALED, sealedHash,
                        List.of(close))));
    }

    private static void aWitnessIsDemandedAndItsMeaningIsStated() throws Exception {
        ok("a supersession IS witnessed",
                PhaseStatement.Phase.WINDOW_SUPERSEDED.witnessed());
        ok("the in-person close still is not",
                !PhaseStatement.Phase.IN_PERSON_CLOSED.witnessed());
        ok("and the two reserved openings are not",
                !PhaseStatement.Phase.ISSUANCE_OPENED.witnessed()
                        && !PhaseStatement.Phase.CASTING_OPENED.witnessed());

        // So a quorum is DEMANDED of one, and authorship alone is enough for the
        // other -- which is what acceptable() decides.
        KeyPair authority = key();
        byte[] sealedHash = root(5);
        PhaseStatement unwitnessed = signed(authority, 14, SEALED, EXTENDED, sealedHash);
        ok("a supersession with no co-signature is NOT acceptable at a quorum of three",
                !unwitnessed.acceptable(authority.getPublic(), Map.of(), 3));
        PhaseStatement inPerson = PhaseStatement.of(PhaseStatement.Phase.IN_PERSON_CLOSED,
                14, root(1), root(2), root(3), "commission", authority.getPublic(),
                PhaseStatement.sign(authority.getPrivate(),
                        PhaseStatement.Phase.IN_PERSON_CLOSED, 14, root(1), root(2), root(3)),
                List.of(), Map.of());
        ok("where an in-person close with none IS, because authorship is all it claims",
                inPerson.acceptable(authority.getPublic(), Map.of(), 3));
    }

    /**
     * SECTION 7's OTHER MONOTONICITY HALF, which needs a clock and therefore
     * lives in WindowChain with the clock as an ARGUMENT.
     *
     * The ordinary case is the one worth pinning: an extension is issued WHILE
     * the election runs, so issuance and casting have both opened. That must not
     * be an objection -- only an instant the statement actually MOVES is tested.
     */
    private static void theClockRuleRefusesMovingWhatHasPassed() throws Exception {
        KeyPair authority = key();
        // Moving only the close, at a moment after issuance and casting opened.
        PhaseStatement extendTheClose = signed(authority, 14, SEALED, EXTENDED, root(5));
        long during = SEALED.castingOpensAt() + 60_000L;
        ok("AN EXTENSION ISSUED MID-ELECTION IS FINE: issuance and casting have passed"
                + " and it moves neither",
                WindowChain.alreadyPast(extendTheClose, during) == null);
        ok("and refused once the close it moves has itself passed -- a closed channel is"
                + " not reopened by an extension",
                WindowChain.alreadyPast(extendTheClose,
                        SEALED.digitalClosesAt() + 1) != null);

        // Moving casting, before and after casting opens.
        Window laterCasting = new Window(SEALED.issuanceOpensAt(),
                SEALED.castingOpensAt() + 600_000L, SEALED.digitalClosesAt());
        PhaseStatement moveCasting = signed(authority, 14, SEALED, laterCasting, root(5));
        ok("moving casting BEFORE it opens is allowed",
                WindowChain.alreadyPast(moveCasting, SEALED.castingOpensAt() - 1) == null);
        ok("and refused after it opened: ballots cast under the old boundary would become"
                + " unexplainable",
                WindowChain.alreadyPast(moveCasting, SEALED.castingOpensAt()) != null);

        // Moving issuance, which is past first.
        Window laterIssuance = new Window(SEALED.issuanceOpensAt() + 1_000L,
                SEALED.castingOpensAt(), SEALED.digitalClosesAt());
        PhaseStatement moveIssuance = signed(authority, 14, SEALED, laterIssuance, root(5));
        ok("moving issuance after it opened is refused",
                WindowChain.alreadyPast(moveIssuance, during) != null);
        ok("and allowed before it does",
                WindowChain.alreadyPast(moveIssuance,
                        SEALED.issuanceOpensAt() - 1) == null);
    }

    /**
     * THE NORMATIVE ANCHOR BLOCK, READ OUT OF THE DOCUMENT AND VERIFIED --
     * docs/PHASE-STATEMENT.md section 9, which was PLACEHOLDERS until
     * 2026-12-03: well-formed bytes with no signature, so an implementer could
     * compare a layout and nothing else.
     *
     * THE DOCUMENT IS THE SOURCE AND THIS IS THE ENFORCER, deliberately. The
     * alternative -- the same hex in a fixture here, with the document quoting
     * it -- is two copies of a normative value, and the one a stranger reads is
     * the one nothing checks. Reading the file means a silent edit to an anchor
     * FAILS A TEST instead of misleading somebody who implemented from it.
     *
     * WHAT IT CANNOT CHECK, said plainly: that the document says anything TRUE
     * about what the bytes mean. It checks that the bytes, the keys and the four
     * signatures in it are consistent -- which is what an implementer verifies
     * against, and the thing that was missing.
     */
    private static void theDocumentsOwnVECTORVerifies() throws Exception {
        Path doc = Path.of("..", "docs", "PHASE-STATEMENT.md");
        if (!Files.exists(doc)) {
            // RUN FROM SOMEWHERE ELSE: say so rather than passing quietly. A
            // test that silently skips is a test that reports a green suite over
            // an anchor nobody checked.
            ok("docs/PHASE-STATEMENT.md is readable from here (run via witness/build.sh)",
                    false);
            return;
        }
        String text = Files.readString(doc, StandardCharsets.UTF_8);
        // SCOPED TO SECTION 9.2, and the first version was not: `authority_key`
        // and `witness_key` are also the FILE FORMAT's key names in section 4,
        // so a search of the whole document started there, skipped section 4's
        // placeholder line and took the next hex it found -- which for the
        // witness was the AUTHORITY's key. Three checks failed and said so,
        // which is the only reason this is scoped now.
        String keys = text.substring(text.indexOf("### 9.2"), text.indexOf("### 9.3"));
        byte[] authorityKey = hexAfter(keys, "authority_key");
        byte[] witnessKey = hexAfter(keys, "witness_key");
        byte[] witnessId = hexAfter(keys, "witness_id");
        List<byte[]> blocks = codeBlockHexes(text);
        ok("section 9 carries six signed values: two statements, two signatures,"
                + " two co-signatures", blocks.size() == 6);
        if (blocks.size() != 6) {
            return;
        }
        byte[] closeBytes = blocks.get(0);
        byte[] closeSig = blocks.get(1);
        byte[] closeCo = blocks.get(2);
        byte[] supBytes = blocks.get(3);
        byte[] supSig = blocks.get(4);
        byte[] supCo = blocks.get(5);

        ok("the close in the document is 107 bytes", closeBytes.length == 107);
        ok("and the supersession is 187", supBytes.length == 187);
        ok("the witness id is the first 8 bytes of SHA-256 over the witness key",
                Arrays.equals(witnessId, Arrays.copyOf(
                        PhaseStatement.sha256(witnessKey), 8)));

        PublicKey authority = PhaseStatement.publicKey(Hashing.hex(authorityKey));
        PublicKey witness = PhaseStatement.publicKey(Hashing.hex(witnessKey));
        ok("THE AUTHORITY'S SIGNATURE OVER THE CLOSE VERIFIES, which is what the block"
                + " could not demonstrate before today",
                verifies(authority, closeBytes, closeSig));
        ok("and over the supersession's own 187 bytes",
                verifies(authority, supBytes, supSig));
        ok("the witness co-signature is over 0x11 || id || the close, and not over the"
                + " close alone", verifies(witness,
                        PhaseStatement.coSignedBytes(witnessId, closeBytes), closeCo)
                        && !verifies(witness, closeBytes, closeCo));
        ok("and the same for the supersession", verifies(witness,
                PhaseStatement.coSignedBytes(witnessId, supBytes), supCo));

        // AND THE BYTES SAY WHAT SECTION 9.1 SAYS THEY DO, which is the half a
        // reader of the document checks first: the phase byte at offset 2.
        ok("the close's phase byte is 0x03 and the supersession's is 0x05",
                closeBytes[2] == 0x03 && supBytes[2] == 0x05);
        ok("both name tree size 14",
                ByteBuffer.wrap(closeBytes, 3, 8).getLong() == 14
                        && ByteBuffer.wrap(supBytes, 3, 8).getLong() == 14);
    }

    /**
     * READ LINE BY LINE, because a document has labels and fences in it.
     *
     * The first version of this read whole paragraphs and rejected each one at
     * its first non-hex character, so it found nothing and the check failed --
     * which is the right failure for an extractor that cannot see its subject,
     * and is why the count is asserted before anything is verified.
     */
    private static byte[] hexAfter(String text, String key) {
        int at = text.indexOf(key);
        if (at < 0) {
            throw new IllegalStateException("docs/PHASE-STATEMENT.md section 9 has no " + key);
        }
        StringBuilder hex = new StringBuilder();
        for (String line : text.substring(at + key.length()).split("\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                if (hex.length() > 0) {
                    break;
                }
                continue;
            }
            if (!isHex(trimmed)) {
                if (hex.length() > 0) {
                    break;
                }
                continue;
            }
            hex.append(trimmed);
        }
        return Hashing.unhex(hex.toString().toLowerCase(java.util.Locale.ROOT));
    }

    /**
     * Every value in sections 9.3 and 9.4, in the order they are written: the
     * close's bytes, its signature, its co-signature, then the same three for
     * the supersession. A run of hex-only LINES is one value; anything else ends
     * it.
     */
    private static List<byte[]> codeBlockHexes(String text) {
        String section = text.substring(text.indexOf("### 9.3"), text.indexOf("### 9.5"));
        List<byte[]> out = new ArrayList<>();
        StringBuilder hex = new StringBuilder();
        for (String line : section.split("\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && isHex(trimmed)) {
                hex.append(trimmed);
                continue;
            }
            if (hex.length() >= 64) {
                out.add(Hashing.unhex(hex.toString().toLowerCase(java.util.Locale.ROOT)));
            }
            hex.setLength(0);
        }
        if (hex.length() >= 64) {
            out.add(Hashing.unhex(hex.toString().toLowerCase(java.util.Locale.ROOT)));
        }
        return out;
    }

    private static boolean isHex(String text) {
        if (text.length() % 2 != 0) {
            return false;
        }
        for (char c : text.toCharArray()) {
            if (Character.digit(c, 16) < 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean verifies(PublicKey key, byte[] bytes, byte[] signature) {
        try {
            java.security.Signature v = java.security.Signature.getInstance("Ed25519");
            v.initVerify(key);
            v.update(bytes);
            return v.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    // ---- fixtures --------------------------------------------------------

    private static PhaseStatement signed(KeyPair authority, long treeSize, Window was,
            Window now, byte[] previous) throws Exception {
        byte[] signature = PhaseStatement.signSupersession(authority.getPrivate(), treeSize,
                root(1), root(2), root(3), was, now, previous);
        return new PhaseStatement(PhaseStatement.Phase.WINDOW_SUPERSEDED, treeSize, root(1),
                root(2), root(3), "commission", authority.getPublic(), signature, List.of(),
                Map.of(), was, now, previous);
    }

    private static PhaseStatement supersession(KeyPair authority, byte[] signature,
            byte[] previous, Window now, long treeSize) {
        return new PhaseStatement(PhaseStatement.Phase.WINDOW_SUPERSEDED, treeSize, root(1),
                root(2), root(3), "commission", authority.getPublic(), signature, List.of(),
                Map.of(), SEALED, now, previous);
    }

    /** A distinct 32-byte value per seed, so a swapped field is visible. */
    private static byte[] root(int seed) {
        byte[] out = new byte[32];
        Arrays.fill(out, (byte) seed);
        return out;
    }

    private static String HexOf(byte[] bytes) {
        return Hashing.hex(bytes);
    }

    private static KeyPair key() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    private static boolean refuses(Runnable work) {
        try {
            work.run();
            return false;
        } catch (IllegalArgumentException | IllegalStateException e) {
            return true;
        }
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL  " + what);
        } else {
            System.out.println("ok    " + what);
        }
    }
}
