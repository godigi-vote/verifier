package lks.evote.witness;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import lks.evote.log.Hashing;
import lks.evote.log.SignedTreeHead;

/**
 * A PHASE STATEMENT: the act of crossing a phase boundary, bound to a TREE SIZE
 * instead of to a moment.
 *
 * README decision 34, closing question 52. The normative description is
 * docs/PHASE-STATEMENT.md as drafted on 2026-11-17; this class is the only
 * implementation of the format and every party uses it -- the authority that
 * signs, the witnesses that co-sign, each service that enforces its own copy,
 * and the outsider in publish/check.
 *
 * ====================================================================
 * WHY IT IS NOT A LEAF, WHICH IS THE DESIGN AND NOT A DETAIL
 * ====================================================================
 *
 * The obvious way to make a transition "an event in the log" is to append it as
 * a leaf. Question 36 decided a leaf is THE SUBMISSION -- ballot, credential,
 * blind_sig, cred_sig -- and the gates, the published record and the archive
 * admission all read it as one. A log with two kinds of leaf makes every one of
 * them ask which kind it is holding, and the voter's confirmation hash stops
 * meaning one thing.
 *
 * So the boundary is bound to a SIZE: "the digital channel closed at tree size
 * N". Then the question that matters,
 *
 *     was this ballot in before the close?
 *
 * is leaf_index &lt; N. AN ORDERING QUESTION, ANSWERABLE BY AN OUTSIDER WITH NO
 * CLOCK AT ALL, which is the property this whole arrangement is for and the one
 * a timestamp cannot give.
 *
 * AND WHAT IT BUYS THAT A CLOCK CANNOT: a bad clock can no longer close the
 * channel or extend it, because the boundary is a statement over a tree size
 * and not a time. A clock still decides WHEN the authority chooses to issue the
 * statement, and that half -- was tree size N reached at the hour the commission
 * declared -- needs the witnesses' own observation times, which do not exist and
 * are docs/OPEN-QUESTIONS.md section 53. NOTHING HERE DEPENDS ON THEM.
 *
 * ====================================================================
 * THE WIRE FORMAT
 * ====================================================================
 *
 * The authority signs, with Ed25519 and its own key:
 *
 *     0x10 || version (1) || phase (1) || treeSize (8, big endian)
 *          || rootHash (32) || election (32) || H(logKey) (32)
 *
 * and a witness co-signs the same bytes under its own prefix:
 *
 *     0x11 || witnessId (8) || the 107 bytes above
 *
 * THE TWO LEADING BYTES ARE LOAD-BEARING, for the reason docs/LOG-SPEC.md
 * section 11.1 gives for its own prefix: a log signs 49 bytes under section 6
 * and a witness co-signs those same 49 bytes, so without a distinct prefix a
 * value made for one role could be offered as another. 0x00 and 0x01 are
 * RFC 6962's leaf and node and 0x01 is also the head's version; section 11.1's
 * co-signature over a HEAD has its own prefix and is free to change it -- that
 * record is question 53's. 0x10 and 0x11 are this format's and nothing else
 * uses them.
 *
 * A WITNESS CO-SIGNS A STATEMENT WITH THE KEY IT ALREADY HAS, AND CoSignature'S
 * FORMAT IS UNTOUCHED AND UNUSED HERE. It is a different signature over different bytes under a
 * different prefix, so question 53's change to the co-signature -- the witness's
 * own observation time -- lands on CoSignature and not here. What the witness
 * checks before co-signing is the one thing it is already equipped to check: it
 * keeps ONE HEAD per log (section 11.2), and a statement that names a tree size
 * and a root it has not seen is refused. So a quorum over a close statement
 * means a quorum had seen EXACTLY that tree and no more of it -- and not one of
 * them had to say what time it was.
 *
 * WHAT A STATEMENT IS NOT EVIDENCE OF. The `authority` field is a NAME, like
 * `origin` in a signed tree head: it is outside the signed bytes and worth
 * nothing on its own. The KEY is the evidence, and only against a key the
 * verifier was given out of band -- which is why every check in CheckStatement
 * that needs one says so when it was not given one.
 */
public record PhaseStatement(
        Phase phase,
        long treeSize,
        byte[] rootHash,
        byte[] election,
        byte[] logKeyHash,
        String authority,
        PublicKey authorityKey,
        byte[] authoritySignature,
        List<Co> coSignatures,
        Map<String, PublicKey> publishedWitnessKeys,
        Window supersededWindow,
        Window extendedWindow,
        byte[] supersedes) {

    /**
     * THE THREE LAST COMPONENTS BELONG TO ONE PHASE AND TO NO OTHER -- question
     * 69's sibling, the supersession built 2026-12-03 from
     * docs/PHASE-STATEMENT.md section 7's five requirements.
     *
     * A statement that carried a window without being a supersession would be a
     * statement whose signed bytes nobody reads, and a supersession that carried
     * none would be an extension that does not say what it extends. Both are
     * refused here rather than at the file, because the signed bytes are built
     * from these fields and a reader cannot tell a missing field from a zero.
     */
    public PhaseStatement {
        boolean supersession = phase == Phase.WINDOW_SUPERSEDED;
        boolean carried = supersededWindow != null || extendedWindow != null
                || supersedes != null;
        if (supersession && (supersededWindow == null || extendedWindow == null
                || supersedes == null)) {
            throw new IllegalArgumentException("a " + Phase.WINDOW_SUPERSEDED.token()
                    + " statement must carry the superseded window, the new one and the"
                    + " hash of what it replaces: section 7's second and fifth requirements");
        }
        if (!supersession && carried) {
            throw new IllegalArgumentException(phase.token() + " does not carry a window:"
                    + " only " + Phase.WINDOW_SUPERSEDED.token() + " does");
        }
        if (supersession) {
            if (supersedes.length != 32) {
                throw new IllegalArgumentException("the hash of the superseded artefact is"
                        + " 32 bytes");
            }
            // THE MONOTONICITY RULE, SECTION 7's THIRD REQUIREMENT, CHECKED
            // WHERE IT NEEDS NO CLOCK. An extension may only move an instant
            // LATER; shortening a window retroactively would invalidate acts
            // already permitted, which is Phase's "the clock does not run
            // backwards" applied to the window itself. The other half of that
            // requirement -- that it may not move an instant ALREADY PAST --
            // needs a clock and therefore cannot live in this type, which is
            // free of one on purpose: it is enforced by the service that applies
            // the statement, against its own clock, and said so there.
            String why = Window.whyNotAnExtension(supersededWindow, extendedWindow);
            if (why != null) {
                throw new IllegalArgumentException(why);
            }
        }
    }

    /**
     * A statement of any phase but a supersession -- which is every call site
     * that existed before 2026-12-03, kept short so the three nulls do not have
     * to be written out at each one.
     */
    public static PhaseStatement of(Phase phase, long treeSize, byte[] rootHash,
            byte[] election, byte[] logKeyHash, String authority, PublicKey authorityKey,
            byte[] authoritySignature, List<Co> coSignatures,
            Map<String, PublicKey> publishedWitnessKeys) {
        return new PhaseStatement(phase, treeSize, rootHash, election, logKeyHash,
                authority, authorityKey, authoritySignature, coSignatures,
                publishedWitnessKeys, null, null, null);
    }

    /**
     * THE SEALED WINDOW, as three instants -- roles/manifest seals exactly these
     * and serves them at /window.
     *
     * MILLISECONDS SINCE THE EPOCH, because that is what the sealed row holds
     * and what a service compares a clock against; the ISO-8601 text lives
     * beside it for a person and is never what is signed.
     *
     * THE ORDER IS A CONSTRAINT AND NOT A CONVENTION, and it is the same one
     * roles/manifest/service/schema.sql states as two CHECKs: issuance opens
     * before casting opens, and casting opens before the digital channel closes.
     * A triple that does not satisfy it is not a window, so it cannot be signed
     * as one.
     */
    public record Window(long issuanceOpensAt, long castingOpensAt, long digitalClosesAt) {

        public Window {
            if (issuanceOpensAt <= 0 || castingOpensAt <= 0 || digitalClosesAt <= 0) {
                throw new IllegalArgumentException("an instant is a positive number of"
                        + " milliseconds since the epoch");
            }
            if (issuanceOpensAt >= castingOpensAt) {
                throw new IllegalArgumentException("issuance must open before casting:"
                        + " a credential obtained Monday is spent Wednesday");
            }
            if (castingOpensAt >= digitalClosesAt) {
                throw new IllegalArgumentException("casting must open before the digital"
                        + " channel closes");
            }
        }

        /**
         * Why this pair is not an extension, or null when it is one -- section
         * 7's monotonicity rule, and the whole of it that needs no clock.
         *
         * AN EXTENSION MOVES AT LEAST ONE INSTANT LATER AND NONE EARLIER. Moving
         * nothing is refused too: a supersession that changes no instant is a
         * link in the chain with no content, and accepting one would let an
         * authority lengthen the chain without saying anything -- which is a
         * replay surface rather than an act.
         */
        public static String whyNotAnExtension(Window was, Window now) {
            if (now.issuanceOpensAt < was.issuanceOpensAt) {
                return "an extension may not move issuance_opens_at EARLIER: " + was
                        + " to " + now;
            }
            if (now.castingOpensAt < was.castingOpensAt) {
                return "an extension may not move casting_opens_at EARLIER: " + was
                        + " to " + now;
            }
            if (now.digitalClosesAt < was.digitalClosesAt) {
                return "an extension may not move digital_closes_at EARLIER: " + was
                        + " to " + now
                        + " -- shortening a window retroactively invalidates acts already"
                        + " permitted";
            }
            if (now.equals(was)) {
                return "a supersession that moves no instant is not an extension: it would"
                        + " be a link in the chain with no content";
            }
            return null;
        }

        /** Whether this instant has already passed, against a clock the CALLER owns. */
        public boolean anyInstantAtOrBefore(long nowMillis) {
            return issuanceOpensAt <= nowMillis || castingOpensAt <= nowMillis
                    || digitalClosesAt <= nowMillis;
        }

        @Override
        public String toString() {
            return "[" + issuanceOpensAt + " " + castingOpensAt + " " + digitalClosesAt + "]";
        }
    }

    /**
     * ONE WITNESS'S CO-SIGNATURE OVER A STATEMENT, AND IT IS NOT A CoSignature.
     *
     * The identifier is the same party's identifier -- CoSignature.identifierOf,
     * the first eight bytes of SHA-256 over the witness's public key, so a
     * client shipped one witness list counts the same witnesses here as it does
     * over a head. THE PAIR IS THIS FORMAT'S OWN, deliberately:
     * docs/LOG-SPEC.md section 11.1's co-signature is question 53's to change --
     * a witness's own observation TIME belongs in it and is being added there --
     * and a statement that reused that record would inherit the change by
     * accident. A head's co-signature and a statement's are different bytes
     * under different prefixes and they are kept apart in the types too.
     */
    public record Co(byte[] witnessId, byte[] signature) {

        public String id() {
            return HexFormat.of().formatHex(witnessId);
        }
    }

    /** The authority's prefix. */
    public static final byte AUTHORITY_PREFIX = 0x10;
    /** A witness's prefix over a statement -- never over a head. */
    public static final byte WITNESS_PREFIX = 0x11;
    public static final byte VERSION = 0x01;
    public static final int SIGNED_LENGTH = 1 + 1 + 1 + 8 + 32 + 32 + 32;
    /**
     * A SUPERSESSION'S SIGNED BYTES ARE LONGER, and the phase code is what says
     * so -- built 2026-12-03.
     *
     *     0x10 || version || phase || treeSize (8) || rootHash (32)
     *          || election (32) || H(logKey) (32)
     *          || superseded window (3 x 8) || new window (3 x 8)
     *          || supersedes (32)
     *
     * 187 bytes. THE PHASE IS AT A FIXED OFFSET BEFORE EVERY VARIABLE PART --
     * byte 2 -- so a reader reads the phase and then knows the exact length,
     * which is the property that lets one format carry two layouts. A reader
     * that assumed 107 would verify nothing: Ed25519 is over the whole bytes, so
     * a short read fails the signature rather than accepting a truncation.
     */
    public static final int SUPERSESSION_LENGTH = SIGNED_LENGTH + 6 * 8 + 32;

    /** How many bytes this phase's statement is, which the phase code decides. */
    public static int signedLengthFor(Phase phase) {
        return phase == Phase.WINDOW_SUPERSEDED ? SUPERSESSION_LENGTH : SIGNED_LENGTH;
    }

    /**
     * The transitions, and WHICH OF THEM CAN BE BOUND TO AN ORDERING AT ALL --
     * which is the honest asymmetry in decision 34 and is stated here rather
     * than discovered by somebody writing the next one.
     *
     * A CLOSE HAS A HISTORY AND AN OPENING DOES NOT. "The digital channel closed
     * at tree size N" is checkable by anybody holding the log: the tree has N
     * leaves and the close names them. "Casting opened" has nothing behind it --
     * the tree is empty before the first ballot and tree size 0 is the same value
     * on both sides of the boundary, so a statement about an opening would carry
     * no ordering and would be a timestamp wearing a tree size. THE OPENINGS ARE
     * THEREFORE THE SEALED WINDOW'S (roles/manifest) AND THE CLOSES ARE
     * STATEMENTS', and the two reserved codes below exist so that nobody later
     * numbers something else into them.
     */
    public enum Phase {
        /** RESERVED, and not expressible as an ordering: see the note above. */
        ISSUANCE_OPENED(0x01, false),
        /** RESERVED, for the same reason. The sealed window is where it lives. */
        CASTING_OPENED(0x02, false),
        /**
         * The digital channel closed at tree size N. WITNESSED: a quorum that
         * had each seen exactly that tree co-signs it.
         */
        DIGITAL_CLOSED(0x03, true),
        /**
         * Every channel closed -- the IN-PERSON close, which no log of ours
         * observes. It is a signed statement from the commission and nothing
         * more: see the note on witnessed() below.
         */
        IN_PERSON_CLOSED(0x04, false),
        /**
         * The act a sealed window cannot perform: a commission extending the
         * hours. BUILT 2026-12-03, from docs/PHASE-STATEMENT.md section 7's five
         * requirements, which were written so that whoever implemented it would
         * not have to invent it.
         *
         * A sealed window cannot be edited -- that is what sealing it is for --
         * so an extension is a NEW signed statement that supersedes it, and each
         * service enforces the latest one it can verify.
         *
         * WITNESSED, AND WHAT A QUORUM MEANS HERE IS WEAKER THAN A CLOSE'S, which
         * section 7 says in those words. An extension is about the FUTURE, so it
         * has no ordering of its own; what a witness can attest is the tree it
         * held when the extension was issued. So a quorum says *this extension
         * was issued no earlier than tree size N* -- a lower bound on the
         * statement's position in the log's history, and not the "a quorum had
         * each seen exactly this tree and no more of it" that makes a close
         * checkable by anybody holding the log.
         */
        WINDOW_SUPERSEDED(0x05, true);

        private final byte code;
        private final boolean witnessed;

        Phase(int code, boolean witnessed) {
            this.code = (byte) code;
            this.witnessed = witnessed;
        }

        public byte code() {
            return code;
        }

        /**
         * Whether a QUORUM is part of what makes this transition agreed.
         *
         * TRUE FOR THE DIGITAL CLOSE AND, SINCE 2026-12-03, FOR A SUPERSESSION --
         * and what the two quorums MEAN is not the same thing, which the phase's
         * own comment above states: a close's quorum had each seen exactly that
         * tree, a supersession's bounds the statement from below. This flag
         * decides only whether a quorum is demanded at all.
         *
         * FALSE for the two reserved openings and for the in-person close, and
         * that reason is conduct and not mechanism. No log of ours sees a polling
         * station shut, so there is
         * nothing for a witness to have observed and a co-signature over an
         * in-person close would be three parties attesting a fact none of them
         * saw. README decision 21's rule that no digital result may be published
         * before every channel closes therefore rests on a SIGNED STATEMENT FROM
         * THE COMMISSION -- a human act, attested, verifiable as to authorship
         * and nothing else. This flag is what stops a verifier from quietly
         * demanding a quorum it cannot honestly get, and what makes it print the
         * limit instead.
         */
        public boolean witnessed() {
            return witnessed;
        }

        public String token() {
            return name().toLowerCase(Locale.ROOT);
        }

        public static Phase of(String token) {
            for (Phase phase : values()) {
                if (phase.token().equals(token)) {
                    return phase;
                }
            }
            throw new IllegalArgumentException("no such phase: " + token);
        }
    }

    /** The bytes the authority signs. */
    public static byte[] signedBytes(Phase phase, long treeSize, byte[] rootHash,
            byte[] election, byte[] logKeyHash) {
        if (phase == Phase.WINDOW_SUPERSEDED) {
            // NOT BY THIS ENTRY POINT, because a supersession's bytes carry four
            // more things and a caller reaching this one has forgotten them. The
            // alternative -- signing the short form under 0x05 -- would be a
            // statement that claims to extend a window and names none.
            throw new IllegalArgumentException(Phase.WINDOW_SUPERSEDED.token()
                    + " has its own layout: use supersessionBytes");
        }
        if (rootHash.length != 32 || election.length != 32 || logKeyHash.length != 32) {
            throw new IllegalArgumentException("a statement commits to three 32-byte values");
        }
        return ByteBuffer.allocate(SIGNED_LENGTH)
                .put(AUTHORITY_PREFIX)
                .put(VERSION)
                .put(phase.code())
                .putLong(treeSize)
                .put(rootHash)
                .put(election)
                .put(logKeyHash)
                .array();
    }

    public byte[] signedBytes() {
        return phase == Phase.WINDOW_SUPERSEDED
                ? supersessionBytes(treeSize, rootHash, election, logKeyHash,
                        supersededWindow, extendedWindow, supersedes)
                : signedBytes(phase, treeSize, rootHash, election, logKeyHash);
    }

    /**
     * A SUPERSESSION'S SIGNED BYTES -- section 7's five requirements, in order.
     *
     * The section 2 bindings are unchanged and carry the same meaning: `election`
     * is the sealed manifest hash, so an extension cannot be replayed into
     * another election, and H(logKey) makes it about one log's tree.
     *
     * BOTH WINDOWS, so a reader sees WHAT MOVED and not only what is now true.
     * The superseded triple is in the signed bytes for that reason alone: a
     * statement carrying only the new hours would leave a reader unable to tell
     * an extension from a replacement of something they never held.
     *
     * THE TREE SIZE, because an extension is about the future and has no
     * ordering of its own. It is the tree the authority held when it issued the
     * statement, and a quorum over it bounds the statement from below.
     *
     * AND `supersedes`, THE CHAIN: the hash of the artefact this replaces --
     * SHA-256 over the sealed window's declared bytes for the first extension,
     * and over the previous statement's signed bytes for each one after it. The
     * two preimages cannot be confused, because a statement's bytes begin with
     * 0x10 and a declared window is the text roles/manifest sealed. Two
     * unrelated extensions of one window is the failure this prevents, and
     * {@link #effectiveWindow} is where that prevention is enforced.
     */
    public static byte[] supersessionBytes(long treeSize, byte[] rootHash, byte[] election,
            byte[] logKeyHash, Window was, Window now, byte[] supersedes) {
        if (rootHash.length != 32 || election.length != 32 || logKeyHash.length != 32
                || supersedes.length != 32) {
            throw new IllegalArgumentException("a supersession commits to four 32-byte values");
        }
        return ByteBuffer.allocate(SUPERSESSION_LENGTH)
                .put(AUTHORITY_PREFIX)
                .put(VERSION)
                .put(Phase.WINDOW_SUPERSEDED.code())
                .putLong(treeSize)
                .put(rootHash)
                .put(election)
                .put(logKeyHash)
                .putLong(was.issuanceOpensAt())
                .putLong(was.castingOpensAt())
                .putLong(was.digitalClosesAt())
                .putLong(now.issuanceOpensAt())
                .putLong(now.castingOpensAt())
                .putLong(now.digitalClosesAt())
                .put(supersedes)
                .array();
    }

    /** The bytes one witness co-signs. Never the bytes the authority signed. */
    public static byte[] coSignedBytes(byte[] witnessId, byte[] statementBytes) {
        // SIZED TO THE BYTES IT IS GIVEN, not to a constant: a supersession is
        // 187 bytes and a close is 107, and this was SIGNED_LENGTH until
        // 2026-12-03 -- which would have thrown on the longer one rather than
        // silently truncating it, but only because ByteBuffer is strict.
        return ByteBuffer.allocate(1 + CoSignature.ID_LENGTH + statementBytes.length)
                .put(WITNESS_PREFIX)
                .put(witnessId)
                .put(statementBytes)
                .array();
    }

    /** H(X.509 public key): which log's tree size this statement is about. */
    public static byte[] keyHash(PublicKey key) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(key.getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is mandatory in every JRE", e);
        }
    }

    public static byte[] sign(PrivateKey authorityKey, Phase phase, long treeSize,
            byte[] rootHash, byte[] election, byte[] logKeyHash)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(SignedTreeHead.ALGORITHM);
        signer.initSign(authorityKey);
        signer.update(signedBytes(phase, treeSize, rootHash, election, logKeyHash));
        return signer.sign();
    }

    /** The authority's signature over a supersession's own 187 bytes. */
    public static byte[] signSupersession(PrivateKey authorityKey, long treeSize,
            byte[] rootHash, byte[] election, byte[] logKeyHash, Window was, Window now,
            byte[] supersedes) throws GeneralSecurityException {
        String why = Window.whyNotAnExtension(was, now);
        if (why != null) {
            // REFUSED BEFORE IT IS SIGNED, because a signature over a
            // non-extension is a thing that exists afterwards: every reader
            // would have to refuse it, and the one that did not would apply it.
            throw new IllegalArgumentException(why);
        }
        Signature signer = Signature.getInstance(SignedTreeHead.ALGORITHM);
        signer.initSign(authorityKey);
        signer.update(supersessionBytes(treeSize, rootHash, election, logKeyHash,
                was, now, supersedes));
        return signer.sign();
    }

    /**
     * THE EFFECTIVE WINDOW: the sealed one, with every verified supersession
     * applied in chain order -- section 7's "a service enforces the latest it
     * can verify", and the one place the chain's shape is enforced.
     *
     * WHAT IT REFUSES, and each refusal is a failure somebody would otherwise
     * have to notice:
     *
     *   A FORK -- two statements naming one predecessor. Section 7's "two
     *   unrelated extensions of one window is the failure this prevents": once a
     *   link is taken, a second statement claiming the same predecessor is not a
     *   later extension, it is a RIVAL one, and a service that applied either
     *   would be choosing between two signed acts. Both are kept, because the
     *   pair is the only evidence that it happened -- the same stance a witness
     *   takes over two heads of one size.
     *
     *   A GAP -- a statement whose predecessor nobody holds. An extension of an
     *   artefact this service has never seen cannot be applied: what it says
     *   moved is not what this service's window says is true.
     *
     *   AND A TREE SIZE THAT GOES BACKWARDS along the chain, which would be a
     *   later extension issued at an earlier point in the log's history than the
     *   one it supersedes. The chain is an order; the tree sizes it names must be
     *   one too.
     *
     * NO CLOCK IS CONSULTED HERE and none can be: whether an instant has already
     * passed is the applying service's question, against its own clock, and this
     * method's answer is the same for every reader at every moment -- which is
     * what makes it checkable by an outsider at all.
     *
     * @param sealed     the window roles/manifest sealed
     * @param sealedHash SHA-256 over the sealed window's declared bytes
     * @param offered    verified supersessions, in any order
     */
    public static Window effectiveWindow(Window sealed, byte[] sealedHash,
            List<PhaseStatement> offered) {
        Map<String, PhaseStatement> byPredecessor = new LinkedHashMap<>();
        for (PhaseStatement statement : offered) {
            if (statement.phase() != Phase.WINDOW_SUPERSEDED) {
                throw new IllegalArgumentException("only a "
                        + Phase.WINDOW_SUPERSEDED.token() + " statement supersedes a window,"
                        + " and this one is " + statement.phase().token());
            }
            String key = HexFormat.of().formatHex(statement.supersedes());
            PhaseStatement already = byPredecessor.put(key, statement);
            if (already != null) {
                throw new IllegalArgumentException("TWO STATEMENTS SUPERSEDE THE SAME"
                        + " ARTEFACT " + key + ": one moves it to " + already.extendedWindow()
                        + " and the other to " + statement.extendedWindow()
                        + ". These are RIVAL extensions and not a chain -- keep both, because"
                        + " the pair is the only evidence this happened, and apply neither.");
            }
        }
        Window window = sealed;
        byte[] held = sealedHash;
        long treeSize = -1;
        int applied = 0;
        while (true) {
            PhaseStatement next = byPredecessor.remove(HexFormat.of().formatHex(held));
            if (next == null) {
                break;
            }
            if (!next.supersededWindow().equals(window)) {
                throw new IllegalArgumentException("a supersession names " + held.length
                        + "-byte predecessor " + HexFormat.of().formatHex(held)
                        + " and says it superseded " + next.supersededWindow()
                        + " where this reader holds " + window
                        + ": the hash matches an artefact whose contents do not");
            }
            if (next.treeSize() < treeSize) {
                throw new IllegalArgumentException("a later supersession names tree size "
                        + next.treeSize() + " where the one it follows named " + treeSize
                        + ": the chain is an order and the tree sizes it names must be one too");
            }
            treeSize = next.treeSize();
            window = next.extendedWindow();
            held = sha256(next.signedBytes());
            applied++;
        }
        if (!byPredecessor.isEmpty()) {
            throw new IllegalArgumentException(byPredecessor.size() + " supersession(s) name"
                    + " a predecessor this reader does not hold: "
                    + String.join(", ", byPredecessor.keySet())
                    + ". An extension of an artefact nobody here has seen cannot be applied,"
                    + " because what it says moved is not what this window says is true.");
        }
        return window;
    }

    /** SHA-256, which is what the chain's links are. */
    public static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is mandatory in every JRE", e);
        }
    }

    /**
     * One witness's co-signature over this statement, with the key it already
     * has. The identifier is CoSignature's -- the first eight bytes of SHA-256
     * over the witness's public key -- so a witness that co-signs a head and a
     * witness that co-signs a statement are the same party to a client that was
     * shipped one witness list.
     */
    public static Co coSign(PrivateKey witnessKey, byte[] witnessId,
            PhaseStatement statement) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(SignedTreeHead.ALGORITHM);
        signer.initSign(witnessKey);
        signer.update(coSignedBytes(witnessId, statement.signedBytes()));
        return new Co(witnessId, signer.sign());
    }

    /** Authorship: did the key in this statement sign these bytes? */
    public boolean verifyAuthority() {
        return verifyAuthority(authorityKey);
    }

    /**
     * Authorship under a key the verifier was GIVEN, which is the only form of
     * this check that is worth anything -- the same distinction the published
     * head's `origin` field has.
     */
    public boolean verifyAuthority(PublicKey key) {
        try {
            Signature verifier = Signature.getInstance(SignedTreeHead.ALGORITHM);
            verifier.initVerify(key);
            verifier.update(signedBytes());
            return verifier.verify(authoritySignature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public boolean verifyCoSignature(Co co, PublicKey witnessKey) {
        try {
            if (!Arrays.equals(co.witnessId(), CoSignature.identifierOf(witnessKey))) {
                return false;
            }
            Signature verifier = Signature.getInstance(SignedTreeHead.ALGORITHM);
            verifier.initVerify(witnessKey);
            verifier.update(coSignedBytes(co.witnessId(), signedBytes()));
            return verifier.verify(co.signature());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * How many DISTINCT witnesses THE CALLER WAS SHIPPED WITH have co-signed.
     *
     * The witness list and the threshold are the client's and never the log's or
     * the authority's -- docs/LOG-SPEC.md section 11.3, and the reason is the
     * same here: an authority that chose which witnesses count could agree a
     * close with itself.
     */
    public int validCoSignatures(Map<String, PublicKey> known) {
        Set<String> distinct = new HashSet<>();
        for (Co co : coSignatures) {
            PublicKey key = known.get(co.id());
            if (key != null && verifyCoSignature(co, key)) {
                distinct.add(co.id());
            }
        }
        return distinct.size();
    }

    /** The whole admission for one statement, in one place. */
    public boolean acceptable(PublicKey expectedAuthorityKey, Map<String, PublicKey> known,
            int quorum) {
        if (!verifyAuthority(expectedAuthorityKey)) {
            return false;
        }
        if (!phase.witnessed()) {
            return true;
        }
        return validCoSignatures(known) >= quorum;
    }

    /** Is this leaf index before the boundary this statement names? */
    public boolean before(long leafIndex) {
        return leafIndex < treeSize;
    }

    // ------------------------------------------------------------- the file
    /**
     * The published form: the same plain-text, one-key-per-line shape every
     * other published artifact in this repository uses, so a third party needs
     * no parser of ours and no library of ours.
     */
    public String render(String note) {
        StringBuilder sb = new StringBuilder();
        sb.append("# A PHASE STATEMENT -- README decision 34, closing question 52.\n");
        sb.append("# The boundary is a TREE SIZE and not a moment: was this ballot in\n");
        sb.append("# before the close is leaf_index < tree_size, which an outsider\n");
        sb.append("# answers with no clock at all. The format is docs/PHASE-STATEMENT.md.\n");
        if (note != null && !note.isEmpty()) {
            for (String line : note.split("\n")) {
                sb.append("# ").append(line).append('\n');
            }
        }
        sb.append("phase_statement     ").append(VERSION).append('\n');
        sb.append("phase               ").append(phase.token()).append('\n');
        sb.append("election            ").append(hex(election)).append('\n');
        sb.append("tree_size           ").append(treeSize).append('\n');
        sb.append("root_hash           ").append(hex(rootHash)).append('\n');
        sb.append("log_key_hash        ").append(hex(logKeyHash)).append('\n');
        if (phase == Phase.WINDOW_SUPERSEDED) {
            // THE TWO WINDOWS AND THE CHAIN, in the signed bytes and therefore in
            // the file: three instants each, in milliseconds, exactly as the
            // sealed row holds them. A reader sees WHAT MOVED and not only what
            // is now true, which is section 7's second requirement.
            sb.append("window_was          ").append(triple(supersededWindow)).append('\n');
            sb.append("window_now          ").append(triple(extendedWindow)).append('\n');
            sb.append("supersedes          ").append(hex(supersedes)).append('\n');
        }
        sb.append("authority           ").append(authority).append('\n');
        sb.append("authority_key       ").append(hex(authorityKey.getEncoded())).append('\n');
        sb.append("authority_signature ").append(hex(authoritySignature)).append('\n');
        for (Co co : coSignatures) {
            sb.append("witness             ").append(co.id().toUpperCase(Locale.ROOT))
                    .append(' ').append(hex(co.signature())).append('\n');
            PublicKey key = publishedWitnessKeys.get(co.id());
            if (key != null) {
                sb.append("witness_key         ").append(co.id().toUpperCase(Locale.ROOT))
                        .append(' ').append(hex(key.getEncoded())).append('\n');
            }
        }
        if (phase == Phase.WINDOW_SUPERSEDED) {
            sb.append("# WHAT THE QUORUM ABOVE MEANS HERE IS WEAKER THAN A CLOSE'S, and\n");
            sb.append("# section 7 says so in those words. An extension is about the\n");
            sb.append("# FUTURE and has no ordering of its own, so what these witnesses\n");
            sb.append("# attest is the tree they held: this extension was issued NO\n");
            sb.append("# EARLIER THAN tree size ").append(treeSize).append(".\n");
            sb.append("# `supersedes` IS THE CHAIN: SHA-256 over the artefact this\n");
            sb.append("# replaces -- the sealed window's declared bytes for a first\n");
            sb.append("# extension, this format's 187 signed bytes for each one after.\n");
            sb.append("# Two statements naming one predecessor are RIVAL extensions and\n");
            sb.append("# not a chain: keep both and apply neither.\n");
            sb.append("# AND AN INSTANT ALREADY PAST MAY NOT BE MOVED. That half needs a\n");
            sb.append("# clock, so it is the applying service's check and not this file's.\n");
        }
        if (!phase.witnessed()) {
            sb.append("# NO QUORUM, AND NOT A MISSING ONE. No log of ours observes this\n");
            sb.append("# event, so there is nothing for a witness to have seen and a\n");
            sb.append("# co-signature here would attest a fact nobody attested. What this\n");
            sb.append("# statement establishes is AUTHORSHIP: the commission said it.\n");
            sb.append("# README decision 21's publication rule rests on that, as conduct.\n");
        }
        sb.append("# `authority` ABOVE IS A NAME AND NOT EVIDENCE: it is outside the\n");
        sb.append("# signed bytes. The KEY is the evidence, and only against a key you\n");
        sb.append("# fetched yourself. The witnesses' threshold and list are YOURS.\n");
        return sb.toString();
    }

    private static String hex(byte[] bytes) {
        return Hashing.hex(bytes).toUpperCase(Locale.ROOT);
    }

    /** Three instants, space-separated, in the order the signed bytes carry them. */
    private static String triple(Window window) {
        return window.issuanceOpensAt() + " " + window.castingOpensAt() + " "
                + window.digitalClosesAt();
    }

    /** The same, read back -- and REFUSING anything that is not three numbers. */
    private static Window windowOf(String text, String key) {
        String[] part = text.trim().split("\\s+");
        if (part.length != 3) {
            throw new IllegalStateException(key + " must be three instants in milliseconds,"
                    + " and this one has " + part.length + ": a window with a missing"
                    + " instant is not a window");
        }
        return new Window(Long.parseLong(part[0]), Long.parseLong(part[1]),
                Long.parseLong(part[2]));
    }

    // ------------------------------------------------------------- reading
    /** key -&gt; every value for it, over this repository's plain-text shape. */
    public static Map<String, List<String>> fields(Path file) throws IOException {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            String[] part = trimmed.split("\\s+", 2);
            out.computeIfAbsent(part[0], k -> new ArrayList<>())
                    .add(part.length > 1 ? part[1].trim() : "");
        }
        return out;
    }

    private static String one(Map<String, List<String>> fields, String key) {
        List<String> values = fields.get(key);
        if (values == null || values.isEmpty()) {
            // A FIELD THE SIGNATURE COVERS CANNOT BE GUESSED, and a statement
            // this program cannot parse is a statement it has not checked.
            throw new IllegalStateException("the phase statement has no " + key);
        }
        return values.get(0);
    }

    /** A published X.509 key, hex or base64 -- the only decoding here. */
    public static PublicKey publicKey(String encoded) throws GeneralSecurityException {
        String clean = encoded.trim();
        byte[] der = clean.matches("(?i)[0-9a-f]+") && clean.length() % 2 == 0
                ? Hashing.unhex(clean)
                : Base64.getDecoder().decode(clean);
        return KeyFactory.getInstance(SignedTreeHead.ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(der));
    }

    public static PhaseStatement parse(Path file) throws IOException, GeneralSecurityException {
        return parse(fields(file));
    }

    public static PhaseStatement parse(Map<String, List<String>> f)
            throws GeneralSecurityException {
        long version = Long.parseLong(one(f, "phase_statement"));
        if (version != VERSION) {
            throw new IllegalStateException("phase statement version " + version
                    + " is not this one (" + VERSION + "): refusing to read it as if it were");
        }
        Map<String, PublicKey> known = new LinkedHashMap<>();
        for (String entry : f.getOrDefault("witness_key", List.of())) {
            String[] part = entry.split("\\s+");
            known.put(part[0].toLowerCase(Locale.ROOT), publicKey(part[1]));
        }
        List<Co> coSignatures = new ArrayList<>();
        for (String entry : f.getOrDefault("witness", List.of())) {
            String[] part = entry.split("\\s+");
            coSignatures.add(new Co(Hashing.unhex(part[0].toLowerCase(Locale.ROOT)),
                    Hashing.unhex(part[1].toLowerCase(Locale.ROOT))));
        }
        Phase phase = Phase.of(one(f, "phase"));
        // THE THREE SUPERSESSION KEYS ARE REQUIRED BY ONE PHASE AND REFUSED FOR
        // EVERY OTHER, in both directions. A close carrying a window would be a
        // file whose extra lines sit OUTSIDE the signed bytes and are therefore
        // evidence of nothing -- the mistake `authority` is annotated against --
        // and a supersession missing one cannot be read at all.
        boolean supersession = phase == Phase.WINDOW_SUPERSEDED;
        boolean present = f.containsKey("window_was") || f.containsKey("window_now")
                || f.containsKey("supersedes");
        if (!supersession && present) {
            throw new IllegalStateException(phase.token() + " carries no window, and this"
                    + " file has one: its extra lines would be outside the signed bytes");
        }
        Window was = null;
        Window now = null;
        byte[] supersedes = null;
        if (supersession) {
            was = windowOf(one(f, "window_was"), "window_was");
            now = windowOf(one(f, "window_now"), "window_now");
            supersedes = Hashing.unhex(one(f, "supersedes").toLowerCase(Locale.ROOT));
        }
        return new PhaseStatement(
                phase,
                Long.parseLong(one(f, "tree_size")),
                Hashing.unhex(one(f, "root_hash").toLowerCase(Locale.ROOT)),
                Hashing.unhex(one(f, "election").toLowerCase(Locale.ROOT)),
                Hashing.unhex(one(f, "log_key_hash").toLowerCase(Locale.ROOT)),
                one(f, "authority"),
                publicKey(one(f, "authority_key")),
                Hashing.unhex(one(f, "authority_signature").toLowerCase(Locale.ROOT)),
                coSignatures,
                known,
                was,
                now,
                supersedes);
    }

    /**
     * The keys that SHIP, read from one provisioned file.
     *
     * docs/THE-CAMPUS-RUN.md section 6.1's invariant: a client checks keys that
     * ship with it. A verifier that read the authority's key out of the
     * statement it is checking would be asking the statement to vouch for
     * itself, so every binding check in CheckStatement needs this file -- and
     * says so, loudly, when it was not given one.
     */
    public record Trust(PublicKey authorityKey, Map<String, PublicKey> witnessKeys,
            byte[] election, PublicKey logKey) {

        public static Trust read(Path file) throws IOException, GeneralSecurityException {
            Map<String, List<String>> f = fields(file);
            Map<String, PublicKey> witnesses = new LinkedHashMap<>();
            for (String entry : f.getOrDefault("witness_key", List.of())) {
                String[] part = entry.split("\\s+");
                witnesses.put(part[0].toLowerCase(Locale.ROOT), publicKey(part[1]));
            }
            List<String> authority = f.get("authority_key");
            List<String> election = f.get("election");
            List<String> logKey = f.get("log_key");
            return new Trust(
                    authority == null || authority.isEmpty() ? null
                            : publicKey(authority.get(0)),
                    witnesses,
                    election == null || election.isEmpty() ? null
                            : Hashing.unhex(election.get(0).toLowerCase(Locale.ROOT)),
                    logKey == null || logKey.isEmpty() ? null : publicKey(logKey.get(0)));
        }
    }
}
