package lks.evote.witness;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import lks.evote.log.Hashing;
import lks.evote.log.SignedTreeHead;

/**
 * THE ENROLMENT: docs/LOG-SPEC.md section 11.6, README decision 37, 2026-11-17.
 *
 * All five witnesses enrol BEFORE THE WINDOW OPENS, over a statement that names
 * TREE SIZE 0 AND THE EMPTY ROOT.
 *
 * IT DATES ITSELF BY ORDERING, AND THAT IS THE POINT. A witness refuses a
 * statement about a tree it does not hold (section 11.2), so once a witness has
 * seen one ballot IT CAN NEVER CO-SIGN AN ENROLMENT AT TREE 0 -- Witness.enrol
 * refuses it by name. Five co-signatures over tree 0 therefore prove those
 * witnesses were present BEFORE THE FIRST BALLOT EXISTED, with no clock
 * involved at all. This is the single exception to decision 34's asymmetry: an
 * opening has no history, but "the witnesses were here before anything
 * happened" does have one.
 *
 * ALL FIVE, NOT A QUORUM OF THREE. Five exist so that two may drop and still
 * leave the quorum; enrolling three spends that margin before anything happens,
 * and the first drop would then take every head below what any client accepts.
 *
 * THE BYTES. The statement is section 6's own 49-byte layout with treeSize = 0
 * and rootHash = H() -- the root of the empty tree -- signed by the log:
 *
 *     0x01 || 0 (8) || timestampMillis (8) || H() (32)
 *
 * SO IT CAN NEVER BE OFFERED AS A HEAD, and nothing had to be invented to make
 * that true: section 6 already requires every verifier to REJECT a head whose
 * treeSize is 0, and SignedTreeHead's constructor refuses to build one. The
 * statement is the one artefact in this project that is deliberately outside
 * the type that carries heads.
 *
 * A witness co-signs it under ITS OWN PREFIX:
 *
 *     0x04 || witnessId (8) || observedAtMillis (8) || the 49 statement bytes
 *
 * 0x04 and not 0x03 because the CLAIM IS DIFFERENT. A 0x03 co-signature says "I
 * saw this tree"; a 0x04 one says "I hold no head, and this is the clock I am
 * starting from". Reusing 0x03 would have been safe by accident -- every
 * verifier rejects treeSize 0 -- and domain separation in this project is never
 * left to accident (CoSignature, PhaseStatement sections 0x10/0x11).
 *
 * THE SPREAD IS RECORDED AND NOTHING IS REFUSED ON IT. See
 * {@link #spreadMillis}, which is where the cost is named rather than hidden.
 */
public record Enrolment(long timestampMillis, byte[] rootHash, byte[] signature) {

    /** The tree the statement names. Zero, and that is what dates it. */
    public static final long TREE_SIZE = 0L;

    /** The witness's co-signature prefix. Not 0x03: a different claim. */
    public static final byte CO_VERSION = 0x04;

    public static final int STATEMENT_LENGTH = SignedTreeHead.SIGNED_LENGTH;

    public Enrolment {
        if (rootHash == null || rootHash.length != Hashing.HASH_LENGTH) {
            throw new IllegalArgumentException("a root hash is "
                    + Hashing.HASH_LENGTH + " bytes");
        }
        rootHash = rootHash.clone();
        signature = signature == null ? null : signature.clone();
    }

    /**
     * Section 6's 49 bytes, with treeSize 0 and the empty root.
     *
     * ASKED OF log/ AND NOT BUILT HERE, so there is ONE implementation of the
     * layout: the log signs these bytes (SignedTreeHead.signEmptyTree) and a
     * witness verifies them, and two copies of a byte layout is two chances to
     * disagree about it. The root this record carries is checked against the
     * empty root in verify(), so a statement naming any other root is refused
     * rather than silently re-rooted here.
     */
    public byte[] statementBytes() {
        return SignedTreeHead.emptyTreeBytes(timestampMillis);
    }

    /**
     * The log signs the enrolment statement, because it is the log's own tree
     * that is being named as empty. A witness checks this signature before it
     * records a baseline: a baseline taken from a statement nobody signed would
     * let whoever offered it choose the witness's starting offset.
     */
    public static Enrolment sign(long timestampMillis, PrivateKey logKey)
            throws GeneralSecurityException {
        return new Enrolment(timestampMillis, Hashing.emptyRoot(),
                SignedTreeHead.signEmptyTree(timestampMillis, logKey));
    }

    public boolean verify(PublicKey logKey) {
        if (signature == null || !MessageDigest.isEqual(rootHash, Hashing.emptyRoot())) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance(SignedTreeHead.ALGORITHM);
            verifier.initVerify(logKey);
            verifier.update(statementBytes());
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** One witness's enrolment: its identifier, its own clock, its signature. */
    public record Co(byte[] witnessId, long observedAtMillis, byte[] signature) {

        public String id() {
            return java.util.HexFormat.of().formatHex(witnessId);
        }
    }

    public byte[] coSignedBytes(byte[] witnessId, long observedAtMillis) {
        ByteBuffer buffer = ByteBuffer.allocate(
                1 + CoSignature.ID_LENGTH + Long.BYTES + STATEMENT_LENGTH);
        buffer.put(CO_VERSION);
        buffer.put(witnessId);
        buffer.putLong(observedAtMillis);
        buffer.put(statementBytes());
        return buffer.array();
    }

    public Co coSign(PrivateKey witnessKey, byte[] witnessId, long observedAtMillis)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(SignedTreeHead.ALGORITHM);
        signer.initSign(witnessKey);
        signer.update(coSignedBytes(witnessId, observedAtMillis));
        return new Co(witnessId, observedAtMillis, signer.sign());
    }

    public boolean verifyCo(Co co, PublicKey witnessKey) {
        try {
            if (!Arrays.equals(co.witnessId(), CoSignature.identifierOf(witnessKey))) {
                return false;
            }
            Signature verifier = Signature.getInstance(SignedTreeHead.ALGORITHM);
            verifier.initVerify(witnessKey);
            verifier.update(coSignedBytes(co.witnessId(), co.observedAtMillis()));
            return verifier.verify(co.signature());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * THE BASELINE this witness will be held to for the rest of the window:
     * {@code observed - statement.timestamp}, section 11.5. Derived from the
     * published bytes rather than published as its own number, so nobody has to
     * be trusted to have subtracted correctly.
     */
    public long baselineOffsetMillis(Co co) {
        return co.observedAtMillis() - timestampMillis;
    }

    /** The distinct witnesses the holder of these keys can actually count. */
    public int validCoSignatures(List<Co> coSignatures, Map<String, PublicKey> known) {
        Set<String> distinct = new HashSet<>();
        for (Co co : coSignatures) {
            PublicKey key = known.get(co.id());
            if (key != null && verifyCo(co, key)) {
                distinct.add(co.id());
            }
        }
        return distinct.size();
    }

    /**
     * ENROLMENT IS ALL OF THEM, NOT A QUORUM -- section 11.6. The number is
     * still the verifier's and never the authority's (section 11.3), which is
     * why it is a parameter here too.
     */
    public boolean complete(List<Co> coSignatures, Map<String, PublicKey> known,
            int witnessCount) {
        return validCoSignatures(coSignatures, known) >= witnessCount;
    }

    /**
     * THE SPREAD ACROSS INDEPENDENT CLOCKS, and NOTHING IS REFUSED ON IT.
     *
     * Section 11.6: each witness publishes its own observed time and the spread
     * is published at the moment duty begins. A witness whose clock is wrong at
     * enrolment WRITES A WRONG BASELINE, after which drift measured from it
     * looks clean -- and that is ACCEPTED DELIBERATELY. The mitigation is a
     * human one and it is immediate: this number is published where a reader
     * meets it. Refusing enrolment on a spread would mean AN ELECTION THAT
     * CANNOT OPEN BECAUSE ONE OPERATOR'S TIME SOURCE WAS SLOW TO SETTLE, which
     * is a worse failure than a visible one.
     *
     * @return max(observed) - min(observed) over the co-signatures given, or
     *         0 when there are fewer than two to compare
     */
    public static long spreadMillis(List<Co> coSignatures) {
        if (coSignatures.size() < 2) {
            return 0L;
        }
        long low = Long.MAX_VALUE;
        long high = Long.MIN_VALUE;
        for (Co co : coSignatures) {
            low = Math.min(low, co.observedAtMillis());
            high = Math.max(high, co.observedAtMillis());
        }
        return high - low;
    }

    /** Each witness's baseline, by identifier, for whoever holds the keys. */
    public Map<String, Long> baselines(List<Co> coSignatures, Map<String, PublicKey> known) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (Co co : coSignatures) {
            PublicKey key = known.get(co.id());
            if (key != null && verifyCo(co, key)) {
                out.put(co.id(), baselineOffsetMillis(co));
            }
        }
        return out;
    }
}
