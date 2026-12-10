package lks.evote.witness;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.HexFormat;
import lks.evote.log.SignedTreeHead;

/**
 * A witness co-signature: docs/LOG-SPEC.md section 11.1, specified 2026-11-13
 * when question 26 was decided in favour of "(a) plus (b)" -- a published
 * hash-chained record AND third-party mirroring with a widely witnessed head --
 * and CHANGED NORMATIVELY on 2026-11-17 by README decision 35.
 *
 * THE WIRE FORMAT, version 0x03:
 *
 *     0x03 || witnessId (8) || observedAtMillis (8, big endian)
 *          || the 49 signed bytes of section 6
 *
 * signed with Ed25519 by the witness's own key, and published as the witness
 * identifier AND THE OBSERVATION TIME beside the signature.
 *
 * WHY THE VERSION CHANGED, which is the whole of decision 35. Version 0x02
 * signed `0x02 || witnessId || the 49 bytes` and nothing more -- and ALL FOUR
 * FIELDS INSIDE THOSE 49 BYTES ARE THE LOG'S CLAIM, the timestamp included. So
 * a witness attested WHAT it saw and never WHEN: a log that backdated a head by
 * hours collected co-signatures carrying the backdated time, and nothing in the
 * published evidence contradicted it. The witnesses bounded the CONTENT of
 * history and not its TIMING. observedAtMillis is THE WITNESS'S OWN CLOCK, and
 * it is inside the signed bytes so that it cannot be edited by whoever
 * republishes them.
 *
 * AND IT IS ONLY WORTH SOMETHING IN THE PLURAL. One witness's timestamp is one
 * party's claim. Five independent timestamps on one head make the spread
 * visible to anybody holding the public keys, and -- with each witness's
 * baseline from Enrolment -- make the drift ATTRIBUTABLE: five offsets shifting
 * together means the LOG's clock moved, one shifting alone means THAT WITNESS's
 * clock moved. {@link Drift} is that arithmetic, beside this class, and
 * publish/check's CheckDrift is the outsider's entry point into it -- which is
 * the direction the dependency runs, since publish/ declares {log, witness} and
 * this component declares neither. It is worth nothing if the witnesses share a
 * time source: five timestamps from one time server is ONE CLOCK REPORTED FIVE
 * TIMES.
 *
 * THE LEADING BYTE IS NOT DECORATION. A log signs the same 49 bytes under
 * section 6. Without a distinct prefix the two signatures are over identical
 * input, so a value produced for one role could be presented as the other --
 * domain separation, the same discipline docs/CROSS-LIST-PROOF.md section 5.1
 * applies to its challenge. 0x04 is Enrolment's, for the same reason one layer
 * along: an enrolment co-signature says "I hold no head and this is my
 * baseline", which is a different claim from "I saw this tree".
 *
 * THE IDENTIFIER IS THE FIRST EIGHT BYTES OF SHA-256 OVER THE WITNESS'S
 * PUBLIC KEY, so it is derived rather than assigned: nobody has to run a
 * registry for witnesses to be told apart, and a witness cannot claim another's
 * identifier without its key. PhaseStatement reaches into this class for
 * exactly {@link #identifierOf} and {@link #ID_LENGTH} and nothing else, so
 * that a witness co-signing a head and a witness co-signing a phase statement
 * are the SAME PARTY to a client shipped one witness list -- and so that
 * docs/PHASE-STATEMENT.md section 2's deliberate separation holds: a phase
 * statement's pair is PhaseStatement.Co and never this record, because that
 * format is free of an observation time ON PURPOSE.
 */
public record CoSignature(byte[] witnessId, long observedAtMillis, byte[] signature) {

    public static final byte VERSION = 0x03;
    public static final int ID_LENGTH = 8;

    public static byte[] identifierOf(PublicKey witnessKey) {
        byte[] digest;
        try {
            digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(witnessKey.getEncoded());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is mandatory in every JRE", e);
        }
        byte[] id = new byte[ID_LENGTH];
        System.arraycopy(digest, 0, id, 0, ID_LENGTH);
        return id;
    }

    /** The bytes a witness signs: never the same bytes the log signed. */
    public static byte[] signedBytes(byte[] witnessId, long observedAtMillis,
            SignedTreeHead head) {
        ByteBuffer buffer = ByteBuffer.allocate(
                1 + ID_LENGTH + Long.BYTES + SignedTreeHead.SIGNED_LENGTH);
        buffer.put(VERSION);
        buffer.put(witnessId);
        buffer.putLong(observedAtMillis);
        buffer.put(head.signedBytes());
        return buffer.array();
    }

    public static CoSignature sign(PrivateKey witnessKey, byte[] witnessId,
            long observedAtMillis, SignedTreeHead head) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(SignedTreeHead.ALGORITHM);
        signer.initSign(witnessKey);
        signer.update(signedBytes(witnessId, observedAtMillis, head));
        return new CoSignature(witnessId, observedAtMillis, signer.sign());
    }

    public boolean verify(PublicKey witnessKey, SignedTreeHead head) {
        try {
            if (!java.util.Arrays.equals(witnessId, identifierOf(witnessKey))) {
                return false;
            }
            Signature verifier = Signature.getInstance(SignedTreeHead.ALGORITHM);
            verifier.initVerify(witnessKey);
            verifier.update(signedBytes(witnessId, observedAtMillis, head));
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * This witness's offset against the head it signed: {@code observed -
     * head.timestamp}. The quantity section 11.5's tolerance is measured in,
     * and it is DERIVED from published bytes rather than published separately,
     * so nobody has to be trusted to have subtracted correctly.
     */
    public long offsetMillis(SignedTreeHead head) {
        return observedAtMillis - head.timestampMillis();
    }

    public String id() {
        return HexFormat.of().formatHex(witnessId);
    }
}
