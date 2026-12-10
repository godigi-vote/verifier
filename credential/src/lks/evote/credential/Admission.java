package lks.evote.credential;

import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The counting side: which submitted ballots are counted, and which are not.
 * This is the barrier THREAT-MODEL section 9.1 names -- a ballot is counted
 * only if it carries a valid credential, and a recompiled client cannot mint
 * one.
 *
 * FOUR RULES, each from a document rather than from preference:
 *
 *   1. blind_sig verifies under the jurisdiction's published issuer key. This
 *      is eligibility, and it is the only one of the four that the credential
 *      cryptography provides.
 *   2. cred_sig verifies over this ballot under the credential's public key.
 *      Without it the credential is a bearer token and the bulletin board hands
 *      every reader a working copy -- see Credential's note.
 *   3. the credential is not on the revocation list (question 20).
 *   4. the ballot is well formed, which this class cannot judge and takes as
 *      a predicate from the caller.
 *   5. of several WELL-FORMED ballots under one credential, the LAST counts.
 *      DISCLOSURE section 3, and it is the half of Art. 20(5) that needs no
 *      identity.
 *
 * RULE 4 COMES BEFORE RULE 5 AND THE ORDER IS LOAD-BEARING, which is a
 * correction found by election/ rather than by this component's own tests. If
 * supersession is applied first, then a voter's own client -- compromised,
 * or merely broken -- ERASES their valid earlier ballot by appending a
 * malformed later one. The later ballot is thrown out for being malformed and
 * the earlier one has already been set aside for being superseded, so the
 * voter has no vote at all and the published record shows nothing wrong. A
 * ballot that cannot be counted must not be able to displace one that can.
 *
 * WHAT "LAST" MEANS, which is a real question and not a detail. A client-
 * asserted timestamp is worthless -- the client is the untrusted part of this
 * system. The order used here is the transparency log's leaf index, because
 * that order is fixed by a signed tree head the voter holds an acknowledgement
 * against (LOG-SPEC section 7), so no party can reorder two ballots after the
 * fact without producing a second log that provably differs. The log is the
 * only ordering authority in the design that an outsider can check.
 *
 * AND THE PROPERTY THIS GIVES AN ATTACKER, stated because it is unpleasant and
 * follows directly: whoever casts LAST under a credential wins. A device
 * compromised after its owner has voted can cast again and supersede them, and
 * the published record will show two ballots under one credential and no way to
 * tell which was the owner's. The bound of section 9.2 is unchanged -- one
 * compromised device is still one vote, not many -- but the remedy for the
 * voter is the in-person override (README decision 21), not anything here.
 */
public final class Admission {

    public enum Exclusion {
        NO_VALID_CREDENTIAL, WRONG_JURISDICTION, BAD_CRED_SIG, REVOKED, CHALLENGED,
        MALFORMED, SUPERSEDED
    }

    /**
     * For a caller with no way to judge a ballot's contents -- for example one
     * working over record/'s 1.91 ballots, whose well-formedness is established
     * by the two independent verifiers rather than here.
     *
     * It is NOT a safe default and is not offered as one: see the note on
     * run() about what happens when supersession outranks validity.
     */
    public static final java.util.function.Predicate<Submission> VERIFIED_ELSEWHERE = s -> true;

    public record Submission(long logIndex, String jurisdiction, byte[] ballot,
                             byte[] crossList, byte[] publicKey, byte[] blindSig,
                             byte[] credSig) {

        /**
         * The leaf layout's version, a SINGLE LEADING BYTE -- question 65,
         * decided 2026-11-26.
         *
         * THE PRECEDENT IS THIS PROJECT'S OWN: log/SignedTreeHead.VERSION is
         * 0x01 with SIGNED_LENGTH = 1 + 8 + 8 + 32. A leading byte is readable
         * BEFORE ANY FRAMING ASSUMPTION, which is the whole point of a version
         * -- one carried as the first framed field would have to be parsed by
         * the framing it exists to govern.
         *
         * AND IT IS WHY THE NEXT CHANGE IS CHEAP: a layout with no version can
         * only be changed by changing every reader at once. Every leaf written
         * before 2026-11-27 began with a four-byte big-endian length whose
         * first byte is 0x00, so an old leaf read by a new reader reports
         * version 0 and is refused BY NAME rather than parsed as something
         * else -- mirror/Reproduce.fieldsOf.
         */
        public static final byte VERSION = 0x01;

        /**
         * The six-component form: a ballot with NO cross-list proof beside it.
         *
         * WHEN THAT IS THE RIGHT FORM, which is a fact about the two ballot
         * formats in this repository and not a convenience. election/Run casts
         * crosslist/'s 2.1-style ballots, whose serialization ALREADY CARRIES
         * the cross-list proof inside the ballot bytes; record/'s 1.91 ballots
         * CANNOT hold one (Run's own header says so), which is why the record
         * publishes cross_list_proofs/ beside submitted_ballots/ and why the
         * leaf needs a second part at all.
         *
         * So: one part when the ballot can carry its own proof, two when it
         * cannot. An EMPTY second part is never written -- an empty framed part
         * and an absent one would be two encodings of one thing (question 65).
         */
        public Submission(long logIndex, String jurisdiction, byte[] ballot,
                          byte[] publicKey, byte[] blindSig, byte[] credSig) {
            this(logIndex, jurisdiction, ballot, null, publicKey, blindSig, credSig);
        }

        public byte[] credId() {
            return Pss.sha256(publicKey);
        }

        /**
         * What goes into the transparency log as one leaf.
         *
         * IT IS THE SUBMISSION AND NOT THE BALLOT, which is a correction to
         * LOG-SPEC.md section 7 -- that document defines confirmationHash as
         * leafHash(ballot), and publish/ appends the ballot bytes alone. If the
         * credential rides outside the leaf then the signed tree head does not
         * cover it, and two things the gate decides stop being bound: which
         * credential a ballot was cast under, and therefore which of two
         * ballots is the later one. Both could be re-associated after
         * publication without changing any root.
         */
        public byte[] canonical() {
            return frameVersioned(VERSION, ballotField(), publicKey, blindSig, credSig);
        }

        /**
         * The ballot field: the ballot, and the cross-list proof beside it when
         * the ballot format cannot carry one -- QUESTION 65, decided
         * 2026-11-26.
         *
         *   ballotField = framed(ballot) [ || framed(crossList) ]
         *
         * ONE OR TWO FRAMED PARTS, USING THE SAME FRAMING RULE, so a reader
         * implements one function and applies it twice. Nested rather than a
         * fifth top-level field because QUESTION 36 NAMES FOUR FIELDS and
         * decided them: changing the count to save one nesting level reopens a
         * settled question.
         *
         * WHAT THIS CLOSES. Until now our cross-list proof travelled OUTSIDE
         * the leaf -- in the record's cross_list_proofs/ and under no signature
         * at all. That is the exact defect question 36 fixed for the credential
         * and left open for the proof that makes a Latvian ballot well-formed:
         * a proof outside the signed leaf can be replaced after publication
         * without changing any root.
         *
         * THE RECORD'S COPY STAYS, and is derived rather than authoritative.
         * verifier/Verify and roles/publisher both read cross_list_proofs/, and
         * a reader who holds the record without the log must still be able to
         * check our extension -- so the file remains, the LEAF is what the
         * voter signed, and on a disagreement the leaf is right.
         */
        public byte[] ballotField() {
            return crossList == null ? frame(ballot) : frame(ballot, crossList);
        }
    }

    /**
     * framed(x) = length of x as 4 bytes big-endian || x, concatenated.
     *
     * A length is FOUR BYTES BIG-ENDIAN and a part is its bytes. There is no
     * other encoding in this layout and no field whose length is implied by its
     * position, which is what lets a reader refuse a short or overrunning leaf
     * instead of clamping it (mirror/Reproduce.fieldsOf).
     */
    static byte[] frame(byte[]... parts) {
        return frame(false, (byte) 0, parts);
    }

    /** The same framing with a leading version byte -- question 65. */
    static byte[] frameVersioned(byte version, byte[]... parts) {
        return frame(true, version, parts);
    }

    /**
     * TWO ENTRY POINTS AND A FLAG, NOT A SENTINEL VERSION. The first form of
     * this took (byte version) and treated -1 as "no version", which is a
     * sentinel that collides with a legal value: 0xFF is a version a future
     * layout may carry, and the collision would appear as a leaf written with
     * no version byte at all.
     */
    private static byte[] frame(boolean versioned, byte version, byte[]... parts) {
        int total = versioned ? 1 : 0;
        for (byte[] part : parts) {
            total += 4 + part.length;
        }
        byte[] out = new byte[total];
        int at = 0;
        if (versioned) {
            out[at++] = version;
        }
        for (byte[] part : parts) {
            out[at] = (byte) (part.length >>> 24);
            out[at + 1] = (byte) (part.length >>> 16);
            out[at + 2] = (byte) (part.length >>> 8);
            out[at + 3] = (byte) part.length;
            at += 4;
            System.arraycopy(part, 0, out, at, part.length);
            at += part.length;
        }
        return out;
    }

    public record Excluded(Submission submission, Exclusion reason) {
    }

    public record Result(List<Submission> counted, List<Excluded> excluded) {
    }

    private Admission() {
    }

    public static Result run(Map<String, RSAPublicKey> issuerKeys, Revocation revoked,
                             String electionId, List<Submission> submissions,
                             java.util.function.Predicate<Submission> wellFormed) {
        return run(issuerKeys, revoked, electionId, submissions, wellFormed, s -> false);
    }

    /** With a published list of challenged ballots, which are never counted. */
    public static Result run(Map<String, RSAPublicKey> issuerKeys, Revocation revoked,
                             String electionId, List<Submission> submissions,
                             java.util.function.Predicate<Submission> wellFormed,
                             java.util.function.Predicate<Submission> challenged) {
        Map<String, Submission> bestByCredential = new LinkedHashMap<>();
        List<Excluded> excluded = new ArrayList<>();

        for (Submission s : submissions) {
            RSAPublicKey key = issuerKeys.get(s.jurisdiction());
            if (key == null) {
                excluded.add(new Excluded(s, Exclusion.WRONG_JURISDICTION));
                continue;
            }
            if (!BlindSignature.verify(key, s.publicKey(), s.blindSig())) {
                // Either no credential at all, or one issued for another
                // jurisdiction: a Riga credential does not verify under
                // Daugavpils' key, which is how the attribute is bound.
                boolean elsewhere = issuerKeys.entrySet().stream()
                        .anyMatch(e -> !e.getKey().equals(s.jurisdiction())
                                && BlindSignature.verify(e.getValue(), s.publicKey(), s.blindSig()));
                excluded.add(new Excluded(s,
                        elsewhere ? Exclusion.WRONG_JURISDICTION : Exclusion.NO_VALID_CREDENTIAL));
                continue;
            }
            if (!Credential.verifySig(s.publicKey(),
                    Credential.castContext(electionId, s.ballot()), s.credSig())) {
                excluded.add(new Excluded(s, Exclusion.BAD_CRED_SIG));
                continue;
            }
            if (revoked.revoked(s.credId())) {
                excluded.add(new Excluded(s, Exclusion.REVOKED));
                continue;
            }
            // A challenged ballot was opened to test the device and is never
            // counted (decision 22): an opened ballot is decryptable, and a
            // decryptable ballot is a receipt a coercer can demand. Like
            // MALFORMED, this is evaluated before supersession, so a challenge
            // cannot displace the voter's real ballot.
            if (challenged.test(s)) {
                excluded.add(new Excluded(s, Exclusion.CHALLENGED));
                continue;
            }
            if (!wellFormed.test(s)) {
                excluded.add(new Excluded(s, Exclusion.MALFORMED));
                continue;
            }
            String id = HexFormat.of().formatHex(s.credId());
            Submission held = bestByCredential.get(id);
            if (held == null) {
                bestByCredential.put(id, s);
            } else if (s.logIndex() > held.logIndex()) {
                bestByCredential.put(id, s);
                excluded.add(new Excluded(held, Exclusion.SUPERSEDED));
            } else {
                excluded.add(new Excluded(s, Exclusion.SUPERSEDED));
            }
        }
        return new Result(new ArrayList<>(bestByCredential.values()), excluded);
    }
}
