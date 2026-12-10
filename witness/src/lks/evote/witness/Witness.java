package lks.evote.witness;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.function.LongSupplier;
import lks.evote.log.MerkleVerifier;
import lks.evote.log.SignedTreeHead;

/**
 * An independent witness: Certificate Transparency's model, which question 26
 * adopted 2026-11-13 and which docs/OPEN-QUESTIONS.md section 26.2 item 4
 * requires to be "not us and not sharing an operator".
 *
 * WHAT A WITNESS IS FOR, stated precisely because it is easy to overstate. A
 * log signs what it says is the tree. Nothing in a signature stops it from
 * signing TWO trees and showing a different one to different people -- the
 * split view that LOG-SPEC section 5's consistency proof exists to make
 * detectable, and that publish/ named as undemonstrated. A witness holds the
 * last head it saw and will only co-sign a head that CONTAINS it, so a log
 * wanting to serve two views must either equivocate to one witness -- which
 * produces the evidence of section 6 -- or stop being able to show a
 * co-signed head at all.
 *
 * SO THE GUARANTEE IS NOT "THE WITNESS CHECKS THE BALLOTS". It checks nothing
 * about any ballot and never sees one. It checks that the log tells one story,
 * and -- since README decision 35 -- it says WHEN it saw that story under its
 * own clock.
 *
 * THE STATE IS ONE HEAD, ONE BASELINE AND A KEY, which is why a witness is
 * cheap enough for many to exist: 49 bytes, one long, and a public key.
 *
 * THE CLOCK, AND THE THREE RULES THAT HANG OFF IT (section 11.5, 11.6; README
 * decisions 35 and 37):
 *
 *   1. A WITNESS MUST ENROL BEFORE THE WINDOW OPENS. Enrolment is over a
 *      statement naming tree size 0 and the empty root, so a witness that has
 *      already seen a ballot CANNOT enrol -- the order is the proof, with no
 *      clock involved. One that never enrolled still co-signs and still
 *      publishes its own observed time, so the spread stays visible, but it HAS
 *      NO BASELINE: no drift of its can be measured or attributed, and nothing
 *      of its is refused on drift. That absence is visible rather than silent,
 *      because the published evidence then carries no enrolment and every
 *      reader of it says so.
 *   2. THE TOLERANCE IS DRIFT FROM ITS OWN BASELINE AND NOT DISAGREEMENT WITH
 *      THE LOG. The baseline is {@code observed - statement.timestamp} at
 *      enrolment; afterwards a head is refused when {@code observed -
 *      head.timestamp} has moved more than {@link #TOLERANCE_MILLIS} from it. A
 *      STEADY OFFSET IS KNOWN AND HARMLESS; A JUMP IS AN ATTACK. Decision 35's
 *      first rule -- disagreement with the log -- would have punished a witness
 *      for being honestly and constantly three seconds fast, and decision 37
 *      repaired it.
 *   3. NOBODY EVER CORRECTS A WITNESS'S CLOCK. Each has its own time source;
 *      the design keeps track of the difference rather than erasing it, which
 *      is the only reason five of them can attribute a drift at all.
 *
 * WHY FIFTEEN SECONDS. The windows this log serves are measured in DAYS, so
 * accuracy is nearly irrelevant and integrity is everything: the attack is
 * backdating by hours, not by milliseconds. A drift of ten seconds is extremely
 * rare on a synchronised host, so a refusal at fifteen means something is
 * genuinely wrong rather than merely busy.
 */
public final class Witness {

    /** Section 11.5. Drift from this witness's own baseline, not from the log. */
    public static final long TOLERANCE_MILLIS = 15_000L;

    private final String name;
    private final KeyPair keys;
    private final byte[] id;
    private final PublicKey logKey;
    /**
     * THIS WITNESS'S OWN CLOCK, and it is a field because each witness has its
     * own time source and the tests must be able to move one without moving the
     * others -- which is exactly the attribution decision 37 is for.
     */
    private final LongSupplier clock;

    private SignedTreeHead latest;
    private Evidence evidence;
    /** Set once, at enrolment, and never corrected. Null until enrolled. */
    private Long baselineOffsetMillis;

    public Witness(String name, KeyPair keys, PublicKey logKey) {
        this(name, keys, logKey, System::currentTimeMillis);
    }

    public Witness(String name, KeyPair keys, PublicKey logKey, LongSupplier clock) {
        this.name = name;
        this.keys = keys;
        this.id = CoSignature.identifierOf(keys.getPublic());
        this.logKey = logKey;
        this.clock = clock;
    }

    public String name() {
        return name;
    }

    public PublicKey publicKey() {
        return keys.getPublic();
    }

    public byte[] id() {
        return id.clone();
    }

    /** What this witness's own clock says now. Nobody else's. */
    public long observedNowMillis() {
        return clock.getAsLong();
    }

    /** The last head this witness co-signed, which is the whole of its memory. */
    public Optional<SignedTreeHead> latest() {
        return Optional.ofNullable(latest);
    }

    /** Set once a log has misbehaved in this witness's view, and never cleared. */
    public Optional<Evidence> evidence() {
        return Optional.ofNullable(evidence);
    }

    /** The offset recorded at enrolment. Empty means this witness is not on duty. */
    public OptionalLong baselineOffsetMillis() {
        return baselineOffsetMillis == null
                ? OptionalLong.empty()
                : OptionalLong.of(baselineOffsetMillis);
    }

    public boolean enrolled() {
        return baselineOffsetMillis != null;
    }

    /**
     * ENROL, or refuse and say why -- section 11.6.
     *
     * THE REFUSAL THAT DATES THE WHOLE MECHANISM: a witness that holds a head
     * refuses, because it cannot honestly say the tree it watches is empty. So
     * five co-signatures over tree 0 prove those five were present before the
     * first ballot existed, and the proof is an ORDERING rather than a
     * timestamp -- nothing here trusts anybody's clock, which is the point.
     *
     * The spread across the five observed times is RECORDED and nothing is
     * refused on it: see Enrolment.spreadMillis for why that is deliberate and
     * what it costs.
     */
    public Enrolled enrol(Enrolment statement) throws GeneralSecurityException {
        if (!statement.verify(logKey)) {
            return Enrolled.refused("the enrolment statement is not signed by this log over"
                    + " tree size 0 and the empty root");
        }
        if (latest != null) {
            // Section 11.6, and it is the load-bearing refusal of decision 37.
            return Enrolled.refused("this witness holds the tree at " + latest.treeSize()
                    + ", so it cannot co-sign a statement that the tree is empty: enrolment"
                    + " is only honest BEFORE the first ballot, and that ordering is what"
                    + " dates it");
        }
        if (baselineOffsetMillis != null) {
            return Enrolled.refused("this witness is already enrolled with a baseline of "
                    + baselineOffsetMillis + " ms; a second baseline would let whoever"
                    + " offered it choose the figure drift is measured from");
        }
        long observed = clock.getAsLong();
        Enrolment.Co co = statement.coSign(keys.getPrivate(), id, observed);
        baselineOffsetMillis = statement.baselineOffsetMillis(co);
        return Enrolled.accepted(co, baselineOffsetMillis);
    }

    /**
     * RESTORE A BASELINE AFTER A RESTART, from the enrolment co-signature THIS
     * WITNESS ITSELF MADE -- section 11.6, found 2026-11-17 by restarting a
     * deployed witness.
     *
     * THE BUG THIS REPAIRS, because it is subtle and it was nearly shipped. A
     * restarting witness replays its stored enrolment statement through
     * {@link #enrol}, and enrol() reads THE CLOCK NOW -- so the baseline comes
     * back shifted by the distance from the enrolment moment to the restart. A
     * 43 ms baseline came back as 3284 ms after a 3.3 second restart; over a
     * window measured in days it comes back as HOURS, and the witness then
     * refuses every honest head on drift. A WITNESS WOULD HAVE LEFT THE QUORUM
     * BY RESTARTING, which is the one failure five witnesses and a quorum of
     * three exist to absorb and not to cause.
     *
     * WHY THIS IS NOT "LETTING THE CALLER CHOOSE THE BASELINE", which is the
     * objection that kept the figure out of the protocol in the first place.
     * The baseline is not supplied: it is RECOMPUTED from two signed things.
     * The statement must verify under the LOG's key, and the co-signature must
     * verify under THIS WITNESS'S OWN key over
     * {@code 0x04 || id || observedAtMillis || the statement bytes} -- so the
     * only party who could have produced the figure is this witness, at the
     * moment it enrolled. A caller offering any other number produces a
     * signature that does not verify. It is the same discipline as restoring
     * the 49 bytes: the memory comes back because it is checkable, not because
     * it was stored.
     *
     * AND IT IS NOT BLOCKED BY HOLDING A HEAD, unlike enrol(). Co-signing a
     * fresh statement that the tree is empty would be a lie once a ballot
     * exists; re-adopting a figure this witness demonstrably committed to
     * BEFORE the first ballot is not. So a restart does not have to replay the
     * enrolment before the head, and a witness that came up head-first is not
     * stuck without a baseline.
     */
    public Enrolled restore(Enrolment statement, Enrolment.Co own) {
        if (!statement.verify(logKey)) {
            return Enrolled.refused("the enrolment statement is not signed by this log over"
                    + " tree size 0 and the empty root");
        }
        if (!Arrays.equals(own.witnessId(), id)) {
            return Enrolled.refused("that enrolment co-signature names witness "
                    + java.util.HexFormat.of().formatHex(own.witnessId())
                    + " and this witness is " + java.util.HexFormat.of().formatHex(id));
        }
        if (!statement.verifyCo(own, keys.getPublic())) {
            return Enrolled.refused("that enrolment co-signature does not verify under this"
                    + " witness's own key, so this witness did not make it and the baseline"
                    + " in it is somebody else's number");
        }
        long restored = statement.baselineOffsetMillis(own);
        if (baselineOffsetMillis != null && baselineOffsetMillis != restored) {
            return Enrolled.refused("this witness already holds a baseline of "
                    + baselineOffsetMillis + " ms and that co-signature carries "
                    + restored + " ms; a baseline is recorded once and never corrected");
        }
        baselineOffsetMillis = restored;
        return Enrolled.accepted(own, restored);
    }

    /**
     * Co-sign a head, or refuse and say why.
     *
     * The consistency proof is the log's to supply, because only the log can
     * build one -- and requiring it is what makes the witness's memory cost one
     * head rather than the whole tree.
     */
    public Result offer(SignedTreeHead head, List<byte[]> consistencyProof)
            throws GeneralSecurityException {
        if (!head.verify(logKey)) {
            return Result.refused("the head is not signed by this log");
        }
        if (head.treeSize() == 0) {
            return Result.refused("LOG-SPEC section 6: a tree head of size 0 is rejected");
        }
        long observed = clock.getAsLong();
        long offset = observed - head.timestampMillis();
        // NO BASELINE, NO CLOCK RULE -- AND THAT IS WHY SECTION 11.6'S "MUST
        // ENROL" IS AN OBLIGATION ON THE DEPLOYMENT AND NOT A REFUSAL HERE.
        //
        // A witness that never enrolled still co-signs, and still publishes its
        // own observed time, so the SPREAD across the five is visible. What it
        // has not got is a figure to measure drift against, so nothing is
        // refused on drift and no series of its is attributable.
        //
        // THE ALTERNATIVE WAS WORSE, and it is worth writing down because it is
        // the obvious one: take the first head's offset as the baseline. But
        // the first head's TIMESTAMP IS THE LOG'S, so a log would then be
        // choosing the figure its own drift is measured from -- a baseline an
        // attacker picks is worse than no baseline, because it looks like one.
        // An enrolment statement is signed by the log too, but at tree size 0
        // and before any ballot, so a log that backdated it would be backdating
        // the moment duty began and every witness's baseline together, which the
        // published spread shows and which changes no offset afterwards.
        //
        // What makes the absence visible rather than silent is that there is
        // then no enrolment.txt in the published evidence, and publish/'s
        // reader says in so many words that nothing about anybody's clock is
        // established. A witness says the same at its own start.
        if (baselineOffsetMillis != null
                && Math.abs(offset - baselineOffsetMillis) > TOLERANCE_MILLIS) {
            long drift = offset - baselineOffsetMillis;
            // Section 11.5: publish the refusal WITH BOTH VALUES. And note what
            // this is NOT -- it is not Evidence. A clock refusal does not
            // convict the log: the moved clock may be this witness's own, and
            // which one it was is answerable only by comparing the five
            // published series (CheckDrift), never by one witness alone.
            return Result.refused("clock drift " + drift + " ms exceeds the "
                    + TOLERANCE_MILLIS + " ms tolerance: baseline offset "
                    + baselineOffsetMillis + " ms at enrolment, offset " + offset
                    + " ms against this head (observed " + observed + ", head timestamp "
                    + head.timestampMillis() + ")");
        }
        if (latest != null) {
            if (head.treeSize() < latest.treeSize()) {
                evidence = new Evidence(Evidence.Kind.INCONSISTENCY, head, latest);
                return Result.refused("a rollback: size " + head.treeSize() + " after "
                        + latest.treeSize());
            }
            if (head.treeSize() == latest.treeSize()) {
                if (!Arrays.equals(head.rootHash(), latest.rootHash())) {
                    // The pair IS the evidence, and anyone can check it.
                    evidence = new Evidence(Evidence.Kind.EQUIVOCATION, latest, head);
                    return Result.refused("equivocation at size " + head.treeSize());
                }
                return Result.coSigned(
                        CoSignature.sign(keys.getPrivate(), id, observed, head));
            }
            if (!MerkleVerifier.verifyConsistency((int) latest.treeSize(),
                    (int) head.treeSize(), consistencyProof, latest.rootHash(),
                    head.rootHash())) {
                evidence = new Evidence(Evidence.Kind.INCONSISTENCY, latest, head);
                return Result.refused("no consistency proof from " + latest.treeSize()
                        + " to " + head.treeSize());
            }
        }
        latest = head;
        return Result.coSigned(CoSignature.sign(keys.getPrivate(), id, observed, head));
    }

    public record Result(CoSignature coSignature, String refusal) {

        static Result coSigned(CoSignature coSignature) {
            return new Result(coSignature, null);
        }

        static Result refused(String why) {
            return new Result(null, why);
        }

        public boolean accepted() {
            return coSignature != null;
        }
    }

    /** An enrolment's outcome, kept separate so that neither verb's result can
     *  be mistaken for the other's: they attest different things. */
    public record Enrolled(Enrolment.Co coSignature, long baselineOffsetMillis,
            String refusal) {

        static Enrolled accepted(Enrolment.Co co, long baseline) {
            return new Enrolled(co, baseline, null);
        }

        static Enrolled refused(String why) {
            return new Enrolled(null, 0L, why);
        }

        public boolean accepted() {
            return coSignature != null;
        }
    }
}
