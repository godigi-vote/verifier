package lks.evote.witness;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lks.evote.log.Acknowledgement;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleVerifier;
import lks.evote.log.SignedTreeHead;
import lks.evote.log.TransparencyLog;

/**
 * Tests for the witness. No test framework, for the same reason the other
 * components have none.
 *
 * TWO CASES JUSTIFY THE COMPONENT.
 *
 * theSplitViewIsDetected: a log serves two different trees of the same size to
 * two witnesses, every signature on both is valid, and NEITHER WITNESS ALONE
 * SEES ANYTHING WRONG. Comparing what they published produces the pair
 * LOG-SPEC section 6 calls the evidence, and anyone holding the log's public
 * key can check it without trusting either witness.
 *
 * theDriftIsAttributed: the log's clock moves and FIVE OFFSET SERIES SHIFT
 * TOGETHER; one witness's clock moves and ONE SERIES SHIFTS ALONE. Both are
 * read off published bytes, by the same arithmetic, with nobody trusted --
 * README decision 37, LOG-SPEC section 11.5. And the staged move that EXCEEDS
 * the tolerance is refused at the time by all five, which is the other half.
 */
public final class WitnessTest {

    private static int checks = 0;
    private static int failures = 0;

    /** A head timestamp used by every case that does not care about time. */
    private static final long T0 = 1763000000000L;

    public static void main(String[] args) throws Exception {
        aWellBehavedLogIsCoSigned();
        aClientDemandsThreeOfFiveWitnesses();
        theSplitViewIsDetected();
        aRollbackIsRefused();
        aRewriteIsRefused();
        theVotersReceiptReachesAWitnessedHead();
        forgedCoSignaturesAreRefused();
        aLogSignatureIsNotACoSignature();
        allFiveEnrolBeforeTheWindowOpens();
        aWitnessThatHasSeenABallotRefusesToEnrol();
        anUnenrolledWitnessHasNoClockRuleAndThatIsVisible();
        aSteadyOffsetIsHarmlessAndAJumpIsRefused();
        aBaselineSurvivesARestart();
        theDriftIsAttributed();

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the cases -------------------------------------------------------

    private static void aWellBehavedLogIsCoSigned() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        Panel panel = panelFor(logKey, 5);
        long when = T0;
        panel.enrolAll(logKey, when++);

        int lastSize = 0;
        for (int round = 1; round <= 4; round++) {
            for (int i = 0; i < 3; i++) {
                log.append(("ballot " + round + "-" + i).getBytes(), when++);
            }
            SignedTreeHead head = log.head(when++);
            // LOG-SPEC section 5.1: m == 0 is rejected, there is nothing to be
            // consistent with. The first head a witness sees needs no proof,
            // which is also why a witness that has seen nothing can be lied to
            // once -- the protection begins at the second head.
            List<byte[]> proof = lastSize == 0 ? List.of() : log.consistencyProof(lastSize);
            panel.tick(head);
            for (Witness witness : panel.witnesses) {
                Witness.Result result = witness.offer(head, proof);
                ok(witness.name() + " co-signs the head at size " + head.treeSize(),
                        result.accepted());
                ok("and the co-signature verifies under its own key",
                        result.accepted() && result.coSignature().verify(witness.publicKey(),
                                head));
                ok("and it carries that witness's OWN clock reading, not the log's claim",
                        result.accepted()
                                && result.coSignature().observedAtMillis()
                                        == witness.observedNowMillis());
            }
            lastSize = (int) head.treeSize();
        }
        ok("no witness holds evidence against an honest log",
                panel.witnesses.stream().allMatch(w -> w.evidence().isEmpty()));
    }

    /**
     * 3 of 5 since 2026-11-17 -- LOG-SPEC section 11.3, README decision 35. The
     * threshold is a PARAMETER of acceptable() and never a constant, because
     * section 11.3 puts it with the client and never with the log.
     */
    private static void aClientDemandsThreeOfFiveWitnesses() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        Panel panel = panelFor(logKey, 5);
        long when = T0;
        panel.enrolAll(logKey, when++);
        for (int i = 0; i < 5; i++) {
            log.append(("ballot " + i).getBytes(), when++);
        }
        SignedTreeHead head = log.head(when++);
        panel.tick(head);

        Map<String, java.security.PublicKey> known = panel.known();
        List<CoSignature> all = new ArrayList<>();
        for (Witness witness : panel.witnesses) {
            all.add(witness.offer(head, List.of()).coSignature());
        }
        ok("all five co-sign", all.size() == 5 && !all.contains(null));

        ok("a head with no co-signatures is refused by a client that wants three",
                !new WitnessedHead(head, List.of()).acceptable(logKey.getPublic(), known, 3));
        ok("two co-signatures are still not enough",
                !new WitnessedHead(head, all.subList(0, 2)).acceptable(logKey.getPublic(),
                        known, 3));
        ok("three are", new WitnessedHead(head, all.subList(0, 3))
                .acceptable(logKey.getPublic(), known, 3));
        ok("and so the quorum holds with TWO witnesses dropped, which is why there are five",
                new WitnessedHead(head, all.subList(2, 5))
                        .acceptable(logKey.getPublic(), known, 3));
        ok("and the same co-signature three times is not three",
                !new WitnessedHead(head, List.of(all.get(0), all.get(0), all.get(0)))
                        .acceptable(logKey.getPublic(), known, 3));

        // A witness the client was not shipped with does not count, however
        // valid its signature: adding a witness is a client update.
        Witness stranger = enrolled("stranger", logKey, when, when);
        CoSignature theirs = stranger.offer(head, List.of()).coSignature();
        ok("a co-signature from an unknown witness is not counted",
                new WitnessedHead(head, List.of(all.get(0), theirs))
                        .validCoSignatures(known) == 1);

        // The spread is a published READING and not a rule: nothing refuses on
        // it (section 11.5, 11.6), and a reader meets it beside the head.
        long spread = new WitnessedHead(head, all).observedSpreadMillis(known);
        ok("the spread across the five clocks on this head is published and positive",
                spread == 5000L);
        ok("and the head is still acceptable at a spread of five seconds, because"
                + " nothing is refused on a spread",
                new WitnessedHead(head, all).acceptable(logKey.getPublic(), known, 3));
    }

    /**
     * The attack the component exists for. One key, two trees, same size.
     */
    private static void theSplitViewIsDetected() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog shown = new TransparencyLog(logKey);
        TransparencyLog hidden = new TransparencyLog(logKey);
        long when = T0;
        for (int i = 0; i < 4; i++) {
            byte[] ballot = ("ballot " + i).getBytes();
            shown.append(ballot, when);
            hidden.append(ballot, when++);
        }
        // The fifth ballot differs: one voter's is in one tree and not the other.
        shown.append("the voter's ballot".getBytes(), when);
        hidden.append("a ballot the operator prefers".getBytes(), when++);

        SignedTreeHead headA = shown.head(when);
        SignedTreeHead headB = hidden.head(when);

        Witness first = enrolled("first", logKey, T0, when);
        Witness second = enrolled("second", logKey, T0, when);
        ok("the first witness co-signs the view it was shown",
                first.offer(headA, List.of()).accepted());
        ok("the second co-signs the other view, and sees nothing wrong",
                second.offer(headB, List.of()).accepted());
        ok("neither witness alone holds any evidence",
                first.evidence().isEmpty() && second.evidence().isEmpty());

        // Comparing what they published is what finds it -- gossip, in one line.
        Evidence evidence = new Evidence(Evidence.Kind.EQUIVOCATION, headA, headB);
        ok("the two co-signed heads are the same size", headA.treeSize() == headB.treeSize());
        ok("with different roots", !java.util.Arrays.equals(headA.rootHash(), headB.rootHash()));
        ok("and the pair convicts the log, checkable by anyone with its public key",
                evidence.convicts(logKey.getPublic()));

        // And a witness that is shown both views detects it alone.
        Witness third = enrolled("third", logKey, T0, when);
        ok("a witness shown both views co-signs the first", third.offer(headA, List.of())
                .accepted());
        Witness.Result refusal = third.offer(headB, List.of());
        ok("refuses the second", !refusal.accepted());
        ok("and holds the evidence itself",
                third.evidence().isPresent()
                        && third.evidence().get().convicts(logKey.getPublic()));
    }

    private static void aRollbackIsRefused() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        long when = T0;
        for (int i = 0; i < 6; i++) {
            log.append(("ballot " + i).getBytes(), when++);
        }
        SignedTreeHead big = log.head(when++);

        // The same log, rebuilt shorter: a head at size 3 after one at size 6.
        TransparencyLog shorter = new TransparencyLog(logKey);
        for (int i = 0; i < 3; i++) {
            shorter.append(("ballot " + i).getBytes(), when++);
        }
        SignedTreeHead small = shorter.head(when++);

        Witness witness = enrolled("one", logKey, T0, when);
        ok("the larger head is co-signed", witness.offer(big, List.of()).accepted());
        Witness.Result result = witness.offer(small, List.of());
        ok("a smaller head afterwards is refused", !result.accepted());
        ok("and the refusal says what it is", result.refusal().contains("rollback"));
        ok("the witness holds the evidence", witness.evidence().isPresent());
    }

    private static void aRewriteIsRefused() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog original = new TransparencyLog(logKey);
        long when = T0;
        for (int i = 0; i < 4; i++) {
            original.append(("ballot " + i).getBytes(), when++);
        }
        SignedTreeHead seen = original.head(when++);

        // A longer tree that does NOT contain the witnessed one as a prefix:
        // ballot 1 was rewritten before more were appended.
        TransparencyLog rewritten = new TransparencyLog(logKey);
        for (int i = 0; i < 4; i++) {
            rewritten.append((i == 1 ? "rewritten" : "ballot " + i).getBytes(), when++);
        }
        for (int i = 4; i < 8; i++) {
            rewritten.append(("ballot " + i).getBytes(), when++);
        }
        SignedTreeHead later = rewritten.head(when++);

        Witness witness = enrolled("one", logKey, T0, when);
        ok("the first head is co-signed", witness.offer(seen, List.of()).accepted());
        Witness.Result result = witness.offer(later, rewritten.consistencyProof(4));
        ok("a later head that rewrote history is refused", !result.accepted());
        ok("because no consistency proof joins them",
                result.refusal().contains("consistency proof"));
        ok("and the evidence stands up to anyone holding the log's key",
                witness.evidence().isPresent()
                        && witness.evidence().get().convicts(logKey.getPublic()));

        // The log's own answer, if it had one: a proof that DOES join them.
        // There is none here, and the check says so rather than assuming it.
        ok("the log cannot refute it with a proof, because no such proof exists",
                !witness.evidence().get().refutedBy(rewritten.consistencyProof(4)));
    }

    /**
     * The chain a voter actually depends on: my receipt proves inclusion in a
     * tree whose head several independent parties also saw.
     */
    private static void theVotersReceiptReachesAWitnessedHead() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        Panel panel = panelFor(logKey, 5);
        long when = T0;
        panel.enrolAll(logKey, when++);

        Acknowledgement mine = null;
        for (int i = 0; i < 7; i++) {
            Acknowledgement ack = log.append(("ballot " + i).getBytes(), when++);
            if (i == 2) {
                mine = ack;
            }
        }
        SignedTreeHead head = log.head(when++);
        panel.tick(head);
        List<CoSignature> cosigned = new ArrayList<>();
        for (Witness witness : panel.witnesses) {
            cosigned.add(witness.offer(head, List.of()).coSignature());
        }
        WitnessedHead witnessed = new WitnessedHead(head, cosigned);

        ok("the head my receipt is checked against carries the quorum of three",
                witnessed.acceptable(logKey.getPublic(), panel.known(), 3));
        ok("and my ballot is in that tree",
                MerkleVerifier.verifyInclusion(mine.confirmationHash(), mine.leafIndex(), 7,
                        log.inclusionPath(mine.leafIndex(), 7), head.rootHash()));
    }

    private static void forgedCoSignaturesAreRefused() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        long when = T0;
        log.append("only ballot".getBytes(), when++);
        SignedTreeHead head = log.head(when++);

        Witness witness = enrolled("one", logKey, T0, when);
        CoSignature good = witness.offer(head, List.of()).coSignature();
        ok("the genuine co-signature verifies", good.verify(witness.publicKey(), head));

        byte[] tampered = good.signature().clone();
        tampered[10] ^= 0x01;
        ok("a flipped bit is refused",
                !new CoSignature(good.witnessId(), good.observedAtMillis(), tampered)
                        .verify(witness.publicKey(), head));

        // THE OBSERVATION TIME IS INSIDE THE SIGNED BYTES, which is the whole
        // of decision 35: whoever republishes the evidence cannot edit the time
        // a witness said it saw the head. An attribution read off published
        // bytes would be worthless if this one check failed.
        ok("an edited observation time is refused",
                !new CoSignature(good.witnessId(), good.observedAtMillis() + 1,
                        good.signature()).verify(witness.publicKey(), head));

        // The identifier is derived from the key, so a witness cannot borrow
        // another's identifier even with its own valid signature.
        Witness other = enrolled("two", logKey, T0, when);
        CoSignature theirs = other.offer(head, List.of()).coSignature();
        ok("a co-signature under a borrowed identifier is refused",
                !new CoSignature(good.witnessId(), theirs.observedAtMillis(),
                        theirs.signature()).verify(other.publicKey(), head));

        // And a co-signature of one head does not transfer to another.
        log.append("second ballot".getBytes(), when++);
        SignedTreeHead later = log.head(when++);
        ok("a co-signature does not transfer to a later head",
                !good.verify(witness.publicKey(), later));
    }

    /**
     * The domain separator. A log signs the 49 bytes of LOG-SPEC section 6; a
     * witness signs 0x03, its identifier, its own observation time and those
     * same 49 bytes. Without the prefix the two would be signatures over
     * identical input.
     */
    private static void aLogSignatureIsNotACoSignature() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        long when = T0;
        log.append("a ballot".getBytes(), when++);
        SignedTreeHead head = log.head(when++);

        byte[] witnessId = CoSignature.identifierOf(logKey.getPublic());
        CoSignature replayed = new CoSignature(witnessId, when, head.signature());
        ok("the log's own signature, offered as a co-signature, is refused",
                !replayed.verify(logKey.getPublic(), head));

        byte[] witnessBytes = CoSignature.signedBytes(witnessId, when, head);
        ok("because the signed bytes differ by construction",
                witnessBytes.length == head.signedBytes().length + 1 + CoSignature.ID_LENGTH
                        + Long.BYTES
                        && witnessBytes[0] == CoSignature.VERSION);
        ok("and the version is 0x03 since decision 35", CoSignature.VERSION == 0x03);
        ok("and an enrolment carries its own prefix, because it is a different claim",
                Enrolment.CO_VERSION == 0x04
                        && Enrolment.CO_VERSION != CoSignature.VERSION);
    }

    // ---- decision 37: enrolment, the baseline and the attribution --------

    /**
     * LOG-SPEC section 11.6. ALL FIVE, before the window opens, over tree size
     * 0 and the empty root -- and the spread across their clocks is RECORDED
     * with nothing refused on it.
     */
    private static void allFiveEnrolBeforeTheWindowOpens() throws Exception {
        KeyPair logKey = ed25519();
        Panel panel = panelFor(logKey, 5);
        Enrolment statement = Enrolment.sign(T0, logKey.getPrivate());

        ok("the enrolment statement names tree size 0", Enrolment.TREE_SIZE == 0L);
        ok("and the empty root",
                java.util.Arrays.equals(statement.rootHash(), Hashing.emptyRoot()));
        ok("and it verifies under the log's key", statement.verify(logKey.getPublic()));

        List<Enrolment.Co> enrolled = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            panel.clocks.get(i).now = T0 + panel.skews[i];
            Witness.Enrolled result = panel.witnesses.get(i).enrol(statement);
            ok(panel.witnesses.get(i).name() + " enrols", result.accepted());
            ok("and its baseline is its own offset against the statement",
                    result.accepted() && result.baselineOffsetMillis() == panel.skews[i]);
            enrolled.add(result.coSignature());
        }
        Map<String, java.security.PublicKey> known = panel.known();
        ok("all five enrolments verify, and ENROLMENT IS ALL FIVE AND NOT A QUORUM",
                statement.complete(enrolled, known, 5));
        ok("three would not be enough to open: that spends the margin the five exist for",
                !statement.complete(enrolled.subList(0, 3), known, 5));

        // THE SPREAD IS RECORDED AND NOTHING IS REFUSED ON IT.
        long spread = Enrolment.spreadMillis(enrolled);
        ok("the spread across five independent clocks is published: " + spread + " ms",
                spread == 5000L);
        ok("and no enrolment failed on it",
                enrolled.stream().allMatch(co -> co != null));
        Map<String, Long> baselines = statement.baselines(enrolled, known);
        ok("and each witness's baseline is derivable from the published bytes alone",
                baselines.size() == 5);

        // A wrong clock at enrolment writes a wrong baseline, and that is the
        // accepted cost: it is ACCEPTED, and the spread is what makes it
        // visible. A tenth-of-an-hour skew enrols exactly as happily.
        Panel late = panelFor(logKey, 1);
        late.clocks.get(0).now = T0 + 360_000L;
        Witness.Enrolled slow = late.witnesses.get(0).enrol(statement);
        ok("a witness six minutes out still enrols -- refusing would be an election that"
                + " cannot open because one operator's time source was slow to settle",
                slow.accepted());
        ok("and its wrong baseline is written down where a reader meets it",
                slow.baselineOffsetMillis() == 360_000L);
    }

    /**
     * THE REFUSAL THAT DATES THE ENROLMENT -- README decision 37, section 11.6.
     * Exercised, not described.
     */
    private static void aWitnessThatHasSeenABallotRefusesToEnrol() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        Enrolment statement = Enrolment.sign(T0, logKey.getPrivate());

        Witness witness = enrolled("on duty", logKey, T0, T0);
        log.append("the first ballot".getBytes(), T0 + 1);
        SignedTreeHead head = log.head(T0 + 2);
        ok("the witness co-signs the first head", witness.offer(head, List.of()).accepted());

        Witness.Enrolled again = witness.enrol(statement);
        ok("and then REFUSES to enrol, because it holds a tree that is not empty",
                !again.accepted());
        ok("and the refusal names the ordering, not a clock",
                again.refusal().contains("holds the tree at 1")
                        && again.refusal().contains("ordering"));

        // So the proof is the ORDER and not anybody's timestamp: five
        // co-signatures over tree 0 cannot have been produced by a witness that
        // had already seen a ballot, whatever its clock said.
        Witness fresh = panelFor(logKey, 1).witnesses.get(0);
        ok("a witness that has seen nothing CAN enrol", fresh.enrol(statement).accepted());
        ok("and cannot enrol twice", !fresh.enrol(statement).accepted());
    }

    /**
     * Section 11.6's "MUST enrol" IS AN OBLIGATION ON THE DEPLOYMENT AND NOT A
     * REFUSAL HERE, and this is the case that fixes which.
     *
     * A witness that never enrolled still co-signs and still publishes its own
     * observed time, so the spread across the five stays visible. What it has
     * not got is a figure to measure drift against -- so nothing of its is
     * refused on drift, and no series of its is attributable.
     *
     * THE OBVIOUS ALTERNATIVE IS WORSE AND IS REJECTED HERE BY NAME: taking the
     * first head's offset as the baseline would let the LOG choose the figure
     * its own drift is measured from, because the first head's timestamp is the
     * log's. A baseline an attacker picks is worse than no baseline, because it
     * looks like one.
     */
    private static void anUnenrolledWitnessHasNoClockRuleAndThatIsVisible() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        log.append("a ballot".getBytes(), T0);
        SignedTreeHead head = log.head(T0 + 1);

        Panel panel = panelFor(logKey, 1);
        Witness witness = panel.witnesses.get(0);
        panel.clocks.get(0).now = T0 + 1 + 9_000_000L;   // hours out, and no baseline
        ok("the witness is not enrolled", !witness.enrolled());
        ok("and holds no baseline at all, which is not the same as a baseline of zero",
                witness.baselineOffsetMillis().isEmpty());
        Witness.Result result = witness.offer(head, List.of());
        ok("it still co-signs, because a refusal here would be an availability failure"
                + " and not a security one", result.accepted());
        ok("and it still publishes its own observed time, so the spread stays visible",
                result.coSignature().observedAtMillis() == witness.observedNowMillis());
        ok("but NOTHING IS REFUSED ON ITS DRIFT, because there is no figure to measure"
                + " drift from -- hours out of step and co-signed",
                result.coSignature().offsetMillis(head) > 1_000_000L);
        ok("and no reader can attribute its drift: Drift has no baseline for it",
                Drift.read(Map.of(), new Drift.Observation(head.treeSize(),
                        head.timestampMillis(), Map.of(Hashing.hex(witness.id()),
                                result.coSignature().observedAtMillis())), 1_000L)
                        .shifts().isEmpty());
        ok("and it holds no evidence against the log, because the log did nothing wrong",
                witness.evidence().isEmpty());
    }

    /**
     * Section 11.5 as decision 37 repaired it: A STEADY OFFSET IS KNOWN AND
     * HARMLESS, A JUMP IS AN ATTACK. The witness here is honestly and
     * constantly three seconds fast, which decision 35's first rule would have
     * punished.
     */
    private static void aSteadyOffsetIsHarmlessAndAJumpIsRefused() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        Panel panel = panelFor(logKey, 1);
        panel.skews[0] = 3_000L;
        Enrolment statement = Enrolment.sign(T0, logKey.getPrivate());
        panel.clocks.get(0).now = T0 + 3_000L;
        Witness witness = panel.witnesses.get(0);
        ok("a witness three seconds fast enrols with a baseline of 3000 ms",
                witness.enrol(statement).baselineOffsetMillis() == 3_000L);

        long when = T0 + 1000;
        for (int i = 0; i < 3; i++) {
            log.append(("ballot " + i).getBytes(), when++);
        }
        SignedTreeHead head = log.head(when);
        panel.clocks.get(0).now = head.timestampMillis() + 3_000L;
        ok("and co-signs happily while the offset stays at 3000 ms",
                witness.offer(head, List.of()).accepted());

        // 14 seconds of drift: inside the tolerance, co-signed, and RECORDED --
        // which is what makes the attribution below possible at all.
        log.append("another ballot".getBytes(), ++when);
        SignedTreeHead next = log.head(++when);
        panel.clocks.get(0).now = next.timestampMillis() + 3_000L + 14_000L;
        Witness.Result tolerated = witness.offer(next, log.consistencyProof(3));
        ok("14 seconds of drift from that baseline is still co-signed", tolerated.accepted());
        ok("and the co-signature records the drifted time rather than hiding it",
                tolerated.coSignature().offsetMillis(next) == 17_000L);

        // 16 seconds: refused, with both values, at the time.
        log.append("a third ballot".getBytes(), ++when);
        SignedTreeHead far = log.head(++when);
        panel.clocks.get(0).now = far.timestampMillis() + 3_000L + 16_000L;
        Witness.Result refused = witness.offer(far, log.consistencyProof(4));
        ok("16 seconds of drift is refused", !refused.accepted());
        ok("and the refusal publishes BOTH values, as section 11.5 requires",
                refused.refusal().contains("baseline offset 3000")
                        && refused.refusal().contains("16000"));
        ok("and the tolerance is fifteen seconds", Witness.TOLERANCE_MILLIS == 15_000L);
    }

    /**
     * A BASELINE SURVIVES A RESTART, and the case exists because the obvious
     * implementation did not -- found 2026-11-17 by restarting a deployed
     * witness.
     *
     * Replaying the stored statement through enrol() re-reads the clock, so the
     * baseline comes back shifted by the distance from the enrolment moment to
     * the restart: 43 ms became 3284 ms after 3.3 seconds, and over a window
     * measured in days it comes back as HOURS. The witness then refuses every
     * honest head on drift -- IT WOULD HAVE LEFT THE QUORUM BY RESTARTING,
     * which is the failure five witnesses exist to absorb and not to cause.
     *
     * restore() recomputes the figure from two SIGNED things instead: the log's
     * statement, and the co-signature this witness itself made over its own
     * observed time. Nobody supplies a number.
     */
    private static void aBaselineSurvivesARestart() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        Enrolment statement = Enrolment.sign(T0, logKey.getPrivate());

        // The witness that enrolled, two seconds fast, and then died.
        Panel before = panelFor(logKey, 1);
        before.clocks.get(0).now = T0 + 2_000L;
        Witness.Enrolled enrolled = before.witnesses.get(0).enrol(statement);
        ok("it enrolled with a baseline of 2000 ms",
                enrolled.baselineOffsetMillis() == 2_000L);
        Enrolment.Co stored = enrolled.coSignature();

        // The same witness, same keystore, back after a long outage: a whole
        // day of real time has passed and the log's heads have moved with it.
        Clock clock = new Clock(T0 + 86_400_000L + 2_000L);
        Witness after = new Witness("restarted", before.keysOf(0), logKey.getPublic(), clock);

        // What the WRONG implementation does, staged so the number is visible.
        Witness wrong = new Witness("re-enrolled", before.keysOf(0), logKey.getPublic(),
                new Clock(T0 + 86_400_000L + 2_000L));
        ok("re-enrolling after a day gives a baseline a DAY out, not 2000 ms",
                wrong.enrol(statement).baselineOffsetMillis() == 86_402_000L);

        Witness.Enrolled back = after.restore(statement, stored);
        ok("restoring from its own enrolment co-signature gives 2000 ms again", back.accepted()
                && back.baselineOffsetMillis() == 2_000L);

        // And it co-signs the day's heads, which the re-enrolled one cannot.
        long when = T0 + 86_400_000L;
        log.append("a ballot".getBytes(), when++);
        SignedTreeHead head = log.head(when);
        clock.now = head.timestampMillis() + 2_000L;
        ok("so the restarted witness co-signs an honest head", after.offer(head, List.of())
                .accepted());
        Witness.Result wrongly = wrong.offer(head, List.of());
        ok("while the re-enrolled one refuses it -- IT WOULD HAVE LEFT THE QUORUM BY"
                + " RESTARTING", !wrongly.accepted()
                && wrongly.refusal().contains("clock drift"));

        // A baseline is recomputed from signed bytes and never supplied.
        Witness stranger = panelFor(logKey, 1).witnesses.get(0);
        ok("another witness cannot adopt this one's baseline, because the co-signature"
                + " does not verify under its key",
                !stranger.restore(statement, stored).accepted());
        byte[] edited = stored.signature().clone();
        ok("and an edited enrolment co-signature restores nothing",
                !new Witness("x", before.keysOf(0), logKey.getPublic(), new Clock(T0))
                        .restore(statement, new Enrolment.Co(stored.witnessId(),
                                stored.observedAtMillis() + 1, edited)).accepted());
    }

    /**
     * THE PAYOFF. Five independent offset series over the same heads, and the
     * arithmetic that says WHOSE clock moved. README decision 37, LOG-SPEC
     * section 11.5.
     *
     * Both moves here are SMALLER than the 15-second tolerance, on purpose:
     * that is the case where no witness refuses and the evidence still
     * attributes. The third stage is the move that exceeds it, where all five
     * refuse at the time -- the two halves of the same rule.
     */
    private static void theDriftIsAttributed() throws Exception {
        KeyPair logKey = ed25519();
        TransparencyLog log = new TransparencyLog(logKey);
        Panel panel = panelFor(logKey, 5);
        Enrolment statement = Enrolment.sign(T0, logKey.getPrivate());
        List<Enrolment.Co> enrolments = panel.enrolAll(logKey, T0, statement);
        Map<String, java.security.PublicKey> known = panel.known();
        Map<String, Long> baselines = statement.baselines(enrolments, known);

        long when = T0 + 1000;
        for (int i = 0; i < 4; i++) {
            log.append(("ballot " + i).getBytes(), when++);
        }
        SignedTreeHead honest = log.head(when);
        panel.tick(honest);
        Drift.Reading steady = Drift.read(baselines,
                panel.observe(honest, List.of(), known), Drift.NOTICEABLE_MILLIS);
        ok("with every clock where it was, the reading is STEADY",
                steady.verdict() == Drift.Verdict.STEADY);
        System.out.println("  drift at size " + steady.treeSize() + ": " + steady.verdict()
                + " -- " + steady.why());

        // (1) THE LOG'S CLOCK MOVES. It backdates its head by ten seconds while
        // every witness's clock stays exactly where it was.
        log.append("ballot 4".getBytes(), ++when);
        SignedTreeHead backdated = log.head(when + 1 - 10_000L);
        panel.tickAt(when + 1);
        Drift.Observation backdatedSeen =
                panel.observe(backdated, log.consistencyProof(4), known);
        Drift.Reading moved = Drift.read(baselines, backdatedSeen, Drift.NOTICEABLE_MILLIS);
        ok("all five witnesses still co-sign it, because ten seconds is inside the"
                + " 15-second refusal tolerance -- WHICH IS THE CASE THE ATTRIBUTION IS FOR",
                backdatedSeen.observedByWitness().size() == 5);
        ok("and the reader's sensitivity is a smaller number than the refusal tolerance,"
                + " or an attribution would only ever read heads nobody co-signed",
                Drift.NOTICEABLE_MILLIS < Witness.TOLERANCE_MILLIS);
        ok("and the FIVE SERIES SHIFT TOGETHER: the LOG's clock moved",
                moved.verdict() == Drift.Verdict.LOG_CLOCK_MOVED);
        ok("by the same amount in every series, which is the signature of one shared number"
                + " having moved",
                moved.shifts().values().stream().allMatch(s -> s == 10_000L));
        ok("and all five are named as having moved", moved.moved().size() == 5);
        System.out.println("  drift at size " + moved.treeSize() + ": " + moved.verdict()
                + " shift " + moved.commonShiftMillis() + " ms -- " + moved.why());

        // (2) ONE WITNESS'S CLOCK MOVES. The log is honest; witness 3 jumps ten
        // seconds forward and nobody else does.
        log.append("ballot 5".getBytes(), ++when);
        SignedTreeHead fine = log.head(++when);
        panel.tick(fine);
        panel.clocks.get(2).now += 10_000L;
        Drift.Observation one = panel.observe(fine, log.consistencyProof(5), known);
        Drift.Reading alone = Drift.read(baselines, one, Drift.NOTICEABLE_MILLIS);
        ok("ONE SERIES SHIFTS ALONE: that WITNESS's clock moved",
                alone.verdict() == Drift.Verdict.WITNESS_CLOCK_MOVED);
        ok("and it is named", alone.moved().size() == 1
                && alone.moved().contains(Hashing.hex(panel.witnesses.get(2).id())));
        ok("while the other four are steady",
                alone.shifts().entrySet().stream()
                        .filter(e -> !alone.moved().contains(e.getKey()))
                        .allMatch(e -> e.getValue() == 0L));
        System.out.println("  drift at size " + alone.treeSize() + ": " + alone.verdict()
                + " shift " + alone.commonShiftMillis() + " ms -- " + alone.why());

        // (3) AND THE OTHER HALF OF THE SAME RULE: a move that exceeds the
        // tolerance is refused AT THE TIME by all five, so a backdated head
        // never collects a co-signature at all.
        panel.clocks.get(2).now -= 10_000L;
        log.append("ballot 6".getBytes(), ++when);
        SignedTreeHead farBackdated = log.head(++when - 3_600_000L);
        panel.tickAt(when);
        int refusals = 0;
        for (Witness witness : panel.witnesses) {
            Witness.Result result = witness.offer(farBackdated, log.consistencyProof(6));
            if (!result.accepted() && result.refusal().contains("clock drift")) {
                refusals++;
            }
        }
        ok("a head backdated by an hour is refused by all five at the time", refusals == 5);
        System.out.println("  a head backdated by an hour: " + refusals
                + " of 5 witnesses refused it, naming both values");

        // What the arithmetic REFUSES to claim, and it matters as much.
        Drift.Reading pair = Drift.read(baselines, new Drift.Observation(4, T0,
                Map.of(Hashing.hex(panel.witnesses.get(0).id()), T0,
                        Hashing.hex(panel.witnesses.get(1).id()), T0)),
                Drift.NOTICEABLE_MILLIS);
        ok("two series are too few to attribute anything, and it says so",
                pair.verdict() == Drift.Verdict.TOO_FEW_SERIES);
        // Two of these three have shifted 20 seconds from their own baseline
        // and the third has not moved at all, so each observed time is built
        // from that witness's OWN baseline rather than from a shared number.
        Map<String, Long> three = new LinkedHashMap<>();
        for (int i = 0; i < 3; i++) {
            String who = Hashing.hex(panel.witnesses.get(i).id());
            three.put(who, T0 + baselines.get(who) + (i < 2 ? 20_000L : 0L));
        }
        Drift.Reading middle = Drift.read(baselines, new Drift.Observation(4, T0, three),
                Drift.NOTICEABLE_MILLIS);
        ok("and two series of three shifting attributes NOTHING -- named, not blamed",
                middle.verdict() == Drift.Verdict.INCONCLUSIVE);
        System.out.println("  " + middle.verdict() + " -- " + middle.why());
    }

    // ---- helpers ---------------------------------------------------------

    private static KeyPair ed25519() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    /** A witness's own clock, movable so that ONE can move without the others. */
    private static final class Clock implements java.util.function.LongSupplier {
        private long now;

        Clock(long now) {
            this.now = now;
        }

        @Override
        public long getAsLong() {
            return now;
        }
    }

    /**
     * Five witnesses with five clocks and five different skews, which is the
     * arrangement decision 35 demands: witnesses that share a time source are
     * one clock reported five times.
     */
    private static final class Panel {
        private final List<Witness> witnesses = new ArrayList<>();
        private final List<Clock> clocks = new ArrayList<>();
        private final List<KeyPair> keyPairs = new ArrayList<>();
        private final long[] skews;

        Panel(long[] skews) {
            this.skews = skews;
        }

        /** Move every clock to its own skew against this head's timestamp. */
        void tick(SignedTreeHead head) {
            tickAt(head.timestampMillis());
        }

        /** Move every clock to its own skew against a TRUE time. */
        void tickAt(long trueMillis) {
            for (int i = 0; i < clocks.size(); i++) {
                clocks.get(i).now = trueMillis + skews[i];
            }
        }

        /** The key pair behind witness i, so a restart can be staged with it. */
        KeyPair keysOf(int i) {
            return keyPairs.get(i);
        }

        Map<String, java.security.PublicKey> known() {
            Map<String, java.security.PublicKey> known = new LinkedHashMap<>();
            for (Witness witness : witnesses) {
                known.put(Hashing.hex(witness.id()), witness.publicKey());
            }
            return known;
        }

        List<Enrolment.Co> enrolAll(KeyPair logKey, long at) throws Exception {
            return enrolAll(logKey, at, Enrolment.sign(at, logKey.getPrivate()));
        }

        List<Enrolment.Co> enrolAll(KeyPair logKey, long at, Enrolment statement)
                throws Exception {
            tickAt(at);
            List<Enrolment.Co> out = new ArrayList<>();
            for (Witness witness : witnesses) {
                out.add(witness.enrol(statement).coSignature());
            }
            return out;
        }

        /**
         * Offer the head to all five and read the PUBLISHED bytes back: the
         * log's own signed timestamp and each witness's own signed observation.
         * Nothing here is taken from a witness's internal state.
         */
        Drift.Observation observe(SignedTreeHead head, List<byte[]> proof,
                Map<String, java.security.PublicKey> known) throws Exception {
            List<CoSignature> cosigned = new ArrayList<>();
            for (Witness witness : witnesses) {
                Witness.Result result = witness.offer(head, proof);
                if (result.accepted()) {
                    cosigned.add(result.coSignature());
                }
            }
            WitnessedHead witnessed = new WitnessedHead(head, cosigned);
            Map<String, Long> observed = new LinkedHashMap<>();
            for (CoSignature co : cosigned) {
                if (known.containsKey(co.id()) && co.verify(known.get(co.id()), head)) {
                    observed.put(co.id(), co.observedAtMillis());
                }
            }
            // The spread is published beside it, and nothing refuses on it.
            witnessed.observedSpreadMillis(known);
            return new Drift.Observation(head.treeSize(), head.timestampMillis(), observed);
        }
    }

    private static Panel panelFor(KeyPair logKey, int count) throws Exception {
        long[] allSkews = {0L, 1_500L, -2_000L, 500L, 3_000L};
        long[] skews = new long[count];
        System.arraycopy(allSkews, 0, skews, 0, Math.min(count, allSkews.length));
        Panel panel = new Panel(skews);
        String[] names = {"first", "second", "third", "fourth", "fifth"};
        for (int i = 0; i < count; i++) {
            Clock clock = new Clock(0L);
            KeyPair keys = ed25519();
            panel.clocks.add(clock);
            panel.keyPairs.add(keys);
            panel.witnesses.add(new Witness(names[i % names.length], keys,
                    logKey.getPublic(), clock));
        }
        return panel;
    }

    /**
     * One enrolled witness whose clock is exactly the true time, for the cases
     * that are about the tree and not about the clock.
     */
    private static Witness enrolled(String name, KeyPair logKey, long enrolAt, long now)
            throws Exception {
        Clock clock = new Clock(enrolAt);
        Witness witness = new Witness(name, ed25519(), logKey.getPublic(), clock);
        witness.enrol(Enrolment.sign(enrolAt, logKey.getPrivate()));
        clock.now = now;
        return witness;
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }
}
