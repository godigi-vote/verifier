package lks.evote.mirror;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import lks.evote.log.Hashing;
import lks.evote.log.MerkleTree;
import lks.evote.log.SignedTreeHead;

/**
 * The mirror tier's checks -- README decisions 55, 56 and 57.
 *
 * What is asserted here is mostly about WHAT A CLIENT CONCLUDES, not about
 * arithmetic: the Merkle range proof is log/'s and is tested exhaustively in
 * LogTest. The property this component has to hold is decision 55.7's, that
 * only one of five outcomes may ever be reported to a voter, and it is asserted
 * here as a rule over the enum rather than as a habit of its callers.
 */
public final class MirrorTest {

    private static int checks = 0;
    private static int failures = 0;

    public static void main(String[] args) throws Exception {
        theBoundary();
        theDeployedBoundarysArithmetic();
        chunksRoundTrip();
        chunksRejectMalformed();
        everyLeafVerifiesThroughItsOwnChunk();
        exactlyOneOutcomeIsActionable();
        theFiveOutcomes();
        storesRoundTrip();
        diffAttributes();
        diffRefusesToAttribute();
        diffListsTheDisputedLeaves();
        disputeIsPublished();
        fullMirrorReproducesTheBallots();
        ingestAcceptsAnHonestLog();
        ingestRefusesEverythingElse();
        aDumpFillsTheFullMirror();

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the chunk boundary ---------------------------------------------

    private static void theBoundary() {
        Chunks c = new Chunks(8);
        ok("chunk of leaf 0 is 0", c.chunkOf(0) == 0);
        ok("chunk of leaf 7 is 0", c.chunkOf(7) == 0);
        ok("chunk of leaf 8 is 1", c.chunkOf(8) == 1);
        ok("first leaf of chunk 2 is 16", c.firstLeaf(2) == 16);
        ok("chunk 2 of a tree of 20 ends at 20", c.endLeaf(2, 20) == 20);
        ok("chunk 1 of a tree of 20 ends at 16", c.endLeaf(1, 20) == 16);
        ok("a tree of 20 has 3 chunks", c.chunkCount(20) == 3);
        ok("a tree of 16 has 2 chunks", c.chunkCount(16) == 2);
        ok("a tree of 0 has no chunks", c.chunkCount(0) == 0);
        ok("chunk 1 of a tree of 20 is full", c.isFull(1, 20));
        ok("chunk 2 of a tree of 20 is not full", !c.isFull(2, 20));
        boolean refused = false;
        try {
            new Chunks(10);
        } catch (IllegalArgumentException expected) {
            refused = true;
        }
        ok("a boundary that is not a power of two is REFUSED", refused);
    }

    /**
     * The numbers §57.1 and Chunks' own comment are built on, asserted rather
     * than asserted-in-prose -- because a comment that says 4.06 MiB and a
     * constant that says something else is how a privacy parameter drifts.
     */
    private static void theDeployedBoundarysArithmetic() {
        ok("the deployed boundary is 65,536 leaves", Chunks.CHUNK_LEAVES == 65536);
        long bytes = HashStore.bytesFor(Chunks.CHUNK_LEAVES);
        ok("a full chunk of hashes is 4,259,840 bytes", bytes == 4_259_840L);
        ok("which is under the 5 MB a client was said to fetch", bytes < 5_000_000L);
        ok("and the next power of two would be over it",
                HashStore.bytesFor(Chunks.CHUNK_LEAVES * 2L) > 5_000_000L);
        // §57.1's table, which the decision quotes.
        ok("ten million leaf hashes are about 650 MB in this format",
                HashStore.bytesFor(10_000_000L) == 650_000_000L);
    }

    // ---- the served file -------------------------------------------------

    private static void chunksRoundTrip() throws Exception {
        Fixture f = new Fixture(20, 8);
        Chunk cut = Chunk.cut(f.tree, f.head, f.boundary, 1);
        Chunk back = Chunk.parse(cut.serialise());
        ok("a served chunk parses back", back != null);
        ok("with the same tree size", back.head().treeSize() == cut.head().treeSize());
        ok("the same root", Arrays.equals(back.head().rootHash(), cut.head().rootHash()));
        ok("the same signature", Arrays.equals(back.head().signature(), cut.head().signature()));
        ok("the same first leaf", back.firstLeaf() == cut.firstLeaf());
        ok("the same leaves in the same order", sameList(back.leaves(), cut.leaves()));
        ok("the same frontier in the same order", sameList(back.frontier(), cut.frontier()));
        ok("and the head it carries still verifies after a round trip",
                back.head().verify(f.keys.getPublic()));
    }

    private static void chunksRejectMalformed() throws Exception {
        Fixture f = new Fixture(20, 8);
        String good = Chunk.cut(f.tree, f.head, f.boundary, 1).serialise();
        ok("rejects an unknown key", Chunk.parse(good + "surprise ABCD\n") == null);
        ok("rejects a line with no value", Chunk.parse(good + "orphan\n") == null);
        ok("rejects a short hash",
                Chunk.parse(good.replaceFirst("leaf [0-9A-F]{64}", "leaf ABCD")) == null);
        ok("rejects a chunk with no leaves",
                Chunk.parse(good.replaceAll("leaf [0-9A-F]{64}\n", "")) == null);
        ok("rejects a chunk with no head",
                Chunk.parse(good.replaceAll("root_hash [0-9A-F]{64}\n", "")) == null);
        ok("rejects empty input", Chunk.parse("") == null);
    }

    // ---- what a client concludes -----------------------------------------

    /**
     * The receipt check over every leaf of a tree that spans several chunks,
     * including the short last one -- which is the chunk whose frontier is the
     * larger kind, so it is the one most likely to be wrong.
     */
    private static void everyLeafVerifiesThroughItsOwnChunk() throws Exception {
        for (int n : new int[] {1, 7, 8, 9, 16, 21}) {
            Fixture f = new Fixture(n, 8);
            for (int leaf = 0; leaf < n; leaf++) {
                Chunk cut = Chunk.cut(f.tree, f.head, f.boundary, f.boundary.chunkOf(leaf));
                ReceiptCheck.Outcome outcome = ReceiptCheck.check(
                        cut, leaf, f.tree.leafHash(leaf), f.keys.getPublic());
                ok("n=" + n + " leaf " + leaf + " is INCLUDED through its own chunk",
                        outcome == ReceiptCheck.Outcome.INCLUDED);
            }
        }
    }

    /**
     * DECISION 55.7 AS A RULE RATHER THAN A HABIT: `cannot reach` must never be
     * reported as `receipt absent`. If a sixth outcome is ever added, this fails
     * until somebody decides whether a voter may be told about it.
     */
    private static void exactlyOneOutcomeIsActionable() {
        List<ReceiptCheck.Outcome> actionable = new ArrayList<>();
        for (ReceiptCheck.Outcome o : ReceiptCheck.Outcome.values()) {
            if (o.actionable()) {
                actionable.add(o);
            }
        }
        ok("exactly one outcome is actionable", actionable.size() == 1);
        ok("and it is ABSENT", actionable.contains(ReceiptCheck.Outcome.ABSENT));
        for (ReceiptCheck.Outcome o : ReceiptCheck.Outcome.values()) {
            ok(o + " has a message of its own", !ReceiptCheck.message(o).isBlank());
        }
        ok("the UNUSABLE message says it is not a statement about the ballot",
                ReceiptCheck.message(ReceiptCheck.Outcome.UNUSABLE)
                        .contains("NOT A STATEMENT ABOUT YOUR BALLOT"));
        ok("and the ABSENT message tells the voter to cast again FIRST",
                ReceiptCheck.message(ReceiptCheck.Outcome.ABSENT).contains("Cast again"));
    }

    private static void theFiveOutcomes() throws Exception {
        Fixture f = new Fixture(20, 8);
        Chunk chunk1 = Chunk.cut(f.tree, f.head, f.boundary, 1);

        ok("INCLUDED for a leaf that is there",
                ReceiptCheck.check(chunk1, 9, f.tree.leafHash(9), f.keys.getPublic())
                        == ReceiptCheck.Outcome.INCLUDED);

        // ABSENT is the omission publish/ exists to convict: the chunk is the
        // real tree and verifies, and the leaf at the voter's index is NOT the
        // one their receipt names. Staged with a receipt from another tree, so
        // nothing here is tampered and the range proof still holds.
        byte[] otherLeaf = Hashing.leafHash("a ballot the log did not record".getBytes("UTF-8"));
        ok("ABSENT when the chunk verifies and the voter's hash is not at their index",
                ReceiptCheck.check(chunk1, 9, otherLeaf, f.keys.getPublic())
                        == ReceiptCheck.Outcome.ABSENT);

        // HEAD_TOO_OLD: a lagging mirror, which is the false alarm §55.4 warns
        // about and the reason this is not ABSENT.
        Fixture old = new Fixture(10, 8);
        Chunk behind = Chunk.cut(old.tree, old.head, old.boundary, 1);
        ok("HEAD_TOO_OLD when the mirror has not caught up with the ballot",
                ReceiptCheck.check(behind, 15, f.tree.leafHash(15), old.keys.getPublic())
                        == ReceiptCheck.Outcome.HEAD_TOO_OLD);

        Chunk chunk0 = Chunk.cut(f.tree, f.head, f.boundary, 0);
        ok("WRONG_CHUNK when the chunk does not cover the leaf",
                ReceiptCheck.check(chunk0, 9, f.tree.leafHash(9), f.keys.getPublic())
                        == ReceiptCheck.Outcome.WRONG_CHUNK);

        ok("UNUSABLE when no chunk could be fetched at all",
                ReceiptCheck.check(null, 9, f.tree.leafHash(9), f.keys.getPublic())
                        == ReceiptCheck.Outcome.UNUSABLE);
        KeyPair impostor = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        ok("UNUSABLE when the head is not signed by the log the client ships a key for",
                ReceiptCheck.check(chunk1, 9, f.tree.leafHash(9), impostor.getPublic())
                        == ReceiptCheck.Outcome.UNUSABLE);
        List<byte[]> badFrontier = new ArrayList<>(chunk1.frontier());
        badFrontier.set(0, flip(badFrontier.get(0)));
        Chunk tampered = new Chunk(
                chunk1.head(), chunk1.chunk(), chunk1.firstLeaf(), chunk1.leaves(), badFrontier);
        ok("UNUSABLE when the frontier does not rebuild the signed root",
                ReceiptCheck.check(tampered, 9, f.tree.leafHash(9), f.keys.getPublic())
                        == ReceiptCheck.Outcome.UNUSABLE);
        // AND THE ONE THAT MATTERS MOST: a mirror that swaps a leaf cannot turn
        // a good receipt into ABSENT, because the swap breaks the root first.
        List<byte[]> swapped = new ArrayList<>(chunk1.leaves());
        swapped.set(1, flip(swapped.get(1)));
        Chunk lying = new Chunk(
                chunk1.head(), chunk1.chunk(), chunk1.firstLeaf(), swapped, chunk1.frontier());
        ok("A LYING MIRROR CANNOT MANUFACTURE AN ABSENT VERDICT: it gets UNUSABLE",
                ReceiptCheck.check(lying, 9, f.tree.leafHash(9), f.keys.getPublic())
                        == ReceiptCheck.Outcome.UNUSABLE);
    }

    // ---- the store and the diff ------------------------------------------

    private static void storesRoundTrip() throws Exception {
        Path dir = Files.createTempDirectory("mirror-test");
        Path file = dir.resolve("hashes.txt");
        MerkleTree tree = treeOf(12);
        HashStore.write(file, tree.leafHashes());
        ok("a store round-trips", sameList(HashStore.read(file), tree.leafHashes()));
        ok("and is one line a leaf",
                Files.readAllLines(file).size() == 12);
        Files.writeString(file, "ABCD\n");
        boolean refused = false;
        try {
            HashStore.read(file);
        } catch (java.io.IOException expected) {
            refused = true;
        }
        ok("a truncated store is REFUSED rather than read as a short leaf", refused);
    }

    private static void diffAttributes() throws Exception {
        Fixture f = new Fixture(20, 8);
        List<byte[]> whole = f.tree.leafHashes();
        List<byte[]> behind = new ArrayList<>(whole.subList(0, 17));

        Diff.Result agree = Diff.compare(whole, whole, f.head);
        ok("two complete copies AGREE", agree.verdict() == Diff.Verdict.AGREE);
        ok("and nothing is in dispute", agree.disputed().isEmpty());

        Diff.Result second = Diff.compare(whole, behind, f.head);
        ok("a copy that is behind is named as the wrong one",
                second.verdict() == Diff.Verdict.SECOND_IS_WRONG);
        ok("and the three missing leaves are listed", second.disputed().size() == 3);

        Diff.Result first = Diff.compare(behind, whole, f.head);
        ok("and the same in the other order", first.verdict() == Diff.Verdict.FIRST_IS_WRONG);

        // The log's own failure, which is not a mirror's.
        SignedTreeHead twin = SignedTreeHead.sign(
                f.head.treeSize(), f.head.timestampMillis(),
                flip(f.head.rootHash()), f.keys.getPrivate());
        Diff.Result equivocation = Diff.equivocation(f.head, twin);
        ok("two heads at one tree size are the LOG equivocating",
                equivocation.verdict() == Diff.Verdict.LOG_EQUIVOCATED);
        ok("and it says so rather than blaming a copy",
                equivocation.why().contains("witness/"));
    }

    private static void diffRefusesToAttribute() throws Exception {
        Fixture f = new Fixture(20, 8);
        List<byte[]> a = new ArrayList<>(f.tree.leafHashes().subList(0, 19));
        List<byte[]> b = new ArrayList<>(f.tree.leafHashes().subList(0, 18));
        Diff.Result result = Diff.compare(a, b, f.head);
        ok("when NEITHER copy rebuilds the signed root, nothing is attributed",
                result.verdict() == Diff.Verdict.NEITHER_IS_THE_SIGNED_TREE);
        ok("and it says what it is also consistent with",
                result.why().contains("attributes nothing"));
    }

    private static void diffListsTheDisputedLeaves() throws Exception {
        Fixture f = new Fixture(20, 8);
        List<byte[]> whole = f.tree.leafHashes();
        List<byte[]> swapped = new ArrayList<>(whole);
        swapped.set(5, flip(swapped.get(5)));
        List<Diff.Disputed> disputed = Diff.disputed(whole, swapped, 20);
        ok("one differing leaf is one disputed receipt", disputed.size() == 1);
        ok("named by its leaf index", disputed.get(0).leafIndex() == 5);
        ok("with both copies' hashes, so a reader can see which is which",
                disputed.get(0).first() != null && disputed.get(0).second() != null);
        List<Diff.Disputed> missing = Diff.disputed(whole, whole.subList(0, 18), 20);
        ok("a copy that stops short disputes the leaves it never had",
                missing.size() == 2);
        ok("and those are reported as MISSING rather than as a different hash",
                missing.get(0).describe().contains("second=MISSING"));
    }

    /**
     * The publication of the dispute list -- decision 55.3's remaining half.
     *
     * WHAT IS CHECKED IS THE ARTIFACT AND NOT THE ARITHMETIC, which the three
     * blocks above already cover: that the file a voter would read says the
     * remedy, says what it is not, carries the LOG's time and not a mirror's,
     * and distinguishes a copy that is behind from a copy that has lost a leaf.
     */
    private static void disputeIsPublished() throws Exception {
        Fixture f = new Fixture(20, 8);
        List<byte[]> whole = f.tree.leafHashes();
        List<byte[]> behind = new ArrayList<>(whole.subList(0, 17));

        String tail = Dispute.render(Diff.compare(whole, behind, f.head), f.head,
                "copy-a", whole.size(), "copy-b", behind.size());
        ok("the published list names the verdict", tail.contains("verdict SECOND_IS_WRONG"));
        ok("and the remedy, which is to RE-CAST and not to attend a station",
                tail.contains("RE-CAST while the digital"));
        ok("and says what it does NOT mean, in the voter's own terms",
                tail.contains("IT DOES\n# NOT MEAN YOUR BALLOT IS GONE"));
        ok("it carries no signature and says why a mirror's would add nothing",
                !tail.contains("signature ") && tail.contains("A mirror signs nothing"));
        ok("the time in it is the log's, out of the signed head",
                tail.contains("head_timestamp_millis " + f.head.timestampMillis()));
        ok("and no mirror's clock appears anywhere in it",
                !tail.contains("published_at") && !tail.contains("generated_at"));
        ok("the three leaves are listed with their indices",
                tail.contains("disputed leaf=17 ") && tail.contains("disputed leaf=19 "));
        ok("a leaf the second copy never had is MISSING rather than a hash",
                tail.contains("second=MISSING"));
        ok("the surviving set is a count and not a second copy of the store",
                tail.contains("surviving_count 17"));

        // THE DISTINCTION Diff's verdict does not draw, and the reason this
        // class computes a shape at all: both of these are SECOND_IS_WRONG.
        ok("a copy that is BEHIND is shaped TAIL_ONLY", tail.contains("shape TAIL_ONLY"));
        ok("and the file says publishing that to voters is the OPERATOR's call",
                tail.contains("THE OPERATOR'S CALL"));

        List<byte[]> lossy = new ArrayList<>(whole);
        lossy.set(5, flip(lossy.get(5)));
        String interior = Dispute.render(Diff.compare(whole, lossy, f.head), f.head,
                "copy-a", whole.size(), "copy-b", lossy.size());
        ok("a copy that ALTERED a leaf in its own range is shaped INTERIOR",
                interior.contains("shape INTERIOR"));
        ok("and that is reported as a differing hash, not as missing",
                interior.contains("disputed_different 1"));

        // A hole inside the range a copy claims is loss, not lag -- the case
        // the shape would get wrong if it only looked at the last index.
        List<byte[]> holed = new ArrayList<>(whole);
        holed.set(5, null);
        ok("a NULL leaf inside a copy's range is INTERIOR and not TAIL_ONLY",
                Dispute.shape(Diff.disputed(whole, holed, 20), whole.size(), holed.size())
                        == Dispute.Shape.INTERIOR);

        String agreed = Dispute.render(Diff.compare(whole, whole, f.head), f.head,
                "copy-a", whole.size(), "copy-b", whole.size());
        ok("two copies that agree still produce a publishable file",
                agreed.contains("verdict AGREE") && agreed.contains("shape NONE"));
        ok("with nothing in dispute", agreed.contains("disputed_count 0"));
    }

    /**
     * The full mirror's own job -- decision 57's "what if the log is gone".
     *
     * THE LEAVES HERE ARE REAL SUBMISSIONS, framed as question 36 specifies,
     * because the point of the test is that a ballot comes back out. The other
     * fixtures in this file append plain strings, which is right for hash
     * arithmetic and useless for a reproduction.
     */
    private static void fullMirrorReproducesTheBallots() throws Exception {
        List<byte[]> ballots = new ArrayList<>();
        List<byte[]> leaves = new ArrayList<>();
        MerkleTree tree = new MerkleTree();
        for (int i = 0; i < 6; i++) {
            byte[] ballot = ("a ballot, number " + i).getBytes(StandardCharsets.UTF_8);
            ballots.add(ballot);
            byte[] leaf = framed(ballot, new byte[] {1, 2, 3}, new byte[] {4, 5}, new byte[] {6});
            leaves.add(leaf);
            tree.append(leaf);
        }
        KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        SignedTreeHead head = SignedTreeHead.sign(
                6, 1_700_000_000_000L, tree.root(), keys.getPrivate());

        Path dir = Files.createTempDirectory("mirror-leaves");
        LeafStore.write(dir, leaves);
        ok("a full mirror's store holds one file per leaf", LeafStore.size(dir) == 6);
        ok("and reading it back gives the same bytes",
                Arrays.equals(LeafStore.read(dir).get(3), leaves.get(3)));
        ok("its leaf hashes are the tree's",
                Arrays.equals(LeafStore.leafHashes(dir).get(3), tree.leafHash(3)));

        Reproduce.Result result = Reproduce.rebuild(dir, head);
        ok("THE STORE IS PROVED TO BE THE LOG'S TREE before anything is recovered",
                result.isTheSignedTree());
        ok("and the ballots come back out of the leaves",
                Arrays.equals(result.ballots().get(4), ballots.get(4)));
        ok("with their confirmation hashes, which are the leaf hashes",
                Arrays.equals(result.confirmationHashes().get(4), tree.leafHash(4)));

        Path out = Files.createTempDirectory("mirror-reproduced");
        Reproduce.write(out, result, head);
        String index = Files.readString(out.resolve("REPRODUCED.txt"), StandardCharsets.UTF_8);
        ok("the written set names the head it was proved against",
                index.contains("head_tree_size 6"));
        ok("AND NAMES WHAT IS STILL MISSING, which is the election authority's half",
                index.contains("context.json") && index.contains("tally.json")
                        && index.contains("manifest.json"));
        ok("and says the filenames are NOT the record's", index.contains("NOT THE RECORD'S"));
        ok("the ballots are on disk in leaf order",
                Arrays.equals(Files.readAllBytes(out.resolve("ballots/ballot-00000002.bin")),
                        ballots.get(2)));

        // THE CHECKS THAT WOULD BE VACUOUS IF THEY COULD ONLY PASS.
        Path altered = Files.createTempDirectory("mirror-altered");
        LeafStore.write(altered, leaves);
        Files.write(LeafStore.fileFor(altered, 2), "not the leaf that was logged"
                .getBytes(StandardCharsets.UTF_8));
        Reproduce.Result wrong = Reproduce.rebuild(altered, head);
        ok("a store with one leaf altered is NOT the signed tree", !wrong.isTheSignedTree());
        ok("and it says a root cannot name the leaf, pointing at Diff for that",
                wrong.why().contains("cannot say WHICH") && wrong.why().contains("Diff"));
        ok("no ballot is recovered from a store that is not the tree",
                wrong.ballots().isEmpty());
        threwIo("and writing a set from one is refused outright",
                () -> Reproduce.write(Files.createTempDirectory("nope"), wrong, head));

        Path behind = Files.createTempDirectory("mirror-behind");
        LeafStore.write(behind, leaves.subList(0, 4));
        Reproduce.Result lagging = Reproduce.rebuild(behind, head);
        ok("a store behind the head is reported as behind, with the shortfall",
                !lagging.isTheSignedTree() && lagging.why().contains("missing 2 ballots"));

        // APPEND-ONLY, which is the one property that keeps a copy a copy.
        threwIo("a store refuses to overwrite a leaf it already holds",
                () -> LeafStore.append(dir, 2, leaves.get(2)));
        Path gapped = Files.createTempDirectory("mirror-gap");
        LeafStore.append(gapped, 0, leaves.get(0));
        LeafStore.append(gapped, 1, leaves.get(1));
        LeafStore.append(gapped, 3, leaves.get(3));
        ok("and a store with a gap is the leaves BEFORE it, never renumbered",
                LeafStore.size(gapped) == 2);

        // THE FRAMING'S REFUSALS -- question 36's inverse, which exists nowhere
        // else in the repository, and since question 65 the VERSION's too.
        //
        // EACH ONE IS VERSIONED EXCEPT THE TWO THAT ARE ABOUT THE VERSION, or
        // they would all be refused for the same reason and three checks would
        // be one. That is what these lines looked like for an hour on
        // 2026-11-27 and it is worth saying: a negative check that passes for
        // the wrong reason is a check that stops testing what it names.
        threwIo("a field length that overruns the leaf is refused",
                () -> Reproduce.ballotOf(versioned(new byte[] {0, 0, 0, 9, 1, 2, 3})));
        threwIo("a length cut short is refused",
                () -> Reproduce.ballotOf(versioned(new byte[] {0, 0, 1})));
        threwIo("a leaf with three fields is not a submission",
                () -> Reproduce.ballotOf(versioned(framedParts(new byte[] {1}, new byte[] {2},
                        new byte[] {3}))));
        ok("and four fields are, which is what makes the three above checks",
                Arrays.equals(Reproduce.ballotOf(leaves.get(0)), ballots.get(0)));

        // QUESTION 65: THE VERSION BYTE, AND WHAT THE OLD LAYOUT NOW LOOKS LIKE.
        threwIo("a leaf with NO version byte -- every leaf written before"
                        + " 2026-11-27 -- is refused",
                () -> Reproduce.ballotOf(framedParts(framedParts(new byte[] {1}),
                        new byte[] {2}, new byte[] {3}, new byte[] {4})));
        ok("and the refusal NAMES the old layout rather than the field count",
                refusalOf(() -> Reproduce.ballotOf(framedParts(framedParts(new byte[] {1}),
                        new byte[] {2}, new byte[] {3}, new byte[] {4})))
                        .contains("pre-2026-11-27 layout"));
        byte[] future = versioned(framedParts(framedParts(new byte[] {1}), new byte[] {2},
                new byte[] {3}, new byte[] {4}));
        future[0] = (byte) 0x02;
        threwIo("and a leaf from a NEWER producer is refused rather than parsed",
                () -> Reproduce.ballotOf(future));
        ok("and that refusal names both versions, the one found and the one implemented",
                refusalOf(() -> Reproduce.ballotOf(future)).contains("0x02")
                        && refusalOf(() -> Reproduce.ballotOf(future)).contains("0x01"));
        threwIo("an empty leaf has no version byte and is refused as such",
                () -> Reproduce.ballotOf(new byte[0]));

        // QUESTION 65: THE BALLOT FIELD'S SECOND PART, where the cross-list
        // proof rides now that it is inside the signed leaf.
        byte[] proof = "{\"cross_list\":\"a proof\"}".getBytes(StandardCharsets.UTF_8);
        byte[] withProof = framedWithCrossList(ballots.get(0), proof, new byte[] {2},
                new byte[] {3}, new byte[] {4});
        ok("a leaf with TWO ballot parts yields the same ballot",
                Arrays.equals(Reproduce.ballotOf(withProof), ballots.get(0)));
        ok("and the cross-list proof beside it, byte for byte",
                Arrays.equals(Reproduce.crossListOf(withProof), proof));
        ok("while a one-part leaf reports NO proof rather than an empty one",
                Reproduce.crossListOf(leaves.get(0)) == null);
        threwIo("an EMPTY second part is refused: absent and empty are not two encodings",
                () -> Reproduce.crossListOf(framedWithCrossList(ballots.get(0), new byte[0],
                        new byte[] {2}, new byte[] {3}, new byte[] {4})));
        threwIo("and a ballot field with THREE parts is refused",
                () -> Reproduce.ballotOf(versioned(framedParts(
                        framedParts(new byte[] {1}, new byte[] {2}, new byte[] {3}),
                        new byte[] {2}, new byte[] {3}, new byte[] {4}))));
    }

    /** The message a refusal carried, so a check can assert WHICH refusal it was. */
    private static String refusalOf(Throwing body) {
        try {
            body.run();
            return "";
        } catch (Exception e) {
            return e.getMessage() == null ? "" : e.getMessage();
        }
    }

    /**
     * One submission, framed as Admission.Submission.canonical() writes it --
     * VERSIONED, and with the ballot inside a BALLOT FIELD, since question 65
     * (2026-11-27).
     *
     * STILL BY HAND AND NOT BY CALLING THE PRODUCER, which is the same reason
     * Reproduce itself does not import it: README decision 19 gives mirror/ its
     * own build and tools/isolation.py check 5 reports an import that leaves
     * the root. What keeps the two equal is
     * web_client/testdata/java-log-vectors.json, emitted from the real
     * canonical() and read by both sides.
     */
    private static byte[] framed(byte[] ballot, byte[] key, byte[] blindSig, byte[] credSig) {
        return versioned(framedParts(framedParts(ballot), key, blindSig, credSig));
    }

    /** The same leaf with the cross-list proof as the ballot field's second part. */
    private static byte[] framedWithCrossList(byte[] ballot, byte[] crossList, byte[] key,
            byte[] blindSig, byte[] credSig) {
        return versioned(framedParts(framedParts(ballot, crossList), key, blindSig, credSig));
    }

    private static byte[] versioned(byte[] body) {
        byte[] out = new byte[1 + body.length];
        out[0] = Reproduce.VERSION;
        System.arraycopy(body, 0, out, 1, body.length);
        return out;
    }

    private static byte[] framedParts(byte[]... parts) {
        int total = 0;
        for (byte[] part : parts) {
            total += 4 + part.length;
        }
        byte[] out = new byte[total];
        int at = 0;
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

    /** A refusal is this component's normal output, so it is asserted like any other. */
    private interface Throwing {
        void run() throws Exception;
    }

    private static void threwIo(String what, Throwing body) {
        try {
            body.run();
            ok(what, false);
        } catch (Exception expected) {
            ok(what, true);
        }
    }

    // ---- what a mirror checks before it accepts anything -----------------

    /**
     * The honest path, including the catch-up a real mirror does: ingest a
     * prefix, then extend it, with a consistency proof each time.
     */
    private static void ingestAcceptsAnHonestLog() throws Exception {
        MerkleTree tree = treeOf(20);
        KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        List<byte[]> all = tree.leafHashes();

        // A first ingest: nothing held, no earlier head to extend.
        SignedTreeHead at12 = SignedTreeHead.sign(
                12, 1_700_000_000_000L, tree.rootAt(12), keys.getPrivate());
        Ingest.Result first = Ingest.check(
                List.of(), null, all.subList(0, 12), at12, null, keys.getPublic());
        ok("a first ingest is ACCEPTED", first.accepted());
        ok("and it holds every leaf the head is over", first.store().size() == 12);
        ok("and says the root was recomputed rather than trusted",
                first.why().contains("recomputed from the hashes rather than trusted"));

        // THE CATCH-UP, which is what makes a mirror able to lag and recover.
        SignedTreeHead at20 = SignedTreeHead.sign(
                20, 1_700_000_001_000L, tree.root(), keys.getPrivate());
        Ingest.Result second = Ingest.check(
                first.store(), at12, all.subList(12, 20), at20,
                tree.consistencyProof(12, 20), keys.getPublic());
        ok("a catch-up that extends the held head is ACCEPTED", second.accepted());
        ok("and consistency is stated as proved, not assumed",
                second.why().contains("consistency proved"));
        ok("and the store is the whole tree", sameList(second.store(), all));

        // Nothing new is not a failure.
        Ingest.Result again = Ingest.check(
                second.store(), at20, List.of(), at20, List.of(), keys.getPublic());
        ok("the same head again is UNCHANGED rather than an error",
                again.verdict() == Ingest.Verdict.UNCHANGED);
    }

    /**
     * Every way a log can be wrong, and the one that matters most is
     * ROOT_MISMATCH: it is the check that lets the log serve hashes at all.
     */
    private static void ingestRefusesEverythingElse() throws Exception {
        MerkleTree tree = treeOf(20);
        KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair impostor = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        List<byte[]> all = tree.leafHashes();
        SignedTreeHead at20 = SignedTreeHead.sign(
                20, 1_700_000_000_000L, tree.root(), keys.getPrivate());

        ok("a head signed by anybody else is BAD_SIGNATURE",
                Ingest.check(List.of(), null, all, at20, null, impostor.getPublic())
                        .verdict() == Ingest.Verdict.BAD_SIGNATURE);

        List<byte[]> oneWrong = new ArrayList<>(all);
        oneWrong.set(7, flip(oneWrong.get(7)));
        Ingest.Result wrong = Ingest.check(
                List.of(), null, oneWrong, at20, null, keys.getPublic());
        ok("ONE WRONG HASH IS CAUGHT: ROOT_MISMATCH",
                wrong.verdict() == Ingest.Verdict.ROOT_MISMATCH);
        ok("and it says this is the check that lets hashes be served",
                wrong.why().contains("lets the log serve hashes at all"));
        ok("and it accepts no store at all when it refuses", wrong.store().isEmpty());

        List<byte[]> outOfOrder = new ArrayList<>(all);
        byte[] swap = outOfOrder.get(3);
        outOfOrder.set(3, outOfOrder.get(4));
        outOfOrder.set(4, swap);
        ok("hashes OUT OF ORDER are caught by the same check",
                Ingest.check(List.of(), null, outOfOrder, at20, null, keys.getPublic())
                        .verdict() == Ingest.Verdict.ROOT_MISMATCH);

        ok("a short fetch is caught before any arithmetic",
                Ingest.check(List.of(), null, all.subList(0, 19), at20, null, keys.getPublic())
                        .verdict() == Ingest.Verdict.ROOT_MISMATCH);

        // A LOG THAT REPLACED HISTORY -- and the two refusals that catch it are
        // NOT redundant, which this pair of cases is here to pin down. Found
        // 2026-11-19 by writing the second one first and watching the first
        // check fire instead.
        MerkleTree forked = new MerkleTree();
        for (int i = 0; i < 20; i++) {
            forked.append(("forked-" + i).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        SignedTreeHead forkedHead = SignedTreeHead.sign(
                20, 1_700_000_002_000L, forked.root(), keys.getPrivate());
        SignedTreeHead held12 = SignedTreeHead.sign(
                12, 1_700_000_000_000L, tree.rootAt(12), keys.getPrivate());

        // INCREMENTAL INGEST -- the mirror keeps its own prefix and fetches the
        // tail. A forked early history then produces a store that is neither
        // tree, so THE ROOT CHECK catches it and the consistency proof is never
        // reached. This is the stronger mode precisely because the mirror's own
        // copy of history is what the log is being checked against.
        Ingest.Result incremental = Ingest.check(
                all.subList(0, 12), held12, forked.leafHashes().subList(12, 20),
                forkedHead, forked.consistencyProof(12, 20), keys.getPublic());
        ok("A FORKED HISTORY IS REFUSED in incremental mode: ROOT_MISMATCH",
                incremental.verdict() == Ingest.Verdict.ROOT_MISMATCH);

        // FULL RE-FETCH -- the mirror holds only the head it accepted and asks
        // for every hash again. The store then DOES match the new head, so the
        // root check passes and THE CONSISTENCY PROOF is the only thing left to
        // catch it. Without step 3 this mode would accept a second history.
        Ingest.Result refetch = Ingest.check(
                List.of(), held12, forked.leafHashes(),
                forkedHead, forked.consistencyProof(12, 20), keys.getPublic());
        ok("A SECOND HISTORY IS REFUSED on a full re-fetch: NOT_AN_EXTENSION",
                refetch.verdict() == Ingest.Verdict.NOT_AN_EXTENSION);
        ok("and it says both heads are evidence that must be kept",
                refetch.why().contains("evidence and must be kept"));

        // An append-only log cannot shrink.
        ok("a tree that got smaller is SHRANK",
                Ingest.check(all, at20, List.of(), held12, List.of(), keys.getPublic())
                        .verdict() == Ingest.Verdict.SHRANK);
    }

    // ---- helpers ---------------------------------------------------------

    /** A tree, a boundary, a key and a signed head over the whole tree. */
    private static final class Fixture {
        final MerkleTree tree;
        final Chunks boundary;
        final KeyPair keys;
        final SignedTreeHead head;

        Fixture(int leaves, int chunkLeaves) throws Exception {
            this.tree = treeOf(leaves);
            this.boundary = new Chunks(chunkLeaves);
            this.keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            this.head = SignedTreeHead.sign(
                    leaves, 1_700_000_000_000L, tree.root(), keys.getPrivate());
        }
    }

    private static MerkleTree treeOf(int n) {
        MerkleTree tree = new MerkleTree();
        for (int i = 0; i < n; i++) {
            tree.append(("leaf-" + i).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        return tree;
    }

    private static byte[] flip(byte[] in) {
        byte[] out = in.clone();
        out[0] ^= 0x01;
        return out;
    }

    private static boolean sameList(List<byte[]> a, List<byte[]> b) {
        if (a.size() != b.size()) {
            return false;
        }
        for (int i = 0; i < a.size(); i++) {
            if (!Arrays.equals(a.get(i), b.get(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * THE FULL MIRROR, FILLED AT LAST -- question 69, decided 2026-12-01.
     *
     * Every check here is about one claim: an archive is safe to accept FROM
     * ANYWHERE, because the head inside it is signed by the log and the key is
     * the provisioned one. The end of this case is the thing decision 57 has
     * been asserting since 2026-11-19 without being able to demonstrate it --
     * an archive goes in, a leaf store comes out, and Reproduce says the store
     * IS the signed tree.
     */
    private static void aDumpFillsTheFullMirror() throws Exception {
        // REAL SUBMISSION LEAVES, because this case ends in Reproduce and a
        // reproduction reads the leaf's four framed fields. The first draft
        // appended plain strings -- right for hash arithmetic, useless here --
        // and Reproduce refused them BY VERSION BYTE, which is the refusal
        // question 65 added working exactly as intended on the wrong fixture.
        KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair impostor = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        MerkleTree tree = new MerkleTree();
        List<byte[]> leaves = new ArrayList<>();
        for (int i = 0; i < 9; i++) {
            byte[] leaf = framed(("a ballot, number " + i).getBytes(StandardCharsets.UTF_8),
                    new byte[] {1, 2, 3}, new byte[] {4, 5}, new byte[] {6});
            leaves.add(leaf);
            tree.append(leaf);
        }
        SignedTreeHead at9 = SignedTreeHead.sign(
                9, 1_700_000_000_000L, tree.root(), keys.getPrivate());

        // A FIRST INGEST FROM A WHOLE ARCHIVE.
        lks.evote.log.Dump whole = lks.evote.log.Dump.of(at9, 0, leaves);
        Ingest.DumpResult first = Ingest.checkDump(List.of(), null, whole, null, keys.getPublic());
        ok("a dump over the whole tree is ACCEPTED on a first ingest", first.accepted());
        ok("and the mirror now holds every LEAF rather than every hash",
                first.leaves().size() == 9 && Arrays.equals(first.leaves().get(4), leaves.get(4)));
        ok("and it says the head was checked rather than the source",
                first.why().contains("accepted from anywhere"));

        // INCREMENTAL: four held, an archive for the tail, consistency proved.
        SignedTreeHead at4 = SignedTreeHead.sign(
                4, 1_699_999_000_000L, tree.rootAt(4), keys.getPrivate());
        lks.evote.log.Dump tail = lks.evote.log.Dump.of(at9, 4, leaves.subList(4, 9));
        Ingest.DumpResult caught = Ingest.checkDump(
                leaves.subList(0, 4), at4, tail, tree.consistencyProof(4, 9), keys.getPublic());
        ok("an archive for the tail is ACCEPTED over a store that ends where it begins",
                caught.accepted());
        ok("and the store is the whole tree", caught.leaves().size() == 9);

        // NOT_CONTIGUOUS: the refusal that keeps a store whole.
        Ingest.DumpResult hole = Ingest.checkDump(
                leaves.subList(0, 2), at4, tail, tree.consistencyProof(4, 9), keys.getPublic());
        ok("an archive that would leave a HOLE is refused",
                hole.verdict() == Ingest.Verdict.NOT_CONTIGUOUS);
        ok("and the refusal names both numbers",
                hole.why().contains("begins at leaf 4") && hole.why().contains("holds 2"));
        ok("and nothing is returned to be written", hole.leaves().isEmpty());

        // A BENT LEAF: the head still verifies and the root does not.
        List<byte[]> bent = new ArrayList<>(leaves);
        byte[] moved = bent.get(6).clone();
        moved[1] ^= 0x08;
        bent.set(6, moved);
        Ingest.DumpResult wrong = Ingest.checkDump(
                List.of(), null, lks.evote.log.Dump.of(at9, 0, bent), null, keys.getPublic());
        ok("an archive with one leaf bent is ROOT_MISMATCH",
                wrong.verdict() == Ingest.Verdict.ROOT_MISMATCH);

        // AN ARCHIVE SIGNED BY SOMEBODY ELSE, over the right leaves.
        SignedTreeHead forged = SignedTreeHead.sign(
                9, 1_700_000_000_000L, tree.root(), impostor.getPrivate());
        Ingest.DumpResult notOurs = Ingest.checkDump(
                List.of(), null, lks.evote.log.Dump.of(forged, 0, leaves), null, keys.getPublic());
        ok("an archive whose head is signed by another key is BAD_SIGNATURE",
                notOurs.verdict() == Ingest.Verdict.BAD_SIGNATURE);

        // AND THE END OF THE ROAD DECISION 57 DESCRIBED: archive in, store out,
        // and the store proved to BE the signed tree before any ballot is read.
        Path dir = Files.createTempDirectory("mirror-dump-store");
        LeafStore.write(dir, first.leaves());
        Reproduce.Result rebuilt = Reproduce.rebuild(dir, at9);
        ok("the store written from an archive IS the signed tree", rebuilt.isTheSignedTree());
        ok("over all nine leaves", rebuilt.leaves() == 9);
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (!condition) {
            failures++;
            System.out.println("FAIL: " + what);
        }
    }
}
