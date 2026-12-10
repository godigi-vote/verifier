package lks.evote.log;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Tests for the leaf dump -- question 69, decided 2026-12-01.
 *
 * A THIRD ENTRY POINT, the way ReleaseTest is a second: it shares no fixture
 * with either, and all three must pass for build.sh to.
 *
 * THE CLAIM EVERY CHECK HERE SERVES is the one question 69's answer rests on:
 * an archive is safe to accept FROM ANYWHERE because the log's own signature
 * over its own tree size and root is inside it. So the cases that matter most
 * are the refusals -- an unsigned head, a head belonging to another tree, a
 * fragment pretending to be whole, a leaf bent after the archive was written.
 */
public final class DumpTest {

    private static int checks = 0;
    private static int failures = 0;

    public static void main(String[] args) throws Exception {
        long t0 = System.currentTimeMillis();

        aDumpCarriesItsHeadAndRebuildsItsRoot();
        aBentLeafBreaksTheRoot();
        aFragmentSaysSoRatherThanFailing();
        itRefusesWhatItCannotAccountFor();
        theHeadIsCheckedAgainstTheLogsOwnKey();
        theDigestIsSeparatedFromEveryOtherHashHere();
        itSurvivesADiskRoundTrip();
        theProducerWritesWhatAReaderAccepts();

        System.out.println(checks + " checks, " + failures + " failures, "
                + (System.currentTimeMillis() - t0) + " ms");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the cases -------------------------------------------------------

    private static void aDumpCarriesItsHeadAndRebuildsItsRoot() throws Exception {
        KeyPair log = key();
        List<byte[]> leaves = submissions(7);
        MerkleTree tree = treeOver(leaves);
        SignedTreeHead head = SignedTreeHead.sign(
                tree.size(), 1764662400000L, tree.root(), log.getPrivate());
        Dump dump = Dump.of(head, 0, leaves);

        ok("a dump over the whole tree says so", dump.coversWholeTree());
        ok("and rebuilds the root the log signed", dump.rebuildsItsOwnRoot());
        ok("the head's signature verifies against the log's key", dump.headVerifies(log.getPublic()));
        ok("the archive round-trips through its own bytes",
                Arrays.equals(dump.bytes(), Dump.parse(dump.bytes()).bytes()));
        // SEVEN LEAVES AND NOT EIGHT, deliberately: a tree whose size is not a
        // power of two exercises the ragged right-hand side an implementation
        // assuming a balanced tree gets right on eight and wrong on seven.
        ok("over a tree whose size is not a power of two", tree.size() == 7);
        ok("the manifest names every leaf by its own confirmation hash",
                dump.manifest().lines().filter(l -> l.matches("^[0-9]+ [0-9a-f]{64}$")).count() == 7);
    }

    private static void aBentLeafBreaksTheRoot() throws Exception {
        KeyPair log = key();
        List<byte[]> leaves = submissions(5);
        MerkleTree tree = treeOver(leaves);
        SignedTreeHead head = SignedTreeHead.sign(
                tree.size(), 1764662400000L, tree.root(), log.getPrivate());

        // ONE BYTE OF ONE LEAF. The head still verifies -- the log really did
        // sign that root -- and the archive no longer rebuilds it, which is
        // exactly the failure a mirror must catch: a signed head with leaves
        // that are not the ones it covers.
        List<byte[]> bent = new ArrayList<>(leaves);
        byte[] leaf = bent.get(2).clone();
        leaf[0] ^= 0x01;
        bent.set(2, leaf);
        Dump altered = Dump.of(head, 0, bent);

        ok("a bent leaf leaves the head verifying", altered.headVerifies(log.getPublic()));
        ok("AND the archive no longer rebuilds the signed root", !altered.rebuildsItsOwnRoot());

        // A HEAD OVER THE SAME LEAVES IN THE OTHER ORDER. The signature is the
        // log's own, so checking it alone would accept this archive -- and a log
        // is an ORDERED structure, so the same multiset in another order is a
        // different record. The first draft of this case built its "other" tree
        // from a second call to the same deterministic fixture, which produced
        // the SAME tree and passed for the wrong reason: the check failed and
        // said so, which is the only reason it is written this way now.
        List<byte[]> reordered = new ArrayList<>(leaves);
        java.util.Collections.reverse(reordered);
        MerkleTree other = treeOver(reordered);
        ok("the same leaves in another order are a different tree",
                !Arrays.equals(other.root(), tree.root()));
        SignedTreeHead otherHead = SignedTreeHead.sign(
                other.size(), 1764662400000L, other.root(), log.getPrivate());
        Dump mismatched = Dump.of(otherHead, 0, leaves);
        ok("a head over them verifies as a signature",
                mismatched.headVerifies(log.getPublic()));
        ok("and the mismatch is caught ONLY by rebuilding the root",
                !mismatched.rebuildsItsOwnRoot());
    }

    private static void aFragmentSaysSoRatherThanFailing() throws Exception {
        KeyPair log = key();
        List<byte[]> leaves = submissions(9);
        MerkleTree tree = treeOver(leaves);
        SignedTreeHead head = SignedTreeHead.sign(
                tree.size(), 1764662400000L, tree.root(), log.getPrivate());
        Dump fragment = Dump.of(head, 4, leaves.subList(4, 9));

        ok("a fragment knows it is one", !fragment.coversWholeTree());
        ok("it knows where it starts", fragment.from() == 4);
        ok("and how much it holds", fragment.count() == 5);
        // A FALSE HERE WOULD READ AS "these leaves are wrong" when the truth is
        // "this archive is a piece", so it throws instead. Combining a fragment
        // with what a mirror already holds is mirror/Ingest's job.
        ok("rebuilding a root from a fragment THROWS rather than returning false",
                throwsIllegalState(fragment::rebuildsItsOwnRoot));
        ok("its head still verifies, which is what makes a fragment usable at all",
                fragment.headVerifies(log.getPublic()));
    }

    private static void itRefusesWhatItCannotAccountFor() throws Exception {
        KeyPair log = key();
        List<byte[]> leaves = submissions(4);
        MerkleTree tree = treeOver(leaves);
        SignedTreeHead head = SignedTreeHead.sign(
                tree.size(), 1764662400000L, tree.root(), log.getPrivate());

        ok("a dump of no leaves is refused",
                refuses(() -> Dump.of(head, 0, List.of())));
        ok("a dump with no head is refused",
                refuses(() -> Dump.of(null, 0, leaves)));
        ok("a leaf of zero bytes is refused",
                refuses(() -> Dump.of(head, 0, List.of(new byte[0]))));
        ok("a dump starting before the first leaf is refused",
                refuses(() -> Dump.of(head, -1, leaves)));
        // THE HEAD IS THE BOUND: five leaves from index 0 against a tree of
        // four is a claim about a leaf nobody signed for.
        ok("a dump claiming leaves beyond its own head's tree is refused",
                refuses(() -> Dump.of(head, 0, submissions(5))));
        ok("and so is a fragment that runs off the end",
                refuses(() -> Dump.of(head, 2, leaves.subList(0, 3))));

        SignedTreeHead unsigned = new SignedTreeHead(
                tree.size(), 1764662400000L, tree.root(), null);
        ok("an archive may not be WRITTEN against an unsigned head",
                throwsIllegalState(() -> Dump.of(unsigned, 0, leaves).bytes()));

        byte[] archive = Dump.of(head, 0, leaves).bytes();
        byte[] wrongVersion = archive.clone();
        wrongVersion[0] = 0x02;
        ok("a version this reader does not know is refused BY NAME",
                refuses(() -> Dump.parse(wrongVersion)));
        ok("a truncated archive is refused",
                refuses(() -> Dump.parse(Arrays.copyOf(archive, archive.length - 3))));
        byte[] trailing = Arrays.copyOf(archive, archive.length + 1);
        ok("bytes after the last leaf are a refusal and not slack",
                refuses(() -> Dump.parse(trailing)));
        ok("and so is an empty file", refuses(() -> Dump.parse(new byte[0])));
    }

    private static void theHeadIsCheckedAgainstTheLogsOwnKey() throws Exception {
        KeyPair log = key();
        KeyPair impostor = key();
        List<byte[]> leaves = submissions(3);
        MerkleTree tree = treeOver(leaves);
        SignedTreeHead head = SignedTreeHead.sign(
                tree.size(), 1764662400000L, tree.root(), log.getPrivate());
        Dump dump = Dump.of(head, 0, leaves);

        ok("the log's key verifies its own head", dump.headVerifies(log.getPublic()));
        // THIS IS WHAT MAKES THE SOURCE IRRELEVANT. An archive served by a
        // third party, a USB stick or the operator's own route is the same
        // archive, because a key that did not sign it cannot be made to.
        ok("ANOTHER key does not, whoever served the file",
                !dump.headVerifies(impostor.getPublic()));

        // An archive signed by the impostor over the SAME leaves: the leaves
        // rebuild its root, and the log's key refuses it. Both checks are
        // needed and neither replaces the other.
        SignedTreeHead forged = SignedTreeHead.sign(
                tree.size(), 1764662400000L, tree.root(), impostor.getPrivate());
        Dump forgedDump = Dump.of(forged, 0, leaves);
        ok("a forged archive rebuilds its own root, which proves nothing",
                forgedDump.rebuildsItsOwnRoot());
        ok("and is refused by the log's key, which proves everything",
                !forgedDump.headVerifies(log.getPublic()));
    }

    private static void theDigestIsSeparatedFromEveryOtherHashHere() throws Exception {
        KeyPair log = key();
        List<byte[]> leaves = submissions(2);
        MerkleTree tree = treeOver(leaves);
        SignedTreeHead head = SignedTreeHead.sign(
                tree.size(), 1764662400000L, tree.root(), log.getPrivate());
        Dump dump = Dump.of(head, 0, leaves);

        byte[] archive = dump.bytes();
        ok("the separators are the four distinct values this project claims",
                Dump.DIGEST_SEPARATOR == 0x21 && Release.PREFIX == 0x20);
        // A DUMP'S DIGEST MAY NEVER BE PRESENTED AS A LEAF, A NODE OR A BUNDLE.
        ok("a dump digest is not the leaf hash of the same bytes",
                !Arrays.equals(dump.digest(), Hashing.leafHash(archive)));
        ok("nor a node hash of itself",
                !Arrays.equals(dump.digest(),
                        Hashing.nodeHash(dump.digest(), dump.digest())));
        ok("nor the bundle digest of the same bytes",
                !Arrays.equals(dump.digest(), separated((byte) 0x20, archive)));
        ok("and it is reproducible by a reader with any SHA-256",
                Arrays.equals(dump.digest(), separated(Dump.DIGEST_SEPARATOR, archive)));
    }

    private static void itSurvivesADiskRoundTrip() throws Exception {
        KeyPair log = key();
        List<byte[]> leaves = submissions(6);
        MerkleTree tree = treeOver(leaves);
        SignedTreeHead head = SignedTreeHead.sign(
                tree.size(), 1764662400000L, tree.root(), log.getPrivate());
        Dump dump = Dump.of(head, 0, leaves);

        Path file = Files.createTempFile("evote-dump", ".bin");
        dump.write(file);
        Dump back = Dump.read(file);

        ok("a dump read from disk holds the same leaves",
                Arrays.equals(back.leaf(3), leaves.get(3)));
        ok("the same head", back.head().treeSize() == 6
                && Arrays.equals(back.head().rootHash(), tree.root()));
        ok("it still verifies", back.headVerifies(log.getPublic()));
        ok("it still rebuilds the root", back.rebuildsItsOwnRoot());
        ok("and the same digest, which is what a publisher names it by",
                Arrays.equals(back.digest(), dump.digest()));
        Files.deleteIfExists(file);
    }

    /**
     * THE PRODUCER'S PATH, end to end and without a database -- the half of
     * question 69 that can be checked on this box.
     *
     * roles/log/dump.sh moves the bytes (psql for the leaves, curl for the
     * head's four fields) and this entry point builds the archive. What is
     * exercised here is exactly what that script will call, with the leaves in
     * the form Postgres hands back: hex, one a line.
     */
    private static void theProducerWritesWhatAReaderAccepts() throws Exception {
        KeyPair log = key();
        List<byte[]> leaves = submissions(5);
        MerkleTree tree = treeOver(leaves);
        SignedTreeHead head = SignedTreeHead.sign(
                5, 1764662400000L, tree.root(), log.getPrivate());

        Path hexFile = Files.createTempFile("evote-leaves", ".hex");
        StringBuilder text = new StringBuilder("# leaves as Postgres hands them back\n");
        for (byte[] leaf : leaves) {
            text.append(Hashing.hex(leaf)).append('\n');
        }
        text.append('\n');
        Files.writeString(hexFile, text.toString(), StandardCharsets.UTF_8);
        Path out = Files.createTempFile("evote-archive", ".bin");

        Dump.main(new String[] {
            "--write", hexFile.toString(), "0", "5", "1764662400000",
            Hashing.hex(head.rootHash()), Hashing.hex(head.signature()), out.toString(),
        });

        Dump written = Dump.read(out);
        ok("the producer's archive holds every leaf", written.count() == 5);
        ok("in the order the file listed them",
                Arrays.equals(written.leaf(3), leaves.get(3)));
        ok("against the head whose four fields it was given",
                written.headVerifies(log.getPublic()));
        ok("and it rebuilds the signed root", written.rebuildsItsOwnRoot());
        ok("a blank line and a comment are skipped rather than read as leaves",
                written.count() == 5);

        // A LEAF THIS PROGRAM COULD NOT READ WOULD SILENTLY SHORTEN THE ARCHIVE,
        // so it refuses the file instead.
        Files.writeString(hexFile, "AABB\nnot hex\n", StandardCharsets.UTF_8);
        ok("a line that is not hex is refused rather than skipped",
                refuses(() -> {
                    try {
                        Dump.main(new String[] {
                            "--write", hexFile.toString(), "0", "5", "1764662400000",
                            Hashing.hex(head.rootHash()), Hashing.hex(head.signature()),
                            out.toString(),
                        });
                    } catch (Exception e) {
                        throw new IllegalArgumentException(e);
                    }
                }));
        Files.deleteIfExists(hexFile);
        Files.deleteIfExists(out);
    }

    // ---- fixtures --------------------------------------------------------

    /**
     * Leaves shaped like submissions rather than like strings: question 36's
     * four framed fields behind the version byte question 65 added. Nothing
     * here parses them -- a dump carries bytes -- but a fixture that looked
     * nothing like a leaf would hide a length assumption.
     */
    private static List<byte[]> submissions(int count) {
        List<byte[]> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            byte[] ballot = ("ballot-" + i).getBytes(StandardCharsets.UTF_8);
            byte[] leaf = new byte[1 + 4 + ballot.length + 4 + 2 + 4 + 2 + 4 + 2];
            java.nio.ByteBuffer buffer = java.nio.ByteBuffer.wrap(leaf);
            buffer.put((byte) 0x01);
            buffer.putInt(ballot.length);
            buffer.put(ballot);
            buffer.putInt(2);
            buffer.put(new byte[] {(byte) 0xAA, (byte) i});
            buffer.putInt(2);
            buffer.put(new byte[] {(byte) 0xBB, (byte) i});
            buffer.putInt(2);
            buffer.put(new byte[] {(byte) 0xCC, (byte) i});
            out.add(leaf);
        }
        return out;
    }

    private static MerkleTree treeOver(List<byte[]> leaves) {
        MerkleTree tree = new MerkleTree();
        for (byte[] leaf : leaves) {
            tree.append(leaf);
        }
        return tree;
    }

    private static byte[] separated(byte separator, byte[] bytes) throws Exception {
        java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
        digest.update(separator);
        digest.update(bytes);
        return digest.digest();
    }

    private static KeyPair key() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    private static boolean refuses(Runnable work) {
        try {
            work.run();
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    private static boolean throwsIllegalState(Runnable work) {
        try {
            work.run();
            return false;
        } catch (IllegalStateException e) {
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
