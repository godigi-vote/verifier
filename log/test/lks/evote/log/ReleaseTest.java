package lks.evote.log;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.List;

/**
 * Tests for the released artefact's digest -- question 67.
 *
 * A SECOND ENTRY POINT RATHER THAN MORE OF THE FIRST, the way credential/ has
 * two: this shares no fixture with LogTest, and a reader should be able to run
 * either alone. Both must pass for build.sh to.
 *
 * Each check fails if a specific claim stops being true, and the two that
 * matter most are the ones the mechanism's whole value rests on: that the
 * digest is reproducible by somebody who was not us, and that a release leaf
 * can never be mistaken for a submission leaf.
 */
public final class ReleaseTest {

    private static int checks = 0;
    private static int failures = 0;

    public static void main(String[] args) throws Exception {
        long t0 = System.currentTimeMillis();

        theDigestIsDeterministicAndOrderIndependent();
        anyChangeToTheBytesOrThePathsChangesIt();
        aSymbolicLinkIsRefused();
        anEmptyBundleIsRefused();
        theManifestIsReproducibleByAReader();
        aReleaseLeafCannotBeMistakenForASubmission();
        aReleaseLogIsASeparateTree();

        System.out.println(checks + " checks, " + failures + " failures, "
                + (System.currentTimeMillis() - t0) + " ms");
        if (failures > 0) {
            System.exit(1);
        }
    }

    // ---- the cases -------------------------------------------------------

    private static void theDigestIsDeterministicAndOrderIndependent() throws IOException {
        Path a = bundle("index.html", "<!doctype html>", "src/eg.js", "export const q = 1;");
        // The same files, created in the other order and in a different
        // directory. A digest that moved would make "the bundle in the log" a
        // property of our filesystem rather than of what was served.
        Path b = bundle("src/eg.js", "export const q = 1;", "index.html", "<!doctype html>");
        ok("the same file set digests the same twice",
                Arrays.equals(Release.digest(a), Release.digest(a)));
        ok("and the same whichever order the files were written in",
                Arrays.equals(Release.digest(a), Release.digest(b)));
        ok("the manifest is sorted by served path",
                Release.manifest(a).get(0).path().equals("index.html")
                        && Release.manifest(a).get(1).path().equals("src/eg.js"));
    }

    private static void anyChangeToTheBytesOrThePathsChangesIt() throws IOException {
        Path base = bundle("index.html", "a", "src/eg.js", "b");
        byte[] was = Release.digest(base);

        Path edited = bundle("index.html", "a", "src/eg.js", "b!");
        ok("one byte of one file changes the digest",
                !Arrays.equals(was, Release.digest(edited)));

        // A FILE MOVED IS A DIFFERENT BUNDLE, which is the point of hashing the
        // file set rather than the bytes: the path is what a browser requests.
        Path moved = bundle("index.html", "a", "lib/eg.js", "b");
        ok("the same bytes at a different path change the digest",
                !Arrays.equals(was, Release.digest(moved)));

        Path extra = bundle("index.html", "a", "src/eg.js", "b", "src/extra.js", "");
        ok("an added file changes the digest -- including an empty one",
                !Arrays.equals(was, Release.digest(extra)));
    }

    private static void aSymbolicLinkIsRefused() throws IOException {
        Path root = bundle("index.html", "x");
        try {
            Files.createSymbolicLink(root.resolve("elsewhere.js"), Path.of("/etc/hostname"));
        } catch (UnsupportedOperationException | IOException e) {
            ok("symbolic links unsupported here, so the refusal cannot be exercised", true);
            return;
        }
        try {
            Release.digest(root);
            ok("a symbolic link in a bundle is refused", false);
        } catch (IOException e) {
            ok("a symbolic link in a bundle is refused",
                    e.getMessage().contains("symbolic link"));
        }
    }

    private static void anEmptyBundleIsRefused() throws IOException {
        Path root = Files.createTempDirectory("release-empty");
        try {
            Release.digest(root);
            ok("a bundle with no files is refused", false);
        } catch (IOException e) {
            ok("a bundle with no files is refused", e.getMessage().contains("no files"));
        }
        Path notADirectory = Files.createTempFile("release-not-dir", ".txt");
        try {
            Release.digest(notADirectory);
            ok("a file given where a bundle was expected is refused", false);
        } catch (IOException e) {
            ok("a file given where a bundle was expected is refused",
                    e.getMessage().contains("not a directory"));
        }
    }

    /**
     * THE CHECK THE WHOLE MECHANISM RESTS ON. A third party fetches the served
     * files, recomputes each file's digest with any SHA-256, reassembles the
     * manifest and arrives at the published number. If this is not true, the
     * log holds a value nobody can reproduce, and an unreproducible number is
     * not evidence.
     */
    private static void theManifestIsReproducibleByAReader() throws Exception {
        Path root = bundle("index.html", "<!doctype html>", "src/eg.js", "export const q = 1;");
        List<Release.Entry> manifest = Release.manifest(root);

        for (Release.Entry e : manifest) {
            byte[] fetched = Files.readAllBytes(root.resolve(e.path()));
            byte[] independent = java.security.MessageDigest.getInstance("SHA-256").digest(fetched);
            ok("the manifest's digest for " + e.path() + " is the digest of the served bytes",
                    Arrays.equals(e.digest(), independent));
        }
        String printed = Release.print(manifest);
        ok("the printed manifest states the bundle digest it describes",
                printed.contains("bundle " + Hashing.hex(Release.digest(manifest))));
        ok("and names every file it covers",
                printed.contains("index.html") && printed.contains("src/eg.js"));
    }

    /**
     * Domain separation, the same property Hashing exists to give the tree. A
     * bundle digest is 0x20; a leaf is 0x00 and a node is 0x01. Without this a
     * release value could be presented as a node of some tree.
     */
    private static void aReleaseLeafCannotBeMistakenForASubmission() throws IOException {
        Path root = bundle("index.html", "x");
        byte[] bundle = Release.digest(root);
        List<Release.Entry> manifest = Release.manifest(root);
        byte[] sameInputAsALeaf = Hashing.leafHash(encodeAsReleaseDoesWithoutThePrefix(manifest));
        ok("the bundle digest is not the leaf hash of the same encoding",
                !Arrays.equals(bundle, sameInputAsALeaf));
        ok("the bundle digest is not a node hash of itself",
                !Arrays.equals(bundle, Hashing.nodeHash(bundle, bundle)));
        ok("the prefixes are the three distinct values the construction claims",
                Release.PREFIX != 0x00 && Release.PREFIX != 0x01);
    }

    /** Release.digest's encoding, minus the 0x20, so the separation is what differs. */
    private static byte[] encodeAsReleaseDoesWithoutThePrefix(List<Release.Entry> manifest)
            throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        out.write(Release.VERSION);
        out.write(intBytes(manifest.size()));
        for (Release.Entry e : manifest) {
            byte[] path = e.path().getBytes(StandardCharsets.UTF_8);
            out.write(intBytes(path.length));
            out.write(path);
            out.write(e.digest());
        }
        return out.toByteArray();
    }

    private static byte[] intBytes(int v) {
        return new byte[] {
            (byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v
        };
    }

    /**
     * A RELEASE LOG IS A LOG OF ITS OWN. Question 36 made a leaf the submission
     * and PHASE-STATEMENT section 1 refuses a second kind of leaf by name. This
     * check does not prove the separation -- nothing in a library can -- but it
     * demonstrates the intended shape, that a release tree is a TransparencyLog
     * with its own key whose leaves are bundle digests, and it would fail if the
     * two ever shared an instance in this test.
     */
    private static void aReleaseLogIsASeparateTree() throws Exception {
        KeyPair electionKey = key();
        KeyPair releaseKey = key();
        TransparencyLog election = new TransparencyLog(electionKey);
        TransparencyLog releases = new TransparencyLog(releaseKey);

        election.append("a submission".getBytes(StandardCharsets.UTF_8), 1000L);
        Path root = bundle("index.html", "<!doctype html>");
        byte[] bundle = Release.digest(root);
        Acknowledgement ack = releases.append(bundle, 2000L);

        ok("a release tree holds one leaf per released bundle", releases.size() == 1);
        ok("the election tree is untouched by a release", election.size() == 1);
        ok("the two trees have different roots",
                !Arrays.equals(election.rootAt(1), releases.rootAt(1)));
        ok("and different signing keys",
                !election.publicKey().equals(releases.publicKey()));
        ok("the release leaf verifies against the release tree's own head",
                MerkleVerifier.verifyInclusion(Hashing.leafHash(bundle),
                        ack.leafIndex(), releases.size(),
                        releases.inclusionPath(ack.leafIndex(), releases.size()),
                        releases.rootAt(releases.size())));
    }

    // ---- helpers ---------------------------------------------------------

    /** A bundle on disk from alternating path and content arguments. */
    private static Path bundle(String... pathsAndContents) throws IOException {
        Path root = Files.createTempDirectory("release-bundle");
        for (int i = 0; i < pathsAndContents.length; i += 2) {
            Path file = root.resolve(pathsAndContents[i]);
            Files.createDirectories(file.getParent());
            Files.writeString(file, pathsAndContents[i + 1], StandardCharsets.UTF_8);
        }
        return root;
    }

    private static KeyPair key() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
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
