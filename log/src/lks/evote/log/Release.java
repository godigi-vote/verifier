package lks.evote.log;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * THE RELEASED ARTEFACT'S DIGEST -- question 67, decided 2026-11-30, and
 * question 30's binary transparency with a bundle where the APK used to be.
 *
 * WHAT IT IS FOR. The client that casts is a web page, so nothing ships: the
 * trust anchors a voter's client checks arrive from the party running the
 * election. §6.1's invariant -- "keys ship, and only addresses are served" --
 * has no mechanism on that surface, and what replaces it is that the served
 * bundle is FROZEN, VERSIONED, and its digest PUBLISHED AND LOGGED. A bundle
 * that is not in the log is then detectable, and a third party can fetch the
 * page and compare.
 *
 * WHAT IT DOES NOT BUY, and the sentence travels with the mechanism: the VOTER
 * CANNOT PERFORM THE COMPARISON FROM INSIDE THE PAGE -- the page is the thing
 * under suspicion -- and a bundle served to one voter is caught only if
 * somebody else fetches that same version. This is evidence after the fact and
 * for third parties. It does not prevent a hostile bundle and it is not an
 * answer to the untrusted client.
 *
 * IT IS A SEPARATE TREE FROM THE ELECTION LOG, AND THAT IS NOT NEGOTIABLE.
 * Question 36 decided that a leaf is THE SUBMISSION -- ballot, credential,
 * blind_sig, cred_sig -- and docs/PHASE-STATEMENT.md section 1 rejects a second
 * kind of leaf by name: "a log with two kinds of leaf makes every one of them
 * ask which kind it is holding, and a voter's confirmation_hash stops meaning
 * one thing." So a release goes in a log of its own, with its own key and its
 * own heads, using this same library. Appending a bundle digest to the
 * election's tree would be a defect, not a shortcut.
 *
 * THE DIGEST IS DOMAIN-SEPARATED FROM EVERYTHING ELSE THIS PROJECT HASHES.
 * Hashing.leafHash is 0x00 and Hashing.nodeHash is 0x01, for the reason stated
 * there; a bundle digest is 0x20, so a digest can never be presented as a leaf
 * or a node of any tree. The leaf a release log holds is this digest, which
 * means the leaf hash is H(0x00 || H(0x20 || ...)) -- two separations, both
 * deliberate.
 *
 * WHAT IS HASHED IS THE FILE SET, NOT THE DIRECTORY. A deployment that serves
 * the same bytes from a different path is a different bundle, because the path
 * is what a browser requests and a moved script is a changed page. So the
 * manifest is the sorted list of relative paths with each file's own digest,
 * and the bundle digest is over that manifest -- which is also why the manifest
 * is PRINTABLE: a third party has to be able to see what was hashed and not
 * only the number that came out.
 */
public final class Release {

    /** The version of this construction. A change here changes every digest. */
    public static final byte VERSION = 0x01;

    /** The domain separator, distinct from Hashing's 0x00 and 0x01. */
    public static final byte PREFIX = 0x20;

    private Release() {
    }

    /** One file of a bundle: its served path, and the digest of its bytes. */
    public record Entry(String path, byte[] digest) {
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * The canonical manifest of a bundle: every regular file under {@code root},
     * by the path a browser would request, sorted, each with its own digest.
     *
     * REFUSALS, each because the alternative makes "what was served" ambiguous:
     * a symbolic link (the bytes served depend on something outside the
     * bundle), a bundle with no files at all (a digest over nothing is a digest
     * nobody can check), and anything that is neither a regular file nor a
     * directory.
     */
    public static List<Entry> manifest(Path root) throws IOException {
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("not a directory: " + root);
        }
        List<Entry> entries = new ArrayList<>();
        // Files.walk does not follow symbolic links unless FOLLOW_LINKS is
        // passed, which is why it is not passed: a link is refused below rather
        // than silently resolved to bytes outside the bundle.
        try (Stream<Path> walk = Files.walk(root)) {
            walk.forEach(p -> {
                if (p.equals(root)) {
                    return;
                }
                if (Files.isSymbolicLink(p)) {
                    throw new UncheckedIOException(new IOException(
                            "a bundle may not contain a symbolic link, because the bytes it serves "
                            + "depend on something outside the bundle: " + root.relativize(p)));
                }
                if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
                    return;
                }
                if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    throw new UncheckedIOException(new IOException(
                            "not a regular file: " + root.relativize(p)));
                }
                try {
                    entries.add(new Entry(served(root, p), sha256().digest(Files.readAllBytes(p))));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
        if (entries.isEmpty()) {
            throw new IOException("a bundle with no files has no digest worth publishing: " + root);
        }
        entries.sort(Comparator.comparing(Entry::path));
        return List.copyOf(entries);
    }

    /** The path a browser requests: relative to the bundle root, always with '/'. */
    private static String served(Path root, Path file) {
        StringBuilder out = new StringBuilder();
        for (Path part : root.relativize(file)) {
            if (out.length() > 0) {
                out.append('/');
            }
            out.append(part.getFileName().toString());
        }
        return out.toString();
    }

    /**
     * The bundle digest: {@code H(0x20 || VERSION || count || (len || path ||
     * fileDigest)*)} over the canonical manifest, with lengths so that no two
     * different manifests can encode to the same bytes.
     */
    public static byte[] digest(List<Entry> manifest) {
        MessageDigest d = sha256();
        d.update(PREFIX);
        d.update(VERSION);
        d.update(intBytes(manifest.size()));
        for (Entry e : manifest) {
            byte[] path = e.path().getBytes(StandardCharsets.UTF_8);
            d.update(intBytes(path.length));
            d.update(path);
            d.update(e.digest());
        }
        return d.digest();
    }

    /** The digest of a bundle on disk. */
    public static byte[] digest(Path root) throws IOException {
        return digest(manifest(root));
    }

    private static byte[] intBytes(int v) {
        return new byte[] {
            (byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v
        };
    }

    /**
     * The manifest as a third party reads it, one file per line, ending with the
     * bundle digest. Printable on purpose: a number nobody can reproduce is not
     * evidence.
     */
    public static String print(List<Entry> manifest) {
        StringBuilder out = new StringBuilder();
        out.append("bundle-version ").append(VERSION & 0xff).append('\n');
        out.append("files ").append(manifest.size()).append('\n');
        for (Entry e : manifest) {
            out.append(Hashing.hex(e.digest())).append("  ").append(e.path()).append('\n');
        }
        out.append("bundle ").append(Hashing.hex(digest(manifest))).append('\n');
        return out.toString();
    }

    /**
     * Prints the manifest and the digest of a bundle directory, so that the
     * value which goes into a release log can be produced by a reader and not
     * only by us.
     */
    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            System.err.println("usage: Release <bundle directory>");
            System.exit(2);
        }
        System.out.print(print(manifest(Path.of(args[0]))));
    }
}
