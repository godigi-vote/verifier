package lks.evote.verifier;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * A VERIFICATION FACT's bytes -- docs/eu/VERIFICATION-FACT.md, decision 62.
 *
 * IT COMPUTES AND DOES NOT SIGN, and that is the whole of what is buildable
 * today. Decision 62.5 made the signer an ORGANISATION holding a key, and
 * roles/verifier holds no key by design -- "it holds no key. That is the
 * point." So this produces the 250 bytes a signature would be over, and whoever
 * holds a key signs exactly those.
 *
 * WHY THE BYTES ARE THE USEFUL HALF ANYWAY: the signature proves key custody,
 * and the DIGESTS are what make a fact falsifiable (section 1a). An independent
 * implementation must produce these same 250 bytes from the same publication, or
 * nobody can check anybody's fact. That property is testable now and the
 * signature adds nothing to it.
 *
 * IT INVENTS NOTHING. Every field it cannot derive from the publication is a
 * required argument, and it refuses without them -- the same rule count/ now
 * follows for seats and thresholds, and for the same reason: a program that
 * defaults a parameter it does not own produces an artifact that says something
 * nobody meant.
 */
public final class Fact {

    /** Section 2: the signed byte string, and the version it is of. */
    public static final int LENGTH = 250;
    private static final byte DOMAIN = 0x40;
    private static final byte VERSION = 0x01;

    private Fact() {
    }

    /**
     * Section 3.0: a part's digest is the content address roles/publisher
     * already assigns -- H(0x00 || bytes), RFC 6962 -- so a reader checks a fact
     * against values the publisher already serves rather than against a
     * procedure in a document.
     */
    public static byte[] contentAddress(Path file) throws IOException {
        byte[] bytes = Files.readAllBytes(file);
        MessageDigest d = sha256();
        d.update((byte) 0x00);
        d.update(bytes);
        return d.digest();
    }

    /**
     * Section 3.5: a software-identity statement, because a name is not
     * checkable. The source digest is what lets somebody OBTAIN the program and
     * re-run it, which is the only reason this field is worth having.
     */
    public static byte[] softwareHash(String name, String version, String sourceDigest) {
        MessageDigest d = sha256();
        d.update(name.getBytes(StandardCharsets.UTF_8));
        d.update((byte) 0x00);
        d.update(version.getBytes(StandardCharsets.UTF_8));
        d.update((byte) 0x00);
        d.update(sourceDigest.getBytes(StandardCharsets.UTF_8));
        return d.digest();
    }

    /** Section 2's layout, in order. Every argument is 32 bytes but the counts. */
    public static byte[] bytes(byte[] verifierKeyHash, byte[] softwareHash, byte[] election,
            byte[] logKeyHash, long treeSize, byte[] rootHash, byte[] resultsHash,
            byte[] findingsHash, int checks, int failures, long claimedAtMillis) {
        require32("verifier_key_hash", verifierKeyHash);
        require32("software_hash", softwareHash);
        require32("election", election);
        require32("log_key_hash", logKeyHash);
        require32("root_hash", rootHash);
        require32("results_hash", resultsHash);
        require32("findings_hash", findingsHash);
        if (checks < 0 || failures < 0 || failures > checks) {
            throw new IllegalArgumentException("checks " + checks + " and failures " + failures
                    + " are not a possible pair: a fact that reported more failures than checks"
                    + " would be malformed rather than alarming");
        }
        byte[] out = new byte[LENGTH];
        int at = 0;
        out[at++] = DOMAIN;
        out[at++] = VERSION;
        at = put(out, at, verifierKeyHash);
        at = put(out, at, softwareHash);
        at = put(out, at, election);
        at = put(out, at, logKeyHash);
        at = putLong(out, at, treeSize);
        at = put(out, at, rootHash);
        at = put(out, at, resultsHash);
        at = put(out, at, findingsHash);
        at = putInt(out, at, checks);
        at = putInt(out, at, failures);
        at = putLong(out, at, claimedAtMillis);
        if (at != LENGTH) {
            throw new IllegalStateException("wrote " + at + " bytes and section 2 says " + LENGTH);
        }
        return out;
    }

    /**
     * The log's three fields, read out of LOG-SPEC section 6's published head.
     *
     * TWO SIZES, ONE TREE -- section 3.2. The size and the root must come from
     * the SAME head, which is why they are read together from one file and not
     * passed in separately.
     */
    public static Object[] logParts(Path signedTreeHead) throws IOException {
        long treeSize = -1;
        byte[] root = null;
        byte[] keyHash = null;
        for (String line : Files.readAllLines(signedTreeHead)) {
            String[] f = line.trim().split("\\s+", 2);
            if (f.length < 2 || line.startsWith("#")) {
                continue;
            }
            switch (f[0]) {
                case "tree_size" -> treeSize = Long.parseLong(f[1].trim());
                case "root_hash" -> root = HexFormat.of().parseHex(f[1].trim());
                case "log_key" -> keyHash = sha256().digest(HexFormat.of().parseHex(f[1].trim()));
                default -> { }
            }
        }
        if (treeSize < 0 || root == null || keyHash == null) {
            throw new IllegalStateException(signedTreeHead
                    + " does not carry tree_size, root_hash and log_key together:"
                    + " section 3.2 requires the size and the root to be one head's");
        }
        return new Object[] {keyHash, treeSize, root};
    }

    private static int put(byte[] out, int at, byte[] v) {
        System.arraycopy(v, 0, out, at, v.length);
        return at + v.length;
    }

    private static int putLong(byte[] out, int at, long v) {
        for (int i = 7; i >= 0; i--) {
            out[at + i] = (byte) (v & 0xff);
            v >>>= 8;
        }
        return at + 8;
    }

    private static int putInt(byte[] out, int at, int v) {
        for (int i = 3; i >= 0; i--) {
            out[at + i] = (byte) (v & 0xff);
            v >>>= 8;
        }
        return at + 4;
    }

    private static void require32(String what, byte[] v) {
        if (v == null || v.length != 32) {
            throw new IllegalArgumentException(what + " must be 32 bytes and is "
                    + (v == null ? "absent" : String.valueOf(v.length)));
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- the command line ------------------------------------------------

    public static void main(String[] args) throws IOException {
        if (args.length < 6) {
            System.err.println("usage: Fact <publishedRoot> <keyHashHex> <name:version:source>"
                    + " <findingsFile> <checks> <failures>");
            System.err.println("  It COMPUTES and does not SIGN: decision 62.5 makes the signer an");
            System.err.println("  organisation holding a key, and roles/verifier holds none by");
            System.err.println("  design. These are the 250 bytes a signature would be over.");
            System.err.println("  Nothing is defaulted. The key hash, the software identity and the");
            System.err.println("  findings are not this program's to invent -- see the findings");
            System.err.println("  requirement in eu/VERIFICATION-FACT.md section 3.4: the findings");
            System.err.println("  document MUST state its coverage, or the fact is malformed.");
            System.exit(2);
        }
        Path root = Path.of(args[0]);
        byte[] keyHash = HexFormat.of().parseHex(args[1]);
        String[] soft = args[2].split(":", 3);
        if (soft.length != 3) {
            throw new IllegalArgumentException("software identity is name:version:sourceDigest,"
                    + " and the source digest is what lets anybody obtain the program");
        }
        Path findings = Path.of(args[3]);
        int checks = Integer.parseInt(args[4]);
        int failures = Integer.parseInt(args[5]);

        Path record = root.resolve("record");
        Object[] log = logParts(root.resolve("log/signed_tree_head.txt"));
        byte[] election = contentAddress(record.resolve("manifest.json"));
        byte[] results = contentAddress(record.resolve("tally.json"));
        byte[] fnd = contentAddress(findings);
        byte[] fact = bytes(keyHash, softwareHash(soft[0], soft[1], soft[2]), election,
                (byte[]) log[0], (long) log[1], (byte[]) log[2], results, fnd,
                checks, failures, System.currentTimeMillis());

        HexFormat hex = HexFormat.of().withUpperCase();
        System.out.println("a verification fact over " + root.toAbsolutePath());
        System.out.println("  election      " + hex.formatHex(election));
        System.out.println("  log_key_hash  " + hex.formatHex((byte[]) log[0]));
        System.out.println("  tree_size     " + log[1]);
        System.out.println("  root_hash     " + hex.formatHex((byte[]) log[2]));
        System.out.println("  results_hash  " + hex.formatHex(results));
        System.out.println("  findings_hash " + hex.formatHex(fnd));
        System.out.println("  checks " + checks + ", failures " + failures);
        System.out.println();
        System.out.println(hex.formatHex(fact));
        System.out.println();
        System.out.println(fact.length + " bytes, UNSIGNED. A signature over exactly these, by a key"
                + " bound to a legal person, is what makes it a fact anybody can act on"
                + " (eu/VERIFICATION-FACT.md section 5a).");
        System.out.println("AND THE DIGESTS ARE THE FALSIFIABLE PART: recompute them from the"
                + " publication and this fact is checkable without trusting whoever signed it.");
    }
}
