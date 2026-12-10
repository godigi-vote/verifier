package lks.evote.verifier;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/**
 * A READER of verification facts -- docs/eu/VERIFICATION-FACT.md §4 and §5.
 * (The format moved to the generic set on 2026-12-05; docs/VERIFICATION-FACT.md
 * is the Latvian profile now and restates none of the bytes.)
 *
 * Fact WRITES the 250 bytes; this checks them. Both halves are needed before a
 * fact is worth anything to anybody: §1a's whole argument is that a fact is
 * FALSIFIABLE, and a format nothing can falsify is a format nobody has tested.
 *
 * THE FIVE DUTIES OF §5, and the first one is the one that matters:
 *
 *   1. recompute every digest from the publication and require each to match;
 *   2. check the signature, and decide SEPARATELY whether that key is trusted;
 *   3. refuse a fact whose tree_size and root_hash are not one head's;
 *   4. fetch the findings, or report that the verdict was taken on trust;
 *   5. never report a fact as a verification of the record.
 *
 * AND DUTY 1 HAS A DISTINCTION THIS CLASS EXISTS TO ENFORCE. A fact whose
 * election or results_hash does not match the publication is NOT a failed
 * verification -- it is EVIDENCE OF A DIFFERENT RECORD. Reporting the first as
 * the second is the single most misleading thing a reader of facts can do, and
 * §4 is where the two are told apart.
 *
 * WHAT THIS CLASS WILL NOT DO: decide whether a key is trustworthy. §5a makes
 * identity derived from the key with no registry, so the decision belongs to
 * whoever relies on the fact -- exactly as the client holds the witness quorum
 * rather than the log holding it. This reports the key hash and says so.
 */
public final class Facts {

    private Facts() {
    }

    /** The parsed fields of §2's layout. */
    public static final class Parsed {
        public final byte[] raw;
        public final int version;
        public final byte[] verifierKeyHash;
        public final byte[] softwareHash;
        public final byte[] election;
        public final byte[] logKeyHash;
        public final long treeSize;
        public final byte[] rootHash;
        public final byte[] resultsHash;
        public final byte[] findingsHash;
        public final int checks;
        public final int failures;
        public final long claimedAtMillis;

        private Parsed(byte[] raw) {
            this.raw = raw.clone();
            this.version = raw[1] & 0xff;
            this.verifierKeyHash = slice(raw, 2, 32);
            this.softwareHash = slice(raw, 34, 32);
            this.election = slice(raw, 66, 32);
            this.logKeyHash = slice(raw, 98, 32);
            this.treeSize = readLong(raw, 130);
            this.rootHash = slice(raw, 138, 32);
            this.resultsHash = slice(raw, 170, 32);
            this.findingsHash = slice(raw, 202, 32);
            this.checks = (int) readInt(raw, 234);
            this.failures = (int) readInt(raw, 238);
            this.claimedAtMillis = readLong(raw, 242);
        }
    }

    /**
     * §2, read strictly. A fact of the wrong length or domain is refused rather
     * than interpreted: every field after a misread one would be garbage, and a
     * reader that guessed would report confident nonsense.
     */
    public static Parsed parse(byte[] raw) {
        if (raw.length != Fact.LENGTH) {
            throw new IllegalArgumentException("a fact is " + Fact.LENGTH + " bytes and this is "
                    + raw.length + ": refused rather than interpreted, because every field after"
                    + " a misread one would be garbage");
        }
        if (raw[0] != 0x40) {
            throw new IllegalArgumentException("domain tag is 0x"
                    + HexFormat.of().toHexDigits(raw[0]) + " and a verification fact is 0x40");
        }
        if ((raw[1] & 0xff) != 0x01) {
            throw new IllegalArgumentException("fact version " + (raw[1] & 0xff)
                    + " is not 1, and this reader knows only version 1");
        }
        return new Parsed(raw);
    }

    /** What §4 concludes about two facts. The three cases are not interchangeable. */
    public enum Relation {
        /** The five input digests agree and so do the findings: nothing to resolve. */
        AGREE,
        /** The five agree and the findings do not: A FINDING about the record or the software. */
        FINDINGS_DIFFER,
        /** The five do NOT all agree: the facts are about DIFFERENT DATA and not comparable. */
        DIFFERENT_PUBLICATION
    }

    /**
     * §4. The five fields that must agree are each a content address of the same
     * bytes, so this is a byte comparison and needs no interpretation.
     *
     * THE ORDER OF THESE TESTS IS THE WHOLE POINT. "Different publication" is
     * checked FIRST, because a comparison that reported "the verifiers disagree"
     * when the truth was "these are different records" would raise the more
     * alarming of the two and the wrong one.
     */
    public static Relation compare(Parsed a, Parsed b) {
        if (!java.util.Arrays.equals(a.election, b.election)
                || !java.util.Arrays.equals(a.logKeyHash, b.logKeyHash)
                || a.treeSize != b.treeSize
                || !java.util.Arrays.equals(a.rootHash, b.rootHash)
                || !java.util.Arrays.equals(a.resultsHash, b.resultsHash)) {
            return Relation.DIFFERENT_PUBLICATION;
        }
        // checks and failures differ between HONEST verifiers -- SPEC-1.91.md
        // §6.5: MITRE's and AU-HC's step lists are partly non-overlapping, and
        // verifier/ checks things neither does. So a difference here is not a
        // disagreement unless the findings differ too.
        if (!java.util.Arrays.equals(a.findingsHash, b.findingsHash)
                || a.failures != b.failures) {
            return Relation.FINDINGS_DIFFER;
        }
        return Relation.AGREE;
    }

    /** §5 duty 3: the size and the root must be one head's, read from that head. */
    public static boolean logMatches(Parsed f, Path signedTreeHead) throws IOException {
        Object[] parts = Fact.logParts(signedTreeHead);
        return java.util.Arrays.equals(f.logKeyHash, (byte[]) parts[0])
                && f.treeSize == (long) parts[1]
                && java.util.Arrays.equals(f.rootHash, (byte[]) parts[2]);
    }

    /**
     * §5 duty 2, the half a reader CAN do: whether these bytes were signed by
     * the holder of that key. Whether the key deserves trust is not this
     * method's business and not this program's -- §5a.
     */
    public static boolean signedBy(Parsed f, byte[] spkiPublicKey, byte[] signature) {
        try {
            PublicKey key = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(spkiPublicKey));
            Signature ed = Signature.getInstance("Ed25519");
            ed.initVerify(key);
            ed.update(f.raw);
            return ed.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** And the key that signed must be the key the fact NAMES. */
    public static boolean keyHashMatches(Parsed f, byte[] spkiPublicKey) {
        try {
            return java.util.Arrays.equals(f.verifierKeyHash,
                    MessageDigest.getInstance("SHA-256").digest(spkiPublicKey));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] slice(byte[] src, int at, int len) {
        byte[] out = new byte[len];
        System.arraycopy(src, at, out, 0, len);
        return out;
    }

    private static long readLong(byte[] b, int at) {
        long v = 0;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (b[at + i] & 0xffL);
        }
        return v;
    }

    private static long readInt(byte[] b, int at) {
        long v = 0;
        for (int i = 0; i < 4; i++) {
            v = (v << 8) | (b[at + i] & 0xffL);
        }
        return v;
    }

    // ---- the command line ------------------------------------------------

    public static void main(String[] args) throws IOException {
        if (args.length < 2) {
            System.err.println("usage: Facts <publishedRoot> <factHexFile> [<factHexFile> ...]");
            System.err.println("  Checks each fact's digests against the publication, then");
            System.err.println("  compares them pairwise under section 4.");
            System.err.println("  It does NOT decide whether a key is trusted: identity is derived");
            System.err.println("  from the key with no registry, so that decision belongs to");
            System.err.println("  whoever relies on the fact (section 5a).");
            System.exit(2);
        }
        Path root = Path.of(args[0]);
        HexFormat hex = HexFormat.of().withUpperCase();
        int problems = 0;
        List<Parsed> facts = new ArrayList<>();

        for (int i = 1; i < args.length; i++) {
            Path p = Path.of(args[i]);
            Parsed f = parse(HexFormat.of().parseHex(Files.readString(p).trim()));
            facts.add(f);
            System.out.println("fact " + p.getFileName() + "  version " + f.version
                    + ", " + f.checks + " checks, " + f.failures + " failures");
            System.out.println("  signed by key  " + hex.formatHex(f.verifierKeyHash));
            System.out.println("  software       " + hex.formatHex(f.softwareHash));

            // DUTY 1, and the distinction it exists for.
            byte[] election = Fact.contentAddress(root.resolve("record/manifest.json"));
            byte[] results = Fact.contentAddress(root.resolve("record/tally.json"));
            boolean sameElection = java.util.Arrays.equals(f.election, election);
            boolean sameResults = java.util.Arrays.equals(f.resultsHash, results);
            if (sameElection && sameResults) {
                System.out.println("  ok   its election and results digests ARE this publication's");
            } else {
                problems++;
                System.out.println("  DIFFERENT RECORD: this fact is not about this publication"
                        + " -- election " + (sameElection ? "matches" : "differs")
                        + ", results " + (sameResults ? "matches" : "differs") + ".");
                System.out.println("       THAT IS NOT A FAILED VERIFICATION. It is evidence about"
                        + " a different record, and reporting it as a disagreement would be the"
                        + " most misleading thing a reader of facts can do (section 5 duty 1).");
            }

            // DUTY 3.
            Path head = root.resolve("log/signed_tree_head.txt");
            if (Files.isReadable(head)) {
                if (logMatches(f, head)) {
                    System.out.println("  ok   its tree_size and root_hash are this head's, and"
                            + " one head's");
                } else {
                    problems++;
                    System.out.println("  REFUSED: tree_size " + f.treeSize + " and its root are"
                            + " not this published head's (section 3.2: two sizes, one tree)");
                }
            }

            // DUTY 4.
            System.out.println("  findings       " + hex.formatHex(f.findingsHash)
                    + " -- NOT FETCHED here, so this fact's verdict is taken on trust"
                    + " (section 5 duty 4)");

            // DUTY 2, the half that is possible.
            System.out.println("  UNSIGNED as read: this reader was given no signature, so it has"
                    + " established WHAT the fact says about WHICH publication, and nothing about"
                    + " who stands behind it.");
            System.out.println();
        }

        // SECTION 4.
        for (int i = 0; i < facts.size(); i++) {
            for (int j = i + 1; j < facts.size(); j++) {
                Relation r = compare(facts.get(i), facts.get(j));
                System.out.println("facts " + (i + 1) + " and " + (j + 1) + ": " + r);
                switch (r) {
                    case AGREE -> System.out.println("  the five input digests agree and so do the"
                            + " findings. NOTE: agreement is NOT confirmation in proportion to the"
                            + " number of facts -- two programs that share a reading agree for"
                            + " reasons that have nothing to do with the record being right, and"
                            + " nothing in a fact establishes independence (section 4).");
                    case FINDINGS_DIFFER -> {
                        problems++;
                        System.out.println("  THE FIVE AGREE AND THE FINDINGS DO NOT. Two parties"
                                + " checked the same bytes and concluded differently. This is a"
                                + " finding about the record, the software, or one of the"
                                + " verifiers, and it must be PUBLISHED rather than resolved"
                                + " administratively.");
                    }
                    case DIFFERENT_PUBLICATION -> System.out.println("  NOT COMPARABLE: these facts"
                            + " are about different data. Before this is read as a disagreement,"
                            + " the question is which publication each one is about.");
                }
            }
        }

        System.out.println();
        System.out.println("A FACT IS NOT A VERIFICATION OF THE RECORD (section 5 duty 5). It is a"
                + " verification BY A NAMED PARTY, and this program has not decided that any key"
                + " here deserves trust -- that is not its business.");
        System.exit(problems > 0 ? 1 : 0);
    }
}
