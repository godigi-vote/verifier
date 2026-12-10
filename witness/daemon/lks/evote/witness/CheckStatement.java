package lks.evote.witness;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import lks.evote.log.Hashing;

/**
 * VERIFY ONE PHASE STATEMENT. The entry point every phase-sensitive service
 * forks, and the only implementation any of them has.
 *
 *   java -cp &lt;classes&gt; lks.evote.witness.CheckStatement \
 *       &lt;statement.txt&gt; [quorum] [trust.txt]
 *
 * Exit status is the number of failing checks; the last line is the count. A
 * service runs this and REFUSES on a non-zero status -- it does not parse a
 * sentence and decide for itself, because then there would be two opinions
 * about whether a boundary had been crossed.
 *
 * WHY A FORK AND NOT A LIBRARY IN THE SERVICE. Question 43: Java performs every
 * cryptographic operation and there is one implementation of each. roles/ holds
 * no Java, and the Node tier that refuses a submission cannot verify a
 * signature -- so it asks this, the way roles/manifest asks record/'s
 * ManifestHash and roles/publisher asks for a content address. The service
 * trusts an exit status, which is the smallest thing it could trust.
 *
 * WHAT IT PRINTS FOR A PROGRAM, on lines a shell or a Node tier can read
 * without a JSON parser:
 *
 *     phase      digital_closed
 *     tree_size  173
 *     root_hash  &lt;64 hex&gt;
 *     election   &lt;64 hex&gt;
 *     quorum     5 of 5 offered, 3 demanded
 *     verdict    accepted | refused
 *
 * THE TRUST FILE IS WHAT MAKES ANY OF IT WORTH ANYTHING. Without it, this
 * program can only report that the key INSIDE the statement signed the
 * statement -- which is what any forger can arrange. With it, the authority's
 * key, the witness list, the election and the log are the ones the verifier was
 * provisioned with, and the NOT CHECKED lines below are the ones that turn into
 * checks. docs/THE-CAMPUS-RUN.md section 6.1: a client checks keys that ship.
 */
public final class CheckStatement {

    private static int checks;
    private static int failures;

    private CheckStatement() {
    }

    private static void ok(String what, boolean condition) {
        checks++;
        if (condition) {
            System.out.println("    ok   " + what);
        } else {
            failures++;
            System.out.println("    FAIL " + what);
        }
    }

    /** Stated, and deliberately NOT counted as a check. */
    private static void notChecked(String what) {
        System.out.println("    --   NOT CHECKED: " + what);
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("usage: CheckStatement <statement.txt> [quorum] [trust.txt]"
                    + "   # the quorum is the VERIFIER's, default 3");
            System.exit(2);
        }
        // 3 OF 5 SINCE 2026-11-17 (README decision 35, LOG-SPEC 11.3). STILL A
        // PARAMETER: the number is the verifier's and never the authority's --
        // an authority that chose which witnesses count could agree a close
        // with itself.
        int quorum = args.length > 1 && !args[1].isEmpty() ? Integer.parseInt(args[1]) : 3;
        Path trustFile = args.length > 2 && !args[2].isEmpty() ? Path.of(args[2]) : null;
        boolean accepted = false;
        try {
            accepted = run(Path.of(args[0]), quorum, trustFile);
        } catch (Throwable broken) {
            // A statement this program cannot read is a statement it has not
            // checked, and the only safe answer to that is a refusal.
            System.out.println("    FAIL the file could not be read as a phase statement: "
                    + broken);
            failures++;
            checks++;
        }
        System.out.println("verdict    " + (accepted && failures == 0 ? "accepted" : "refused"));
        System.out.println("statement " + checks + " checks, " + failures + " failures");
        System.exit(Math.min(failures == 0 && accepted ? 0 : Math.max(failures, 1), 125));
    }

    private static boolean run(Path file, int quorum, Path trustFile) throws Exception {
        PhaseStatement statement = PhaseStatement.parse(file);
        // A TRUST FILE THAT WAS NAMED AND CANNOT BE READ IS A REFUSAL AND NOT A
        // DEGRADATION. Silently falling back to the statement's own keys would
        // turn a mistyped path into a verifier that believes whatever it is
        // handed -- the quiet failure decision 19 is written against.
        if (trustFile != null && !Files.isRegularFile(trustFile)) {
            System.out.println("    FAIL the trust file " + trustFile + " was named and"
                    + " cannot be read: refusing rather than falling back to the keys the"
                    + " statement carries, which is what any forger would arrange");
            checks++;
            failures++;
            return false;
        }
        PhaseStatement.Trust trust = trustFile != null ? PhaseStatement.Trust.read(trustFile)
                : null;

        System.out.println("phase      " + statement.phase().token());
        System.out.println("tree_size  " + statement.treeSize());
        System.out.println("root_hash  " + up(statement.rootHash()));
        System.out.println("election   " + up(statement.election()));
        System.out.println("authority  " + statement.authority()
                + "   # A NAME, outside the signed bytes: not evidence");

        // 1. AUTHORSHIP, under the key the verifier was GIVEN where it was given
        //    one. Separately from the quorum, because the two fail separately and
        //    a witness co-signs what it was shown rather than who showed it.
        ok("the statement verifies under the key it carries", statement.verifyAuthority());
        if (trust == null || trust.authorityKey() == null) {
            notChecked("no authority key was provisioned, so `authority "
                    + statement.authority() + "` is the statement's own word and nothing"
                    + " here tests it. Provision the commission's key to turn this into"
                    + " a check (THE-CAMPUS-RUN.md 6.1: a client checks keys that ship)");
        } else {
            ok("AND IT IS THE AUTHORITY THIS VERIFIER WAS PROVISIONED WITH, which is what"
                    + " makes it the commission's statement rather than somebody's",
                    Arrays.equals(trust.authorityKey().getEncoded(),
                            statement.authorityKey().getEncoded())
                            && statement.verifyAuthority(trust.authorityKey()));
        }

        // 2. the quorum, counted over the witnesses THE VERIFIER chose.
        Map<String, PublicKey> known = new LinkedHashMap<>();
        boolean shipped = trust != null && !trust.witnessKeys().isEmpty();
        known.putAll(shipped ? trust.witnessKeys() : statement.publishedWitnessKeys());
        int valid = statement.validCoSignatures(known);
        System.out.println("quorum     " + valid + " of " + statement.coSignatures().size()
                + " offered co-signatures verify, " + quorum + " demanded, keys "
                + (shipped ? "provisioned" : "taken from the statement itself"));
        if (statement.phase().witnessed()) {
            ok("A QUORUM OF WITNESSES AGREED THE BOUNDARY: " + valid + " distinct, "
                    + quorum + " demanded -- and each co-signed a statement naming the tree"
                    + " size and root IT HAD SEEN, with no clock in it", valid >= quorum);
            if (!shipped) {
                notChecked("the witness keys were read out of the statement, so the quorum"
                        + " above counts parties the statement chose. The threshold and the"
                        + " list are the verifier's (LOG-SPEC.md 11.3): provision them");
            }
        } else {
            // THE IN-PERSON CLOSE, AND THE HONEST PART OF IT. Refusing to count a
            // quorum here is the check: a verifier that demanded one would get
            // three parties attesting an event none of them saw.
            ok("this transition is NOT WITNESSED BY US and carries no quorum, which is"
                    + " stated rather than hidden: no log of ours observes a paper channel"
                    + " closing, so what this establishes is AUTHORSHIP and the rule it"
                    + " supports is conduct (README decision 21, ARCHITECTURE.md 8.3)",
                    statement.coSignatures().isEmpty());
            notChecked("that the event itself happened. A commission that signed this an"
                    + " hour early would be caught by nothing in this repository");
        }

        // 3. is it about THIS election and THIS log?
        if (trust != null && trust.election() != null) {
            ok("it is about THIS election: the sealed manifest_hash the verifier holds",
                    Arrays.equals(trust.election(), statement.election()));
        } else {
            notChecked("no election was provisioned, so nothing here says this statement is"
                    + " about the election in front of you rather than another one");
        }
        if (trust != null && trust.logKey() != null) {
            ok("and about THIS log: the statement commits to H(the log key) and the"
                    + " verifier compared it with the key it fetched from that log",
                    Arrays.equals(PhaseStatement.keyHash(trust.logKey()),
                            statement.logKeyHash()));
        } else {
            notChecked("no log key was provisioned, so the tree size above is a number and"
                    + " not yet a number about a log you can name");
        }

        return statement.acceptable(
                trust != null && trust.authorityKey() != null
                        ? trust.authorityKey() : statement.authorityKey(),
                known, quorum);
    }

    private static String up(byte[] bytes) {
        return Hashing.hex(bytes).toUpperCase(Locale.ROOT);
    }
}
