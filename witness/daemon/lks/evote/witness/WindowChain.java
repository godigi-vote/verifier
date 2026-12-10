package lks.evote.witness;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import lks.evote.log.Hashing;

/**
 * THE EFFECTIVE WINDOW: the sealed one with every verified supersession applied
 * -- docs/PHASE-STATEMENT.md section 7, built 2026-12-03.
 *
 *     WindowChain &lt;declaredFile&gt; &lt;issuance&gt; &lt;casting&gt; &lt;closes&gt;
 *                 &lt;nowMillis&gt; &lt;quorum&gt; &lt;trust.txt&gt; [statement.txt ...]
 *
 * A SECOND ENTRY POINT AND NOT MORE OF CheckStatement, which verifies ONE
 * statement and says so. A window is a chain: the questions here are whether
 * each link verifies, whether they form one sequence rather than two, and
 * whether the act each one performs was still available when it was issued.
 * CheckStatement answers the first for a single file and nothing about the rest.
 *
 * WHY A SERVICE FORKS THIS INSTEAD OF DOING IT. The Node tier that serves the
 * window performs no cryptography (question 43), the same division
 * roles/log/service uses for CheckStatement: a shell or a service may move bytes
 * and may not judge them. So this program verifies, resolves and prints, and the
 * service stores what it is told and serves it.
 *
 * ====================================================================
 * THE CLOCK RULE, AND WHY IT IS AN ARGUMENT
 * ====================================================================
 *
 * Section 7's monotonicity requirement has two halves. "May only move an instant
 * LATER" needs no clock and lives in PhaseStatement.Window, where every reader
 * gets the same answer forever. "MAY NOT MOVE ONE THAT IS ALREADY PAST" needs a
 * clock, and a clock makes an answer that depends on when it was asked.
 *
 * SO THE CLOCK IS PASSED IN rather than read here, for the reason
 * roles/issuer's TOLERANCE_MILLIS is a configured value: a check whose input is
 * the host's clock cannot be tested, and a deployment whose refusals depend on
 * an untestable input cannot be rehearsed. The service passes its own
 * Date.now(); a test passes a number; the verdict is the same function of both.
 *
 * AND WHAT IT MEANS TO REFUSE HERE: the extension is not applied and the window
 * stays as it was. An instant already past cannot be moved because the acts that
 * instant permitted or forbade have already happened -- a window that moved
 * casting_opens_at after casting opened would make every ballot already cast
 * unexplainable, which is Phase's "the clock does not run backwards" applied to
 * the window itself.
 *
 * Exit status: 0 the window was resolved (printed), 1 refused -- so a caller
 * tells "this is the window" from "do not serve one" without reading prose.
 */
public final class WindowChain {

    private WindowChain() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 7) {
            System.err.println("usage: WindowChain <declaredFile> <issuance> <casting>"
                    + " <closes> <nowMillis> <quorum> <trust.txt> [statement.txt ...]");
            System.exit(2);
        }
        Path declared = Path.of(args[0]);
        PhaseStatement.Window sealed = new PhaseStatement.Window(
                Long.parseLong(args[1]), Long.parseLong(args[2]), Long.parseLong(args[3]));
        long now = Long.parseLong(args[4]);
        int quorum = Integer.parseInt(args[5]);
        Path trustFile = Path.of(args[6]);

        // THE SEALED WINDOW'S OWN BYTES ARE THE CHAIN'S ROOT, so the first
        // extension names something a reader holds rather than a zero. It is the
        // declared text exactly as roles/manifest sealed it -- the same bytes the
        // sealed row keeps in `declared` and serves at /window -- so a reader
        // with the published window can recompute this hash and nothing else is
        // needed to start the chain.
        byte[] sealedBytes = Files.readAllBytes(declared);
        byte[] sealedHash = PhaseStatement.sha256(sealedBytes);
        System.out.println("sealed      " + sealed);
        System.out.println("sealed_hash " + Hex(sealedHash));

        PhaseStatement.Trust trust;
        try {
            trust = PhaseStatement.Trust.read(trustFile);
        } catch (Exception e) {
            // A VERIFIER WITH NO KEYS IS NOT A VERIFIER. CheckStatement refuses
            // the same way and for the same reason: falling back to the keys a
            // statement carries would be asking it to vouch for itself.
            System.out.println("verdict     refused");
            System.out.println("    FAIL the trust file " + trustFile + " cannot be read ("
                    + e.getMessage() + "), so no statement here can be attributed to"
                    + " anybody: refusing rather than reading keys out of the statements"
                    + " themselves");
            System.exit(1);
            return;
        }

        List<PhaseStatement> verified = new ArrayList<>();
        boolean failed = false;
        for (int i = 7; i < args.length; i++) {
            Path file = Path.of(args[i]);
            PhaseStatement statement;
            try {
                statement = PhaseStatement.parse(file);
            } catch (Exception e) {
                System.out.println("    FAIL " + file + " could not be read as a phase"
                        + " statement: " + e.getMessage());
                failed = true;
                continue;
            }
            if (statement.phase() != PhaseStatement.Phase.WINDOW_SUPERSEDED) {
                System.out.println("    FAIL " + file + " is " + statement.phase().token()
                        + " and only " + PhaseStatement.Phase.WINDOW_SUPERSEDED.token()
                        + " supersedes a window");
                failed = true;
                continue;
            }
            // 1. AUTHORSHIP, under the key this service was PROVISIONED with.
            if (!statement.verifyAuthority(trust.authorityKey())) {
                System.out.println("    FAIL " + file + " does not verify under the"
                        + " authority key this service holds");
                failed = true;
                continue;
            }
            // 2. THE ELECTION AND THE LOG, so an extension cannot be replayed
            // out of the election it was issued for.
            if (!java.util.Arrays.equals(statement.election(), trust.election())) {
                System.out.println("    FAIL " + file + " is about another election's"
                        + " sealed manifest");
                failed = true;
                continue;
            }
            if (trust.logKey() != null && !java.util.Arrays.equals(
                    statement.logKeyHash(), PhaseStatement.keyHash(trust.logKey()))) {
                System.out.println("    FAIL " + file + " is about another log's tree");
                failed = true;
                continue;
            }
            // 3. THE QUORUM, counted over the witnesses THIS service chose --
            // LOG-SPEC section 11.3's rule about where a threshold lives.
            Map<String, PublicKey> known = trust.witnessKeys();
            int valid = statement.validCoSignatures(known);
            if (valid < quorum) {
                System.out.println("    FAIL " + file + " carries " + valid
                        + " co-signature(s) this service can check and it demands "
                        + quorum);
                failed = true;
                continue;
            }
            // 4. THE CLOCK RULE, which is the half that needs one.
            String past = alreadyPast(statement, now);
            if (past != null) {
                System.out.println("    FAIL " + file + " " + past);
                failed = true;
                continue;
            }
            System.out.println("statement   " + Hex(PhaseStatement.sha256(
                    statement.signedBytes())) + " at tree size " + statement.treeSize()
                    + ", " + valid + " co-signatures, " + statement.supersededWindow()
                    + " -> " + statement.extendedWindow());
            // AND THE SAME LINK IN ONE LINE A PROGRAM CAN READ -- question 71,
            // 2026-12-04. The line above is for a person and says what moved;
            // this one is for the service that has to STORE the link it just
            // had verified. Seven fields, no prose, chain order:
            //
            //     link <statementHash> <supersedes> <treeSize> <issuance>
            //          <casting> <closes> <coSignatures>
            //
            // WHY IT IS PRINTED HERE AND NOT PARSED THERE. roles/manifest holds
            // the store and performs no cryptography (question 43): the hash of
            // a statement and the link it names are values only this side may
            // produce, so a Node tier that read them out of the file would be
            // judging bytes. It is given a verdict, three numbers and -- since
            // the store exists -- the row.
            System.out.println("link        "
                    + Hex(PhaseStatement.sha256(statement.signedBytes())) + " "
                    + Hex(statement.supersedes()) + " " + statement.treeSize() + " "
                    + statement.extendedWindow().issuanceOpensAt() + " "
                    + statement.extendedWindow().castingOpensAt() + " "
                    + statement.extendedWindow().digitalClosesAt() + " " + valid);
            verified.add(statement);
        }

        if (failed) {
            // ONE REFUSED STATEMENT REFUSES THE WHOLE ANSWER, and that is the
            // safe direction: a service that applied the links it liked would be
            // serving a window nobody signed. The sealed one stays in force,
            // which is a window somebody did sign.
            System.out.println("verdict     refused");
            System.out.println("    the sealed window stays in force: it is the one window"
                    + " here that is signed and agreed");
            System.exit(1);
            return;
        }

        PhaseStatement.Window effective;
        try {
            effective = PhaseStatement.effectiveWindow(sealed, sealedHash, verified);
        } catch (IllegalArgumentException e) {
            System.out.println("verdict     refused");
            System.out.println("    FAIL " + e.getMessage());
            System.exit(1);
            return;
        }
        System.out.println("applied     " + verified.size());
        System.out.println("issuance    " + effective.issuanceOpensAt());
        System.out.println("casting     " + effective.castingOpensAt());
        System.out.println("closes      " + effective.digitalClosesAt());
        System.out.println("verdict     accepted");
        if (verified.isEmpty()) {
            System.out.println("    NO SUPERSESSION: this is the sealed window, unchanged.");
        } else {
            System.out.println("    AND WHAT A QUORUM MEANT ON EACH OF THESE IS WEAKER THAN"
                    + " A CLOSE'S: each says its extension was issued no earlier than the"
                    + " tree size it names, which is a lower bound and not an ordering.");
        }
    }

    /**
     * Whether this statement moves an instant that has already passed -- section
     * 7's second monotonicity half, and the only check here that needs a clock.
     *
     * ONLY THE INSTANTS IT ACTUALLY MOVES ARE TESTED. An extension that leaves
     * issuance_opens_at alone is not moving it, so the fact that issuance opened
     * an hour ago is no objection: that is the ordinary case, since an extension
     * is normally issued while the election is running.
     */
    static String alreadyPast(PhaseStatement statement, long nowMillis) {
        PhaseStatement.Window was = statement.supersededWindow();
        PhaseStatement.Window now = statement.extendedWindow();
        if (was.issuanceOpensAt() != now.issuanceOpensAt()
                && was.issuanceOpensAt() <= nowMillis) {
            return "moves issuance_opens_at, which passed at " + was.issuanceOpensAt()
                    + " and the clock says " + nowMillis + ": an instant already past"
                    + " cannot be moved, because the acts it permitted have happened";
        }
        if (was.castingOpensAt() != now.castingOpensAt() && was.castingOpensAt() <= nowMillis) {
            return "moves casting_opens_at, which passed at " + was.castingOpensAt()
                    + " and the clock says " + nowMillis + ": ballots cast under the old"
                    + " boundary would become unexplainable";
        }
        if (was.digitalClosesAt() != now.digitalClosesAt()
                && was.digitalClosesAt() <= nowMillis) {
            return "moves digital_closes_at, which passed at " + was.digitalClosesAt()
                    + " and the clock says " + nowMillis + ": A CLOSED CHANNEL IS NOT"
                    + " REOPENED BY AN EXTENSION -- that is a second election, and the"
                    + " close it would undo may already be a witnessed statement";
        }
        return null;
    }

    private static String Hex(byte[] bytes) {
        return Hashing.hex(bytes).toUpperCase(java.util.Locale.ROOT);
    }
}
