package lks.evote.witness;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import lks.evote.log.Hashing;
import lks.evote.log.SignedTreeHead;

/**
 * One witness behind a Unix domain socket, on credential/daemon's pattern.
 *
 * ONE PROCESS PER WITNESS, AND THAT IS THE WHOLE POINT. witness/ already
 * demonstrates a split view inside a single JVM, where five Witness objects
 * share a heap AND FIVE CLOCKS ONE PROCESS SET. What it cannot demonstrate is
 * five witnesses that are five processes -- and in phase 2, five operators with
 * five time sources. This daemon is what makes the difference testable:
 * roles/witness/check.sh runs five of these and offers them heads over sockets.
 * Five timestamps from one time server would be one clock reported five times,
 * so the independence the attribution rests on is a DEPLOYMENT property that
 * only separate processes on separate hosts can begin to show.
 *
 * WHAT IT HOLDS IS 49 BYTES, ONE OFFSET AND TWO KEYS. The last head it saw,
 * the baseline it recorded at enrolment, its own signing key, and the log's
 * public key -- which it needs because a witness that co-signed a head without
 * verifying the log's own signature would be lending its name to whatever asked.
 *
 * AND SINCE README DECISIONS 35 AND 37 IT HAS A CLOCK OF ITS OWN. ENROL is
 * offered a statement naming tree size 0 and the empty root and records
 * `observed - statement.timestamp` as its baseline; RESTORE gives that same
 * figure back after a restart, recomputed from the statement and from the
 * co-signature this witness itself made rather than re-read off the clock --
 * ENROL after an outage would come back shifted by the length of the outage and
 * the witness would leave the quorum by restarting; OFFER then publishes
 * `observedAtMillis` beside the signature and refuses a head whose offset has
 * moved more than fifteen seconds from that figure. A STEADY OFFSET IS KNOWN
 * AND HARMLESS; A JUMP IS AN ATTACK -- and because five witnesses each keep
 * their own figure, the published series say WHOSE clock moved.
 *
 * THE LOG'S KEY IS AN ARGUMENT AND THIS WITNESS'S KEY IS NOT, AND NEITHER IS
 * THE PASSWORD THAT OPENS IT. A public key is not a secret, so the log's may
 * be in argv; the co-signing key is reached by handle out of the keystore in
 * the directory named by argv (question 46, CoSigningKeystore), and the
 * password for that keystore is read from a 0600 file inside it. Nothing
 * secret is ever in /proc/PID/cmdline, which every local user can read.
 *
 * SO A RESTARTED WITNESS IS THE SAME WITNESS, which is the point: section 6.1
 * ships the witness keys inside the APK and makes them un-updatable, so a
 * witness that came back with a new key had left the three-of-five quorum for
 * good. What a restart still costs is the MEMORY and not the identity -- the
 * 49 bytes are in this role's Postgres and the Node tier replays them into a
 * fresh daemon at its own start. See CoSigningKeystore on why that is two
 * mechanisms and not one, and on why a software keystore IS NOT AN HSM.
 */
public final class WitnessDaemon {

    private static final String USAGE =
            "HEALTH | ID | KEY | LATEST | EVIDENCE | BASELINE | "
            + "ENROL <timestamp> <root> <signature> | "
            + "RESTORE <timestamp> <root> <signature> <id> <observedAt> <coSignature> | "
            + "OFFER <treeSize> <timestamp> <root> <signature> <consistency,..|-> | "
            + "COSIGN <phase> <treeSize> <root> <election> <logKeyHash> <authorityKey> "
            + "<authoritySignature> [<wasIssuance> <wasCasting> <wasCloses> <nowIssuance> "
            + "<nowCasting> <nowCloses> <supersedes>]";

    private final Witness witness;
    private final KeyPair keys;
    private final PublicKey logKey;
    /** The commission's key, where the deployment shipped one. May be null. */
    private final PublicKey authorityKey;
    private final Path socket;
    private final ExecutorService workers;

    public WitnessDaemon(Witness witness, KeyPair keys, PublicKey logKey,
            PublicKey authorityKey, Path socket, int workerCount) {
        this.witness = witness;
        this.keys = keys;
        this.logKey = logKey;
        this.authorityKey = authorityKey;
        this.socket = socket;
        this.workers = Executors.newFixedThreadPool(workerCount);
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: WitnessDaemon <socket> <keyDirectory> <name>"
                    + " <logKeyBase64> [authorityKeyBase64]");
            System.exit(2);
        }
        // The socket, the key directory, then this role's own arguments --
        // the same argument order as the log's daemon and the issuer's, so
        // that a reader of any unit file knows which path is which.
        CoSigningKeystore.Opened opened = CoSigningKeystore.open(Path.of(args[1]));
        PublicKey logKey = KeyFactory.getInstance(SignedTreeHead.ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(args[3])));
        // THE COMMISSION'S KEY IS PUBLIC AND MAY BE IN argv, exactly as the
        // log's is. It is OPTIONAL, and a witness started without it says so at
        // start and in every refusal: co-signing a statement whose authority it
        // cannot name is lending its name to whatever asked, which is the thing
        // verifying the log's signature exists to prevent on the other verb.
        PublicKey authorityKey = args.length > 4 && !args[4].isEmpty()
                ? KeyFactory.getInstance(SignedTreeHead.ALGORITHM).generatePublic(
                        new X509EncodedKeySpec(Base64.getDecoder().decode(args[4])))
                : null;
        Witness witness = new Witness(args[2], opened.keys(), logKey);
        System.out.println("witness " + args[2] + " on " + args[0]);
        System.out.println("co-signing key " + (opened.created() ? "created in" : "opened from")
                + " " + args[1]);
        System.out.println("phase statements: " + (authorityKey == null
                ? "NO AUTHORITY KEY WAS SHIPPED -- a statement is checked against the tree"
                        + " this witness saw and its authorship is NOT checked"
                : "checked against a shipped authority key before this witness co-signs"));
        // The identifier is derived from the public half, so this line is the
        // same line after a restart -- and a client shipped with this witness
        // still counts it. It changing would mean the keystore changed.
        System.out.println("id " + Hashing.hex(witness.id()));
        // SAY THE CLOCK RULE AT EVERY START, because a witness that refuses
        // honest heads is the visible failure the tolerance is paid for, and an
        // operator reading a journal should find the number without the source.
        System.out.println("clock: this witness's OWN clock goes inside every"
                + " co-signature (LOG-SPEC 11.1). It must ENROL before it co-signs"
                + " anything (11.6), and afterwards refuses a head whose offset has"
                + " drifted more than " + Witness.TOLERANCE_MILLIS + " ms from the"
                + " baseline it recorded then (11.5). NOBODY CORRECTS THIS CLOCK:"
                + " its own time source is the point, and the difference is kept"
                + " rather than erased.");
        System.out.println("baseline none until ENROL");
        System.out.println("protocol: " + USAGE);
        System.out.flush();
        new WitnessDaemon(witness, opened.keys(), logKey, authorityKey, Path.of(args[0]), 2)
                .serve();
    }

    public void serve() throws IOException {
        Files.deleteIfExists(socket);
        Files.createDirectories(socket.getParent());
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(socket));
            try {
                Files.setPosixFilePermissions(socket,
                        PosixFilePermissions.fromString("rwx------"));
            } catch (UnsupportedOperationException | IOException ignored) {
                // The directory's 0700 is what the deployment relies on.
            }
            while (!Thread.currentThread().isInterrupted()) {
                SocketChannel channel = server.accept();
                workers.submit(() -> handleQuietly(channel));
            }
        } finally {
            workers.shutdownNow();
            Files.deleteIfExists(socket);
        }
    }

    private void handleQuietly(SocketChannel channel) {
        try (SocketChannel open = channel) {
            write(open, respond(read(open)));
        } catch (IOException e) {
            // A client that hangs up mid-request is not worth a log line.
        }
    }

    synchronized String respond(String request) {
        String[] f = request.strip().split("\\s+");
        try {
            switch (f[0].toUpperCase()) {
                case "HEALTH":
                    return "OK ready " + witness.name();
                case "ID":
                    return "OK " + Hashing.hex(witness.id());
                case "KEY":
                    return "OK " + Base64.getEncoder()
                            .encodeToString(witness.publicKey().getEncoded());
                case "BASELINE":
                    // THE OFFSET THIS WITNESS RECORDED AT ENROLMENT, published
                    // because every reader of the drift arithmetic needs it and
                    // none of them should have to ask the witness to subtract.
                    // A witness that has not enrolled says so rather than
                    // guessing at zero: zero is a baseline, "none" is not.
                    return witness.baselineOffsetMillis().isPresent()
                            ? "OK " + witness.baselineOffsetMillis().getAsLong()
                            : "OK none";
                case "ENROL": {
                    if (f.length < 4) {
                        return "ERR usage: " + USAGE;
                    }
                    // LOG-SPEC section 11.6: the statement names TREE SIZE 0 and
                    // the empty root, so it is not a head and cannot be offered
                    // as one. The witness refuses it outright once it holds a
                    // tree, which is what dates the enrolment BY ORDERING with
                    // no clock involved.
                    Enrolment statement = new Enrolment(Long.parseLong(f[1]),
                            Hashing.unhex(f[2]), Hashing.unhex(f[3]));
                    Witness.Enrolled enrolled = witness.enrol(statement);
                    if (!enrolled.accepted()) {
                        return "REFUSED " + enrolled.refusal();
                    }
                    // The baseline is DERIVABLE from the two published numbers;
                    // it is sent as well so that a reader never has to trust
                    // this service to have subtracted, and can check that it did.
                    return "OK " + Hashing.hex(enrolled.coSignature().witnessId())
                            + " " + enrolled.coSignature().observedAtMillis()
                            + " " + enrolled.baselineOffsetMillis()
                            + " " + Hashing.hex(enrolled.coSignature().signature());
                }
                case "RESTORE": {
                    if (f.length < 7) {
                        return "ERR usage: " + USAGE;
                    }
                    // A RESTARTED WITNESS GETS ITS BASELINE BACK, and it is not
                    // handed the number: the figure is recomputed from the log's
                    // statement and from the co-signature THIS witness made over
                    // its own observed time. Replaying ENROL instead would read
                    // the clock NOW and come back shifted by the length of the
                    // outage -- a witness would leave the quorum by restarting,
                    // which is the failure the five exist to absorb.
                    //
                    // Unlike ENROL this is honest while the witness holds a
                    // tree, because the co-signature is evidence the witness
                    // committed to the figure BEFORE the first ballot. So the
                    // replay order at a restart does not matter.
                    Enrolment statement = new Enrolment(Long.parseLong(f[1]),
                            Hashing.unhex(f[2]), Hashing.unhex(f[3]));
                    Enrolment.Co own = new Enrolment.Co(Hashing.unhex(f[4]),
                            Long.parseLong(f[5]), Hashing.unhex(f[6]));
                    Witness.Enrolled restored = witness.restore(statement, own);
                    if (!restored.accepted()) {
                        return "REFUSED " + restored.refusal();
                    }
                    return "OK " + Hashing.hex(restored.coSignature().witnessId())
                            + " " + restored.coSignature().observedAtMillis()
                            + " " + restored.baselineOffsetMillis();
                }
                case "LATEST":
                    return witness.latest()
                            .map(h -> "OK " + h.treeSize() + " " + Hashing.hex(h.rootHash()))
                            .orElse("OK none");
                case "EVIDENCE":
                    // A pair of heads that cannot both be true. Anybody with the
                    // log's public key can check it; that is what makes a split
                    // view self-convicting rather than an accusation.
                    return witness.evidence()
                            .map(e -> "OK " + e.first().treeSize()
                                    + " " + Hashing.hex(e.first().rootHash())
                                    + " " + Hashing.hex(e.second().rootHash()))
                            .orElse("OK none");
                case "OFFER": {
                    SignedTreeHead head = new SignedTreeHead(Long.parseLong(f[1]),
                            Long.parseLong(f[2]), Hashing.unhex(f[3]), Hashing.unhex(f[4]));
                    List<byte[]> proof = new ArrayList<>();
                    if (f.length > 5 && !f[5].equals("-")) {
                        for (String step : f[5].split(",")) {
                            proof.add(Hashing.unhex(step));
                        }
                    }
                    Witness.Result result = witness.offer(head, proof);
                    if (!result.accepted()) {
                        // A refusal names its reason: "the witness said no" with
                        // no reason is unauditable, and the reason is the whole
                        // evidence in a split view.
                        return "REFUSED " + result.refusal();
                    }
                    // THE OBSERVATION TIME IS PUBLISHED BESIDE THE SIGNATURE
                    // (section 11.1). It is inside the signed bytes as well, so
                    // this field is a convenience for the reader and never the
                    // authority for what was signed: a caller that edited it
                    // would produce a co-signature that does not verify.
                    return "OK " + Hashing.hex(result.coSignature().witnessId())
                            + " " + result.coSignature().observedAtMillis()
                            + " " + Hashing.hex(result.coSignature().signature());
                }
                case "COSIGN":
                    return coSign(f);
                default:
                    return "ERR usage: " + USAGE;
            }
        } catch (RuntimeException | java.security.GeneralSecurityException e) {
            return "ERR " + e.getClass().getSimpleName();
        }
    }

    /**
     * CO-SIGN A PHASE STATEMENT, with the key this witness already has.
     *
     * README decision 34: a phase transition is agreed when a quorum of
     * witnesses co-signs it. What a witness can honestly add to a statement is
     * exactly what it is already equipped to say -- docs/LOG-SPEC.md section
     * 11.2 keeps ONE HEAD per log and nothing else -- so:
     *
     *   IT CO-SIGNS "the digital channel closed at tree size N with root R"
     *   ONLY IF THE HEAD IT HOLDS IS N AND R.
     *
     * A quorum over that means a quorum had seen EXACTLY that tree and no more
     * of it, which is the whole value: the close is bound to an ordering, and
     * not one witness had to say what time it was. Question 53 is where a
     * witness's own observation TIME would come from, and nothing here needs it
     * or pretends to have it.
     *
     * THE FOUR REFUSALS, each naming its reason because a refusal without one
     * is unauditable:
     *
     *   1. A PHASE NO LOG OBSERVES. A witness refuses in_person_closed: no log
     *      of ours sees a polling station shut, so a co-signature over it would
     *      attest an event nobody attested. That boundary is the commission's
     *      signed statement alone, stated as conduct (README decision 21).
     *   2. ANOTHER LOG'S TREE. The statement commits to H(the log key), and this
     *      witness was started with the log key it watches.
     *   3. A STATEMENT THIS WITNESS CANNOT ATTRIBUTE, where an authority key was
     *      shipped and the signature is not that authority's.
     *   4. A TREE IT HAS NOT SEEN, which is the load-bearing one: no head at
     *      all, a smaller tree, a larger tree -- the log went on appending after
     *      the close it is now asking to have agreed -- or the same size under a
     *      different root, which is section 6's equivocation.
     */
    private String coSign(String[] f) throws java.security.GeneralSecurityException {
        if (f.length < 8) {
            return "ERR usage: " + USAGE;
        }
        PhaseStatement.Phase phase = PhaseStatement.Phase.of(f[1]);
        // THE SEVEN EXTRA WORDS BELONG TO ONE PHASE -- the supersession, built
        // 2026-12-03. A witness co-signs the bytes it is GIVEN, so it has to be
        // given all of them: the two windows and the chain link are inside the
        // signed bytes, and a daemon that took only the first seven words would
        // co-sign a different statement from the one the authority signed.
        PhaseStatement statement;
        if (phase == PhaseStatement.Phase.WINDOW_SUPERSEDED) {
            if (f.length < 15) {
                return "ERR a " + phase.token() + " offers two windows and the hash of what"
                        + " it supersedes: " + USAGE;
            }
            try {
                statement = new PhaseStatement(
                        phase, Long.parseLong(f[2]), Hashing.unhex(f[3]), Hashing.unhex(f[4]),
                        Hashing.unhex(f[5]), "offered", PhaseStatement.publicKey(f[6]),
                        Hashing.unhex(f[7]), List.of(), java.util.Map.of(),
                        new PhaseStatement.Window(Long.parseLong(f[8]), Long.parseLong(f[9]),
                                Long.parseLong(f[10])),
                        new PhaseStatement.Window(Long.parseLong(f[11]), Long.parseLong(f[12]),
                                Long.parseLong(f[13])),
                        Hashing.unhex(f[14]));
            } catch (IllegalArgumentException e) {
                // THE MONOTONICITY RULE REACHES THE WITNESS TOO, and it refuses
                // rather than co-signing: a quorum over a statement that moves an
                // instant earlier would make a retroactive shortening agreed.
                return "REFUSED " + e.getMessage();
            }
        } else {
            statement = PhaseStatement.of(
                    phase, Long.parseLong(f[2]), Hashing.unhex(f[3]), Hashing.unhex(f[4]),
                    Hashing.unhex(f[5]), "offered", PhaseStatement.publicKey(f[6]),
                    Hashing.unhex(f[7]), List.of(), java.util.Map.of());
        }

        if (!phase.witnessed()) {
            return "REFUSED a witness does not co-sign " + phase.token()
                    + ": no log of ours observes that event, so this witness saw nothing"
                    + " and a co-signature would attest a fact nobody attested";
        }
        if (!java.util.Arrays.equals(PhaseStatement.keyHash(logKey), statement.logKeyHash())) {
            return "REFUSED that statement is about another log's tree, not the one this"
                    + " witness watches";
        }
        if (authorityKey != null) {
            if (!statement.verifyAuthority(authorityKey)) {
                return "REFUSED the statement does not verify under the authority key this"
                        + " witness was shipped with";
            }
        } else if (!statement.verifyAuthority()) {
            return "REFUSED the statement does not even verify under the key it carries";
        }
        var latest = witness.latest();
        if (latest.isEmpty()) {
            return "REFUSED this witness has seen no head of that log, so it cannot say"
                    + " the tree ever reached " + statement.treeSize();
        }
        SignedTreeHead held = latest.get();
        // THE SAME TREE RULE FOR BOTH PHASES, AND FOR A SUPERSESSION THAT IS A
        // CHOICE WITH A COST -- 2026-12-03. A witness holds ONE head
        // (LOG-SPEC.md section 11.2), so "I saw a tree of at least N" is not
        // something it can say about a root at N: it would need a consistency
        // proof it was never given. So it says the strongest thing it can -- I
        // held exactly this tree -- which satisfies section 7's reading of what
        // a supersession's quorum means ("issued no earlier than tree size N")
        // and is stronger than that sentence requires.
        //
        // WHAT IT COSTS, named rather than discovered: an extension is issued
        // while ballots are arriving, so a quorum of witnesses at exactly N is a
        // moving target, and an authority may have to pause intake to get one.
        // The alternative is a statement carrying a consistency proof per
        // witness, which is a format change and question 53's observation times
        // are the other half of it.
        if (held.treeSize() != statement.treeSize()) {
            return "REFUSED this witness holds the tree at " + held.treeSize()
                    + " and the statement closes it at " + statement.treeSize()
                    + (held.treeSize() > statement.treeSize()
                            ? ": the log went on appending past the close it is asking to"
                                    + " have agreed"
                            : ": it has not seen the tree reach that size");
        }
        if (!java.util.Arrays.equals(held.rootHash(), statement.rootHash())) {
            return "REFUSED same tree size, different root: that is a second story about"
                    + " one tree (LOG-SPEC section 6) and this witness holds the first";
        }
        PhaseStatement.Co co = PhaseStatement.coSign(keys.getPrivate(), witness.id(),
                statement);
        return "OK " + Hashing.hex(co.witnessId()) + " " + Hashing.hex(co.signature());
    }

    private static String read(SocketChannel channel) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(64 * 1024);
        StringBuilder out = new StringBuilder();
        while (channel.read(buffer) > 0) {
            buffer.flip();
            out.append(StandardCharsets.UTF_8.decode(buffer));
            buffer.clear();
            if (out.indexOf("\n") >= 0) {
                break;
            }
        }
        return out.toString();
    }

    private static void write(SocketChannel channel, String response) throws IOException {
        channel.write(ByteBuffer.wrap((response + "\n").getBytes(StandardCharsets.UTF_8)));
    }
}
