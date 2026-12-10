package lks.evote.log;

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
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * The transparency log behind a Unix domain socket, on the pattern
 * credential/daemon established: a daemon rather than a fork, JDK only, no
 * framework, and nothing secret ever in an argument vector.
 *
 * THE TREE IS NOT PERSISTED HERE, AND THAT IS THE DESIGN RATHER THAN A GAP.
 * A Merkle tree is a deterministic function of its leaves, so the division is:
 *
 *   - PostgreSQL holds the submissions, in order, durably. It is the truth.
 *   - this daemon holds the tree, derived.
 *   - a restart replays the leaves and rebuilds, and the root must come back
 *     identical. roles/log/check.sh asserts exactly that.
 *
 * The alternative was a Java process that writes to Postgres itself, which
 * would put a JDBC driver in a component that compiles with a JDK alone today
 * -- question 43's whole point. So the Node tier owns durability and this tier
 * owns the cryptography, which is the same split every other role has.
 *
 * THE HEAD-SIGNING KEY DOES SURVIVE A RESTART, AND IT IS THE ONLY PART OF THIS
 * PROCESS THAT DOES. Question 46, decided 2026-11-16: this daemon holds a
 * HANDLE to a key in a keystore and not a key -- see HeadKeystore, which
 * carries the caveat that matters (a software keystore on this host IS NOT AN
 * HSM; the campus deployment has the HSM's shape and not its property). The
 * tree is still derived and the key is not, which is the whole division:
 *
 *   - Postgres holds the leaves and the Node tier replays them;
 *   - the keystore holds the key and this tier opens it;
 *   - and a head signed before a restart therefore verifies after it, which is
 *     what every witness's stored 49 bytes depend on. roles/witness/check.sh
 *     restarts THIS daemon and then has a witness restore a head signed by the
 *     process that died -- the honest limit stays "a log can lie once to a
 *     witness that has never seen it" instead of "once per restart of the log".
 *
 * Appends are serialised deliberately: the log's order is the record's order,
 * and two concurrent appends would make leaf indices depend on scheduling.
 */
public final class LogDaemon {

    private static final String USAGE =
            "HEALTH | SIZE | KEY | ROOT <size> | APPEND <hex> | PROOF <leaf> <size> | "
            + "HEAD | ENROLMENT | CONSISTENCY <oldSize> | HASHES <from> <count> | "
            + "VERIFY <leafHash> <m> <n> <path,..> <root> | "
            + "FORGE <size> <root> -- which exists only to be caught";

    /** Leaf hashes a single HASHES call may return. See the verb for why. */
    public static final int HASH_PAGE = 4096;

    private final TransparencyLog log;
    // Held only for FORGE, which exists to be caught. Nothing else uses it.
    private final java.security.PrivateKey signingKey;
    private final Path socket;
    private final ExecutorService workers;

    public LogDaemon(TransparencyLog log, java.security.PrivateKey signingKey,
            Path socket, int workerCount) {
        this.log = log;
        this.signingKey = signingKey;
        this.socket = socket;
        this.workers = Executors.newFixedThreadPool(workerCount);
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: LogDaemon <socket> <keyDirectory> [workers]");
            System.exit(2);
        }
        // THE SECOND ARGUMENT IS A PATH AND NOT A SECRET, and the order is the
        // same in all three daemons: the socket, the key directory, then the
        // role's own arguments. /proc/PID/cmdline is readable by other local
        // users, so what goes in argv is where the key lives and never the key
        // or the password that opens it.
        HeadKeystore.Opened opened = HeadKeystore.open(Path.of(args[1]));
        TransparencyLog log = new TransparencyLog(opened.keys());
        LogDaemon daemon = new LogDaemon(log, opened.keys().getPrivate(), Path.of(args[0]),
                args.length > 2 ? Integer.parseInt(args[2]) : 4);
        System.out.println("log daemon on " + args[0] + ", tree empty, key "
                + (opened.created() ? "created in" : "opened from") + " " + args[1]);
        // The tree is empty here whatever the keystore said: it is replayed
        // from Postgres by the Node tier at that tier's start, which is why an
        // automatic restart of THIS unit alone is still unsafe. See the
        // Restart= note in roles/log/systemd/evote-log-daemon.service.
        System.out.println("head key: "
                + Base64.getEncoder().encodeToString(log.publicKey().getEncoded()));
        System.out.println("protocol: " + USAGE);
        System.out.flush();
        daemon.serve();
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
                // The containing directory's 0700 is what the deployment relies on.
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

    /** One request to one response. Package-private so a test needs no socket. */
    synchronized String respond(String request) {
        String[] f = request.strip().split("\\s+");
        try {
            switch (f[0].toUpperCase()) {
                case "HEALTH":
                    return "OK ready";
                case "SIZE":
                    return "OK " + log.size();
                case "KEY":
                    return "OK " + Base64.getEncoder()
                            .encodeToString(log.publicKey().getEncoded());
                case "ROOT":
                    return "OK " + Hashing.hex(log.rootAt(Integer.parseInt(f[1])));
                case "APPEND": {
                    Acknowledgement ack = log.append(Hashing.unhex(f[1]),
                            System.currentTimeMillis());
                    // Everything the voter keeps, in one line: the fields of
                    // LOG-SPEC section 5's acknowledgement.
                    //
                    // THE TIMESTAMP AND THE SIGNATURE WERE MISSING UNTIL
                    // 2026-11-17, and without them this is not an acknowledgement
                    // at all. The head's signature covers version, tree size,
                    // TIMESTAMP and root hash, so a voter handed the first four
                    // fields could not check anything: LOG-SPEC section 7 asks
                    // for a receipt checkable AT THE MOMENT OF CASTING, which is
                    // precisely when a voter would want to, and this returned a
                    // receipt checkable only by somebody who already trusted it.
                    // Found by building the archive's admission, which could
                    // only reconstruct the timestamp by knowing how publish/
                    // generated it. A field a verifier has to guess is a field
                    // that is not published.
                    return "OK " + ack.leafIndex()
                            + " " + Hashing.hex(ack.confirmationHash())
                            + " " + ack.head().treeSize()
                            + " " + Hashing.hex(ack.head().rootHash())
                            + " " + join(ack.path())
                            + " " + ack.head().timestampMillis()
                            + " " + Hashing.hex(ack.head().signature());
                }
                case "PROOF":
                    return "OK " + join(log.inclusionPath(
                            Integer.parseInt(f[1]), Integer.parseInt(f[2])));
                case "HASHES": {
                    // THE LEAF HASHES, SO A MIRROR CAN INGEST WITHOUT DOWNLOADING
                    // BALLOTS -- README decisions 55 and 57, added 2026-11-19.
                    //
                    // A hash mirror holds 32 bytes a leaf against the 12.3 MB a
                    // Riga ballot serialises to, and that ratio is the whole
                    // reason the role exists. Without this verb it would have to
                    // fetch every submission and hash it, which is the expensive
                    // tier doing the cheap tier's job.
                    //
                    // SERVING THESE IS SAFE BECAUSE THEY ARE CHECKED, not because
                    // they are trusted: a mirror recomputes MTH over everything it
                    // has accumulated and compares it with the root inside a head
                    // this log SIGNED, so a wrong hash here is caught there. And
                    // it reveals nothing new -- a leaf hash is the confirmation
                    // hash in a voter's own receipt, and publish/ publishes all of
                    // them once the channel closes.
                    //
                    // BOUNDED AT 4,096 A CALL and the caller pages. The protocol
                    // is line-based, so 4,096 hashes is a 266 KB line where a
                    // whole national tree would be hundreds of megabytes on one.
                    // The cap is here rather than in the web tier because this is
                    // where the memory is.
                    int from = Integer.parseInt(f[1]);
                    int count = Integer.parseInt(f[2]);
                    if (from < 0 || count <= 0 || count > HASH_PAGE) {
                        return "ERR from must be >= 0 and count in 1.." + HASH_PAGE;
                    }
                    List<byte[]> all = log.publishedLeafHashes();
                    if (from >= all.size()) {
                        return "ERR from " + from + " is beyond a tree of " + all.size();
                    }
                    return "OK " + join(all.subList(from, Math.min(from + count, all.size())));
                }
                case "HEAD": {
                    // All four fields, because a witness must verify the log's
                    // own signature before it co-signs anything -- a witness
                    // that co-signed an unverified head would be lending its
                    // name to whatever asked.
                    SignedTreeHead head = log.head(System.currentTimeMillis());
                    return "OK " + head.treeSize() + " " + head.timestampMillis()
                            + " " + Hashing.hex(head.rootHash())
                            + " " + Hashing.hex(head.signature());
                }
                case "ENROLMENT": {
                    // THE ENROLMENT STATEMENT, docs/LOG-SPEC.md 11.6, decision
                    // 37: this log's own tree named as EMPTY -- tree size 0 and
                    // the root of the empty tree -- so that the five witnesses
                    // can co-sign it BEFORE THE WINDOW OPENS and each record the
                    // offset it will be held to.
                    //
                    // IT IS NOT A HEAD AND CANNOT BE REPLAYED AS ONE. Section 6
                    // requires every verifier to reject a head of size 0 and
                    // SignedTreeHead refuses to construct one, which is exactly
                    // what makes it safe for the head key to sign these bytes.
                    //
                    // THE TIME IS THIS LOG'S OWN CLOCK AND TAKES NO ARGUMENT,
                    // and that was learnt the hard way. A witness's baseline is
                    // `observed - statement.timestamp`, and afterwards its drift
                    // is `observed - head.timestamp` measured against it -- so
                    // the statement's timestamp and the heads' timestamps MUST
                    // COME FROM THE SAME CLOCK. A caller that passed a figure of
                    // its own would hand every witness a baseline off by the
                    // difference, and the symptom is not a bad enrolment: it is
                    // all five witnesses refusing the first honest head, which
                    // reads as five broken witnesses rather than one bad
                    // argument.
                    //
                    // ISSUED ONCE, AND THAT IS THE SERVICE'S JOB AND NOT THIS
                    // ONE'S. Five witnesses must record their baselines against
                    // THE SAME statement, or the spread between them would
                    // measure the order they were asked in rather than their
                    // clocks -- so roles/log keeps the statement as a row, the
                    // way it keeps the close, and offers that row to all five.
                    long at = System.currentTimeMillis();
                    return "OK 0 " + at + " " + Hashing.hex(Hashing.emptyRoot())
                            + " " + Hashing.hex(
                                    SignedTreeHead.signEmptyTree(at, signingKey));
                }
                case "CONSISTENCY":
                    return "OK " + join(log.consistencyProof(Integer.parseInt(f[1])));
                case "FORGE": {
                    // THIS EXISTS ONLY TO BE CAUGHT, and it is named so that
                    // nobody can mistake it for a feature. It signs a head over
                    // a root this log did not compute, which is what a log
                    // telling two stories does: one key, two trees, same size.
                    //
                    // The precedent is crosslist/, which built a deliberately
                    // broken parameter set to show that an inequality mattered.
                    // A split view cannot be demonstrated across real processes
                    // without a process willing to equivocate, and the honest
                    // way to get one is to write it down rather than to mock it
                    // in a test and claim the deployment was exercised.
                    SignedTreeHead forged = SignedTreeHead.sign(Integer.parseInt(f[1]),
                            System.currentTimeMillis(), Hashing.unhex(f[2]), signingKey);
                    return "OK " + forged.treeSize() + " " + forged.timestampMillis()
                            + " " + Hashing.hex(forged.rootHash())
                            + " " + Hashing.hex(forged.signature());
                }
                case "VERIFY": {
                    List<byte[]> path = new ArrayList<>();
                    if (!f[4].equals("-")) {
                        for (String step : f[4].split(",")) {
                            path.add(Hashing.unhex(step));
                        }
                    }
                    boolean good = MerkleVerifier.verifyInclusion(Hashing.unhex(f[1]),
                            Integer.parseInt(f[2]), Integer.parseInt(f[3]), path,
                            Hashing.unhex(f[5]));
                    return "OK " + good;
                }
                default:
                    return "ERR usage: " + USAGE;
            }
        } catch (RuntimeException | java.security.GeneralSecurityException e) {
            return "ERR " + e.getClass().getSimpleName();
        }
    }

    private static String join(List<byte[]> path) {
        if (path.isEmpty()) {
            // An empty path is a real answer for the only leaf of a one-leaf
            // tree, so it needs a token rather than an empty field.
            return "-";
        }
        StringBuilder out = new StringBuilder();
        for (byte[] step : path) {
            if (out.length() > 0) {
                out.append(',');
            }
            out.append(Hashing.hex(step));
        }
        return out.toString();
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
