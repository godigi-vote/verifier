package lks.evote.witness;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Set;
import lks.evote.log.SignedTreeHead;

/**
 * This witness's co-signing key, reached BY HANDLE out of a keystore rather
 * than generated at every start. Question 46, decided 2026-11-16: a keystore
 * from the start, option (b), because Karlis chose to be close to production
 * rather than convenient now.
 *
 * WHAT THIS BUYS, EXACTLY, AND THE DECISION REQUIRES THE LIST TO BE HERE AND
 * NOT ONLY IN A DOCUMENT:
 *
 *   - THE RESTARTED WITNESS IS THE SAME WITNESS. This is the role where the
 *     old behaviour was worst. Section 6.1 is explicit that every key a client
 *     checks SHIPS INSIDE THE APK and is not updatable at run time by anybody,
 *     and the client demands two co-signatures of three. A witness that came
 *     back with a new key was not a degraded witness -- it had left the quorum
 *     permanently, and two of the remaining three would then have to be
 *     perfect for the rest of the election;
 *   - nothing secret is ever in an argument vector. What the daemon is given
 *     is the PATH of a 0700 directory; /proc/PID/cmdline is world-readable, so
 *     a password in argv is a password published to every user on the host;
 *   - the key is reached through java.security.KeyStore, so moving to PKCS#11
 *     hardware is a PROVIDER change and not a code change -- KeyStore.getInstance
 *     takes a different type and getKey() returns a handle to a key the JVM
 *     never holds.
 *
 * WHAT IT DOES NOT BUY FOR THIS ROLE, BEYOND THE HSM CAVEAT BELOW: the 49
 * bytes. The key is this witness's identity and the stored head is its memory,
 * and they live in two different places -- the keystore here, the head in this
 * role's Postgres, replayed by the Node tier at that tier's start. A daemon
 * that came back alone would be the same witness with no memory, which can be
 * lied to once again. Identity and memory are two mechanisms and question 46
 * is only one of them.
 *
 * WHAT IT DOES NOT BUY, SAID AT THE CALL SITE BECAUSE QUESTION 46 REQUIRES IT:
 * A SOFTWARE KEYSTORE ON THE SAME HOST IS NOT AN HSM. Once this method
 * returns, the private key is in this process's memory, and anybody who
 * compromises this host -- or who can read this role's 0700 directory, or take
 * a core dump, or attach a debugger -- has the key. The campus deployment has
 * THE HSM'S SHAPE AND NOT ITS PROPERTY, and every claim about custody of this
 * key has to say which of the two it means. Decision 10 puts the qualified
 * signing key in LVRTC's HSM precisely so that no back-end ever sees it; a run
 * that said "keystore" and let a reader hear "HSM" would be borrowing that
 * decision's assurance without its hardware. For a witness there is a second
 * edge to it: question 38 option (d) is "us several times over", and three
 * keystores on one host that one person administers is exactly that. The key
 * custody here is no better than the operator's, and the operator is one.
 *
 * AND ONE HALF OF THIS CLASS DOES NOT SURVIVE THAT MOVE: create(). A PKCS#11
 * device generates its own keys with its own tooling and never exports them,
 * so the hardware deployment deletes the creation branch and keeps the open
 * branch unchanged. The provider change is a code DELETION, which is the
 * honest version of "a provider change rather than a code change".
 *
 * THE PASSWORD IS NOT THE PROTECTION AND MUST NOT BE READ AS ONE. It sits in a
 * 0600 file next to the keystore, so anybody who can read the keystore can
 * read the password; what it protects against is the keystore file travelling
 * WITHOUT that file -- a backup, a copied directory, a misdirected scp. It is
 * here because KeyStore.load() requires one and because a PKCS#11 PIN arrives
 * by exactly this path, which is the point of doing it this way now.
 *
 * WHY THIS CLASS IS DUPLICATED THREE TIMES. credential/daemon and
 * witness/daemon each hold a near-copy of it. Decision 19 gives every
 * component its own closure and tools/isolation.py compiles each root with
 * javac alone, so a shared helper would be a reach this repository forbids --
 * IssuerDaemon already pays the same price for six lines of hex decoding. The
 * copies differ where the roles differ: this one and the log's sign with
 * Ed25519, the issuer's with RSA, and each names its own alias. This root may
 * reach lks.evote.log and does -- it takes SignedTreeHead.ALGORITHM from there
 * rather than writing "Ed25519" twice, because a witness co-signs what a log
 * signed and the two have to be the same curve.
 */
final class CoSigningKeystore {

    /** The keystore and its password, inside the role's 0700 key directory. */
    private static final String KEYSTORE = "witness.p12";
    private static final String PASSWORD = "witness.pass";
    /** One key, one alias. The alias IS this witness, to the client. */
    private static final String ALIAS = "witness-cosign";
    private static final String TYPE = "PKCS12";
    private static final String DISTINGUISHED_NAME =
            "evote witness co-signing key, operator undecided (question 38 option d)";
    /** AlgorithmIdentifier for Ed25519: SEQUENCE { OID 1.3.101.112 }, no parameters. */
    private static final byte[] ED25519 = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
    private static final byte[] COMMON_NAME = {0x06, 0x03, 0x55, 0x04, 0x03};

    private CoSigningKeystore() {
    }

    /** What a start found: the key pair, and whether this start had to make it. */
    record Opened(KeyPair keys, boolean created) {
    }

    /**
     * The whole of question 46 for this role: create the keystore if this is a
     * first start, and otherwise open the same one. The caller is handed a
     * KeyPair because TransparencyLog takes one; the private half is the
     * keystore's and is not written anywhere else by this process.
     *
     * @param keyDir a 0700 directory holding the keystore and its password file
     */
    static Opened open(Path keyDir) throws GeneralSecurityException, IOException {
        Path keystore = keyDir.resolve(KEYSTORE);
        Path passwordFile = keyDir.resolve(PASSWORD);
        char[] password = password(passwordFile);
        try {
            boolean created = false;
            if (!Files.exists(keystore)) {
                create(keystore, password);
                created = true;
            }
            KeyStore store = KeyStore.getInstance(TYPE);
            try (InputStream in = Files.newInputStream(keystore)) {
                store.load(in, password);
            }
            PrivateKey priv = (PrivateKey) store.getKey(ALIAS, password);
            Certificate certificate = store.getCertificate(ALIAS);
            if (priv == null || certificate == null) {
                throw new UnrecoverableKeyException(
                        "no key entry under alias " + ALIAS + " in " + keystore);
            }
            // THE ALGORITHM NAME IS NOT PINNED, AND THAT IS DELIBERATE. A key
            // round-tripped through PKCS12 reports getAlgorithm() == "EdDSA"
            // and not "Ed25519": the keystore keeps the curve in the algorithm
            // parameters and the JCA names the family. Code that compared the
            // string would reject its own key after the first restart -- which
            // is the trap endpoints/ hit first and wrote down.
            return new Opened(new KeyPair(certificate.getPublicKey(), priv), created);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * First start. The key is generated here, put straight into the keystore
     * and never written anywhere else, and the file appears atomically: a
     * half-written keystore after a crash would be a log that cannot start and
     * cannot be told apart from one that was never provisioned.
     */
    private static void create(Path keystore, char[] password)
            throws GeneralSecurityException, IOException {
        KeyPair keys = KeyPairGenerator.getInstance(SignedTreeHead.ALGORITHM).generateKeyPair();
        KeyStore store = KeyStore.getInstance(TYPE);
        store.load(null, password);
        store.setKeyEntry(ALIAS, keys.getPrivate(), password,
                new Certificate[] {selfSigned(keys)});
        Path temporary = keystore.resolveSibling(KEYSTORE + ".new");
        Files.deleteIfExists(temporary);
        Files.createFile(temporary, PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rw-------")));
        try (OutputStream out = Files.newOutputStream(temporary)) {
            store.store(out, password);
        }
        Files.move(temporary, keystore, StandardCopyOption.ATOMIC_MOVE);
    }

    /**
     * A self-signed certificate, built here in DER because the JDK offers no
     * supported API for one and a PKCS12 private-key entry requires a chain.
     *
     * IT CERTIFIES NOTHING AND IS NOT CHECKED BY ANYBODY. No client validates
     * it, there is no CA, and its expiry is not a key lifetime -- the key a
     * client trusts is the raw public half that ships in the APK (section
     * 6.1). It is a container, and saying so here is cheaper than letting a
     * reader infer a PKI that does not exist.
     */
    private static Certificate selfSigned(KeyPair keys) throws GeneralSecurityException {
        byte[] name = tlv(0x30, tlv(0x31, tlv(0x30, cat(COMMON_NAME,
                tlv(0x0C, DISTINGUISHED_NAME.getBytes(StandardCharsets.UTF_8))))));
        Instant now = Instant.now();
        // An hour back, because two hosts' clocks differ and a certificate that
        // is not valid yet is a confusing way to fail.
        byte[] validity = tlv(0x30, cat(utcTime(now.minusSeconds(3600)),
                utcTime(now.plusSeconds(3650L * 86400))));
        byte[] serial = new byte[8];
        new SecureRandom().nextBytes(serial);
        serial[0] &= 0x7F;
        byte[] tbs = tlv(0x30, cat(
                tlv(0xA0, tlv(0x02, new byte[] {2})),   // version: v3
                tlv(0x02, serial),
                ED25519,                                 // signature algorithm
                name,                                    // issuer: itself
                validity,
                name,                                    // subject: itself
                keys.getPublic().getEncoded()));         // already a DER SubjectPublicKeyInfo
        Signature signer = Signature.getInstance(SignedTreeHead.ALGORITHM);
        signer.initSign(keys.getPrivate());
        try {
            signer.update(tbs);
            byte[] certificate = tlv(0x30, cat(tbs, ED25519,
                    tlv(0x03, cat(new byte[] {0}, signer.sign()))));
            return CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(certificate));
        } catch (java.security.SignatureException e) {
            throw new GeneralSecurityException("the self-signed certificate did not sign", e);
        }
    }

    /**
     * The password, from a file the deployment created. THIS DAEMON WILL NOT
     * INVENT ONE: a secret a process chose for itself is a secret nobody can
     * back up, rotate or restore the keystore with, and a keystore whose
     * password exists only beside it is a keystore that cannot be moved.
     */
    private static char[] password(Path passwordFile) throws IOException {
        if (!Files.isReadable(passwordFile)) {
            throw new IOException("no keystore password at " + passwordFile
                    + ": question 46 needs one before this daemon can start -- "
                    + "roles/witness/provision.sh writes it 0600");
        }
        try {
            Set<PosixFilePermission> mode = Files.getPosixFilePermissions(passwordFile);
            mode.retainAll(Set.of(
                    PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
                    PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ,
                    PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE));
            if (!mode.isEmpty()) {
                // Refused rather than warned about: a password file somebody
                // else can read is the one failure this class can actually see.
                throw new IOException("the keystore password at " + passwordFile
                        + " is readable beyond its owner: chmod 600 it");
            }
        } catch (UnsupportedOperationException ignored) {
            // Not a POSIX filesystem. The mode is the point, not the call.
        }
        byte[] raw = Files.readAllBytes(passwordFile);
        int length = raw.length;
        while (length > 0 && (raw[length - 1] == '\n' || raw[length - 1] == '\r')) {
            length--;
        }
        String text = new String(raw, 0, length, StandardCharsets.UTF_8);
        Arrays.fill(raw, (byte) 0);
        if (text.isEmpty()) {
            throw new IOException("the keystore password file is empty: " + passwordFile);
        }
        // The String is immutable and cannot be wiped; that is a known residue
        // of the JCA's char[] interface and is not hidden here.
        return text.toCharArray();
    }

    // ---- the DER a certificate is made of ----------------------------------
    // Twenty lines rather than a dependency. Every length here is short-form
    // or two bytes, which is all a certificate this small needs.

    private static byte[] tlv(int tag, byte[] value) {
        byte[] length;
        if (value.length < 0x80) {
            length = new byte[] {(byte) value.length};
        } else {
            int bytes = 0;
            for (int v = value.length; v > 0; v >>= 8) {
                bytes++;
            }
            length = new byte[bytes + 1];
            length[0] = (byte) (0x80 | bytes);
            for (int i = 0; i < bytes; i++) {
                length[bytes - i] = (byte) (value.length >> (8 * i));
            }
        }
        byte[] out = new byte[1 + length.length + value.length];
        out[0] = (byte) tag;
        System.arraycopy(length, 0, out, 1, length.length);
        System.arraycopy(value, 0, out, 1 + length.length, value.length);
        return out;
    }

    private static byte[] cat(byte[]... parts) {
        int total = 0;
        for (byte[] part : parts) {
            total += part.length;
        }
        byte[] out = new byte[total];
        int at = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, at, part.length);
            at += part.length;
        }
        return out;
    }

    /** UTCTime, which is what a certificate before 2050 uses. */
    private static byte[] utcTime(Instant when) {
        return tlv(0x17, DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'")
                .withZone(ZoneOffset.UTC).format(when).getBytes(StandardCharsets.US_ASCII));
    }
}
