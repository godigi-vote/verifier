package lks.evote.endpoints;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.util.Arrays;

/**
 * A handle to the endpoint-list signing key in a keystore -- question 46,
 * decided 2026-11-16: a keystore from the start, option (b), because Karlis
 * chose to be close to production rather than convenient now.
 *
 * WHAT THIS BUYS, EXACTLY: the key survives a restart, it is never in an
 * argument vector, and it is reached through java.security.KeyStore -- so
 * moving to PKCS#11 hardware is a provider change and not a code change.
 *
 * WHAT IT DOES NOT BUY, AND THE DECISION REQUIRES THIS TO BE SAID AT THE CALL
 * SITE: a software keystore on the same host IS NOT AN HSM. Once loaded, the
 * private key is in this process's memory and a host compromise reaches it.
 * The campus deployment has the HSM's shape and not its property, and any claim
 * about custody of this key has to say which of the two it means. Decision 10
 * puts the qualified signing key in LVRTC's HSM precisely so no back-end sees
 * it; a run that said "keystore" and let a reader hear "HSM" would borrow that
 * decision's assurance without its hardware.
 *
 * THE PASSWORD ARRIVES AS A PATH AND NEVER AS AN ARGUMENT. /proc/PID/cmdline is
 * world-readable, so a password in argv is a password published to every user
 * on the host for the lifetime of the process. The file's own permissions are
 * the deployment's business and are checked by whatever provisions the host;
 * what this class guarantees is that it did not put the secret anywhere new.
 *
 * AND WHO HOLDS THIS KEY IS NOT DECIDED. Question 41 leaves it open and says it
 * is the same question as who runs the log, which is question 38. This class
 * reads a key from a keystore; it says nothing about whose keystore.
 */
public final class KeystoreHandle {

    private KeystoreHandle() {
    }

    /**
     * The operator's side: the private half, by alias.
     *
     * @param keystore     the keystore file -- for the campus run a PKCS12 one
     * @param type         "PKCS12", or a hardware provider's type later
     * @param alias        the entry to sign with
     * @param passwordFile a file holding the password and nothing else; its
     *                     trailing newline, if any, is stripped
     */
    public static PrivateKey signingKey(Path keystore, String type, String alias, Path passwordFile)
            throws GeneralSecurityException, java.io.IOException {
        char[] password = password(passwordFile);
        try {
            KeyStore store = load(keystore, type, password);
            PrivateKey key = (PrivateKey) store.getKey(alias, password);
            if (key == null) {
                throw new UnrecoverableKeyException("no key entry under alias " + alias);
            }
            return key;
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * The half that SHIPS IN THE APK, taken from the entry's certificate.
     *
     * It is exported here so that the thing a client is built with is derived
     * from the keystore rather than typed in beside it: the shipped public half
     * and the operating private half cannot drift if one is read out of the
     * other. The export is a build-time act. Nothing at run time replaces it,
     * which is the invariant of docs/THE-CAMPUS-RUN.md section 6.1.
     */
    public static PublicKey shippedKey(Path keystore, String type, String alias, Path passwordFile)
            throws GeneralSecurityException, java.io.IOException {
        char[] password = password(passwordFile);
        try {
            KeyStore store = load(keystore, type, password);
            Certificate certificate = store.getCertificate(alias);
            if (certificate == null) {
                throw new UnrecoverableKeyException("no certificate under alias " + alias);
            }
            return certificate.getPublicKey();
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static KeyStore load(Path keystore, String type, char[] password)
            throws GeneralSecurityException, java.io.IOException {
        KeyStore store = KeyStore.getInstance(type);
        try (InputStream in = Files.newInputStream(keystore)) {
            store.load(in, password);
        }
        return store;
    }

    private static char[] password(Path passwordFile) throws java.io.IOException {
        byte[] raw = Files.readAllBytes(passwordFile);
        int length = raw.length;
        while (length > 0 && (raw[length - 1] == '\n' || raw[length - 1] == '\r')) {
            length--;
        }
        String text = new String(raw, 0, length, StandardCharsets.UTF_8);
        Arrays.fill(raw, (byte) 0);
        char[] password = text.toCharArray();
        if (password.length == 0) {
            throw new java.io.IOException("the password file is empty: " + passwordFile);
        }
        // The String is immutable and cannot be wiped; that is a known residue
        // of the JCA's char[] interface and is not hidden here.
        return password;
    }
}
