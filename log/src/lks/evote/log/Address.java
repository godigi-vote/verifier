package lks.evote.log;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The content address of a published file: {@code H(0x00 || bytes)}, printed.
 *
 * WHY THIS EXISTS, AND WHY IT HOLDS NO KEY. docs/THE-CAMPUS-RUN.md section 6.2
 * says the published record is "static files, trivially mirrored, CONTENT
 * ADDRESSED BY HASH", and roles/publisher/ found on 2026-11-17 that no entry
 * point in this repository could give it one for an arbitrary file:
 * record/ManifestHash parses its input as a manifest, so it addresses
 * manifest.json and nothing else, and log/daemon -- the only general-purpose
 * H(0x00 || bytes) with a command line -- CREATES AN ED25519 SIGNING KEY before
 * it will start, since question 46 landed the same day. The publisher's own
 * role says it must never hold a key, so standing a log daemon up to hash
 * public files would have violated the role to compute a public constant.
 *
 * So: the same construction, no key, no socket, no daemon. A tension between
 * question 46 and any role that needs a hash and no signature, resolved by
 * separating the two rather than by relaxing either.
 *
 * THE SAME HASH AS A LEAF, DELIBERATELY. A published file's address is the hash
 * the log would give it as a leaf, so a fetcher checking a mirror and a voter
 * checking an inclusion proof are comparing the same 32 bytes. The 0x00 prefix
 * is domain separation (LOG-SPEC.md section 2, RFC 6962's construction): without
 * it a leaf could be presented as an interior node.
 *
 * It is NOT a signature and proves nothing about who published a file. It
 * detects a corrupted or altered mirror against a list somebody trusts; the
 * list's own authenticity is the publisher's problem and not this program's.
 */
public final class Address {

    private Address() {
    }

    /** {@code <hash>  <path>} per argument, in the order given. */
    public static void main(String[] args) throws IOException {
        if (args.length == 0) {
            System.err.println("usage: Address <file>...   # prints H(0x00 || bytes) per file");
            System.exit(2);
        }
        for (String arg : args) {
            Path file = Path.of(arg);
            System.out.println(Hashing.hex(Hashing.leafHash(Files.readAllBytes(file)))
                    + "  " + arg);
        }
    }
}
