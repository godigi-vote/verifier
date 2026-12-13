package lks.evote.credential.wallet;

import java.io.ByteArrayOutputStream;
import java.security.PublicKey;
import java.util.Map;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Whether an attestation has been revoked since it was signed.
 *
 * THE ONE DUTY IDENTITY-REQUEST-SPEC.md SECTION 5 DID NOT HAVE. A signature
 * proves what the issuer said when it signed; it says nothing about what the
 * issuer has since withdrawn. Every other check in this package is about the
 * moment of issuance, so a revoked PID verified perfectly here until this file
 * existed -- and the gap was invisible precisely because the happy path was
 * green.
 *
 * THE FORMAT. An attestation that can be revoked carries a `status` claim
 * pointing into a STATUS LIST: a published token holding one small integer per
 * attestation, compressed. We are index 412 of someone's list, and so is every
 * other holder, which is the point -- the issuer learns nothing about who asked,
 * because asking means fetching the whole list.
 *
 * THIS FILE DOES NOT FETCH IT, AND THAT IS NOT AN OMISSION. README decision 26
 * forbids this repository's components from naming an address-handling API, and
 * tools/isolation.py checks it mechanically. The status list token is therefore
 * PASSED IN, exactly as the issuer key is passed in rather than discovered
 * (Anchor) -- for the same reason in both cases: a component that resolves its
 * own trust decisions over the network is a component whose trust decisions
 * cannot be audited by reading it.
 *
 * WHAT A REAL PID TOLD US, 2026-12-13. The Commission's own development issuer
 * emits a PID with NO `status` claim at all -- the payload is `_sd`, `_sd_alg`,
 * `address`, `age_equal_or_over`, `cnf`, `exp`, `iat`, `iss`, `place_of_birth`,
 * `vct` and nothing else (credential/testdata/eudi-dev-pid-sdjwtvc.txt). So a
 * verifier that REQUIRED a status reference would refuse the only real PID this
 * project has. That is why absence and unresolvability are different answers
 * here: an attestation that declares no status is believed and SAID to carry
 * none, in the assurance string, where a reader of the result can see it. An
 * attestation that declares one we cannot resolve is REFUSED. Silence about
 * revocability is the failure this distinction exists to prevent.
 */
public final class Status {

    /** The status list token's media type. Anything else is not one. */
    public static final String TYP = "statuslist+jwt";

    public static final int VALID = 0x00;
    public static final int INVALID = 0x01;
    public static final int SUSPENDED = 0x02;

    private Status() {
    }

    /** Where an attestation says its own status bit lives. */
    public record Reference(String uri, int index) {
    }

    /** Where a status list token comes from. The transport is not ours. */
    public interface Lists {
        /**
         * The status list token published at this URI, or null if it cannot be
         * had. Null is NOT "valid": the caller refuses on it.
         */
        String forUri(String uri);
    }

    /**
     * The `status` claim, or null if the attestation declares none.
     *
     * A claim that is present and malformed THROWS rather than returning null.
     * An attestation that says something unreadable about its own revocation is
     * not the same as one that says nothing, and collapsing the two would make
     * a corrupt reference the quiet equivalent of no reference at all.
     */
    public static Reference referenceIn(Map<String, Object> claims) throws Jws.Invalid {
        Object status = claims.get("status");
        if (status == null) {
            return null;
        }
        if (!(status instanceof Map)) {
            throw new Jws.Invalid("the status claim is not an object");
        }
        Object list = ((Map<?, ?>) status).get("status_list");
        if (!(list instanceof Map)) {
            throw new Jws.Invalid("the status claim carries no status_list");
        }
        Object uri = ((Map<?, ?>) list).get("uri");
        Object idx = ((Map<?, ?>) list).get("idx");
        if (!(uri instanceof String) || ((String) uri).isEmpty()) {
            throw new Jws.Invalid("the status list reference has no uri");
        }
        if (!(idx instanceof Number)) {
            throw new Jws.Invalid("the status list reference has no idx");
        }
        long index = ((Number) idx).longValue();
        if (index < 0 || index > Integer.MAX_VALUE) {
            throw new Jws.Invalid("the status list index is " + index);
        }
        return new Reference((String) uri, (int) index);
    }

    /**
     * The status of one entry, from a status list token we were handed.
     *
     * The `sub` check is the one that is easy to leave out and the one that
     * matters: without it, a perfectly valid status list for a DIFFERENT list
     * answers for this one, and an issuer with any published list could clear
     * any attestation. It binds the token we were given to the uri the
     * attestation itself named.
     */
    public static int at(String statusListToken, PublicKey key, Reference reference, long now)
            throws Jws.Invalid {
        if (statusListToken == null || statusListToken.isEmpty()) {
            throw new Jws.Invalid("no status list token for " + reference.uri());
        }
        Jws.Parts token = Jws.verify(statusListToken, key);

        Object typ = token.header().get("typ");
        if (!TYP.equals(typ)) {
            throw new Jws.Invalid("a status list token is typed " + TYP + ", this one is " + typ);
        }
        Map<String, Object> payload = token.payload();
        Object sub = payload.get("sub");
        if (!reference.uri().equals(sub)) {
            throw new Jws.Invalid("this status list is for " + sub + ", the attestation names "
                    + reference.uri());
        }
        Object exp = payload.get("exp");
        if (exp instanceof Number && ((Number) exp).longValue() <= now) {
            throw new Jws.Invalid("the status list expired: it cannot answer for now");
        }
        Object iat = payload.get("iat");
        if (iat instanceof Number && ((Number) iat).longValue() > now) {
            throw new Jws.Invalid("the status list is dated in the future");
        }

        Object list = payload.get("status_list");
        if (!(list instanceof Map)) {
            throw new Jws.Invalid("the status list token carries no status_list");
        }
        Object bits = ((Map<?, ?>) list).get("bits");
        Object lst = ((Map<?, ?>) list).get("lst");
        if (!(bits instanceof Number)) {
            throw new Jws.Invalid("the status list declares no bits");
        }
        if (!(lst instanceof String)) {
            throw new Jws.Invalid("the status list carries no lst");
        }
        int width = ((Number) bits).intValue();
        if (width != 1 && width != 2 && width != 4 && width != 8) {
            throw new Jws.Invalid("a status list is 1, 2, 4 or 8 bits per entry, not " + width);
        }
        return read(inflate(Jws.unb64((String) lst)), width, reference.index());
    }

    /**
     * Fail closed on anything but VALID.
     *
     * SUSPENDED is refused rather than treated as a softer no. This layer
     * answers one question -- may this person be admitted now -- and a
     * suspended attestation is not a yes to it.
     */
    public static void require(int state, Reference reference) throws Jws.Invalid {
        if (state != VALID) {
            throw new Jws.Invalid("the attestation is " + name(state) + " at index "
                    + reference.index() + " of " + reference.uri());
        }
    }

    public static String name(int state) {
        switch (state) {
            case VALID:
                return "VALID";
            case INVALID:
                return "REVOKED";
            case SUSPENDED:
                return "SUSPENDED";
            default:
                return "status " + state + ", which this verifier does not define";
        }
    }

    /**
     * Entries are packed from the LEAST significant bits of the first byte.
     *
     * An index past the end of the list is a failure and not a zero. Zero means
     * VALID, so reading off the end would answer "valid" for every attestation
     * an issuer never listed -- the single most dangerous way to get this wrong.
     *
     * Public for the same reason SdJwt.covers is: the rule is worth a test of
     * its own, and the test that settles it reads published vectors rather than
     * anything we made.
     */
    public static int read(byte[] list, int bits, int index) throws Jws.Invalid {
        int perByte = 8 / bits;
        int at = index / perByte;
        if (at >= list.length) {
            throw new Jws.Invalid("index " + index + " is past the end of a status list holding "
                    + (list.length * perByte) + " entries");
        }
        int shift = bits * (index % perByte);
        return ((list[at] & 0xFF) >> shift) & ((1 << bits) - 1);
    }

    /** zlib, which the JDK has. The one decompression this project performs. */
    public static byte[] inflate(byte[] compressed) throws Jws.Invalid {
        Inflater inflater = new Inflater();
        inflater.setInput(compressed);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        try {
            while (!inflater.finished()) {
                int n = inflater.inflate(chunk);
                if (n == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) {
                        throw new Jws.Invalid("the status list is truncated");
                    }
                    continue;
                }
                out.write(chunk, 0, n);
                if (out.size() > MAX_INFLATED) {
                    throw new Jws.Invalid("the status list inflates past " + MAX_INFLATED
                            + " bytes, which this verifier refuses to hold");
                }
            }
        } catch (DataFormatException e) {
            throw new Jws.Invalid("the status list is not zlib data: " + e.getMessage());
        } finally {
            inflater.end();
        }
        return out.toByteArray();
    }

    /**
     * A bound, because the input is attacker-supplied and zlib compresses runs
     * of zeroes almost perfectly: a few hundred bytes can declare gigabytes.
     * 8 MiB is 64 million one-bit entries, far past any real population.
     */
    static final int MAX_INFLATED = 8 * 1024 * 1024;
}
