package lks.evote.credential;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.HexFormat;

/**
 * The public revocation list: question 20's Reading 1, which is the only
 * reading in which Art. 20(5)'s in-person override and decision 13 both hold.
 * The voter carries the ability to revoke, so nobody has to carry the link.
 *
 * AN ENTRY HAS TO BE PROVED, which is the thing a list of bare random values
 * cannot do. Every credential on the bulletin board is visible to everyone, so
 * if revoking took only the identifier, any reader could delete any vote --
 * silently, since a revocation is indistinguishable from the voter's own. So an
 * entry carries the credential's public key and a cred_sig over the revocation
 * statement, and the list refuses anything else.
 *
 * WHAT IS PUBLISHED IS STILL ONLY RANDOM VALUES PLUS THEIR PROOFS: no identity
 * appears, and a reader learns that some credential was withdrawn and nothing
 * about whose it was. The polling station, in the path where the voter revokes
 * on arrival rather than beforehand, sees the person and the credential
 * together at that moment -- it publishes the entry and retains nothing. The
 * better path remains the voter revoking in the app before they go, where the
 * station sees nothing at all.
 */
public final class Revocation {

    private final String electionId;
    private final Map<String, byte[]> entries = new LinkedHashMap<>();

    public Revocation(String electionId) {
        this.electionId = electionId;
    }

    /** The bytes a revocation is bound to. */
    public static byte[] statement(String electionId, byte[] credId) {
        return Pss.concat(("revoke:" + electionId + ":").getBytes(StandardCharsets.UTF_8), credId);
    }

    /**
     * Accepts an entry only if it is signed by the credential's own key.
     * Returns false for a forged entry, which is the case that matters.
     */
    public boolean submit(byte[] publicKey, byte[] credSig) {
        byte[] credId = Pss.sha256(publicKey);
        if (!Credential.verifySig(publicKey, statement(electionId, credId), credSig)) {
            return false;
        }
        entries.put(HexFormat.of().formatHex(credId), credSig);
        return true;
    }

    public boolean revoked(byte[] credId) {
        return entries.containsKey(HexFormat.of().formatHex(credId));
    }

    public int size() {
        return entries.size();
    }
}
