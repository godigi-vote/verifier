package lks.evote.credential;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The eligibility service: question 17 option (a), README decision 20 -- ours,
 * built so the register could replace it without changing what a ballot
 * carries.
 *
 * TWO RULES FROM QUESTION 17 ARE WRITTEN INTO THE CODE RATHER THAN THE PROSE,
 * because that question says a log line is the most common way this guarantee
 * is lost:
 *
 *   1. this class persists NOTHING about a person. It has no collection keyed
 *      by a kods, it prints nothing, and the only state it keeps is a count per
 *      jurisdiction, which DISCLOSURE section 2 requires to be published; and
 *   2. it never sees a ballot. There is no method here that takes one.
 *
 * The test checks the first by walking this object's fields and asserting that
 * no kods and no credential appears anywhere in them.
 *
 * THE JURISDICTION IS BOUND BY WHICH KEY SIGNS, and this is the part of the
 * design the documents do not yet state. A blind signature cannot bind an
 * attribute to a message the signer never sees: the issuer cannot write "Riga"
 * into a value it is not allowed to read. So the attribute has to be carried by
 * the only thing the issuer does choose -- the key. One key per jurisdiction,
 * all published; a credential is a Riga credential because it verifies under
 * Riga's key and under no other.
 *
 * The cost is explicit and has to be stated where the anonymity set is
 * discussed (question 19): a credential discloses its jurisdiction, so the
 * anonymity set is the jurisdiction's electorate and not the country's. That is
 * the same set the per-jurisdiction subtotals already disclose, so it costs
 * nothing new -- but a partially blind signature (Abe-Fujisaki) would let one
 * key carry the attribute, and is filed rather than adopted because it is a
 * construction nobody independent would check.
 */
public final class Issuer {

    /** Refused for the register's reason. The issuer adds none of its own. */
    public static final class Refused extends Exception {
        private static final long serialVersionUID = 1L;

        public final Roll.Refusal reason;

        Refused(Roll.Refusal reason) {
            super(reason.name());
            this.reason = reason;
        }
    }

    private final Roll roll;
    private final Map<String, RSAPrivateKey> signingKeys = new LinkedHashMap<>();
    private final Map<String, RSAPublicKey> publicKeys = new LinkedHashMap<>();
    // ONE ISSUER OBJECT IS SHARED BY A DAEMON'S WORKER POOL, so this counter is
    // written from several threads at once and a LinkedHashMap lost increments
    // under that -- found 2026-11-17 by building the issuer's web tier, where
    // the same bug in the daemon's spent-voucher set would have been a FORGOTTEN
    // SPEND rather than a low count. A concurrent map keeps the insertion order
    // this field never needed and the atomicity it does.
    //
    // It is no longer the published figure -- roles/issuer/service holds that in
    // Postgres, because a count in memory resets with the process and
    // DISCLOSURE.md section 2 calls it the only thing that makes stuffing by the
    // issuer visible. This one is per-process and must not be published.
    private final Map<String, Integer> served = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * Question 17 option (b), adopted for the campus 2026-11-16: THE REGISTER
     * IS THE RELYING PARTY, so this issuer has no roll and never sees an
     * identity. Entitlement is established before it is called, and arrives as
     * a voucher the caller has already verified.
     *
     * Under option (a) -- which stays the production fallback -- the other
     * constructor takes a roll and this issuer sees a kods transiently.
     */
    public Issuer(List<String> jurisdictions, int keyBits, SecureRandom rand) throws Exception {
        this(null, jurisdictions, keyBits, rand);
    }

    /**
     * QUESTION 46, 2026-11-16: THE KEYS COME FROM A KEYSTORE AND ARE NOT MADE
     * HERE. The other two constructors generate a key pair per jurisdiction,
     * which means a restarted issuer is a different issuer and every
     * credential it signed before the restart verifies under no published key.
     * This one takes the pairs a keystore handed the caller -- see
     * credential/daemon's IssuerKeystore, which also carries the caveat that a
     * software keystore IS NOT AN HSM.
     *
     * It is the smallest change that closes the gap: this class still never
     * touches a file, a password or a provider, so nothing about where a key
     * lives is decided in the component LOG-SPEC and the gates are written
     * against. The map's iteration order is the published order of
     * publicKeys(), so the caller passes a LinkedHashMap or equivalent.
     */
    public Issuer(Map<String, KeyPair> keysByJurisdiction) {
        this.roll = null;
        for (Map.Entry<String, KeyPair> e : keysByJurisdiction.entrySet()) {
            signingKeys.put(e.getKey(), (RSAPrivateKey) e.getValue().getPrivate());
            publicKeys.put(e.getKey(), (RSAPublicKey) e.getValue().getPublic());
            served.put(e.getKey(), 0);
        }
    }

    public Issuer(Roll roll, List<String> jurisdictions, int keyBits, SecureRandom rand)
            throws Exception {
        this.roll = roll;
        for (String j : jurisdictions) {
            KeyPair kp = BlindSignature.generate(keyBits, rand);
            signingKeys.put(j, (RSAPrivateKey) kp.getPrivate());
            publicKeys.put(j, (RSAPublicKey) kp.getPublic());
            served.put(j, 0);
        }
    }

    /** The published keys, one per jurisdiction. */
    public Map<String, RSAPublicKey> publicKeys() {
        return Map.copyOf(publicKeys);
    }

    /**
     * The whole of the issuance step. It takes a personas kods and a blinded
     * value, and it returns a signature over something it has not seen.
     *
     * The kods is a parameter and never a field: it leaves this frame when the
     * call returns.
     */
    public BigInteger issue(String kods, BigInteger blinded) throws Refused {
        if (roll == null) {
            // Option (b) was chosen and this is option (a)'s entry point. Fail
            // loudly rather than fall back: a quiet fallback here would be the
            // issuer seeing an identity it was built not to see.
            throw new IllegalStateException(
                    "this issuer has no roll: entitlement is the register's, "
                            + "so call issueAuthorised");
        }
        Roll.Entitlement e = roll.claim(kods);
        if (!e.entitled()) {
            throw new Refused(e.refusal());
        }
        RSAPrivateKey key = signingKeys.get(e.jurisdiction());
        if (key == null) {
            throw new Refused(Roll.Refusal.NOT_ENTITLED);
        }
        served.merge(e.jurisdiction(), 1, Integer::sum);
        return BlindSignature.signBlinded(key, blinded);
    }

    /**
     * Sign a blinded value for a voter THE REGISTER HAS ALREADY AUTHORISED.
     *
     * There is no kods in this signature and no kods in this frame: question 17
     * option (b) puts entitlement at the register, which sends a single-use
     * voucher naming a jurisdiction and nothing about the person. The caller is
     * responsible for verifying the register's signature on that voucher and
     * for refusing a voucher it has already spent -- neither is this class's
     * business, because both are about a message and not about a signature.
     *
     * WHAT IS SIGNED IS THE DEVICE'S BLINDED PUBLIC KEY, never the voucher and
     * never an identity. A credential derived from an identity would be
     * linkable to it by anybody holding both, which decisions 12 and 13 forbid.
     */
    public BigInteger issueAuthorised(String jurisdiction, BigInteger blinded) throws Refused {
        RSAPrivateKey key = signingKeys.get(jurisdiction);
        if (key == null) {
            throw new Refused(Roll.Refusal.NOT_ENTITLED);
        }
        served.merge(jurisdiction, 1, Integer::sum);
        return BlindSignature.signBlinded(key, blinded);
    }

    /**
     * Everything this component publishes: how many credentials it issued, per
     * jurisdiction. DISCLOSURE section 2 wants the national number because it is
     * the only thing that makes stuffing BY THE ISSUER visible -- an excess
     * shows against the ballots cast and against the register's count of who
     * authenticated.
     *
     * There is no per-credential artifact to publish, which is also what makes
     * the issuance ORDER unrecoverable from anything published (THREAT-MODEL
     * section 7.2).
     */
    public Map<String, Integer> publishedCounts() {
        return Map.copyOf(served);
    }
}
