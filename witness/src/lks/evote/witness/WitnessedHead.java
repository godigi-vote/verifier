package lks.evote.witness;

import java.security.PublicKey;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import lks.evote.log.SignedTreeHead;

/**
 * What a client is actually asked to trust, after question 26's answer: not a
 * head the log signed, but a head several parties who do not share an operator
 * have each said is the tree they also saw -- AND WHEN THEY SAW IT, since
 * README decision 35 put each witness's own clock inside its co-signature.
 *
 * THE THRESHOLD IS THE CLIENT'S, NOT THE LOG'S. The log cannot choose how many
 * witnesses a voter's app demands, which is the whole point -- a log that
 * serves a split view has to corrupt the witnesses the CLIENT picked, not the
 * ones it picked. It is 3 of 5 since 2026-11-17 (LOG-SPEC section 11.3), and it
 * stays a PARAMETER everywhere rather than a constant, for that same reason.
 *
 * AND IT IS NOT A QUORUM IN THE DECISION 14 SENSE (docs/TERMS.md: the word has
 * two meanings here). A threshold of guardians is how many must COOPERATE to
 * decrypt. This is how many must AGREE for a client to proceed, and more is
 * strictly better: a witness that is offline costs availability and a witness
 * that is dishonest costs nothing, because its co-signature is checked and not
 * believed.
 */
public record WitnessedHead(SignedTreeHead head, List<CoSignature> coSignatures) {

    /**
     * @param known the witnesses this client was shipped with, by identifier --
     *              a co-signature from anyone else is not counted, so adding a
     *              witness is a client update and never a log announcement
     */
    public boolean acceptable(PublicKey logKey, Map<String, PublicKey> known, int threshold) {
        if (!head.verify(logKey) || head.treeSize() == 0) {
            return false;
        }
        Set<String> distinct = new HashSet<>();
        for (CoSignature co : coSignatures) {
            PublicKey witnessKey = known.get(co.id());
            if (witnessKey != null && co.verify(witnessKey, head)) {
                distinct.add(co.id());
            }
        }
        return distinct.size() >= threshold;
    }

    public int validCoSignatures(Map<String, PublicKey> known) {
        Set<String> distinct = new HashSet<>();
        for (CoSignature co : coSignatures) {
            PublicKey witnessKey = known.get(co.id());
            if (witnessKey != null && co.verify(witnessKey, head)) {
                distinct.add(co.id());
            }
        }
        return distinct.size();
    }

    /**
     * EACH COUNTED WITNESS'S OFFSET AGAINST THIS HEAD, by identifier:
     * {@code observed - head.timestamp}, section 11.5's quantity. One row of
     * the five independent series that make a drift attributable; see
     * {@link Drift}.
     */
    public Map<String, Long> offsets(Map<String, PublicKey> known) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (CoSignature co : coSignatures) {
            PublicKey witnessKey = known.get(co.id());
            if (witnessKey != null && co.verify(witnessKey, head)) {
                out.put(co.id(), co.offsetMillis(head));
            }
        }
        return out;
    }

    /**
     * THE SPREAD ACROSS INDEPENDENT CLOCKS ON THIS ONE HEAD, which is what a
     * reader can see without holding any baseline: max(observed) - min(observed)
     * over the witnesses it counted. Times that cluster within seconds are
     * evidence of synchronisation; a witness drifting by minutes is publicly
     * obvious without auditing anybody's host. NOTHING IS REFUSED ON IT HERE
     * either -- a verifier that rejected a head on a spread would be enforcing
     * a rule section 11.5 deliberately does not have.
     */
    public long observedSpreadMillis(Map<String, PublicKey> known) {
        Map<String, Long> offsets = offsets(known);
        if (offsets.size() < 2) {
            return 0L;
        }
        long low = Long.MAX_VALUE;
        long high = Long.MIN_VALUE;
        for (long offset : offsets.values()) {
            low = Math.min(low, offset);
            high = Math.max(high, offset);
        }
        return high - low;
    }
}
