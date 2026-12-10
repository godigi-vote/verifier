package lks.evote.credential;

/**
 * Where a person comes from: question 13's answer, decided 2026-11-13 --
 * option (b), a pluggable identity layer, with option (c) required for every
 * claim.
 *
 * TWO FACTS FROM TWO AUTHORITIES, which question 17 insists on and which this
 * interface is shaped by. "Of voting age" is something `eParaksts` can attest;
 * "may vote in this election" only the register can, because municipal
 * eligibility turns on citizenship, registered residence and legal capacity,
 * none of which `eParaksts` knows. Treating an age assertion as eligibility
 * would enfranchise the wrong people -- a correctness bug, not a privacy one.
 * So an Attestation carries the first fact and never the second.
 *
 * AND THE RULE THAT MATTERS IS IN THE TYPE RATHER THAN IN THE PROSE. A
 * synthetic attestation reports evidential() == false, and
 * Attestation.caveat() returns the sentence that has to appear beside any
 * number produced from it. Question 13's answer is "no claim is made from a
 * synthetic run", and a rule nothing enforces is a rule that gets forgotten at
 * the moment it matters.
 */
public interface Identity {

    /** Thrown when this identity layer cannot serve: not a refusal of the person. */
    final class Unavailable extends Exception {
        private static final long serialVersionUID = 1L;

        public Unavailable(String message) {
            super(message);
        }
    }

    /**
     * What an identity layer returns: the personas kods, the age fact, and
     * what the attestation is worth.
     *
     * The kods is here because question 17 established that it has to be
     * somewhere -- a voter_id lookup is keyed on an identity, and `eParaksts`
     * age scopes return a threshold fact with no identifier. What question 17
     * decides is WHERE it lives and for how long, and the answer is: in the
     * eligibility service, as a parameter, retained nowhere.
     */
    record Attestation(String personasKods, boolean ofVotingAge, String assurance,
                       boolean evidential) {

        /** The sentence that must appear beside anything measured from this run. */
        public String caveat() {
            return evidential ? ""
                    : "SYNTHETIC IDENTITIES: this run exercises the protocol and is evidence"
                            + " about code and nothing else (question 13).";
        }
    }

    /** Authenticate whoever is at the other end of this session. */
    Attestation authenticate(String session) throws Unavailable;

    /** What this layer is, for the record a run prints. */
    String describe();
}
