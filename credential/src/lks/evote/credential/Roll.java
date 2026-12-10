package lks.evote.credential;

/**
 * The authority on who may vote.
 *
 * README decision 20, from question 17: "the eligibility service is ours, built
 * so the register could replace it WITHOUT CHANGING WHAT A BALLOT CARRIES.
 * Nothing waits on the register agreeing." That was a property of the design
 * and not of the code, which took a concrete Register. This interface is the
 * property, and CredentialTest checks it by swapping the implementation and
 * showing the credential comes out the same shape.
 *
 * WHAT IT DELIBERATELY DOES NOT CARRY. No ballot, ever -- there is no method
 * here that takes one, which is the separation that makes THREAT-MODEL.md TA-3
 * mean anything. And no age: "of voting age" is the identity layer's fact and
 * "may vote" is this one's, because municipal eligibility turns on citizenship,
 * registered residence and legal capacity, none of which `eParaksts` knows
 * (question 17). Two facts, two authorities, two types.
 *
 * ONE CREDENTIAL PER VOTER LIVES HERE AND NOT IN THE ISSUER, because question
 * 17 forbids the component that sees the `personas kods` from persisting any of
 * it -- so the issuer cannot be what remembers who has been served. claim() is
 * therefore not a query: it checks AND marks, in one call that cannot be split.
 */
public interface Roll {

    /** Why a person may not be issued a credential. Municipal criteria, THE-LAW.md. */
    enum Refusal {
        NONE, UNDERAGE, NOT_ENTITLED, NO_CAPACITY, ALREADY_ISSUED, UNKNOWN_PERSON
    }

    record Entitlement(Refusal refusal, String jurisdiction) {
        public boolean entitled() {
            return refusal == Refusal.NONE;
        }
    }

    /** Check entitlement and mark participation. One call, never two. */
    Entitlement claim(String personasKods);

    /**
     * ONE RE-ISSUANCE PER WITHDRAWAL -- question 60, decided 2026-11-30, when
     * the client became a web page and a credential stopped being tied to one
     * handset. A voter who withdraws their ballots may be served again, exactly
     * once, which is what turns `issued` from a set into a small state machine.
     *
     * WHO MAY CALL THIS IS NOT A DETAIL, and it is the reason this is a default
     * that REFUSES rather than an abstract method. The caller is asserting that
     * a named person's credentials are withdrawn -- and this interface can never
     * check that, because a withdrawal is published as a credential and a proof
     * and nothing here may learn which credential belongs to whom. So the
     * assertion has to come from a party that already holds person to
     * credential: question 68's escrow, which holds person to receipt for the
     * voting period and can read the public revocation list for itself.
     *
     * A ROLL WITH NO SUCH PARTY CANNOT PERMIT RE-ISSUANCE AT ALL, which is why
     * refusing is the default rather than an oversight. In the parked Solution A
     * there is no escrow, so a voter who loses the device loses the ability to
     * re-vote -- and the alternative, having the voter present the revocation
     * proof here, would hand this component the link the whole design exists to
     * avoid.
     *
     * @return true if the withdrawal was recorded and one re-issuance is now
     *         permitted; false if this roll does not support it, or if the
     *         person has nothing outstanding to withdraw.
     */
    default boolean recordWithdrawal(String personasKods) {
        return false;
    }

    /** What this authority is, for the record a run prints. */
    String describe();
}
