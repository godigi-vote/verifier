package lks.evote.credential;

/**
 * Question 17's option (b): the state register answers, and this project holds
 * no `personas kods` at all.
 *
 * **Strictly better than option (a)** -- the kods never enters our
 * infrastructure -- and it depends on something this project does not control.
 * So it is written down as a list of what is missing rather than left as an
 * aspiration, in the same spirit as EParakstsIdentity.
 *
 * WHAT docs/THE-REGISTER.md §6 ESTABLISHES, read from the statutes:
 *
 *   - **no general query right and no named interface.** The law describes
 *     statutory institution-to-institution flows only: PMLP to VDAA "in an
 *     agreed, protected manner", municipalities over "online data
 *     transmission", VDAA making the online register available to polling
 *     station commissions. A private party is not among them.
 *   - **the controller is not CVK.** PMLP controls the Register and **VDAA**
 *     the online one; CVK only provides methodical guidance and supervision.
 *     So the request goes to an agency that does not run elections.
 *   - **ETVR is the right thing to consume** -- its statutory purpose is
 *     exactly "verification of voters' right to vote and the making of a mark
 *     about participation" -- which is why this is a question about statutory
 *     access and not about an API.
 *   - and a discrepancy worth not resolving by guessing: Art. 4(3) names VRAA
 *     as the e-service controller while the implementing instruction says VDAA.
 *
 * WHY IT THROWS. A simulated register would answer "entitled" for people
 * nobody checked, which is a correctness failure dressed as progress. The
 * honest implementation of an interface nobody has granted access to is one
 * that names the step.
 */
public final class StateRegisterRoll implements Roll {

    public static final String MISSING =
            "no statutory access: the voter register law describes institution-to-institution"
                    + " flows only, with no general query right and no named interface for a"
                    + " private party (docs/THE-REGISTER.md section 6). The controller is VDAA,"
                    + " not CVK, and the VRAA/VDAA discrepancy in Art. 4(3) is unresolved.";

    @Override
    public Entitlement claim(String personasKods) {
        throw new UnsupportedOperationException(MISSING);
    }

    @Override
    public String describe() {
        return "the state voter register -- UNAVAILABLE: " + MISSING;
    }
}
