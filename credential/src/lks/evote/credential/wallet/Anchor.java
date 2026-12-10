package lks.evote.credential.wallet;

import java.security.PublicKey;

/**
 * Who we will believe, and whether believing them produces evidence.
 *
 * RESOLVING AN ISSUER TO A KEY IS A TRUST-LIST QUESTION, and we have no trust
 * list. The honest implementation of a trust list nobody has given us is a
 * single named anchor passed in by whoever constructs the identity layer -- not
 * a lookup that follows whatever the token claims about itself, which is the
 * failure mode this type exists to make impossible.
 *
 * `production` IS THE HONESTY FLAG AND IT IS SEPARATE FROM CORRECTNESS. A
 * presentation from the Commission's demo issuer verifies perfectly and is
 * evidence about code and nothing else -- exactly what question 13's answer says
 * about synthetic identities. So `production` is false for every anchor we can
 * reach today, it flows into Identity.Attestation.evidential(), and the caveat
 * that must accompany any number appears without anybody remembering it.
 *
 * It turns true when a member state's PID provider is in a trust list we
 * actually consult, which is not something this file can decide.
 */
public record Anchor(String name, PublicKey key, boolean production) {

    /** A demo or test anchor: verifies, and never evidential. */
    public static Anchor demo(String name, PublicKey key) {
        return new Anchor(name, key, false);
    }

    public String describe() {
        return "anchor '" + name + "'" + (production ? " (production)" : " (DEMO, not evidential)");
    }
}
