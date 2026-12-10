package lks.evote.credential;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The plug that exists: identities this project made up, for runs on historical
 * data.
 *
 * It is what [`../election/`](../election/README.md) and this component's own
 * tests use, and every attestation it issues is marked NOT evidential -- so
 * anything that reports a result from such a run has the sentence to print
 * sitting in the object it was built from.
 *
 * docs/THE-REGISTER.md section 6 is why this is not a stopgap to be apologised
 * for: the real ETVR has no interface for a private party, and the age scopes
 * of EPARAKSTS.md section 6.1 are restricted access that must be asked for.
 * Until somebody asks, this is the only plug there can be.
 */
public final class SyntheticIdentity implements Identity {

    private record Person(String personasKods, boolean ofVotingAge) {
    }

    private final Map<String, Person> sessions = new LinkedHashMap<>();

    /**
     * Hand a session an identity. There is no authentication here, by
     * construction.
     *
     * THE AGE IS GIVEN AND NOT DERIVED FROM THE KODS, which looks like extra
     * work and is the faithful choice. A personas kods does encode a birth
     * date, but `eParaksts` attests age from the register rather than by
     * parsing an identifier -- and a layer that parsed one here would be
     * modelling something the real layer does not do, so every test written
     * against it would be testing a fiction.
     */
    public void add(String session, String personasKods, boolean ofVotingAge) {
        sessions.put(session, new Person(personasKods, ofVotingAge));
    }

    @Override
    public Attestation authenticate(String session) throws Unavailable {
        Person person = sessions.get(session);
        if (person == null) {
            throw new Unavailable("no synthetic identity for session " + session);
        }
        return new Attestation(person.personasKods(), person.ofVotingAge(), "synthetic", false);
    }

    @Override
    public String describe() {
        return "synthetic identities (" + sessions.size() + "), NOT evidence about any person";
    }
}
