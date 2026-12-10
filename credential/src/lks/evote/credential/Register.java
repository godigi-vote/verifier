package lks.evote.credential;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * The voter register and ETVR, as far as this project is allowed to assume they
 * behave. docs/THE-REGISTER.md is the reference and the two facts that shape
 * this class are from it:
 *
 *   1. the register's authoritative key IS the personas kods -- there is no
 *      state-provided pseudonym to receive (section 2), so the kods is what
 *      arrives here and unlinkability is entirely the credential's job; and
 *   2. ETVR's statutory purpose is "verification of voters' right to vote and
 *      the making of a mark about the voter's participation" (section 1). It
 *      checks and it marks. It holds no ballots and it must hold no credential.
 *
 * THE ONE-CREDENTIAL-PER-VOTER RULE LIVES HERE AND NOWHERE ELSE, which is the
 * structural point. Question 17 requires the component that sees the kods to
 * persist none of it; the issuer therefore cannot be what remembers who has
 * already been served. The register already marks participation for the paper
 * channel, so the mark is the existing mechanism rather than a new one, and
 * DISCLOSURE section 2 puts the list of persons who applied in the election
 * commission's separate system -- which is this one.
 *
 * WHAT THIS IS NOT. Synthetic data. The real ETVR has no interface for a
 * private party (THE-REGISTER.md section 6), so this stands in for a statutory
 * access question, not for an API.
 */
public final class Register implements Roll {

    public record Person(String kods, int age, boolean entitled, boolean capacity, String jurisdiction) {
    }

    private final Map<String, Person> people = new LinkedHashMap<>();
    /**
     * A SET UNTIL 2026-11-30, when question 60 made it a state machine. Two
     * counters per person rather than one flag: a credential is outstanding
     * while issuances exceed withdrawals, and a claim is refused exactly then.
     * The pair is the whole mechanism -- nothing here holds a credential, so
     * "which one was withdrawn" is not a question this class can ask.
     */
    private final Map<String, Integer> issuances = new LinkedHashMap<>();
    private final Map<String, Integer> withdrawals = new LinkedHashMap<>();
    private final Set<String> votedInPerson = new LinkedHashSet<>();

    public void add(Person person) {
        people.put(person.kods(), person);
    }

    /**
     * Check entitlement and mark. The mark is what makes the rule one credential
     * per voter per election; it says that a voter was served and cannot say
     * what they were served, because nothing in this class ever sees a
     * credential.
     */
    @Override
    public Entitlement claim(String kods) {
        Person p = people.get(kods);
        if (p == null) {
            return new Entitlement(Refusal.UNKNOWN_PERSON, null);
        }
        if (outstanding(kods)) {
            return new Entitlement(Refusal.ALREADY_ISSUED, p.jurisdiction());
        }
        if (p.age() < 18) {
            return new Entitlement(Refusal.UNDERAGE, p.jurisdiction());
        }
        if (!p.capacity()) {
            return new Entitlement(Refusal.NO_CAPACITY, p.jurisdiction());
        }
        if (!p.entitled()) {
            return new Entitlement(Refusal.NOT_ENTITLED, p.jurisdiction());
        }
        issuances.merge(kods, 1, Integer::sum);
        return new Entitlement(Refusal.NONE, p.jurisdiction());
    }

    /**
     * Question 60's one re-issuance per withdrawal. The contract and the reason
     * the caller matters are in {@link Roll#recordWithdrawal}.
     *
     * IT REFUSES A WITHDRAWAL THAT IS NOT OWED, which is the case worth having a
     * test for: without that check, a party able to call this twice could mint
     * an extra credential for a voter who withdrew once, and the one rule this
     * component exists to enforce would be enforced by nobody.
     */
    @Override
    public boolean recordWithdrawal(String kods) {
        if (!outstanding(kods)) {
            return false;
        }
        withdrawals.merge(kods, 1, Integer::sum);
        return true;
    }

    /** True while this person holds a credential that has not been withdrawn. */
    private boolean outstanding(String kods) {
        return issuances.getOrDefault(kods, 0) > withdrawals.getOrDefault(kods, 0);
    }

    /** ETVR's participation mark for the in-person channel, question 20's backstop. */
    @Override
    public String describe() {
        return "this project's own eligibility service, " + people.size()
                + " people, question 17 option (a)";
    }

    public void markVotedInPerson(String kods) {
        votedInPerson.add(kods);
    }

    public boolean votedInPerson(String kods) {
        return votedInPerson.contains(kods);
    }

    /** Whether this person was ever served, withdrawn or not. */
    public boolean wasIssued(String kods) {
        return issuances.getOrDefault(kods, 0) > 0;
    }

    /**
     * Credentials ISSUED, which is what every existing caller means by this and
     * is why the name did not change. It was the number of people until
     * 2026-11-30; it is the number of issuances now, and the two differ only
     * once a re-issuance has happened.
     */
    public int issuedCount() {
        return issuances.values().stream().mapToInt(Integer::intValue).sum();
    }

    /** Credentials outstanding -- issued and not withdrawn. */
    public int liveCount() {
        return (int) people.keySet().stream().filter(this::outstanding).count();
    }

    /** Withdrawals attested to this register, which is not the public list's size. */
    public int withdrawalCount() {
        return withdrawals.values().stream().mapToInt(Integer::intValue).sum();
    }
}
