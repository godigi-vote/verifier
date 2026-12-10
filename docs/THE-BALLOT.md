# The Latvian ballot, and what a general model needs

**Read from primary sources 2026-11-11** — both election laws in full from likumi.lv, plus the
superseded Saeima redaction, plus CVK's 2026 result pages. Same standard as the other reference
documents: claim, source, quote.

**Three things in this project's working assumption were wrong, and one of them was a sign.**

## 1. The "+" and the strike-out no longer exist

**Both laws were amended to replace them with two tick-marks, `atzīme "par"` and `atzīme "pret"`.**

- **Municipal**: amended 24.10.2024, in force **20.11.2024** — so the 7 June 2025 municipal election
  already used *par*/*pret*.
- **Saeima**: amended 12.06.2025, in force **11.07.2025** — so the 3 October 2026 election was the
  first under it. **2022 still used `+` and striking out.**

*Saeimas vēlēšanu likums* Art. 23(2)–(3) (<https://likumi.lv/ta/id/35261>):

> *"Vēlēšanu zīmē pretī kandidātu uzvārdiem vēlētājs pēc savas izvēles var izdarīt atzīmi "par" vai
> "pret". … Vēlētājs var ielikt aploksnē arī negrozītu (bez atzīmēm) vēlēšanu zīmi."* — "On the
> ballot paper, beside candidates' surnames, the voter may at his own choice make a mark **"for"** or
> **"against"**. … The voter may also place an **unaltered (unmarked)** ballot paper in the
> envelope."

The superseded wording, for comparison: *"…var izdarīt atzīmi "+", neizdarīt atzīmi vai svītrot
kandidāta vārdu vai uzvārdu."*

**There is no limit on the number of marks.** *"pēc savas izvēles"* — at his own choice — is the only
qualifier, and neither law states a cap or a budget.

## 2. The arithmetic — and a candidate never goes negative

*Saeimas vēlēšanu likums* Art. 39, and the municipal law spells it out term by term in Art. 41(6)
(<https://likumi.lv/ta/id/57839>), which is the cleaner quote for a data model:

> *"Par kandidātu nodoto balsu skaits ir vienāds ar balsu skaitu, kas nodots par kandidātu sarakstu,
> kurā minēts šis kandidāts, mīnus to vēlēšanu zīmju skaits, kurās vēlētāji pretī šā kandidāta
> uzvārdam ir izdarījuši atzīmi "pret", plus to vēlēšanu zīmju skaits, kurās … izdarījuši atzīmi
> "par"."* — "The number of votes cast for a candidate equals the number of votes cast for the list
> on which this candidate appears, **minus** the number of ballot papers marked **"against"** beside
> his surname, **plus** the number marked **"for"**."

So, with `L` the ballot papers for the list, `P(c)` the papers marking *c* "par" and `A(c)` those
marking "pret":

> **score(c) = L + P(c) − A(c)**

**And the consequence the "minus" wording hides, which is the correction that matters most:**

| the voter's mark beside a candidate | that ballot's contribution to the candidate |
|---|---|
| **"pret"** | **0** |
| nothing | **1** |
| **"par"** | **2** |

**A "pret" does not subtract from a baseline — it cancels the implicit vote that ballot already
contributed by being cast for the list.** Every candidate on the chosen list receives the full list
vote, so the subtraction removes that one ballot's own contribution and stops there.

**Per ballot, a candidate's weight is 0, 1 or 2 — never negative.** The project's working assumption
of `neutral +1 / demoted −1 / promoted +2` was wrong in the middle term, and **this is the data
model's most important single fact.**

## 3. Nothing cancels, and the marks cannot touch seat apportionment

**The working conclusion — that marks only reorder candidates within a list — is right. The stated
mechanism was wrong.** Promotions and demotions do not cancel each other out: each candidate's tally
is computed independently, and `P` and `A` are per-candidate counts that never meet. Summed over a
list of `n` candidates the total is `n·L + ΣP − ΣA`, which does not cancel.

**What is true is stronger and simpler: a list's seat entitlement is defined on ballot papers alone
and cannot see the marks.** Saeima Art. 38(2)(1):

> *"nosaka vēlēšanu apgabalā par katru kandidātu sarakstu nodoto derīgo vēlēšanu zīmju skaitu"* —
> "determine the number of **valid ballot papers** cast in the constituency for each candidate list"

The divisor series then runs on that number. **So apportionment is blind to *par*/*pret*; the marks
decide only who fills the seats the list won.**

## 4. Apportionment and threshold

**Sainte-Laguë with odd divisors**, capped at the list's length — Saeima Art. 38(2)(2):

> *"par katru kandidātu sarakstu nodoto vēlēšanu zīmju skaitu dala secīgi ar 1, 3, 5, 7 un tā tālāk,
> līdz dalījumu skaits ir vienāds ar kandidātu sarakstā pieteikto kandidātu skaitu"* — "divide the
> number of ballot papers cast for each list successively by **1, 3, 5, 7** and so on, until the
> number of quotients equals the number of candidates nominated on the list"

Quotients are then ranked in one descending order across all lists in the constituency.

**The 5% threshold** (Art. 38(1)) aggregates same-named lists **nationwide across the five
constituencies**, while apportionment itself is per constituency. Municipal: 5% per municipality.
**And in both, the threshold's denominator is envelopes, not ballot papers** — *"Par nodoto balsu
kopskaitu … uzskatāms derīgo vēlēšanu aplokšņu kopskaits"*.

## 5. Invalidity is about the envelope, not about marks

**There is no "marked more than one list" rule and no "marked none" rule, because the list is chosen
by *which pre-printed paper you insert*, not by a mark.** Saeima Art. 33(2)–(4):

- several **wholly identical** papers in one envelope → **one** is valid
- torn papers, or an empty envelope → **no valid ballot paper**
- > *"Ja vēlēšanu aploksnē ir vairāk par vienu vēlēšanu zīmi un turklāt vēlēšanu zīmes nav vienādas
  > pēc satura (arī pēc izdarītajām atzīmēm), tā atzīstama par aploksni bez derīgas vēlēšanu
  > zīmes."* — "If an envelope contains more than one paper and they are **not identical in content
  > (including in the marks made)**, it is deemed an envelope without a valid ballot paper."

**So two papers of the same list differing only in their marks void the whole envelope**, while two
byte-identical papers count once. (§10 refines this from the counting instruction: the **papers** are
voided and the envelope stays in the valid-envelope count.)

**And this is where the voter's refusal lives, which §5 originally read as pure accident.** The
categories above are the only ways a Latvian voter can decline to name a list, and **the only
reliable one is the empty envelope** — §10's instruction §37 and §39 mean a paper scribbled all over
is deemed *unmodified* and still counts for its list. **Latvia affords the act without offering the
position**, and because the envelope is counted the refusal still raises the 5% bar for everyone.
**In 2022 that population was 10,383 envelopes and it moved the bar by 519 papers, against a 250-paper
exclusion margin.** Making it an explicit position is question 35
([`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md) §35), and the word for it is in
[`TERMS.md`](TERMS.md) — **not "spoiled", which decision 22 already owns.**

## 6. Scale, and the cap is per constituency — raised in 2025

**The cap is on candidates per list *per constituency*, not per list nationally.**

- **Saeima** Art. 10(2): *"Sarakstā pieteikto kandidātu skaits drīkst par pieciem kandidātiem
  pārsniegt vēlēšanu apgabalā ievēlējamo deputātu skaitu."* — may exceed the constituency's seats by
  **five**. The superseded redaction said **three**.
- **Municipal** Art. 15(6): may exceed the council's seats by **three**.

**Measured figures** (CVK; the 2026 ones read directly, 2022 and 2025 at one remove):

| election | lists | candidates | seats |
|---|---|---|---|
| **Saeima, 3 Oct 2026** | **14** | **1,428** | 100 |
| Saeima, 2022 | 19 | 1,829 | 100 |
| **Municipal, 7 Jun 2025** | 340 registrations, **76 distinct names** across 42 councils | **5,924** | 731 |

Six lists in 2026 stood at exactly **125** candidates — 100 + 5×5, the national maximum — which
cross-checks Art. 10(2). The largest single municipal list was **63** = Rīga's 60 seats + 3. Saeima
2022 seats per constituency: Rīga 36, Vidzeme 26, Latgale 13, Zemgale 13, Kurzeme 12.

**What this means for a ballot's size.** A voter sees only their own constituency's candidates, but a
*cryptographic* ballot must encrypt every slot, because revealing which list was marked would reveal
the vote. So the binding figure is

> **slots = (lists standing in the constituency) × (constituency seats + 5)**

For Rīga in 2022 that is 19 × 41 ≈ **780 candidate slots**, and the project's working cap of 500 is
therefore **low rather than generous.**

**That figure is the legal maximum and not Rīga 2022, and this repository holds the file that
disproves it — found 2026-11-17 while building the campus record.** `tally/testdata/sv2022.tsv` is
CVK's own published record, the one `tally/` reproduces candidate by candidate, and Rīga's 19 lists
carry **649 candidates**, not 779: lists of 10, 12, 27, 30, 30, 34, 38 and twelve of 39. The real
ballot is **1,318 selections, not 1,578**, so **every size and time derived from the maximum is about
20% high** — including `record/README.md`'s Rīga section and
[`THIRD-PARTY-CHECK.md`](THIRD-PARTY-CHECK.md) §§9–10's national CPU-hour and egress tables. The
measurement is a sound **upper bound** and the label on it was wrong; a bound that is called a
measurement is how a number stops being checked.

**And the `+5` in the formula is not a number this project needs to get right — settled 2026-11-17 by
asking.** In all five constituencies the longest 2022 list is exactly **seats + 3** (39, 29, 16, 16
and 15 against 36, 26, 13, 13 and 12), so either the Saeima cap is `+3` and this formula has been
wrong since it was written, or it is `+5` and no list has ever used it. **Karlis' answer dissolves the
question rather than closing it: a list's content is "exactly as the party has registered".** The
number of candidates is a fact the manifest carries, not a formula we evaluate — so the statutory cap
is a detail about what a party *may* register and is load-bearing for nobody here.

**What that changes is where a size comes from.** The formula above stays as what it always was — an
**upper bound** for planning, computed from the maximum a list may hold — and every figure derived
from it is labelled as a bound for that reason. **The real figure is read from the real manifest**,
which is what `bench/BallotSize --campus=` and `bench/VerifyCapacity --campus=` do since 2026-11-17:
51 contests and 106 selections read out of the campus manifest rather than multiplied out of
`lists × (seats + N)`. **A bound that is labelled a bound costs nothing; a bound labelled a
measurement is how a number stops being checked**, which is the error §9 below records against the
Rīga figures.

## 7. Four kinds of negative mark — revised twice on 2026-11-11

**This section was wrong twice before settling.** It first called Latvia "genuinely unusual", then
"not unique with two historical exceptions". **The survey that closed the gaps found four distinct
mechanisms**, and the distinction between them is what decides whether one data model covers Europe.

**Provenance is marked per item at three levels**, because it varies: *read here* (this session,
from the primary source), *read by the survey* (verbatim from the primary source, at one remove from
this repository), and *cited* (neither).

| type | mechanism | where |
|---|---|---|
| **1. Subtractive** | the mark subtracts from the candidate's own intra-list baseline | **Latvia** (today, national and local); historically **Norway** municipal pre-2003 and **Austria** 1959–1970 |
| **2. Positional** | a strike pushes one candidate down and others **up**, fractionally | **Iceland** |
| **3. Withholding** | a fixed budget of candidate votes equal to the seats; a strike withholds one, and in CH/LI the freed line accrues **to the list** | **Switzerland, Liechtenstein, Monaco**; **Bavaria and Hesse** locally, without the accrual |
| **4. None** | no negative mark exists | **Luxembourg** and the ~19 other European states Venice classifies as positive-preference |

### 7.1 Type 1 — Austria 1959–1970, *read here*

*Nationalrats-Wahlordnung 1962*, BGBl 246/1962, **§82(1) Z.2 lit.c** — §82 being *Ermittlung der
Wahlpunkte* (<https://www.ris.bka.gv.at/Dokumente/BgblPdf/1962_246_0/1962_246_0.pdf>):

> *"…so erhält der gestrichene Bewerber für diesen Stimmzettel **keinen Wahlpunkt**. Die Ermittlung
> der Wahlpunkte der übrigen Bewerber geht so vor sich, **als ob der gestrichene Bewerber im
> veröffentlichten Wahlvorschlag nicht enthalten wäre**."*
> — "the struck candidate receives **no voting point** for that ballot paper. The voting points of
> the remaining candidates are determined **as if the struck candidate were not contained in the
> published nomination list**."

Abolished by the 1971 reform; NRWO 1992 §79 is one positive preference only. **Zero from that
ballot, not negative** — the same bound as Latvia, reached in a Borda-style count.

Norway's municipal strike was a genuine subtraction with no threshold until *valgloven* 2002 (in
force 2003), and is now excluded outright by LOV-2023-06-16-62 §6-10(3):
*"Andre endringer på stemmeseddelen teller ikke med ved valgoppgjøret."* *(cited.)* **And the
Storting system's "more than half a party's voters" effect is an arithmetic property of the
positional count, not a written clause** — an earlier version of this document had it as a clause.

### 7.2 Type 3 — Switzerland, *read by the survey*

*Bundesgesetz über die politischen Rechte* (SR 161.1). **Note the access detail, because it cost
time: `fedlex.admin.ch`'s ELI pages are a JavaScript application and return nothing to a fetcher —
the filestore URL serves the text.**

- Art. 35(2): *"Wer einen Wahlzettel mit Vordruck benutzt, kann vorgedruckte Kandidatennamen
  streichen; er kann Kandidatennamen aus andern Listen eintragen (panaschieren)."*
- Art. 37(1): *"Enthält ein Wahlzettel weniger gültige Kandidatenstimmen, als im Wahlkreis
  Mitglieder des Nationalrates zu wählen sind, so gelten die leeren Linien als **Zusatzstimmen für
  die Liste**…"* — the empty lines count as supplementary votes **for the list**.
- Art. 39: *Parteistimmen* are "die Summe der Kandidaten- und Zusatzstimmen". Art. 43(1): elected
  are those with most votes.

**So a Swiss deletion moves one unit from the candidate level to the list level. The party total is
unchanged and no candidate score goes below zero** — pure withholding, now confirmed rather than
conjectured.

**Liechtenstein** is the same shape: *Volksrechtegesetz* Art. 49a(1) allows *Streichungen*, Art. 51(2)
converts the missing votes into *Zusatzstimmen*. **And a correction to a common assumption:
cumulation is not allowed** — Art. 51(4), a name appearing twice is counted once. *(cited.)*

### 7.3 Type 4 — Luxembourg, where striking is dangerous rather than meaningful

*Loi électorale* 18.02.2003: as many *suffrages* as seats, at most two per candidate, boxes start
empty so a voter simply does not tick. **And Art. 147 2° voids a ballot bearing "un signe, une
rature ou une marque non autorisés par la loi"** — so crossing a name out **risks nullity rather
than counting as anything**. Unused suffrages vanish; there is no *Zusatzstimme* mechanism.
*(cited.)*

### 7.4 Type 2 — Iceland, and it is the one that breaks the model

*Kosningalög* nr. 112/2021, the same formula for Althing and municipal elections. Art. 85(3):
*"Ef kjósandi vill hafna frambjóðanda á þeim lista sem hann kýs strikar hann yfir nafn hans"* — if a
voter wishes to reject a candidate on the list they vote for, they strike through the name; Art.
85(4) forbids altering lists you do not vote for.

**Art. 112 is a positional, fractional count, not a subtraction.** Only the top `2 ×` (seats won),
minimum three, candidates are in play with a *röðunartala* `r`; **seat `k` on a ballot is worth
`(r − k + 1) / r`**, and candidates outside that window keep their party-given places. There is no
numeric threshold — the order flips whenever the fractional sums cross. The official analysis frames
it as zero-sum: *"Færist einhver niður, færist annar, eða aðrir, upp og öfugt."* — if one moves
down, another, or others, move up, and vice versa.

In practice: two order swaps in the 2009 Althing election (both candidates elected anyway), with
changed ballots affecting elected candidates rising **4.8% (2003) → 5.5% (2007) → 11.4% (2009)**, and
**31.3%** for one Reykjavík South list. *(cited.)*

### 7.5 What this means for the design, and it is a real limit

> **Types 1, 3 and 4 are all covered by one abstraction: a per-ballot, per-candidate weight in
> {0, 1, 2} — a three-valued mark against a list-vote baseline — never a signed ±1 that can consume
> votes other voters gave.**

**Across every system in types 1, 3 and 4, no candidate's score falls below the number of ballots
that did not strike them.** Type 3 is the special case where the baseline is 0 and the number of 1s
is capped at the seat count; type 4 is type 3 without the strike.

**Iceland is the exception and it is not a detail.** A fractional positional count cannot be
expressed as a weight per candidate, because **a strike changes other candidates' values** — the
ballot's contribution is a function of the whole ranking, not of each name independently. **So
spanning Iceland needs a second, incompatible ballot model**, and that is a scope decision rather
than an encoding problem.

**Recommendation: build type 1 and derive types 3 and 4 from it, and treat Iceland as out of scope
until something requires it.** That covers Latvia, the free-list countries and the positive-preference
majority — "most of Europe", as the ambition was stated — with one model, and it names the one place
that claim would be false.

## 8. The gap that was to be chased next — CLOSED 2026-11-12, and the instruction says more than was asked

**Both laws delegate the counting procedure to the CVK** — Saeima Art. 35(1), *"Centrālās vēlēšanu
komisijas noteiktajā kārtībā"* — and neither law says what happens when a single name carries both a
"par" and a "pret" mark, or when a mark falls outside *"tam paredzētajā vietā"*. **The instruction
has now been found and read at first hand: *15. Saeimas vēlēšanu balsu skaitīšanas instrukcija*,
<https://likumi.lv/ta/id/369259>.** It answers both, and the answers are in §10 below with the rest
of what it establishes.

**The earlier guess that it "leaves it to a commission majority with the chair breaking ties" was
wrong.** A commission majority decides exactly one thing — whether an **unclear** mark counts
(instruction §40) — and both of the cases asked about have a stated rule.

**A second open point in Iceland, which is why §7.4 is described and not modelled: no official text
reached states where a struck name *lands* in the Art. 112 computation** — last within the
*röðunartala* at `1/r`, or nothing at all from that ballot. Both readings fit every source found.
And **no confirmed case anywhere in Iceland has crossings-out changing *which person* took a seat**,
only the order among candidates all elected regardless.

**Also not established:** the Faroe Islands' ballot marking, Baden-Württemberg, Austria 1945–58, the
Weimar statute text, the Croatian statute, and country-by-country confirmation for the other
European states Venice classifies as positive-preference.

**Provenance.** *Read here at first hand:* both Latvian election laws in full plus the superseded
Saeima redaction, CVK's 2026 pages, and **the Austrian NRWO 1962 §82(1) Z.2 lit.c quote** in §7.1.
*Read by the survey, verbatim from primary law:* the Swiss articles in §7.2. *Cited only:* Norway,
Liechtenstein, Luxembourg, Iceland, Bavaria, Hesse, the comparative country list, and the Icelandic
practice figures.

## 9. What a real published record adds — validated 2026-11-11

**The 14th Saeima result (1 October 2022) was run through [`../tally/`](../tally/) in full**: five
constituencies, 95 list entries, **1,829 candidates**, against CVK's own published counts. Every
candidate total, every list's seats in every constituency and every elected name is reproduced
(`tally/testdata/sv2022.tsv`, `tally/test/.../Sv2022Test.java`). Three facts about the *record* came
out of it that reading the statutes did not give.

**The arithmetic of §2 is confirmed at first hand, not inferred.** CVK publishes each candidate's
`Balsis kopā` alongside the list's ballot papers, the `Atzīmes "+"` and the `Svītrojumi`, and
`L + P − A` reproduces it in all 1,829 cases. §2's sign correction was right.

**And §4's denominator is confirmed by CVK's own percentages.** The published national shares divide
by **valid envelopes** (914,022), not by valid ballot papers (903,639) — Attīstībai/Par! is printed
at 4.97%, which is `45452 ÷ 914022`. The distinction decides the 2022 election: on papers the list
clears 5% and takes **six seats**, unseating six people who were elected. So the statute's wording
in §4 is not a technicality, and a real election discriminates it.

**AND THE WORD "ELECTED" IS NOT OURS TO USE — Karlis, 2026-11-17, and it corrects a claim this
project has been making since that validation.** The result a system of this shape may publish is
**the whole list, every candidate ordered by their final vote count**, with each list's seats. **Who
is *elected* is CVK's to declare, and it is not a function of the votes alone.** When the results are
fixed, a person who is elected may already hold a position they will go on holding — the standing
example is a sitting prime minister — and **the mandate then passes to the next person on the
list**, who is named elected instead. That depends on the election and on an ongoing state of
employment, neither of which is in any ballot, any record or any tally. **The 5% margin and who
enters parliament are likewise CVK's to decide.**

**So the ordered list is the deliverable and the elected set is a derivation somebody else
confirms.** [`../tally/`](../tally/README.md) and [`../count/`](../count/README.md) may say *these
candidates hold the seats this arithmetic awards, in this order* — and must not say *these are the
elected members*, which is a sentence only the commission can write. This is the same discipline
decision 30 imposes on the word *verified*: the arithmetic is ours and the declaration is not.

**ESTABLISHED 2026-11-29, and it qualifies the sentence above this one.** The validation says every
name in CVK's elected column is reproduced from CVK's published counts. **That column is the
ordering the count produces, published once and never amended** — so the agreement validated **the
arithmetic and not the declaration**, which is what question 51 asked. Measured against the
Saeima's own record of who held a mandate: **34 people who are not among CVK's 100 held a 14th
Saeima mandate**, the earliest confirmed on 17 November 2022 in place of a deputy who resigned the
day after the first sitting while CVK's page still publishes her as elected — and **three times the
seat passed over a candidate with more votes**, because *nākamais kandidāts* means the next one who
takes it. **So who sits is not a function of the counts, and no ballot, record or tally can make it
one.**

**And that is the argument for publishing every count rather than the elected set.** All 34
substitutes and all three skipped candidates were **already in the published record under their own
name and count**, because the record carries all 1,829 — so the substitution case needs no field, no
extension and no proof added to it, while a record of the elected 100 could not have expressed a
single one of the 54 mandate decisions that term. The sources, the figures and the three skips are
[`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §51, with the decisions committed as
[`../tally/testdata/sv2022-mandates.tsv`](../tally/testdata/sv2022-mandates.tsv).

**A candidate's name is not a key, and this is structural rather than a curiosity.** Rīga list 9
nominated **two people both named Andrejs Ivanovs**. One collision in 1,829 would be a curiosity;
**names of that frequency are ordinary in Latvia** — *Andris Bērziņš* is the standing example — so a
record covering every list in every election must *assume* collisions rather than hope for none. Any
published record therefore identifies a candidate by **slot number**, and a tally keyed on names is
ambiguous at exactly the point where it matters: deciding which of the two took a seat. **`tally/`
was keyed on names and is now keyed on slots** (2026-11-12), with a repeated slot rejected and the
name kept for display only.

**A printed slot may carry no candidate at all.** CVK prints three slots as `Svītrots` — a candidate
removed from the list, holding their numbered place with no counts against it: Rīga list 17 slot 11,
Latgale list 9 slot 7, Kurzeme list 9 slot 14. **The public manifest of
[`QUESTIONS-DECIDED.md`](QUESTIONS-DECIDED.md) §32.9 has to express an empty slot**, because the slot
numbering after it is load-bearing and renumbering would change what every later slot means.

**The tie-break is confirmed by 141 cases — and §11 then found it in the statute.** **141 candidates
across 42 lists tie on score with someone on their own list**, and in every case CVK's published
place is the one that nomination order — the lower slot — produces. This section originally called
that evidence for a default rather than a rule read from law. **It is a rule read from law**:
*Saeimas vēlēšanu likums* Art. 39, quoted in §11. The 141 cases are now confirmation that `tally/`
reads the statute correctly, which is a stronger thing than what was claimed here.

**Provenance.** CVK's published pages for the 14th Saeima, read at first hand on 2026-11-11 and
committed as `tally/testdata/sv2022.tsv` with its source URLs in the file's own header.

## 10. The counting instruction, read at first hand 2026-11-12

**Source:** *15. Saeimas vēlēšanu balsu skaitīšanas instrukcija*, <https://likumi.lv/ta/id/369259>,
the CVK instruction in force for the October 2026 election. Paragraph numbers below are its own.

**Both marks on one name: the candidate is treated as unmarked.** §43.6 defines the three journal
columns — "par" marks in column L, "pret" in M, and in N the modified ballot papers carrying no mark
for that candidate — and states that **N also includes ballot papers where both a "par" and a "pret"
mark were made opposite the candidate's surname.** So the answer is **weight 1, not weight 0 and not
invalid**. The ballot still counts for the list and the candidate is simply untouched.

**Which settles a design point: the client must normalise, not reject.** §1's `{0,1,2}` encoding is
right, but a proof that the two bits are "not both set" would **reject a legal voter intent**. Both
set is lawful and means neither set, so the client maps it to weight 1 before encrypting. A
constraint that forbids the state would be stricter than the law.

**A mark counts if it is in its place, and "its place" is generous.** §36: the mark counts if made
inside the oval opposite the candidate's surname; it may be wholly or **partly** in the oval, and
**across the oval's edges**; it may be made by filling the oval **or by any other line or area mark
— "+", "x", "–", "v"**; and it may be made for several candidates in sequence, for example **one
vertical stroke across all the "par" ovals**.

**A mark outside its place does not count, and does not spoil the paper.** §37: a mark made **only**
outside the oval, made as a **dot**, or where the oval's interior is touched only by part of a larger
drawing — a cross over the whole ballot paper, writing — **is not counted, and the ballot paper
remains valid.** §39: if none of a paper's marks count, **the paper is deemed unmodified**, so it
still counts for the list. **There is no "spoiled by bad marking" outcome at all.**

**And that is a real difference between the channels, worth stating rather than smoothing over.**
The paper channel resolves an **analogue judgement** — §40 has the commission decide an unclear mark
by majority and record the decision in the journal, and §43.5 has the decision number written on the
paper itself. A digital client has no unclear marks, so this whole category disappears. **That is an
argument for the digital channel, and simultaneously a semantic difference between two channels
counting the same election**, which [`DISCLOSURE.md`](DISCLOSURE.md) and the §8.2 limits in
[`ARCHITECTURE.md`](ARCHITECTURE.md) have to carry.

**Two invariants the instruction publishes, which this design could publish too.** §41:
`J1 + J2 = J` — a list's unmodified plus modified papers equal its valid papers. §43.6:
`L + M + N = O = J2` — **over modified papers only**, a candidate's "par", "pret" and no-mark counts
sum to the list's modified-paper count. **The modified/unmodified split is a published figure this
project does not currently model**, and it is a second, independent consistency check anyone could
re-run.

**And the instruction explains the envelope/paper gap that §4's denominator depends on.** §28.1: if
an envelope holds more than one paper and they are **not completely identical in content, including
their marks**, then **all of those papers are invalid**. §28.2: if they are completely identical,
**one is valid and the rest are not**. The **envelope** was already counted as valid before it was
opened, so a voided paper does not void the envelope — which is exactly why valid envelopes exceed
valid papers in every constituency (Rīga 2022: 296,928 against 294,095). **§4's choice of
denominator is therefore not a technicality but a consequence of the counting order**, and §9 showed
it decides the 2022 election.

**§5 is refined by this.** It said two papers of the same list differing only in their marks "void
the whole envelope". The papers are voided; the envelope stays in the valid-envelope count.

## 11. Both tie-breaks are in the statute — corrected 2026-11-12

**§8, §9 and `tally/` all said the statutes leave a genuine tie to a commission majority. They do
not, and reading *Saeimas vēlēšanu likums* (<https://likumi.lv/ta/id/35261>) at first hand settles
both kinds.**

**Candidate ties — Art. 39.** *"Ja par diviem vai vairākiem viena kandidātu saraksta kandidātiem
nodots vienāds balsu skaits, viņi savstarpēji sarindojami kandidātu saraksta iesniedzēju paredzētajā
secībā."* — candidates of one list with equal votes are ranked **in the order the list's submitters
provided**, which is nomination order. So `tally/`'s lower-slot rule is **the statute**, not a
default, and §9's 141 ties are confirmation rather than evidence for a guess.

**Apportionment ties — Art. 38(2)(4).** *"Ja dalījums, kura kārtas numurs ir vienāds ar vēlēšanu
apgabalā ievēlējamo deputātu skaitu, ir vienāds ar vienu vai vairākiem nākamajiem dalījumiem,
deputāta vietu saņem kandidātu saraksts, kas ieguvis visā Latvijā vairāk balsu. Ja šie kandidātu
saraksti ir reģistrēti tikai vienā vēlēšanu apgabalā, deputāta vietu saņem kandidātu saraksts, kurš
reģistrēts pirmais."* — a tie at the cut goes to the list with **more ballots in all of Latvia**, and
failing that to the list **registered first**. **`tally/` kept input order and was wrong**; it now
implements this, and the change is in `tally/README.md`.

**One consequence worth noting for the architecture.** The first limb is a **national** figure, so a
constituency cannot resolve its own tie. The arithmetic that looked purely local is not, which is a
second place after the threshold where the published record has to carry nationwide totals before any
constituency's seats can be computed.

## 12. The municipal statute, read at first hand 2026-11-12

**Source:** *Pašvaldības domes vēlēšanu likums*, <https://likumi.lv/ta/id/57839>, Art. 41 and the
nomination article. Read because [`../tally/`](../tally/) listed municipal elections as unsupported
and the premise turned out to be wrong.

**Art. 41(2) — the threshold, and the same denominator trap as §4.** Lists that received
*"mazāk nekā piecus procentus no nodoto balsu kopskaita"* in **that municipality's** election are
excluded, and *"Par nodoto balsu kopskaitu (vēlēšanās piedalījušos vēlētāju kopskaitu) uzskatāms
**derīgo vēlēšanu aplokšņu skaits**"* — **the total is the valid ENVELOPE count**, exactly as for the
Saeima. **So §9's finding transfers: a municipal list can sit above 5% of ballot papers and below 5%
of envelopes, and the statute excludes it.**

**Art. 41(3) — apportionment, word for word Art. 38(2).** Determine each list's valid ballot papers;
*"dala secīgi ar 1, 3, 5, 7 un tā tālāk, līdz dalījumu skaits ir vienāds ar kandidātu sarakstā
pieteikto kandidātu skaitu"*; rank every quotient in one descending order; the largest take the
seats.

**Art. 41(4) and 41(5) — the tie-break, the same two limbs as §11.** A tie at the cut goes to
*"saraksts, kas ieguvis vairāk balsu"*, and on equal votes to *"kandidātu saraksts, kurš reģistrēts
pirmais"*. **The first limb has no "in all of Latvia" because there is nowhere else** — a municipal
election is one jurisdiction.

**Art. 41(6) — the candidate score, the same as Art. 39.** Candidates rank by votes received, and a
candidate's votes are the list's votes minus the papers striking them plus the papers marking them.

**Nominations: seats + 3.** *"Sarakstā pieteikto kandidātu skaits drīkst par **trim** kandidātiem
pārsniegt attiecīgajā domē ievēlējamo deputātu skaitu"* — against the Saeima's five (§6).

**What follows for the code, and it is the useful part: nothing.** A municipal council is a
**single-constituency** election, so a national threshold computed over one constituency *is* the
per-municipality threshold, and the nationwide tie-break figure *is* the municipal one. The seats + 3
cap constrains what a list may submit, not how quotients are counted — `tally/` caps at the list's
actual length and is therefore right for both. **`tally/` already computed municipal results and
only lacked a test saying so**, which it now has.
