// The 1.91 ballot, written out -- the bytes question 65 says a leaf carries.
//
// WHAT THIS IS FOR. A submission's first framed part is `record/`'s
// `submitted_ballots/<code>.json` BYTE FOR BYTE (docs/QUESTIONS-DECIDED.md
// section 65.1), because that is the file the two third-party verifiers parse.
// src/ballot.js produces the arithmetic and src/receipt.js frames the
// submission; nothing turned the first into the second's `ballot` bytes, and
// this is that missing step.
//
// THE PRODUCER IS record/src/lks/evote/record/Generate.java AND THIS MIRRORS
// IT. `ballotJson` and `crossListJson` there are the reference, their field
// ORDER is part of the format -- a JSON object with the same fields in another
// order is a different string and therefore a different leaf hash -- and
// testdata/java-ballot-vectors.json is emitted from that program so the
// agreement is checked rather than asserted. If the generator's writer moves,
// this file is wrong until the vector is re-emitted and this follows.
//
// AND IT WRITES RATHER THAN PARSES, for the same reason record/Json.java does:
// a client builds a ballot and never reads one back.
//
// THE INDEX A PROOF IS BOUND TO IS THE NUMBER PUBLISHED BESIDE IT, which is the
// only index a third party could recompute from the record: a contest's
// selection-limit proof hashes its `sequence_order` (1-based, as the manifest
// declares it) and a cross-list proof hashes its `list_index`. They are
// different numbering schemes and both are the record's own.
//
// WHAT IT DOES NOT DO: it does not encrypt, does not sign and does not send.
// style_id and state are the caller's and are REFUSED rather than defaulted.
//
// AND THE OTHER TWO WERE QUESTION 70, DECIDED 2026-12-01: the object_id IS the
// confirmation code (omit it and this file writes the code; pass one only to
// reproduce a record whose generator assigned its own), and the timestamp is ONE
// CONSTANT PER ELECTION taken from the sealed window -- `castingTimestamp`
// below. Neither carries anything about a voter, and the honest version of that
// decision is not that the time is hidden but that THE LOG'S ORDER IS PUBLIC AND
// THE CLOCK IS NOT.

import { Q, addQ, hex, hexWide, hash } from './eg.js';

/** The separator the generator writes, and the only version this file writes. */
export const SPECIFICATION = 'docs/CROSS-LIST-PROOF.md 0.3.0';

/** A ballot's state, as 1.91 spells it. A challenged ballot is SPOILED. */
export const STATES = ['CAST', 'SPOILED'];

function quote(s) {
  let out = '"';
  for (const c of s) {
    const n = c.codePointAt(0);
    if (c === '"') {
      out += '\\"';
    } else if (c === '\\') {
      out += '\\\\';
    } else if (c === '\n') {
      out += '\\n';
    } else if (c === '\r') {
      out += '\\r';
    } else if (c === '\t') {
      out += '\\t';
    } else if (n < 0x20) {
      out += '\\u' + n.toString(16).padStart(4, '0');
    } else {
      out += c;
    }
  }
  return out + '"';
}

const obj = (...fields) => '{' + fields.join(',') + '}';
const arr = (items) => '[' + items.join(',') + ']';
const strField = (name, value) => quote(name) + ':' + quote(value);
const rawField = (name, json) => quote(name) + ':' + json;

/**
 * An integer field. A NUMBER and never a BigInt, because JSON has one numeric
 * syntax and `1n` renders as `1` only by accident of the caller.
 */
function intField(name, value) {
  if (!Number.isInteger(value)) {
    throw new Error(`${name} must be an integer, not ${value}`);
  }
  return quote(name) + ':' + String(value);
}

/**
 * A group element or scalar as FIXED-WIDTH uppercase hex, which is how the
 * shipped records write them -- record/Json.java's hexField.
 *
 * THE WIDTH IS COSMETIC AND THE ENCODING IS NOT. A verifier parses this with
 * `SetString(s, 16)` and HASHES the same number in minimal-width hex (eg.hash),
 * so these are two encodings of one value; confusing them is the subtlest way
 * to write a record that verifies nowhere, which is why eg.js keeps them in two
 * named functions and this file only ever writes the wide one.
 */
function hexField(name, value, bytes) {
  if (typeof value !== 'bigint') {
    throw new Error(`${name} must be a BigInt, not ${typeof value}`);
  }
  if (value < 0n) {
    throw new Error(`${name} is negative`);
  }
  const wide = hexWide(value, bytes);
  if (wide.length > bytes * 2) {
    throw new Error(`${name} does not fit in ${bytes} bytes`);
  }
  return quote(name) + ':' + quote(wide);
}

function requireString(value, what) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`${what} is the caller's and is refused rather than defaulted`);
  }
  return value;
}

/**
 * The confirmation code -- computable here, and that is the point.
 *
 * H_q("code", H_E, pad, data, ...) over EVERY ciphertext of the ballot in
 * ballot order, which is Generate's own construction: "the code only has to be
 * unique, and binding it to the ciphertexts is what makes it a code rather than
 * a counter".
 *
 * IT IS NOT THE LOG'S CONFIRMATION HASH, and the two must not be conflated. The
 * log's is `leafHash(submission)` (LOG-SPEC section 4.1) and could not go in
 * here at all: the submission contains these bytes, so a ballot naming its own
 * leaf hash would have to be hashed before it existed. This one is the record's
 * `code` field, it names the ballot's file, and a client can compute it before
 * it sends anything -- which is what lets a client check that the record
 * published the ballot it cast.
 */
export async function confirmationCode({ extendedBaseHash, contests }) {
  const parts = ['code', extendedBaseHash];
  for (const contest of contests) {
    for (const selection of contest.selections) {
      parts.push(selection.cipher.pad);
      parts.push(selection.cipher.data);
    }
  }
  return hexWide(await hash(Q, ...parts), 32);
}

/**
 * The one timestamp a ballot may carry -- question 70, decided 2026-12-01.
 *
 * THE SEALED WINDOW'S `casting_opens_at`, which is the same instant for every
 * ballot of an election, so the field is well formed and says nothing about one
 * voter. A real instant here would be a wall-clock join to anything that
 * observed the voter -- a station queue, a network log -- and it would buy
 * nothing, because the log already publishes the ORDER: a leaf index is
 * monotone and public.
 *
 * THE UNIT IS THE TRAP AND IT IS CONVERTED HERE. The window is stored in
 * MILLISECONDS (`roles/manifest/service/schema.sql`: "milliseconds since the
 * epoch, because that is what a service compares a clock against") and the 1.91
 * field is SECONDS, as record/Generate's own values are. Neither third-party
 * verifier reads this field at all, so the unit is a declaration this project
 * makes rather than a conformance requirement -- which is exactly why it has to
 * be written down in one place instead of inferred at each call.
 *
 * A bigint column arrives over JSON as a string, so a numeric string is
 * accepted and anything else is refused.
 */
export function castingTimestamp(window) {
  const raw = window && window.casting_opens_at;
  if (typeof raw !== 'number' && !(typeof raw === 'string' && /^[0-9]+$/.test(raw))) {
    throw new Error('the sealed window must carry casting_opens_at, in milliseconds,'
      + ' and a ballot timestamp may not be taken from a clock (question 70)');
  }
  const ms = Number(raw);
  if (!Number.isInteger(ms) || ms <= 0) {
    throw new Error(`casting_opens_at is not an instant: ${raw}`);
  }
  return Math.floor(ms / 1000);
}

/** One selection, as the record writes it. */
async function selectionJson(selection, descriptionHash) {
  const { cipher, proof } = selection;
  return obj(
    strField('object_id', requireString(selection.objectId, "a selection's object_id")),
    intField('sequence_order', selection.sequenceOrder),
    rawField('is_placeholder_selection', 'false'),
    hexField('description_hash', descriptionHash, 32),
    hexField('crypto_hash', await hash(Q, 'selection', cipher.pad, cipher.data), 32),
    rawField('ciphertext', obj(
      hexField('pad', cipher.pad, 512),
      hexField('data', cipher.data, 512))),
    rawField('proof', obj(
      hexField('challenge', proof.challenge, 32),
      hexField('proof_zero_pad', proof.zeroPad, 512),
      hexField('proof_zero_data', proof.zeroData, 512),
      hexField('proof_zero_challenge', proof.zeroChallenge, 32),
      hexField('proof_zero_response', proof.zeroResponse, 32),
      hexField('proof_one_pad', proof.onePad, 512),
      hexField('proof_one_data', proof.oneData, 512),
      hexField('proof_one_challenge', proof.oneChallenge, 32),
      hexField('proof_one_response', proof.oneResponse, 32))),
  );
}

/**
 * The branches of a range proof, index-tagged -- AU-HC's envelope and our
 * count, question 64 as answered 2026-11-27.
 *
 * `[[0, {"challenge":"..","response":".."}],[1, {..}]]`, and THE SPACE AFTER
 * EACH INDEX IS PART OF THE BYTES: Generate writes `"[" + j + ", " + ...`, so a
 * writer that omitted it would produce a different leaf hash for the same
 * proof. Nothing but the vector would ever tell you.
 *
 * SCALARS ONLY. A published commitment would let a verifier check the prover's
 * arithmetic against itself (docs/CROSS-LIST-PROOF.md section 6.6).
 */
function branchesJson(proof) {
  if (proof.challenges.length !== proof.responses.length) {
    throw new Error('a range proof has one response per challenge');
  }
  const branches = [];
  for (let j = 0; j < proof.challenges.length; j += 1) {
    branches.push('[' + j + ', ' + obj(
      hexField('challenge', proof.challenges[j], 32),
      hexField('response', proof.responses[j], 32)) + ']');
  }
  return arr(branches);
}

/** The overall challenge: the sum of the branch challenges, mod q. */
function overallChallenge(proof) {
  let sum = 0n;
  for (const c of proof.challenges) {
    sum = addQ(sum, c);
  }
  return sum;
}

/** One contest, with its accumulation and its selection-limit proof. */
async function contestJson(contest, descriptionHash) {
  const { accumulation, limitProof } = contest;
  if (limitProof.challenges.length !== contest.limit + 1) {
    throw new Error(`contest ${contest.objectId}: a limit proof has a branch per value in`
      + ` [0, ${contest.limit}], so ${contest.limit + 1} and not`
      + ` ${limitProof.challenges.length}`);
  }
  const selections = [];
  for (const selection of contest.selections) {
    selections.push(await selectionJson(selection, descriptionHash));
  }
  return obj(
    strField('object_id', requireString(contest.objectId, "a contest's object_id")),
    intField('sequence_order', contest.sequenceOrder),
    hexField('description_hash', descriptionHash, 32),
    hexField('crypto_hash',
      await hash(Q, 'contest', accumulation.pad, accumulation.data), 32),
    rawField('ciphertext_accumulation', obj(
      hexField('pad', accumulation.pad, 512),
      hexField('data', accumulation.data, 512))),
    rawField('proof', obj(
      hexField('challenge', overallChallenge(limitProof), 32),
      rawField('proofs', branchesJson(limitProof)),
      intField('range_limit', contest.limit))),
    rawField('ballot_selections', arr(selections)),
  );
}

/**
 * The whole ballot, as the string the leaf carries.
 *
 * WHAT THE CALLER MUST SUPPLY. `style_id` and `state` are not derivable from
 * the arithmetic and are refused rather than defaulted. `timestamp` is required
 * and must come from `castingTimestamp(window)` rather than from a clock --
 * question 70, and this file cannot read a window, so it takes the number.
 *
 * `object_id` IS OPTIONAL SINCE QUESTION 70 WAS DECIDED: omitted, it is the
 * confirmation code, which is already unique by step 7's check and already the
 * name of the file the record publishes. A caller passes one only to reproduce
 * a record whose generator assigned its own ids -- which is what
 * testdata/java-ballot-vectors.json is, and why this is not simply forced.
 */
export async function ballotJson({
  objectId, styleId, state, timestamp, manifestHash, descriptionHash, extendedBaseHash,
  contests, expectCode,
}) {
  if (!Array.isArray(contests) || contests.length === 0) {
    throw new Error('a ballot with no contests is not a ballot');
  }
  if (!STATES.includes(state)) {
    throw new Error(`state must be one of ${STATES.join(', ')}, not ${state}`);
  }
  if (!Number.isInteger(timestamp)) {
    throw new Error("a ballot's timestamp is the caller's and is refused rather than defaulted");
  }
  const seen = new Set();
  for (const contest of contests) {
    if (seen.has(contest.sequenceOrder)) {
      throw new Error(`two contests claim sequence_order ${contest.sequenceOrder}, and the`
        + ' selection-limit proof is bound to it');
    }
    seen.add(contest.sequenceOrder);
  }
  const code = await confirmationCode({ extendedBaseHash, contests });
  // A CODE THAT DISAGREES WITH THE CIPHERTEXTS IS REFUSED. The caller may pass
  // the code it believes it has -- the one it showed the voter, or the one it
  // read back from the record -- and a mismatch means the bytes about to be
  // cast are not the bytes that code names.
  if (expectCode !== undefined && expectCode !== null
      && expectCode.toUpperCase() !== code) {
    throw new Error('the confirmation code does not match the ciphertexts of this ballot');
  }
  const written = [];
  for (const contest of contests) {
    written.push(await contestJson(contest, descriptionHash));
  }
  return obj(
    strField('object_id', objectId === undefined || objectId === null
      ? code : requireString(objectId, "a ballot's object_id")),
    strField('code', code),
    strField('code_seed', hexWide(extendedBaseHash, 32)),
    strField('state', state),
    strField('style_id', requireString(styleId, "a ballot's style_id")),
    intField('timestamp', timestamp),
    hexField('manifest_hash', manifestHash, 32),
    hexField('crypto_hash', await hash(Q, 'ballot', manifestHash), 32),
    rawField('contests', arr(written)),
  );
}

/**
 * The cross-list proof, which is the ballot field's SECOND framed part.
 *
 * It is a separate string because a 1.91 ballot cannot hold it -- that is the
 * whole reason the ballot field has two parts (docs/LOG-SPEC.md section on what
 * one leaf is). An absent proof is ONE part and never an empty second one, and
 * src/receipt.js refuses the empty case; a ballot with no list blocks must not
 * call this at all.
 */
export function crossListJson({ objectId, bound, lists }) {
  if (!Array.isArray(lists) || lists.length === 0) {
    throw new Error('a cross-list proof over no lists is not a proof: a ballot with no list'
      + ' blocks carries ONE ballot-field part (question 65)');
  }
  const written = [];
  for (const list of lists) {
    if (!Number.isInteger(list.listIndex)) {
      throw new Error('a cross-list proof is bound to its list_index, which must be an integer');
    }
    if (list.challenges.length !== bound + 1) {
      throw new Error(`list ${list.listIndex}: a branch per value in [0, ${bound}], so`
        + ` ${bound + 1} and not ${list.challenges.length}`);
    }
    written.push(obj(
      intField('list_index', list.listIndex),
      strField('list_selection_id', 'selection-list-' + list.listIndex),
      rawField('challenges', arr(list.challenges.map((c) => quote(hexWide(c, 32))))),
      rawField('responses', arr(list.responses.map((v) => quote(hexWide(v, 32)))))));
  }
  return obj(
    strField('object_id', requireString(objectId, "a cross-list proof's object_id")),
    strField('specification', SPECIFICATION),
    intField('bound', bound),
    rawField('lists', arr(written)),
  );
}

/**
 * src/ballot.js's output in this file's vocabulary, which is the ONE place the
 * two meet.
 *
 * ballot.js speaks of a contest's `id` and its `index`; the record publishes
 * `object_id` and `sequence_order`. They are the same two values and the
 * translation lives here rather than in either module, so that neither has to
 * carry both names -- two names for one field is how they come to disagree.
 *
 * AND `index` IS THE SEQUENCE ORDER, not a position: ballot.js takes it from
 * the manifest for exactly this reason, because the selection-limit proof
 * hashes it and the record publishes it.
 */
export function contestsFrom(encryptedContests) {
  return encryptedContests.map((c) => ({
    objectId: c.id,
    sequenceOrder: c.index,
    limit: c.limit,
    accumulation: c.accumulation,
    limitProof: c.limitProof,
    selections: c.selections.map((s) => ({
      objectId: s.id,
      sequenceOrder: s.sequenceOrder,
      cipher: s.cipher,
      proof: s.proof,
    })),
  }));
}

/**
 * The bytes, for src/receipt.js's `submission`.
 *
 * UTF-8, which is what the leaf carries and what the generator's `put` writes.
 * The two framed parts of a ballot field are these two strings encoded, in this
 * order, and nothing else is ever framed into it.
 */
export function bytes(json) {
  return new TextEncoder().encode(json);
}

/** The minimal-width hex of a value, for callers that log one. */
export { hex };
