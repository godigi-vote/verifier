// The ballot: a manifest and a voter's marks in, an encrypted contest with its
// proofs out. The last piece of arithmetic between the cryptographic core and a
// client that could cast.
//
// WHAT THIS IS NOT. It does not send anything, it does not frame a submission
// (receipt.js does), it does not compute a confirmation value, and it does not
// invent a serialisation -- what the `ballot` bytes of a submission are was
// decided as question 65 and belongs to record/. This module encrypts and
// proves, which is the part that was missing.
//
// THE SELECTION LIMIT IS PER CONTEST, which is question 63's answer: the
// approval shape's limit is 3 where the referendum's is 1, so a single
// election-wide constant would be wrong for any record carrying both. It comes
// from the manifest's votes_allowed and from nowhere else -- a limit this module
// guessed would be a limit a verifier could not check against the manifest.
//
// A BLANK CONTEST IS A VALID CONTEST. Decision 35: the client confirms every
// cast, blank or not, and the range proof covers [0, limit], so nothing marked
// is in range by construction rather than by exception.
import * as eg from './eg.js';
import { proveSelection, verifySelection } from './proofs.js';
import {
  SEPARATOR, proveLimit, verifyLimit, guard, nonce as guardNonce, value as guardValue,
  soundnessConditionHolds, prove as proveRange, verify as verifyRange,
} from './range.js';
import { randomQ } from './rand.js';

/** The platform generator, wrapped in the shape proveSelection expects. */
export const platformRand = { q: async () => randomQ() };

/**
 * The contests of a manifest, in the order a verifier reads them, with the
 * fields a ballot needs and nothing else.
 *
 * sequence_order is what orders a contest and a selection in the 1.91 record,
 * so it is what orders them here; falling back to file order would make a
 * client's contest index disagree with a verifier's for a manifest that merely
 * listed them differently.
 */
export function contests(manifest) {
  const list = (manifest.contests || []).slice().sort(
    (a, b) => order(a, 'a contest') - order(b, 'a contest'));
  return list.map((c) => {
    if (typeof c.votes_allowed !== 'number' || c.votes_allowed < 1) {
      throw new Error(`contest ${c.object_id} declares no usable votes_allowed, `
        + 'and a selection limit may not be guessed (question 63)');
    }
    const selections = (c.ballot_selections || []).slice().sort(
      (a, b) => order(a, 'a selection') - order(b, 'a selection'));
    if (selections.length === 0) {
      throw new Error(`contest ${c.object_id} has no selections`);
    }
    return {
      id: c.object_id,
      name: c.name || c.object_id,
      limit: c.votes_allowed,
      sequenceOrder: order(c, `contest ${c.object_id}`),
      selections: selections.map((s) => ({
        id: s.object_id,
        name: s.candidate_id || s.object_id,
        sequenceOrder: order(s, `selection ${s.object_id}`),
      })),
    };
  });
}

/**
 * A contest's or selection's `sequence_order`, REFUSED rather than defaulted --
 * and this is not tidiness, it is what a limit proof is bound to.
 *
 * The selection-limit proof hashes the contest's sequence_order (record/
 * Generate's `order`, which is what the manifest publishes beside it), so a
 * manifest that omits one leaves the proof bound to a number no verifier can
 * recompute. This used to fall back to 0 for sorting, which was harmless; using
 * that 0 as the proof's index would not have been.
 */
function order(x, what) {
  if (!Number.isInteger(x.sequence_order) || x.sequence_order < 1) {
    throw new Error(`${what} declares no usable sequence_order, and a proof is bound to it`);
  }
  return x.sequence_order;
}

/**
 * Whether a set of marks is castable in this contest. Returns the reason it is
 * not, or null.
 *
 * THE CLIENT REFUSES RATHER THAN TRUNCATES. A client that silently dropped a
 * mark over the limit would cast a ballot the voter did not choose, which is
 * worse than refusing to cast at all -- and the voter is the only party who can
 * resolve it.
 */
export function refusal(contest, chosenIds) {
  const unique = new Set(chosenIds);
  if (unique.size !== chosenIds.length) {
    return 'the same selection was marked twice';
  }
  for (const id of unique) {
    if (!contest.selections.some((s) => s.id === id)) {
      return `no selection ${id} in contest ${contest.id}`;
    }
  }
  if (unique.size > contest.limit) {
    return `${unique.size} marked where this contest allows ${contest.limit}`;
  }
  return null;
}

/**
 * One contest, encrypted and proved.
 *
 * THE NONCES COME BACK AND MUST NOT BE CAST. They are here because a
 * spoil-and-inspect challenge needs them -- the one mechanism in this design
 * that shows a voter their own ballot was formed as intended -- and because the
 * limit proof is taken under their sum. A cast ballot carries the ciphertexts
 * and the proofs; a nonce that reached the record would decrypt a vote.
 */
export async function encryptContest({ k, extendedBaseHash, index, contest, chosenIds,
  rand = platformRand }) {
  const why = refusal(contest, chosenIds);
  if (why) {
    throw new Error(why);
  }
  const marks = new Set(chosenIds);
  const ciphers = [];
  const nonces = [];
  const selections = [];
  for (const s of contest.selections) {
    const message = marks.has(s.id) ? 1 : 0;
    const nonce = await rand.q();
    const cipher = eg.encrypt(k, message, nonce);
    const proof = await proveSelection(k, extendedBaseHash, cipher, message, nonce, rand);
    ciphers.push(cipher);
    nonces.push(nonce);
    selections.push({ id: s.id, sequenceOrder: s.sequenceOrder, cipher, proof });
  }
  const limitProof = await proveLimit(k, extendedBaseHash, index, ciphers, nonces,
    marks.size, contest.limit, rand);
  return {
    id: contest.id,
    index,
    limit: contest.limit,
    marked: marks.size,
    selections,
    accumulation: eg.accumulate(ciphers),
    limitProof,
    nonces,
  };
}

/**
 * Every contest of a manifest, with the marks given per contest id.
 *
 * THE INDEX IS THE CONTEST'S `sequence_order` AND NOT ITS POSITION -- CORRECTED
 * 2026-12-01, and it was silent. This loop passed `i`, so the first contest's
 * limit proof was bound to 0 where the record publishes `sequence_order: 1`;
 * the self-check verified with the same wrong index and passed, and the
 * disagreement would only have appeared in a third party recomputing the
 * challenge from the published record -- where every contest's limit proof
 * would have been refused. For a manifest whose sequence orders are not
 * 1..n the error is not even a constant offset.
 */
export async function encryptBallot({ manifest, k, extendedBaseHash, chosen,
  rand = platformRand }) {
  const out = [];
  const all = contests(manifest);
  for (let i = 0; i < all.length; i++) {
    out.push(await encryptContest({
      k,
      extendedBaseHash,
      index: all[i].sequenceOrder,
      contest: all[i],
      chosenIds: chosen[all[i].id] || [],
      rand,
    }));
  }
  return out;
}

/**
 * The client re-verifying its own work before offering to cast.
 *
 * WHAT THIS CATCHES IS A BUG AND NOT AN ADVERSARY, and the distinction is
 * question 30's: a check that runs inside the thing it is checking is worth
 * having against accidental corruption and worth nothing against a hostile
 * client, which would simply report success. It belongs in the same category as
 * nulling a back-end -- it protects against the careless.
 */
export async function selfVerify({ k, extendedBaseHash, encryptedContests }) {
  const failures = [];
  for (const c of encryptedContests) {
    for (const s of c.selections) {
      // verifySelection returns the LIST of what is wrong, and an empty array
      // is truthy -- so `if (!await verifySelection(...))` would never fire.
      // verifyLimit returns a boolean. Two shapes, and conflating them is a
      // self-check that always passes, which is worse than none.
      const wrong = await verifySelection(k, extendedBaseHash, s.cipher, s.proof);
      if (wrong.length > 0) {
        failures.push(`${c.id}/${s.id}: ${wrong.join('; ')}`);
      }
    }
    const ciphers = c.selections.map((s) => s.cipher);
    if (!await verifyLimit(k, extendedBaseHash, c.index, ciphers, c.limitProof, c.limit)) {
      failures.push(`${c.id}: selection-limit proof does not verify`);
    }
  }
  return failures;
}

/**
 * The election public key and extended base hash, from a 1.91 context.
 *
 * BOTH ARE BIGINTS, because that is what the hash construction takes: eg.hash
 * encodes a bigint as minimal-width hex and a JavaScript number as decimal
 * digits, so passing the extended base hash as a STRING would hash different
 * bytes and every proof would verify against nothing. The vectors catch it; so
 * does this comment, earlier.
 */
export function parameters(context) {
  const key = context.elgamal_public_key;
  const qbar = context.crypto_extended_base_hash;
  if (typeof key !== 'string' || typeof qbar !== 'string') {
    throw new Error('context.json must carry elgamal_public_key and crypto_extended_base_hash');
  }
  return { k: BigInt('0x' + key), extendedBaseHash: BigInt('0x' + qbar) };
}


// ---- the cross-list guard, in the browser -- added 2026-12-01 --------------
//
// THE ONE STEP ELECTIONGUARD DECLINES TO DEFINE (docs/CROSS-LIST-PROOF.md), and
// the last thing between this module and an open-list ballot a page can cast.
// Without it a Latvian-shaped ballot is not well formed under our own reading:
// every proof the specification defines would accept a ballot whose candidate
// marks lie on a list the voter did not vote for.
//
// WHAT IS PROVED, in one line: with n the slots in a list's block, the guard
// ciphertext A = (alpha_list)^n / prod(alpha_j) encrypts u = n*listVote - marks,
// and the proof is that u is in [0, n]. A voter who marked a candidate on a list
// they did not vote for makes u negative, and no proof of range exists for it.
//
// THE MIRROR IS record/Generate.proveCrossList AND IT DIVERGES IN ONE PLACE,
// deliberately: where the generator claims 0 for an out-of-range value -- which
// is how it produces `--cross-list-violation`, a wrong record on purpose -- THIS
// REFUSES. A client that claimed 0 would cast a ballot whose proof is a lie
// about marks the voter made, and the voter is the only party who can resolve
// it: the same stance as `refusal` above.

/**
 * A manifest's list blocks, read the way the record's own checker reads them.
 *
 * THE STRUCTURE IS IN THE object_ids and that is not this file's invention:
 * `selection-list-<l>` is list l's own selection and `contest-cand-<l>-<c>-par`
 * / `-pret` are the marks on it, which is what
 * `record/check/.../CrossListCheck.blocksFrom` parses out of a published record
 * and therefore what an outsider implements. A manifest with no such ids has no
 * blocks and needs no proof -- `[]`, and the ballot field then has ONE part.
 *
 * BLOCK ORDER DOES NOT MATTER and the proof does not depend on it: the guard
 * accumulates a product, the nonce and the value sum. Sorting by sequence_order
 * here rather than by file order is therefore safe, which is worth stating
 * because the Java reads file order and the two must agree on the PROOF.
 */
export function listBlocks(manifest) {
  const blocks = new Map();
  for (const contest of contests(manifest)) {
    for (const selection of contest.selections) {
      const id = selection.id;
      if (id.startsWith(LIST_SELECTION_PREFIX)) {
        const index = listNumber(id.slice(LIST_SELECTION_PREFIX.length), id);
        if (!blocks.has(index)) {
          blocks.set(index, { listIndex: index, listSelectionId: id, block: [] });
        } else {
          blocks.get(index).listSelectionId = id;
        }
      } else if (id.startsWith(CANDIDATE_PREFIX)) {
        const rest = id.slice(CANDIDATE_PREFIX.length);
        const dash = rest.indexOf('-');
        if (dash < 0) {
          throw new Error(`${id} is candidate-shaped but names no list`);
        }
        const index = listNumber(rest.slice(0, dash), id);
        if (!blocks.has(index)) {
          blocks.set(index, { listIndex: index, listSelectionId: null, block: [] });
        }
        blocks.get(index).block.push(id);
      }
    }
  }
  const out = [...blocks.values()].sort((a, b) => a.listIndex - b.listIndex);
  for (const entry of out) {
    // A BLOCK WITHOUT ITS LIST SELECTION CANNOT BE GUARDED AT ALL: the guard is
    // built from that one ciphertext, so this is a manifest this client must
    // not cast against rather than a case to skip.
    if (entry.listSelectionId === null) {
      throw new Error(`list ${entry.listIndex} has candidate marks and no`
        + ` ${LIST_SELECTION_PREFIX}${entry.listIndex} selection to guard them against`);
    }
  }
  return out;
}

const LIST_SELECTION_PREFIX = 'selection-list-';
const CANDIDATE_PREFIX = 'contest-cand-';

function listNumber(text, id) {
  if (!/^[0-9]+$/.test(text)) {
    throw new Error(`${id} does not name a list index`);
  }
  return Number(text);
}

/**
 * Every selection of an encrypted ballot by its object_id, with the nonce it
 * was encrypted under.
 *
 * THE PAIRING IS BY POSITION AND encryptContest IS WHAT GUARANTEES IT -- one
 * loop pushes a selection and its nonce -- so the lengths are asserted here
 * rather than trusted. A ballot whose nonces slipped by one would produce
 * proofs that verify nowhere, and nothing else would say so.
 */
function byIdWithNonces(encryptedContests) {
  const out = new Map();
  for (const contest of encryptedContests) {
    if (contest.selections.length !== contest.nonces.length) {
      throw new Error(`contest ${contest.id}: ${contest.selections.length} selections and`
        + ` ${contest.nonces.length} nonces`);
    }
    for (let i = 0; i < contest.selections.length; i += 1) {
      const selection = contest.selections[i];
      if (out.has(selection.id)) {
        throw new Error(`two selections share the object_id ${selection.id}, and the cross-list`
          + ' guard is assembled by id');
      }
      out.set(selection.id, { cipher: selection.cipher, nonce: contest.nonces[i] });
    }
  }
  return out;
}

/** The marks of a `chosen` map, flattened -- a selection id is unique in a ballot. */
function markedIds(chosen) {
  const marked = new Set();
  for (const ids of Object.values(chosen || {})) {
    for (const id of ids) {
      marked.add(id);
    }
  }
  return marked;
}

/**
 * One cross-list proof per list block, ready for record191's `crossListJson`.
 *
 * `chosen` is the same map `encryptBallot` was given, deliberately: the marks
 * and the ciphertexts have to be the same two things, and asking the caller to
 * restate them is how they come to disagree.
 *
 * A BALLOT WITH NO BLOCKS RETURNS `{bound: 0, lists: []}`, which means the
 * ballot field has one framed part -- never an empty second one (question 65),
 * and `record191.crossListJson` refuses to write an empty list array.
 */
export async function proveCrossLists({ k, extendedBaseHash, manifest, encryptedContests,
  chosen, rand = platformRand }) {
  const blocks = listBlocks(manifest);
  // ONE SHAPE OUT, ALWAYS. An empty result returning a bare array where the
  // populated one returns {bound, lists} is how a caller comes to read
  // `.lists` of an array and find undefined -- the same class of mistake as
  // verifySelection's list against verifyLimit's boolean, which cost this
  // directory a self-check that always passed.
  if (blocks.length === 0) {
    return { bound: 0, lists: [] };
  }
  const byId = byIdWithNonces(encryptedContests);
  const marked = markedIds(chosen);
  // ONE PUBLISHED BOUND FOR THE WHOLE RECORD. The record writes `bound` once
  // beside the list array, so blocks of different sizes could not be published
  // under it -- a reader would recompute a different range for every list but
  // read one number. Refused here rather than written out wrong.
  const sizes = new Set(blocks.map((b) => b.block.length));
  if (sizes.size !== 1) {
    throw new Error('the lists have different block sizes and the record publishes ONE bound: '
      + [...sizes].join(', '));
  }
  const bound = blocks[0].block.length;
  if (bound === 0) {
    throw new Error('a list with no candidate marks has nothing to guard');
  }
  // (X.0), and it is checked rather than assumed: the soundness of the range
  // proof needs 4n < q.
  if (!soundnessConditionHolds(bound)) {
    throw new Error(`a block of ${bound} breaks the soundness condition 4n < q`);
  }
  const proofs = [];
  for (const { listIndex, listSelectionId, block } of blocks) {
    const listSelection = byId.get(listSelectionId);
    if (!listSelection) {
      throw new Error(`${listSelectionId} is in the manifest and not in the encrypted ballot`);
    }
    const ciphers = [];
    const nonces = [];
    const values = [];
    for (const id of block) {
      const entry = byId.get(id);
      if (!entry) {
        throw new Error(`${id} is in the manifest and not in the encrypted ballot`);
      }
      ciphers.push(entry.cipher);
      nonces.push(entry.nonce);
      values.push(marked.has(id) ? 1 : 0);
    }
    const listVote = marked.has(listSelectionId) ? 1 : 0;
    const u = guardValue(listVote, values);
    // THE CROSS-LIST REFUSAL, and it is the voter's to resolve. u < 0 means
    // marks on a list this ballot did not vote for, which is exactly what the
    // guard exists to catch -- and record/Generate's --cross-list-violation
    // path claims 0 here on purpose to produce a wrong record. A client doing
    // that would be proving something false about the voter's own marks.
    if (u < 0) {
      throw new Error(`list ${listIndex}: ${-u} candidate mark(s) on a list this ballot does`
        + ' not vote for, which cannot be proved and must not be cast');
    }
    const subject = guard(listSelection.cipher, ciphers);
    const zeta = guardNonce(listSelection.nonce, nonces);
    const proof = await proveRange(SEPARATOR, k, extendedBaseHash, listIndex, subject, zeta,
      u, bound, rand);
    proofs.push({ listIndex, challenges: proof.challenges, responses: proof.responses });
  }
  return { bound, lists: proofs };
}

/**
 * The same proofs, verified the way a CHECKER verifies them -- from the
 * ciphertexts alone, with no nonce and no plaintext.
 *
 * THAT IS THE POINT OF THE SIGNATURE: it takes what the record publishes (the
 * ballot's ciphertexts and the scalars) and recomputes the guard itself, so it
 * is the same work `CrossListCheck` does over a published record rather than
 * the prover checking its own paper. It is still this client's own code and
 * therefore still question 30.1's kind of check: a guard against a bug here,
 * and worth nothing against a hostile page.
 */
export async function verifyCrossLists({ k, extendedBaseHash, manifest, ciphersById, bound,
  lists }) {
  const failures = [];
  const blocks = listBlocks(manifest);
  for (const { listIndex, listSelectionId, block } of blocks) {
    const published = lists.find((l) => l.listIndex === listIndex);
    if (!published) {
      failures.push(`list ${listIndex}: the manifest has a block and the ballot no proof`);
      continue;
    }
    if (block.length !== bound) {
      failures.push(`list ${listIndex}: ${block.length} selections against a published`
        + ` bound of ${bound}`);
      continue;
    }
    const subject = guard(ciphersById.get(listSelectionId), block.map((id) => ciphersById.get(id)));
    if (!await verifyRange(SEPARATOR, k, extendedBaseHash, listIndex, subject, published,
      bound)) {
      failures.push(`list ${listIndex}: the cross-list proof does not verify`);
    }
  }
  return failures;
}
