// The zero-or-one proof a ballot needs, and the check the client runs on its own
// work before submitting it.
//
// WHAT IT PROVES. That an ElGamal ciphertext encrypts 0 or 1 and nothing else,
// without saying which. Without it a ballot is not well formed and no verifier
// accepts it, which is why this is the first thing missing from the web client
// after the arithmetic.
//
// IT MIRRORS Eg.proveSelection OPERATION FOR OPERATION, and the asymmetry
// between the branches is deliberate rather than a transcription slip: the zero
// branch's data is k^response while the one branch's is k^(response - challenge),
// because the message 1 contributes an extra k to the ciphertext. An
// implementation that made the two branches symmetric would produce proofs the
// verifiers reject, and the vectors in testdata/ are what catch it.
//
// verifySelection() is a SELF-CHECK and not an independent verification. It
// shares this file's reading of the construction. verifier/ is the independent
// one, written from SPEC-1.91.md. Its value is that a client which has built a
// broken proof finds out before a voter submits it.

import { P, Q, G, powP, mulP, mulQ, subQ, hash } from './eg.js';

/** H(Q; "21", Qbar, K, pad, data, a0, b0, a1, b1) -- Eg.selectionChallenge. */
export async function selectionChallenge(k, extendedBaseHash, cipher, p) {
  return hash(Q, '21', extendedBaseHash, k, cipher.pad, cipher.data,
              p.zeroPad, p.zeroData, p.onePad, p.oneData);
}

/**
 * Prove that `cipher` encrypts `message`, which must be 0 or 1.
 *
 * `rand` is anything with an async q(). Pass a Rand for reproducible vectors and
 * the platform generator for a real ballot -- and note that a PREDICTABLE rand
 * here is a privacy failure rather than a correctness one: the proof still
 * verifies, and the faked branch's challenge leaks which branch was faked.
 */
export async function proveSelection(k, extendedBaseHash, cipher, message, nonce, rand) {
  if (message !== 0 && message !== 1) {
    throw new Error('a selection is 0 or 1, not ' + message);
  }
  const p = {};
  const u = await rand.q();
  if (message === 0) {
    p.zeroPad = powP(G, u);
    p.zeroData = powP(k, u);
    p.oneChallenge = await rand.q();
    p.oneResponse = await rand.q();
    p.onePad = mulP(powP(G, p.oneResponse), powP(cipher.pad, p.oneChallenge));
    p.oneData = mulP(powP(k, subQ(p.oneResponse, p.oneChallenge)),
                     powP(cipher.data, p.oneChallenge));
    p.challenge = await selectionChallenge(k, extendedBaseHash, cipher, p);
    p.zeroChallenge = subQ(p.challenge, p.oneChallenge);
    p.zeroResponse = subQ(u, mulQ(p.zeroChallenge, nonce));
  } else {
    p.onePad = powP(G, u);
    p.oneData = powP(k, u);
    p.zeroChallenge = await rand.q();
    p.zeroResponse = await rand.q();
    p.zeroPad = mulP(powP(G, p.zeroResponse), powP(cipher.pad, p.zeroChallenge));
    p.zeroData = mulP(powP(k, p.zeroResponse), powP(cipher.data, p.zeroChallenge));
    p.challenge = await selectionChallenge(k, extendedBaseHash, cipher, p);
    p.oneChallenge = subQ(p.challenge, p.zeroChallenge);
    p.oneResponse = subQ(u, mulQ(p.oneChallenge, nonce));
  }
  return p;
}

/**
 * Check a proof. Returns a list of what failed, empty when it is sound.
 *
 * A list rather than a boolean because a client that cannot submit should be
 * able to say which equation broke -- and because a single false is the shape
 * that gets logged, ignored, and shipped.
 */
const REQUIRED = ['challenge', 'zeroPad', 'zeroData', 'zeroChallenge', 'zeroResponse',
                  'onePad', 'oneData', 'oneChallenge', 'oneResponse'];

export async function verifySelection(k, extendedBaseHash, cipher, p) {
  if (p === null || typeof p !== 'object') {
    return ['the proof is not an object'];
  }
  const bad = [];
  const inRange = (x) => x >= 0n && x < Q;
  const isResidue = (x) => x > 0n && x < P;

  // The required set is NAMED rather than derived from what happens to be
  // present. Iterating Object.entries only sees the fields that are there, so a
  // proof with a field DELETED passed this check and then crashed the challenge
  // recomputation -- found 2026-11-22 by the tamper test that deletes one. A
  // verifier that throws on malformed input has not rejected it.
  for (const name of REQUIRED) {
    const value = p[name];
    if (value === undefined || value === null || typeof value !== 'bigint') {
      bad.push(name + ' is missing or not a group value');
    }
  }
  if (bad.length > 0) {
    return bad;
  }
  for (const name of ['challenge', 'zeroChallenge', 'oneChallenge',
                      'zeroResponse', 'oneResponse']) {
    if (!inRange(p[name])) bad.push(name + ' is not in Z_q');
  }
  for (const name of ['zeroPad', 'zeroData', 'onePad', 'oneData']) {
    if (!isResidue(p[name])) bad.push(name + ' is not a group element');
  }

  if (subQ(p.challenge, p.zeroChallenge) !== p.oneChallenge) {
    bad.push('the two branch challenges do not sum to the challenge');
  }
  const recomputed = await selectionChallenge(k, extendedBaseHash, cipher, p);
  if (recomputed !== p.challenge) {
    bad.push('the challenge is not the hash of the commitments');
  }
  if (mulP(powP(G, p.zeroResponse), powP(cipher.pad, p.zeroChallenge)) !== p.zeroPad) {
    bad.push('the zero branch pad equation fails');
  }
  if (mulP(powP(k, p.zeroResponse), powP(cipher.data, p.zeroChallenge)) !== p.zeroData) {
    bad.push('the zero branch data equation fails');
  }
  if (mulP(powP(G, p.oneResponse), powP(cipher.pad, p.oneChallenge)) !== p.onePad) {
    bad.push('the one branch pad equation fails');
  }
  if (mulP(powP(k, subQ(p.oneResponse, p.oneChallenge)),
           powP(cipher.data, p.oneChallenge)) !== p.oneData) {
    bad.push('the one branch data equation fails');
  }
  return bad;
}
