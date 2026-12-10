// The range proof, in the browser: the cross-list guard and every contest's
// selection limit.
//
// WHAT THIS IS. It mirrors record/src/lks/evote/record/CrossList.java, which is
// the one implementation of this construction in this repository, the way
// blind.js mirrors credential/BlindSignature. docs/CROSS-LIST-PROOF.md is the
// specification both read; §7's clause labels are kept in the comments so a
// reader can hold the document beside either file.
//
// IT IS TWO PROOFS AND ONE CONSTRUCTION, and the only difference is the
// DOMAIN SEPARATOR:
//
//   "90"  the cross-list guard   -- u = n*xi - sum(xi_j) is in [0, n], which is
//         what makes a mark on a list the voter did not choose impossible
//         (CROSS-LIST-PROOF.md §4);
//   "91"  a contest's selection limit -- the number of marked selections in one
//         contest is in [0, R], where R is THAT contest's votes_allowed
//         (question 64, and question 63 made R per contest rather than 1).
//
// A proof made for one position must not verify in the other, which is the only
// reason there are two separators, and the test asserts it in both directions.
//
// EVERYTHING IS ASYNC because the challenge is a SHA-256 over the transcript and
// WebCrypto is async. In a browser that also means a secure context: see eg.js.
//
// THE TYPES IN THE TRANSCRIPT ARE LOAD-BEARING. eg.hash encodes a bigint as
// minimal-width hex and a JavaScript number as decimal digits, so the index
// MUST be passed as a BigInt -- the Java passes BigInteger.valueOf(index), and
// java-vectors.json's hash_q_bigint_one against hash_q_int_one is the vector
// that exists to catch exactly this confusion.

import {
  P, Q, G, powP, mulP, addQ, subQ, mulQ, hash, accumulate, isValidResidue,
} from './eg.js';

/** The guard's separator -- docs/CROSS-LIST-PROOF.md §7. */
export const SEPARATOR = '90';
/** The contest selection-limit proof's separator -- question 64. */
export const LIMIT_SEPARATOR = '91';

/** x^(-1) in the order-q subgroup, which is x^(q-1): no modular division. */
export function inverse(x) {
  return powP(x, Q - 1n);
}

/**
 * The guard ciphertext: A = (alpha_list)^n / prod(alpha_j), same for beta.
 *
 * RECOMPUTED FROM THE BALLOT AND NEVER PUBLISHED, which is the property that
 * makes the proof worth anything: there is nothing in the published file for a
 * dishonest prover to substitute.
 */
export function guard(listSelection, selections) {
  const bound = BigInt(selections.length);
  const summed = accumulate(selections);
  return {
    pad: mulP(powP(listSelection.pad, bound), inverse(summed.pad)),
    data: mulP(powP(listSelection.data, bound), inverse(summed.data)),
  };
}

/** zeta = (n*xi_list - sum xi_j) mod q. The prover knows it and nobody else does. */
export function nonce(listNonce, nonces) {
  let sum = 0n;
  for (const n of nonces) {
    sum = addQ(sum, n);
  }
  return subQ(mulQ(listNonce, BigInt(nonces.length)), sum);
}

/** u over the integers, where CROSS-LIST-PROOF.md §4's argument lives. */
export function value(listSelection, values) {
  let sum = 0;
  for (const v of values) {
    sum += v;
  }
  return values.length * listSelection - sum;
}

/** (X.0): 4n < q with n the slot count, so 2*bound < q. */
export function soundnessConditionHolds(bound) {
  return BigInt(2 * bound) < Q;
}

/** a_j = g^(v_j) * A^(c_j). */
function commitmentA(subject, v, c) {
  return mulP(powP(G, v), powP(subject.pad, c));
}

/** b_j = K^(w_j) * B^(c_j), w_j = v_j - j*c_j. */
function commitmentB(k, subject, v, c, j) {
  const w = subQ(v, mulQ(BigInt(j), c));
  return mulP(powP(k, w), powP(subject.data, c));
}

/** c = H(q, separator, extendedBaseHash, K, index, A, B, a_0, b_0, ...). */
export async function challenge(separator, k, extendedBaseHash, index, subject, a, b) {
  const parts = [separator, extendedBaseHash, k, BigInt(index), subject.pad, subject.data];
  for (let j = 0; j < a.length; j += 1) {
    parts.push(a[j]);
    parts.push(b[j]);
  }
  return hash(Q, ...parts);
}

/**
 * One proof that the subject ciphertext encrypts a value in [0, bound].
 *
 * THE DRAW ORDER IS PART OF THE WIRE FORMAT for a seeded chain: one t, then a
 * (c_j, v_j) pair for every branch but the real one, in ascending j. The Java
 * draws them in that order and java-range-vectors.json was emitted from a named
 * seed, so a client that drew them differently would produce a valid proof that
 * does not match the vector -- which is the difference between "this works" and
 * "this agrees with the program that makes the records".
 *
 * A VALUE OUTSIDE THE RANGE THROWS rather than clamping. CrossList.prove does
 * the same, and record/Generate's crossListViolation path has to claim an
 * in-range value deliberately to produce a wrong record at all.
 */
export async function prove(separator, k, extendedBaseHash, index, subject, zeta, v, bound,
  rand) {
  if (v < 0 || v > bound) {
    throw new Error(`value ${v} outside [0, ${bound}]: this ballot marks what it did not choose`);
  }
  const c = new Array(bound + 1);
  const resp = new Array(bound + 1);
  const a = new Array(bound + 1);
  const b = new Array(bound + 1);

  const t = await rand.q();
  for (let j = 0; j <= bound; j += 1) {
    if (j === v) {
      a[j] = powP(G, t);
      b[j] = powP(k, t);
      continue;
    }
    c[j] = await rand.q();
    resp[j] = await rand.q();
    a[j] = commitmentA(subject, resp[j], c[j]);
    b[j] = commitmentB(k, subject, resp[j], c[j], j);
  }

  const total = await challenge(separator, k, extendedBaseHash, index, subject, a, b);
  let sum = 0n;
  for (let j = 0; j <= bound; j += 1) {
    if (j !== v) {
      sum = addQ(sum, c[j]);
    }
  }
  c[v] = subQ(total, sum);
  resp[v] = subQ(t, mulQ(c[v], zeta));
  return { challenges: c, responses: resp };
}

/**
 * §7's (X.2) to (X.D) for one proof, plus the range clauses (X.A) to (X.C).
 *
 * THE COMMITMENTS ARE RECOMPUTED AND NEVER READ. The published proof carries
 * scalars only -- CROSS-LIST-PROOF.md §6.6 -- because a verifier that read a
 * published commitment would be checking the prover's arithmetic against
 * itself.
 */
export async function verify(separator, k, extendedBaseHash, index, subject, proof, bound) {
  if (proof.challenges.length !== bound + 1 || proof.responses.length !== bound + 1) {
    return false;
  }
  for (let j = 0; j <= bound; j += 1) {
    const cj = proof.challenges[j];
    const vj = proof.responses[j];
    if (typeof cj !== 'bigint' || typeof vj !== 'bigint') return false;
    if (cj < 0n || cj >= Q || vj < 0n || vj >= Q) return false;      // (X.B) (X.C)
  }
  if (!isValidResidue(subject.pad) || !isValidResidue(subject.data)) {
    return false;                                                    // (X.A)
  }
  const a = new Array(bound + 1);
  const b = new Array(bound + 1);
  for (let j = 0; j <= bound; j += 1) {
    a[j] = commitmentA(subject, proof.responses[j], proof.challenges[j]);
    b[j] = commitmentB(k, subject, proof.responses[j], proof.challenges[j], j);
  }
  let sum = 0n;
  for (const cj of proof.challenges) {
    sum = addQ(sum, cj);
  }
  const recomputed = await challenge(separator, k, extendedBaseHash, index, subject, a, b);
  return recomputed === sum;                                         // (X.D)
}

/**
 * A contest's selection-limit proof: the range proof over the contest's own
 * accumulation, under the sum of its nonces.
 *
 * THE SUBJECT IS THE ACCUMULATION AND NOT THE GUARD, which is the whole
 * difference from the cross-list use: the product of a contest's selections
 * encrypts how many of them are marked, under the sum of their nonces, so a
 * proof that the number is in [0, R] is a proof that the voter stayed inside
 * votes_allowed.
 */
export async function proveLimit(k, extendedBaseHash, contestIndex, ciphers, nonces, marked,
  limit, rand) {
  const acc = accumulate(ciphers);
  let nonceSum = 0n;
  for (const n of nonces) {
    nonceSum = addQ(nonceSum, n);
  }
  return prove(LIMIT_SEPARATOR, k, extendedBaseHash, contestIndex, acc, nonceSum, marked,
    limit, rand);
}

/** The same, verified -- the subject is recomputed from the contest's ciphertexts. */
export async function verifyLimit(k, extendedBaseHash, contestIndex, ciphers, proof, limit) {
  return verify(LIMIT_SEPARATOR, k, extendedBaseHash, contestIndex, accumulate(ciphers), proof,
    limit);
}
