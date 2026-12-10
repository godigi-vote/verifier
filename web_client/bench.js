// How long one ballot's cryptography takes in THIS JavaScript engine.
//
// THE NUMBER THIS PRODUCES IS NOT A DEPLOYMENT NUMBER. Question 8 has blocked on
// 4096-bit encryption timing on a phone since before this file existed, and
// ELECTIONGUARD.md section 5 records that nobody anywhere has published it. A
// figure from Node on a development machine is evidence about an engine and a
// machine, NOT about a voter's handset -- a dev-box measurement wearing a
// deployment number's authority is the exact mistake this project refuses.
//
// WHAT IT IS FOR: to be opened in a phone browser. The same operations, the same
// code, run where the voter would run them. Until that happens the honest
// summary is "unmeasured".
//
// Run: node bench.js [selections]        or open index.html on a handset.

import * as eg from './src/eg.js';
import { blind, pssEncode } from './src/blind.js';
import { readFileSync } from 'node:fs';

const selections = Number(process.argv[2] ?? 34);
const k = eg.powP(eg.G, 31337n);
const nonce = BigInt('0x' + '11'.repeat(32));

function time(label, n, fn) {
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < n; i++) fn(i);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  console.log(`  ${label.padEnd(34)} ${(ms / n).toFixed(1)} ms each, ${ms.toFixed(0)} ms total`);
  return ms;
}

/**
 * The same thing for an operation that returns a promise, which is why it has to
 * exist: time() above does NOT await, so handing it an async function measures
 * how long it takes to CREATE a promise -- about nothing -- and prints it as the
 * cost of the work. That mistake was made here on 2026-11-26 and caught by the
 * number being implausible (0.3 ms for a 3072-bit exponentiation), which is the
 * only reason to prefer a measurement that can be sanity-checked over one that
 * cannot. The proof timing below always awaited; it just did it inline.
 */
async function timeAsync(label, n, fn) {
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < n; i++) {
    await fn(i);
  }
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  console.log(`  ${label.padEnd(34)} ${(ms / n).toFixed(1)} ms each, ${ms.toFixed(0)} ms total`);
  return ms;
}

console.log(`engine: node ${process.versions.node}  (NOT a phone -- see this file's header)`);
console.log(`one modexp is the unit of cost; a selection needs two for the ciphertext`);
console.log('');
time('one 4096-bit modexp', 8, () => eg.powP(eg.G, nonce));
const encMs = time('one selection encrypted', 8, () => eg.encrypt(k, 1, nonce));
console.log('');
console.log(`a ${selections}-selection ballot, ciphertexts only:`);
console.log(`  ${((encMs / 8) * selections / 1000).toFixed(1)} s`);

// The proof is now measurable rather than estimated.
const { Rand } = await import('./src/rand.js');
const { proveSelection } = await import('./src/proofs.js');
const qbar = await eg.hash(eg.Q, 'bench');
const cipher = eg.encrypt(k, 1, nonce);
const t0 = process.hrtime.bigint();
const rounds = 4;
for (let i = 0; i < rounds; i++) {
  await proveSelection(k, qbar, cipher, 1, nonce, new Rand('bench' + i));
}
const proofMs = Number(process.hrtime.bigint() - t0) / 1e6 / rounds;
console.log(`  one zero-or-one proof               ${proofMs.toFixed(1)} ms each`);
console.log('');
console.log(`a ${selections}-selection ballot, ciphertexts AND their proofs:`);
console.log(`  ${((encMs / 8 + proofMs) * selections / 1000).toFixed(1)} s`);
console.log('');

// THE CREDENTIAL, which turns out not to be the expensive half and is worth
// saying so with a number rather than assuming either way. The device's side of
// RFC 9474 is PSS plus r^e with e = 65537 -- about seventeen squarings of a
// 3072-bit number -- while the 3072-bit exponentiation by d is the ISSUER's
// cost and is not on this page at all.
{
  const BV = JSON.parse(readFileSync(new URL('./testdata/java-blind-vectors.json',
      import.meta.url)));
  const pub = {
    modulus: BigInt('0x' + BV.modulus),
    publicExponent: BigInt(BV.public_exponent),
  };
  const message = new Uint8Array(BV.message.match(/../g).map((h) => parseInt(h, 16)));
  const { webcrypto } = await import('node:crypto');
  const salt = new Uint8Array(32);
  webcrypto.getRandomValues(salt);
  console.log('the credential, RFC 9474 (3072-bit key):');
  await timeAsync('EMSA-PSS encoding', 8, () => pssEncode(message, BV.modulus_bits - 1, salt));
  await timeAsync('blind: PSS + r^e mod n', 8, () => blind(pub, message, webcrypto));
  console.log(`  (the issuer's exponentiation by d is NOT here: it is the issuer's cost)`);
  console.log('');
}

// THE TWO RANGE PROOFS, MEASURED -- question 64's browser half, 2026-11-29.
// This block used to be a list of what was missing. The construction is one
// range proof under two separators, and its cost is linear in the bound: a
// branch per value in [0, R] at two modexps for the commitments plus two for
// the verification side, so a contest at limit 1 is cheap and the CROSS-LIST
// guard -- whose bound is the whole list block -- is where the money goes.
{
  const range = await import('./src/range.js');
  console.log('the range proofs (one construction, two separators):');

  // A contest of two selections at limit 1, which is every contest of the
  // campus ballot and of three of the five sample shapes.
  const two = [eg.encrypt(k, 1, nonce), eg.encrypt(k, 0, nonce)];
  const ns = [nonce, nonce];
  await timeAsync('contest limit proof, R = 1', 4,
    () => range.proveLimit(k, qbar, 1, two, ns, 1, 1, new Rand('b1')));
  await timeAsync('contest limit proof, R = 3', 4,
    () => range.proveLimit(k, qbar, 1, two, ns, 1, 3, new Rand('b3')));

  // The cross-list guard over a list block. ITS BOUND IS THE BLOCK'S SIZE --
  // 2 per candidate slot -- so this is the one cost that grows with the
  // ballot rather than with the contest, and at Riga's 41 slots it is a
  // proof with 83 branches.
  const slots = 10;
  const block = [];
  for (let i = 0; i < 2 * slots; i += 1) block.push(eg.encrypt(k, i === 0 ? 1 : 0, nonce));
  const listSel = eg.encrypt(k, 1, nonce);
  const A = range.guard(listSel, block);
  const zeta = range.nonce(nonce, block.map(() => nonce));
  const u = range.value(1, block.map((_, i) => (i === 0 ? 1 : 0)));
  await timeAsync(`cross-list guard, ${slots} slots (bound ${2 * slots})`, 2,
    () => range.prove(range.SEPARATOR, k, qbar, 0, A, zeta, u, 2 * slots, new Rand('bx')));
  console.log(`  the guard's bound is the LIST BLOCK, so this one scales with the ballot:`);
  console.log(`  Riga's 41 slots would be a proof of 83 branches, not ${2 * slots + 1}.`);
  console.log('');
}

console.log('WHAT IS AND IS NOT IN THE BALLOT FIGURE ABOVE:');
console.log('  included and measured: the ciphertexts, the zero-or-one proofs, the credential,');
console.log('    and -- since 2026-11-29 -- both range proofs, above.');
console.log('  NOT included: the leaf framing and the POST, which are bytes rather than modexps.');
console.log('A ballot cost is therefore the ciphertexts plus one zero-or-one proof each, plus ONE');
console.log('limit proof per contest, plus ONE cross-list guard per list where the ballot has');
console.log('lists -- and the last term is the one that grows. Still Node on a development box:');
console.log('NOT a deployment number, and question 8 is still blocked on a handset.');
