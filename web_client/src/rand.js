// The deterministic sequence record/src/.../Eg.java's Rand produces, reproduced
// exactly -- including the part that is a Java detail rather than a cryptographic
// one.
//
// THE TRAP, AND IT IS THE REASON THIS FILE HAS ITS OWN VECTORS. Java's
// `BigInteger.toByteArray()` returns a SIGNED two's-complement big-endian array,
// so a 256-bit value whose top bit is set comes back as 33 bytes with a leading
// 0x00. Eg.Rand hashes exactly those bytes. A JavaScript implementation that
// hashes the minimal 32 bytes agrees with Java on every value whose high bit
// happens to be clear and diverges on the rest -- which is to say it passes
// roughly half the time and produces a different proof the other half.
//
// java-proof-vectors.json's rand_1 begins D2, so the signed case is exercised by
// the very next value in the sequence rather than left to luck.
//
// This is NOT a random number generator for production. It is Eg.Rand's
// counterpart so that a proof can be checked against the Java's. A real ballot
// needs crypto.getRandomValues -- see randomQ below.

import { Q } from './group.js';
import { sha256Bytes, bytesToBigInt } from './eg.js';

/** Java's BigInteger.toByteArray() for a non-negative value. */
export function javaToByteArray(x) {
  if (x < 0n) {
    throw new Error('negative values are not reproduced here');
  }
  if (x === 0n) {
    return new Uint8Array([0]);
  }
  let hex = x.toString(16);
  if (hex.length % 2 === 1) {
    hex = '0' + hex;
  }
  const bytes = [];
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(parseInt(hex.slice(i, i + 2), 16));
  }
  if (bytes[0] & 0x80) {
    bytes.unshift(0);
  }
  return new Uint8Array(bytes);
}

export class Rand {
  #state = null;
  #seed;

  constructor(seed) {
    this.#seed = seed;
  }

  async #start() {
    if (this.#state === null) {
      this.#state = bytesToBigInt(await sha256Bytes(new TextEncoder().encode(this.#seed)));
    }
  }

  /** A value in Z_q, never zero -- which some proofs would degenerate on. */
  async q() {
    await this.#start();
    this.#state = bytesToBigInt(await sha256Bytes(javaToByteArray(this.#state)));
    const out = this.#state % Q;
    return out === 0n ? 1n : out;
  }
}

/**
 * A real nonce, from the platform's own generator.
 *
 * Rejection-sampled rather than reduced: taking a 256-bit value mod q biases the
 * low end, and for a 256-bit q the bias is small but there is no reason to
 * accept any. Never zero.
 */
export function randomQ(source = globalThis.crypto) {
  // The source is a PARAMETER and not an ambient global. A ballot's nonce is the
  // one value whose quality the whole scheme's privacy rests on, so where it
  // came from should be visible at the call site -- and Node before 19 has no
  // global crypto in a module, which is how this came up.
  if (!source || typeof source.getRandomValues !== 'function') {
    throw new Error('no secure random source: pass one, or run in a secure context');
  }
  const bytes = new Uint8Array(32);
  for (;;) {
    source.getRandomValues(bytes);
    const candidate = bytesToBigInt(bytes);
    if (candidate > 0n && candidate < Q) {
      return candidate;
    }
  }
}
