// RFC 9474's RSABSSA, in the browser -- the credential half of what a voting
// page has to do.
//
// WHAT THIS IS. It mirrors credential/src/lks/evote/credential/BlindSignature
// and Pss, operation for operation, for the reason the rest of this directory
// exists: the issuer signs what the device sends, so a device that encodes its
// message by one rule and an issuer that verifies by another produces a
// credential nobody accepts. The Java is the authority; this follows it.
//
// IT IS NOT A SECOND IMPLEMENTATION AND MUST NOT BE COUNTED AS ONE. Question 43
// rejects reimplementing a proof in Node by name, and the arrangement that makes
// this file allowed is the same one proofs.js uses: every vector in
// testdata/java-blind-vectors.json was emitted by the Java, and the test
// recomputes them here. If a regenerated file differs, the Java changed and this
// follows it.
//
// AND VERIFICATION IS NOT OURS EITHER, which is the Java's own discipline
// carried over: BlindSignature.verify calls java.security.Signature, and
// verifyWithPlatform below calls the browser's own RSA-PSS through WebCrypto.
// So a credential this file assembles is checked by code nobody here wrote, and
// a mistake in the encoding shows up as a rejection rather than as agreement
// with itself.
//
// THE SCHEME, in three steps and one sentence each. The device PSS-encodes the
// message and multiplies by r^e for a random r; the issuer raises that to d; the
// device divides by r. What comes out is an ordinary RSASSA-PSS signature over a
// message the issuer never saw.
//
// WHERE THE RANDOMNESS COMES FROM IS THE CALLER'S, exactly as in proveSelection:
// the salt and the blinding factor are parameters, so a vector can be
// reproduced and a real credential can be drawn from the platform. blindWith()
// is the one that takes them; blind() draws them and is what a page calls.

import { modPow, sha256Bytes, bytesToBigInt } from './eg.js';

export const H_LEN = 32;
export const S_LEN = 32;

/**
 * The modular inverse, by the extended Euclidean algorithm.
 *
 * BigInt has no modInverse, which is the same gap modPow fills in eg.js. It
 * REFUSES a non-invertible input rather than returning something: for RSA that
 * means a blinding factor sharing a factor with the modulus, and continuing
 * would produce a credential that cannot be unblinded.
 */
export function modInverse(a, m) {
  let [old_r, r] = [((a % m) + m) % m, m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) {
    throw new Error('not invertible mod n: this blinding factor shares a factor with the modulus');
  }
  return ((old_s % m) + m) % m;
}

/** A non-negative BigInteger as exactly `length` big-endian bytes. */
export function toFixedLength(value, length) {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) {
    throw new Error('value does not fit in ' + length + ' bytes');
  }
  return out;
}

/** MGF1 with SHA-256, RFC 8017 appendix B.2.1. Pss.mgf1's counterpart. */
export async function mgf1(seed, length) {
  const out = new Uint8Array(length);
  let filled = 0;
  for (let c = 0; filled < length; c++) {
    const input = new Uint8Array(seed.length + 4);
    input.set(seed, 0);
    input[seed.length] = (c >>> 24) & 0xff;
    input[seed.length + 1] = (c >>> 16) & 0xff;
    input[seed.length + 2] = (c >>> 8) & 0xff;
    input[seed.length + 3] = c & 0xff;
    const block = await sha256Bytes(input);
    const take = Math.min(block.length, length - filled);
    out.set(block.subarray(0, take), filled);
    filled += take;
  }
  return out;
}

/**
 * EMSA-PSS-ENCODE, RFC 8017 section 9.1.1, with SHA-256 and a 32-byte salt.
 *
 * emBits is the modulus bit length MINUS ONE -- section 8.1.1 step 2a -- and
 * getting that wrong produces an encoding above the modulus for half of all
 * keys, which is a failure that depends on the key and not on the code.
 *
 * The salt is a parameter because this is RFC 9474's RANDOMIZED variant: the
 * device draws it, so two credentials for one key are not even the same bytes.
 */
export async function pssEncode(message, emBits, salt) {
  const emLen = (emBits + 7) >> 3;
  if (emLen < H_LEN + S_LEN + 2) {
    throw new Error('modulus too small for SHA-256 PSS with a 32-byte salt');
  }
  if (salt.length !== S_LEN) {
    throw new Error('the salt must be exactly ' + S_LEN + ' bytes');
  }
  const mHash = await sha256Bytes(message);

  // M' = eight zero bytes || mHash || salt, then H = SHA-256(M').
  const mPrime = new Uint8Array(8 + H_LEN + S_LEN);
  mPrime.set(mHash, 8);
  mPrime.set(salt, 8 + H_LEN);
  const h = await sha256Bytes(mPrime);

  // DB = PS || 0x01 || salt, zero-padded to emLen - hLen - 1.
  const db = new Uint8Array(emLen - H_LEN - 1);
  db[db.length - S_LEN - 1] = 0x01;
  db.set(salt, db.length - S_LEN);

  const mask = await mgf1(h, db.length);
  for (let i = 0; i < db.length; i++) {
    db[i] ^= mask[i];
  }
  // Clear the leftmost 8*emLen - emBits bits, so the encoded value is always
  // below the modulus. With emBits = bits-1 this clears exactly one bit, and
  // leaving it set is the way to produce a value the issuer cannot sign.
  db[0] &= 0xff >>> (8 * emLen - emBits);

  const em = new Uint8Array(emLen);
  em.set(db, 0);
  em.set(h, db.length);
  em[emLen - 1] = 0xbc;
  return em;
}

/**
 * Step one with the randomness supplied. BlindSignature.blind's counterpart.
 *
 * `blinded` is the ONLY value that leaves the device, and `rInverse` is the only
 * thing it has to keep: the salt is recoverable from the signature afterwards
 * and the blinding factor itself is not needed again.
 */
export async function blindWith(pub, message, salt, r) {
  const n = pub.modulus;
  const e = pub.publicExponent;
  if (r <= 0n || r >= n) {
    throw new Error('the blinding factor must be in (0, n)');
  }
  const em = await pssEncode(message, n.toString(2).length - 1, salt);
  const m = bytesToBigInt(em);
  const rInverse = modInverse(r, n);           // refuses a factor-sharing r
  const blinded = (m * modPow(r, e, n)) % n;
  return { message, blinded, rInverse, encodedMessage: em };
}

/**
 * Step one as a page calls it: the salt and the blinding factor from the
 * platform's own generator.
 *
 * THE SOURCE IS A PARAMETER for the reason randomQ's is -- a credential's
 * unlinkability rests entirely on these two values, so where they came from
 * should be visible at the call site. A predictable salt or r does not break the
 * signature; it breaks the one property the credential exists for.
 */
export async function blind(pub, message, source = globalThis.crypto) {
  if (!source || typeof source.getRandomValues !== 'function') {
    throw new Error('no secure random source: pass one, or run in a secure context');
  }
  const salt = new Uint8Array(S_LEN);
  source.getRandomValues(salt);
  const n = pub.modulus;
  const bytes = new Uint8Array((n.toString(2).length + 7) >> 3);
  for (;;) {
    source.getRandomValues(bytes);
    const r = bytesToBigInt(bytes) % n;
    if (r === 0n) {
      continue;
    }
    try {
      return await blindWith(pub, message, salt, r);
    } catch (refused) {
      // modInverse refused: r shares a factor with n, which for an RSA modulus
      // means one of its primes was drawn. Astronomically unlikely and handled
      // rather than assumed away, because the alternative is a credential that
      // cannot be unblinded and no explanation of why.
      continue;
    }
  }
}

/**
 * Step three, back on the device: divide out the blinding factor.
 *
 * The result is a plain RSASSA-PSS signature, fixed-width to the modulus length,
 * which is what a verifier expects and what BlindSignature.unblind returns.
 */
export function unblind(pub, blindSignature, session) {
  const n = pub.modulus;
  const s = (blindSignature * session.rInverse) % n;
  return toFixedLength(s, (n.toString(2).length + 7) >> 3);
}

/**
 * Verification by the platform's own RSA-PSS, not by this file.
 *
 * WHY NOT CHECK IT OURSELVES, which would be four lines: because then the
 * encoding and its check would share an author, and a mistake in pssEncode
 * above would agree with itself. The Java makes the same choice for the same
 * reason (BlindSignature.verify calls java.security.Signature), so a credential
 * is checked by two implementations neither of which is ours.
 *
 * The key is imported as a JWK rather than as SPKI deliberately: SPKI would mean
 * writing an ASN.1 encoder here, which is a parser's worth of code to carry for
 * a format conversion.
 */
export async function verifyWithPlatform(pub, message, signature, subtleArg) {
  const subtle = subtleArg
      || (globalThis.crypto && globalThis.crypto.subtle)
      || (typeof process !== 'undefined' && process.versions && process.versions.node
          ? (await import('node:crypto')).webcrypto.subtle
          : null);
  if (!subtle) {
    throw new Error('no WebCrypto: in a browser this means the page is not a secure context');
  }
  const key = await subtle.importKey('jwk', {
    kty: 'RSA',
    n: base64url(toMinimalBytes(pub.modulus)),
    e: base64url(toMinimalBytes(pub.publicExponent)),
    alg: 'PS256',
    ext: true,
  }, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
  return subtle.verify({ name: 'RSA-PSS', saltLength: S_LEN }, key, signature, message);
}

/** A JWK integer is minimal-length big-endian, with no leading zero byte. */
function toMinimalBytes(value) {
  let hex = value.toString(16);
  if (hex.length % 2 === 1) {
    hex = '0' + hex;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** base64url with no padding, which is what JWK requires. */
function base64url(bytes) {
  let s = '';
  for (const b of bytes) {
    s += String.fromCharCode(b);
  }
  const base64 = typeof btoa === 'function'
      ? btoa(s)
      : Buffer.from(bytes).toString('base64');
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
