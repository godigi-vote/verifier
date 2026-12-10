// The ElectionGuard 1.91 operations a voting client performs, in the browser.
//
// WHAT THIS IS AND IS NOT. It mirrors record/src/lks/evote/record/Eg.java --
// deliberately, operation for operation, because the two have to agree byte for
// byte or the record this client produces is not the record the verifiers read.
// So this is NOT an independent implementation and must never be counted as a
// third one: verifier/ is the independent reading, written from SPEC-1.91.md.
// web_client/test/ checks this file against vectors the Java produced.
//
// THE TRAP IS THE ENCODING AND NOT THE ARITHMETIC. SPEC-1.91.md section 3 and
// record/README both say it: the same number is HASHED as minimal-width hex and
// PARSED from JSON at any width, and an implementation that uses one rule for
// both produces a record no verifier accepts. hex() below is the hashing rule.
// A JSON writer needs the fixed-width one and is not in this file yet.
//
// No dependencies. Native BigInt only, so it runs in a browser and under Node
// with nothing installed.

import { P, Q, G } from './group.js';

export { P, Q, G };

export function powP(base, exp) {
  return modPow(mod(base, P), exp, P);
}

export function mulP(a, b) {
  return mod(a * b, P);
}

export function addQ(a, b) {
  return mod(a + b, Q);
}

export function mulQ(a, b) {
  return mod(a * b, Q);
}

function mod(a, m) {
  const r = a % m;
  return r < 0n ? r + m : r;
}

// Square-and-multiply. BigInt has no modular exponentiation of its own, which
// is also the reason this is the operation worth timing -- bench.js.
export function modPow(base, exp, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) {
      result = (result * b) % m;
    }
    e >>= 1n;
    b = (b * b) % m;
  }
  return result;
}

/** Minimal uppercase hex, padded to an even number of digits. Eg.java's hex(). */
export function hex(x) {
  let s = x.toString(16);
  if (s.length % 2 === 1) {
    s = '0' + s;
  }
  return s.toUpperCase();
}

/** Fixed-width uppercase hex, for JSON. Eg.java's hexWide(). NOT for hashing. */
export function hexWide(x, bytes) {
  return x.toString(16).toUpperCase().padStart(bytes * 2, '0');
}

/**
 * The hash of section 3: '|' before every part and one after, parts joined with
 * no separator of their own, SHA-256 over the UTF-8 bytes, reduced mod the given
 * modulus.
 *
 * A BigInt hashes as MINIMAL hex; a small counting number hashes as its DECIMAL
 * string. Eg.java's own comment names the pair that catches this: H(Q, 1n) and
 * H(Q, int(1)) are different hashes of the same number, "01" against "1". So
 * integers are passed as JavaScript numbers and group elements as BigInt, and
 * the distinction is load-bearing rather than stylistic.
 */
export async function hash(modulus, ...parts) {
  let s = '';
  for (const part of parts) {
    s += '|';
    if (typeof part === 'bigint') {
      s += hex(part);
    } else if (typeof part === 'number') {
      if (!Number.isInteger(part)) {
        throw new Error('unhashable: a non-integer number');
      }
      s += String(part);
    } else if (typeof part === 'string') {
      s += part;
    } else {
      throw new Error('unhashable: ' + typeof part);
    }
  }
  s += '|';
  const digest = await sha256(new TextEncoder().encode(s));
  return mod(bytesToBigInt(digest), modulus);
}

// WebCrypto, resolved once.
//
// IN A BROWSER THIS REQUIRES A SECURE CONTEXT: `crypto.subtle` is undefined over
// plain http, so the voting page MUST be served over TLS or it cannot hash at
// all. That is a deployment constraint and not a preference -- web/harden.sh
// prints the certbot command for the same reason.
//
// Node 18 does not expose the global in a module, so it is imported there. The
// branch is on the global's absence, so a browser never reaches the import.
let subtlePromise;
function subtle() {
  if (!subtlePromise) {
    if (globalThis.crypto && globalThis.crypto.subtle) {
      subtlePromise = Promise.resolve(globalThis.crypto.subtle);
    } else if (typeof process !== 'undefined' && process.versions && process.versions.node) {
      subtlePromise = import('node:crypto').then((m) => m.webcrypto.subtle);
    } else {
      throw new Error('no WebCrypto: in a browser this means the page is not a secure context');
    }
  }
  return subtlePromise;
}

async function sha256(bytes) {
  const buf = await (await subtle()).digest('SHA-256', bytes);
  return new Uint8Array(buf);
}

/** The same digest, exported because rand.js hashes bytes rather than parts. */
export async function sha256Bytes(bytes) {
  return sha256(bytes);
}

export function subQ(a, b) {
  return mod(a - b, Q);
}

export function bytesToBigInt(bytes) {
  let out = 0n;
  for (const b of bytes) {
    out = (out << 8n) | BigInt(b);
  }
  return out;
}

/** An ElGamal encryption of a small message under the election key. */
export function encrypt(k, message, nonce) {
  return {
    pad: powP(G, nonce),
    data: powP(k, nonce + BigInt(message)),
  };
}

/** The homomorphic sum of ciphertexts: componentwise product. */
export function accumulate(ciphers) {
  let pad = 1n;
  let data = 1n;
  for (const c of ciphers) {
    pad = mulP(pad, c.pad);
    data = mulP(data, c.data);
  }
  return { pad, data };
}

/** Is this a valid residue in the subgroup of order q? */
export function isValidResidue(x) {
  return x > 0n && x < P && powP(x, Q) === 1n;
}
