// The receipt: what a voter's device sends, and what it has to check before it
// tells the voter their ballot was accepted.
//
// WHAT THIS MIRRORS, and all three are called rather than reimplemented in the
// vectors: lks.evote.log.Hashing (RFC 6962's two prefixed hashes),
// lks.evote.log.MerkleVerifier (LOG-SPEC.md sections 4.1, 5.1 and 12) and
// lks.evote.credential.Admission.Submission.canonical() (the leaf layout
// question 36 decided, VERSIONED and with the cross-list proof inside the
// ballot field since question 65, 2026-11-27). testdata/java-log-vectors.json came out of a real tree
// built by the Java, over SEVEN leaves -- not a power of two, so every proof
// here exercises the ragged right-hand side that an implementation assuming a
// balanced tree gets right on eight leaves and wrong on seven.
//
// WHY THE BROWSER NEEDS THIS AT ALL, rather than asking somebody: because the
// question a receipt answers is "is my ballot in the signed tree", and an answer
// from the server that holds the tree is the server's word. LOG-SPEC.md section
// 7 is explicit -- a client must check the acknowledgement's signature AND
// verify inclusion, "both, or the acknowledgement is worthless".
//
// AND THE CHECK A VOTER ACTUALLY RUNS IS verifyRange, NOT verifyInclusion --
// README decision 56. An inclusion path for one leaf names that leaf to whoever
// serves it; a chunk of leaf hashes plus the frontier around it names nothing,
// and the client finds its own confirmation hash in the chunk by looking. Both
// are here because an acknowledgement carries a path and a mirror serves a
// chunk, and a client meets both.
//
// WHAT IS NOT HERE: the head's signature. The key is Ed25519 and the custody
// question is 41's and 54's; nothing in this directory pins a key yet, so a
// verdict from this file is "in the tree with this root" and NOT "in the
// election". That half is the one a client must not fake.

import { sha256Bytes } from './eg.js';

export const HASH_LENGTH = 32;

/** H() -- the root of the empty tree. */
export async function emptyRoot() {
  return sha256Bytes(new Uint8Array(0));
}

/** H(0x00 || data) -- a leaf. The prefix is what stops a leaf posing as a node. */
export async function leafHash(data) {
  const input = new Uint8Array(1 + data.length);
  input.set(data, 1);
  return sha256Bytes(input);
}

/** H(0x01 || left || right) -- an interior node. */
export async function nodeHash(left, right) {
  requireHash(left);
  requireHash(right);
  const input = new Uint8Array(1 + left.length + right.length);
  input[0] = 0x01;
  input.set(left, 1);
  input.set(right, 1 + left.length);
  return sha256Bytes(input);
}

function requireHash(h) {
  if (!h || h.length !== HASH_LENGTH) {
    throw new Error('not a 32-byte hash');
  }
}

/**
 * The largest power of two strictly below n, which is every node's split point.
 *
 * It THROWS below 2, as the Java does, rather than returning 0: a caller that
 * reached here with n < 2 has a bug in its descent and a 0 would hide it.
 */
export function largestPowerOfTwoBelow(n) {
  if (n < 2) {
    throw new Error('no power of two below ' + n);
  }
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

/**
 * One log leaf: ballot || credential public key || blind_sig || cred_sig, each
 * part preceded by its length as four bytes big-endian.
 *
 * THE BALLOT IS OPAQUE HERE, deliberately: which encoding a web client sends is
 * not settled anywhere in this repository -- the record's 1.91 JSON and
 * election/Serialize's canonical fixed-width bytes both exist -- so this layer
 * takes bytes and does not choose. See web_client/README.md's missing list.
 *
 * AND IT IS THE SUBMISSION AND NOT THE BALLOT, which is the whole of question
 * 36: a credential outside the leaf is covered by no signature, so which
 * credential a ballot was cast under could be re-asserted after publication
 * without changing any root.
 */
export const SUBMISSION_VERSION = 0x01;

/** framed(x) = length of x as 4 bytes big-endian || x, concatenated. */
function framed(parts) {
  const total = parts.reduce((sum, part) => sum + 4 + part.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out[at] = (part.length >>> 24) & 0xff;
    out[at + 1] = (part.length >>> 16) & 0xff;
    out[at + 2] = (part.length >>> 8) & 0xff;
    out[at + 3] = part.length & 0xff;
    at += 4;
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/**
 * One leaf: the submission, versioned, with the cross-list proof inside the
 * ballot field -- QUESTION 65, decided 2026-11-26.
 *
 *   submission  = 0x01 || framed(ballotField) || framed(publicKey)
 *                      || framed(blindSig)    || framed(credSig)
 *   ballotField = framed(ballot) [ || framed(crossList) ]
 *
 * THE VERSION IS A SINGLE LEADING BYTE, which is this project's own convention
 * (log/SignedTreeHead's VERSION = 0x01) and not an invention: a leading byte is
 * readable BEFORE ANY FRAMING ASSUMPTION, where a version carried as the first
 * framed field would have to be parsed by the framing it exists to govern.
 *
 * THE CROSS-LIST PROOF IS OPTIONAL AND ITS ABSENCE IS ONE PART, NOT AN EMPTY
 * ONE: an empty framed part and an absent one would be two encodings of one
 * thing. A 1.91 ballot cannot carry the proof inside itself, which is the whole
 * reason the ballot field has a second part; crosslist/'s 2.1-style ballots
 * can, and pass one part.
 *
 * WHAT IT CLOSES, and it is why this moved at all: until 2026-11-27 our
 * cross-list proof travelled outside the leaf and under no signature, which is
 * the exact defect question 36 fixed for the credential.
 */
export function submission({ ballot, crossList, publicKey, blindSig, credSig }) {
  const parts = [ballot, publicKey, blindSig, credSig];
  for (const part of parts) {
    if (!(part instanceof Uint8Array)) {
      throw new Error('every part of a submission must be bytes');
    }
  }
  if (crossList !== undefined && crossList !== null) {
    if (!(crossList instanceof Uint8Array)) {
      throw new Error('every part of a submission must be bytes');
    }
    if (crossList.length === 0) {
      throw new Error('a cross-list proof of zero bytes is not an absent one:'
        + ' a ballot with no proof is ONE part (question 65)');
    }
  }
  const ballotField = crossList === undefined || crossList === null
    ? framed([ballot]) : framed([ballot, crossList]);
  const body = framed([ballotField, publicKey, blindSig, credSig]);
  const out = new Uint8Array(1 + body.length);
  out[0] = SUBMISSION_VERSION;
  out.set(body, 1);
  return out;
}

/**
 * Hex for the log's POST /submit body, which is LOWERCASE.
 *
 * THAT IS NOT A STYLE CHOICE AND IT IS THE TRAP THIS FUNCTION EXISTS FOR: the
 * log service accepts /^[0-9a-f]+$/ and rejects anything else with 400, while
 * every hex in the record and in eg.js is UPPERCASE. One client that reused
 * eg.hex here would be refused by the log for a reason that looks like a
 * malformed ballot.
 */
export function payloadHex(bytes) {
  let out = '';
  for (const b of bytes) {
    out += b.toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (hex.length % 2 !== 0) {
    throw new Error('odd-length hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * True if `path` proves `leaf` is leaf m of the tree of n leaves with `root`.
 *
 * Every refusal the Java makes is made here, including the one that is easy to
 * leave out: **a path of the wrong length is a failure and not merely a
 * different root**. A verifier that stopped when it ran out of path would
 * accept a short proof whose root happened to match.
 */
export async function verifyInclusion(leaf, m, n, path, root) {
  if (!leaf || !root || !path) {
    return false;
  }
  if (n <= 0 || m < 0 || m >= n) {
    return false;
  }
  if (leaf.length !== HASH_LENGTH || root.length !== HASH_LENGTH) {
    return false;
  }
  for (const step of path) {
    if (!step || step.length !== HASH_LENGTH) {
      return false;
    }
  }
  const pos = { at: path.length - 1 };
  let computed;
  try {
    computed = await recompute(leaf, m, n, path, pos);
  } catch (tooShort) {
    return false;
  }
  if (pos.at !== -1) {
    return false;
  }
  return bytesEqual(computed, root);
}

async function recompute(leaf, m, n, path, pos) {
  if (n === 1) {
    return leaf;
  }
  const k = largestPowerOfTwoBelow(n);
  const sibling = at(path, pos.at--);
  if (m < k) {
    return nodeHash(await recompute(leaf, m, k, path, pos), sibling);
  }
  return nodeHash(sibling, await recompute(leaf, m - k, n - k, path, pos));
}

/** List.get's bounds check, which JavaScript does not do for us. */
function at(list, index) {
  if (index < 0 || index >= list.length) {
    throw new Error('proof too short');
  }
  return list[index];
}

/**
 * MTH(D[0:n]) rebuilt from a chunk of leaf hashes and the frontier around it,
 * or null if the inputs are not a well-formed range proof.
 *
 * Null rather than a throw, as in the Java: a malformed answer from a mirror is
 * an ordinary event and the caller's next move is the next address.
 */
export async function rootFromRange(lo, rangeLeafHashes, n, frontier) {
  if (!rangeLeafHashes || !frontier) {
    return null;
  }
  const size = rangeLeafHashes.length;
  if (n <= 0 || lo < 0 || size <= 0 || lo + size > n) {
    return null;
  }
  for (const h of rangeLeafHashes.concat(frontier)) {
    if (!h || h.length !== HASH_LENGTH) {
      return null;
    }
  }
  const pos = { at: 0 };
  let computed;
  try {
    computed = await range(lo, lo + size, 0, n, rangeLeafHashes, lo, frontier, pos);
  } catch (tooShort) {
    return null;
  }
  // A frontier with hashes left over means the walk this verifier did and the
  // walk the server did were not the same walk, and agreeing on the root by
  // luck would be worse than disagreeing.
  if (pos.at !== frontier.length) {
    return null;
  }
  return computed;
}

export async function verifyRange(lo, rangeLeafHashes, n, frontier, root) {
  const computed = await rootFromRange(lo, rangeLeafHashes, n, frontier);
  return computed !== null && !!root && root.length === HASH_LENGTH
      && bytesEqual(computed, root);
}

async function range(lo, hi, a, b, leaves, leafBase, frontier, pos) {
  if (b <= lo || a >= hi) {
    return at(frontier, pos.at++);
  }
  if (a >= lo && b <= hi) {
    return mth(leaves, a - leafBase, b - leafBase);
  }
  const k = largestPowerOfTwoBelow(b - a);
  const left = await range(lo, hi, a, a + k, leaves, leafBase, frontier, pos);
  const right = await range(lo, hi, a + k, b, leaves, leafBase, frontier, pos);
  return nodeHash(left, right);
}

/**
 * True if `proof` shows the tree of n leaves with `newRoot` extends the tree of
 * m leaves with `oldRoot` without altering it.
 *
 * A client that keeps the head it saw at casting time and checks the published
 * one against it is checking that nothing it was shown was rewritten -- which
 * is the property a transparency log exists for and the one a single root
 * cannot carry.
 */
export async function verifyConsistency(m, n, proof, oldRoot, newRoot) {
  if (!proof || !oldRoot || !newRoot) {
    return false;
  }
  if (m <= 0 || n <= 0 || m > n) {
    return false;
  }
  if (oldRoot.length !== HASH_LENGTH || newRoot.length !== HASH_LENGTH) {
    return false;
  }
  for (const step of proof) {
    if (!step || step.length !== HASH_LENGTH) {
      return false;
    }
  }
  if (m === n) {
    // Nothing was appended, so the roots must agree and no proof is owed.
    return proof.length === 0 && bytesEqual(oldRoot, newRoot);
  }
  const pos = { at: proof.length - 1 };
  let roots;
  try {
    roots = await sub(m, n, proof, pos, true, oldRoot);
  } catch (tooShort) {
    return false;
  }
  if (pos.at !== -1) {
    return false;
  }
  return bytesEqual(roots[0], oldRoot) && bytesEqual(roots[1], newRoot);
}

async function sub(m, n, proof, pos, oldRootKnown, oldRoot) {
  if (m === n) {
    if (oldRootKnown) {
      return [oldRoot, oldRoot];
    }
    const h = at(proof, pos.at--);
    return [h, h];
  }
  const k = largestPowerOfTwoBelow(n);
  const sibling = at(proof, pos.at--);
  if (m <= k) {
    const inner = await sub(m, k, proof, pos, oldRootKnown, oldRoot);
    return [inner[0], await nodeHash(inner[1], sibling)];
  }
  const inner = await sub(m - k, n - k, proof, pos, false, oldRoot);
  return [await nodeHash(sibling, inner[0]), await nodeHash(sibling, inner[1])];
}

/** The root over published leaf hashes -- LOG-SPEC.md section 8 step 2. */
export async function rootFromLeafHashes(leafHashes) {
  return mth(leafHashes, 0, leafHashes.length);
}

async function mth(leaves, lo, hi) {
  const n = hi - lo;
  if (n === 0) {
    return emptyRoot();
  }
  if (n === 1) {
    return leaves[lo];
  }
  const k = largestPowerOfTwoBelow(n);
  return nodeHash(await mth(leaves, lo, lo + k), await mth(leaves, lo + k, hi));
}
