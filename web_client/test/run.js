// The web client's cryptographic core, checked against the Java that produces
// the records the verifiers read.
//
// WHY THIS IS THE ONLY TEST WORTH WRITING FIRST. A client that encrypts
// correctly by its own lights and disagrees with record/ by one encoding rule
// produces ballots no verifier will accept, and the disagreement would surface
// at the end of a staged election rather than here. So every vector in
// testdata/java-vectors.json was emitted by lks.evote.record.Eg and is
// recomputed below. The pair that matters most is hash_q_bigint_one against
// hash_q_int_one: the same number as "01" and as "1", which must hash
// differently, and which an implementation that normalises its inputs would
// quietly get wrong.
//
// Run: node test/run.js   (from the web_client directory)

import { readFileSync } from 'node:fs';
import * as eg from '../src/eg.js';
import { Rand, javaToByteArray, randomQ } from '../src/rand.js';
import { proveSelection, verifySelection, selectionChallenge } from '../src/proofs.js';
import {
  blind, blindWith, unblind, pssEncode, modInverse, toFixedLength, verifyWithPlatform,
} from '../src/blind.js';
import {
  emptyRoot, leafHash, nodeHash, submission, payloadHex, hexToBytes, bytesEqual,
  verifyInclusion, rootFromRange, verifyRange, verifyConsistency, rootFromLeafHashes,
  largestPowerOfTwoBelow,
} from '../src/receipt.js';
import {
  SEPARATOR, LIMIT_SEPARATOR, guard, nonce as guardNonce, value as guardValue,
  soundnessConditionHolds, prove as proveRange, verify as verifyRange0to,
  proveLimit, verifyLimit,
} from '../src/range.js';

const V = JSON.parse(readFileSync(new URL('../testdata/java-vectors.json', import.meta.url)));
const PV = JSON.parse(readFileSync(
    new URL('../testdata/java-proof-vectors.json', import.meta.url)));
const BV = JSON.parse(readFileSync(
    new URL('../testdata/java-blind-vectors.json', import.meta.url)));
const RV = JSON.parse(readFileSync(
  new URL('../testdata/java-range-vectors.json', import.meta.url)));
const LV = JSON.parse(readFileSync(
    new URL('../testdata/java-log-vectors.json', import.meta.url)));
const BALLOT_V = JSON.parse(readFileSync(
    new URL('../testdata/java-ballot-vectors.json', import.meta.url)));

let checks = 0;
let failures = 0;

function is(what, expected, got) {
  checks++;
  if (String(expected) !== String(got)) {
    failures++;
    console.log(`FAIL ${what}\n  expected ${expected}\n  got      ${got}`);
  }
}

// hash() is async, so a refusal arrives as a rejected promise rather than a
// synchronous throw. The first version of this helper did not await and reported
// two false failures -- which is the sort of thing a test suite should catch in
// itself before it is trusted about anything else.
function threwSync(what, fn) {
  checks++;
  try {
    fn();
    failures++;
    console.log(`FAIL ${what}: it was accepted`);
  } catch {
    /* what should happen */
  }
}

async function rejected(what, fn) {
  checks++;
  try {
    await fn();
    failures++;
    console.log(`FAIL ${what}: it was accepted`);
  } catch {
    /* what should happen */
  }
}

// --- the group itself, so a bad extraction cannot pass as a bad hash ---------
is('P matches the Java', V.p, eg.hex(eg.P));
is('Q matches the Java', V.q, eg.hex(eg.Q));
is('G matches the Java', V.g, eg.hex(eg.G));
is('P is 4096 bits', 4096, eg.P.toString(2).length);
is('Q is 256 bits', 256, eg.Q.toString(2).length);

// --- the encoding rules -----------------------------------------------------
is('hex(1)', V.hex_1, eg.hex(1n));
is('hex(255)', V.hex_255, eg.hex(255n));
is('hex(256)', V.hex_256, eg.hex(256n));
is('hex(0)', V.hex_zero, eg.hex(0n));
is('hexWide(1, 32)', V.hexwide_1_32, eg.hexWide(1n, 32));

// --- the hash, including the distinction that catches a normaliser ----------
is('H(Q, 1n)', V.hash_q_bigint_one, eg.hex(await eg.hash(eg.Q, 1n)));
is('H(Q, int 1)', V.hash_q_int_one, eg.hex(await eg.hash(eg.Q, 1)));
is('H(Q, "abc")', V.hash_q_string, eg.hex(await eg.hash(eg.Q, 'abc')));
is('H(Q, G)', V.hash_q_g, eg.hex(await eg.hash(eg.Q, eg.G)));
is('H(P, G, 0, "x", Q)', V.hash_p_mixed,
   eg.hex(await eg.hash(eg.P, eg.G, 0, 'x', eg.Q)));
is('H(Q) with no parts', V.hash_q_empty, eg.hex(await eg.hash(eg.Q)));
is('the two encodings of one really do differ', true,
   V.hash_q_bigint_one !== V.hash_q_int_one);
await rejected('a non-integer number is refused', () => eg.hash(eg.Q, 1.5));
await rejected('an object is refused', () => eg.hash(eg.Q, {}));

// --- ElGamal ----------------------------------------------------------------
const k = BigInt('0x' + V.k);
const nonce = BigInt('0x' + V.nonce);
is('the election key round-trips', V.k, eg.hex(k));

const c0 = eg.encrypt(k, 0, nonce);
const c1 = eg.encrypt(k, 1, nonce);
is('encrypt(k, 0) pad', V.enc0_pad, eg.hex(c0.pad));
is('encrypt(k, 0) data', V.enc0_data, eg.hex(c0.data));
is('encrypt(k, 1) pad', V.enc1_pad, eg.hex(c1.pad));
is('encrypt(k, 1) data', V.enc1_data, eg.hex(c1.data));
is('the two messages share a pad', true, c0.pad === c1.pad);
is('and differ in the data', true, c0.data !== c1.data);

const acc = eg.accumulate([c0, c1]);
is('accumulate pad', V.acc_pad, eg.hex(acc.pad));
is('accumulate data', V.acc_data, eg.hex(acc.data));
is('accumulating one cipher is that cipher', eg.hex(c0.data),
   eg.hex(eg.accumulate([c0]).data));
is('accumulating nothing is the identity', '01', eg.hex(eg.accumulate([]).data));

// --- residues ---------------------------------------------------------------
is('G is a valid residue', V.residue_g, String(eg.isValidResidue(eg.G)));
is('2 is not', V.residue_two, String(eg.isValidResidue(2n)));
is('0 is not', 'false', String(eg.isValidResidue(0n)));
is('P is not', 'false', String(eg.isValidResidue(eg.P)));

// --- Java's signed toByteArray, which is the trap in reproducing Eg.Rand ------
is('toByteArray(0x7F) is one byte', '127', String(javaToByteArray(0x7fn)));
is('toByteArray(0x80) gains a leading zero', '0,128', String(javaToByteArray(0x80n)));
is('toByteArray(0) is a single zero', '0', String(javaToByteArray(0n)));
is('toByteArray(0xFF00) keeps its length', '0,255,0', String(javaToByteArray(0xff00n)));

// --- the deterministic sequence, against the Java's own ----------------------
{
  const rand = new Rand('web_client vector seed');
  for (let i = 0; i < 5; i++) {
    is(`Rand value ${i} matches the Java`, PV['rand_' + i], eg.hex(await rand.q()));
  }
  // rand_1 begins D2, so the high bit is set and value 2 is produced from the
  // 33-byte signed form. If this passes, the trap above is actually covered.
  is('the signed case is exercised by the vectors', true,
     parseInt(PV.rand_1.slice(0, 2), 16) >= 0x80);
}

// --- the zero-or-one proof, field by field against the Java ------------------
{
  const k = BigInt('0x' + V.k);
  const qbar = BigInt('0x' + PV.qbar);
  const nonce = BigInt('0x' + V.nonce);
  const fields = ['challenge', 'zeroPad', 'zeroData', 'zeroChallenge', 'zeroResponse',
                  'onePad', 'oneData', 'oneChallenge', 'oneResponse'];
  for (const message of [0, 1]) {
    const cipher = eg.encrypt(k, message, nonce);
    is(`selection ${message} pad`, PV[`sel${message}_pad`], eg.hex(cipher.pad));
    is(`selection ${message} data`, PV[`sel${message}_data`], eg.hex(cipher.data));
    const proof = await proveSelection(k, qbar, cipher, message, nonce,
                                       new Rand('web_client vector seed'));
    for (const f of fields) {
      is(`selection ${message} proof ${f}`, PV[`sel${message}_${f}`], eg.hex(proof[f]));
    }
    is(`selection ${message} verifies against our own check`, '',
       (await verifySelection(k, qbar, cipher, proof)).join('; '));
  }

  // The proof must not verify once anything in it moves.
  const cipher = eg.encrypt(k, 1, nonce);
  const good = await proveSelection(k, qbar, cipher, 1, nonce, new Rand('tamper'));
  const broke = async (what, mutate) => {
    const copy = { ...good };
    mutate(copy);
    const bad = await verifySelection(k, qbar, cipher, copy);
    is(what, true, bad.length > 0);
  };
  await broke('a changed response is caught', (c) => { c.oneResponse = eg.addQ(c.oneResponse, 1n); });
  await broke('a changed challenge is caught', (c) => { c.challenge = eg.addQ(c.challenge, 1n); });
  await broke('a changed commitment is caught', (c) => { c.zeroPad = eg.mulP(c.zeroPad, eg.G); });
  await broke('swapped branch challenges are caught', (c) => {
    const z = c.zeroChallenge; c.zeroChallenge = c.oneChallenge; c.oneChallenge = z;
  });
  await broke('a missing field is caught', (c) => { delete c.oneData; });
  is('a proof of the other message does not verify against this ciphertext', true,
     (await verifySelection(k, qbar, eg.encrypt(k, 0, nonce), good)).length > 0);

  // The challenge binds the election: a different base hash is a different proof.
  is('the challenge binds the extended base hash', true,
     (await selectionChallenge(k, qbar, cipher, good))
       !== (await selectionChallenge(k, qbar + 1n, cipher, good)));

  await rejected('a message of 2 is refused',
                 () => proveSelection(k, qbar, cipher, 2, nonce, new Rand('x')));
}

// --- the real nonce source --------------------------------------------------
{
  // Node 18 has no global crypto in a module, so the source is passed. In a
  // browser the default is the platform's own.
  const { webcrypto } = await import('node:crypto');
  const a = randomQ(webcrypto);
  const b = randomQ(webcrypto);
  is('randomQ is in Z_q and never zero', true, a > 0n && a < eg.Q);
  is('randomQ does not repeat', true, a !== b);
  threwSync('randomQ refuses a missing source', () => randomQ(null));
  threwSync('randomQ refuses a source without getRandomValues', () => randomQ({}));
}

// --- the credential: RFC 9474 blinding, against the Java that signs it -------
//
// THE AUTHORITY IS credential/BlindSignature AND Pss, and these vectors came out
// of a real blind/sign/unblind run of them -- not out of a reimplementation of
// the scheme in the emitter. The blinding factor in the file was RECOVERED from
// the transcript by BlindSignature.consistentBlindingFactor, a method that
// exists to show such a factor exists for every pair, so what is pinned below is
// the Java's own arithmetic rather than the emitter's idea of it.
{
  const hexOf = (bytes) => Array.from(bytes)
      .map((b) => b.toString(16).toUpperCase().padStart(2, '0')).join('');
  const bytesOf = (hex) => new Uint8Array(
      hex.match(/../g).map((pair) => parseInt(pair, 16)));

  const pub = {
    modulus: BigInt('0x' + BV.modulus),
    publicExponent: BigInt(BV.public_exponent),
  };
  const message = bytesOf(BV.message);
  const salt = bytesOf(BV.salt);
  const r = BigInt('0x' + BV.blinding_factor);
  const emBits = BV.modulus_bits - 1;

  is('the test key is the 3072 bits BlindSignature chose', 3072, BV.modulus_bits);

  // 1. THE ENCODING, which is the half no JCA interface exposes and therefore
  // the half that had to be written twice.
  const em = await pssEncode(message, emBits, salt);
  is('EMSA-PSS-ENCODE matches the Java, byte for byte', BV.encoded_message, hexOf(em));
  is('and the encoded message is below the modulus', true,
     BigInt('0x' + hexOf(em)) < pub.modulus);
  is('its last byte is the 0xBC trailer', 0xbc, em[em.length - 1]);

  // THE emBits TRAP: RFC 8017 says modulus bits MINUS ONE, and using the full
  // width leaves the top bit unmasked -- which produces a different encoding
  // here and, for half of all keys, a value the issuer cannot sign.
  is('encoding at the full modulus width is a DIFFERENT encoding', true,
     hexOf(await pssEncode(message, BV.modulus_bits, salt)) !== BV.encoded_message);

  // 2. THE BLINDING, with the salt and factor the Java used.
  const session = await blindWith(pub, message, salt, r);
  is('the blinded value matches the Java', BV.blinded,
     session.blinded.toString(16).toUpperCase());
  is('rInverse really inverts r', 1n, (r * session.rInverse) % pub.modulus);

  // 3. THE UNBLINDING, over the signature the Java's issuer produced.
  const signature = unblind(pub, BigInt('0x' + BV.blind_signature), session);
  is('the unblinded signature matches the Java, byte for byte',
     BV.signature, hexOf(signature));
  is('and it is exactly the modulus length', BV.modulus_bits / 8, signature.length);

  // 4. AND IT IS VERIFIED BY CODE NOBODY HERE WROTE -- the platform's own
  // RSA-PSS, which is the browser-side counterpart of the Java calling
  // java.security.Signature. A mistake in pssEncode above cannot agree with
  // this.
  const { webcrypto } = await import('node:crypto');
  is('the platform\'s own RSA-PSS accepts the unblinded signature', true,
     await verifyWithPlatform(pub, message, signature, webcrypto.subtle));

  // THE CHECKS THAT WOULD BE VACUOUS IF THEY COULD ONLY PASS.
  const tamperedMessage = bytesOf(BV.message);
  tamperedMessage[0] ^= 1;
  is('it rejects the same signature over a message with one bit flipped', false,
     await verifyWithPlatform(pub, tamperedMessage, signature, webcrypto.subtle));
  const tamperedSignature = bytesOf(BV.signature);
  tamperedSignature[200] ^= 1;
  is('it rejects a signature with one bit flipped', false,
     await verifyWithPlatform(pub, message, tamperedSignature, webcrypto.subtle));
  // A credential unblinded with the wrong factor is the failure a voter would
  // actually meet -- a lost session value, not an attack.
  const wrong = unblind(pub, BigInt('0x' + BV.blind_signature),
                        { rInverse: modInverse(r + 1n, pub.modulus) });
  is('and it rejects one unblinded with the wrong factor', false,
     await verifyWithPlatform(pub, message, wrong, webcrypto.subtle));

  // r = 1 blinds nothing, which is the arithmetic stated as a check rather than
  // trusted: the issuer would then see the encoded message itself.
  const unblinded = await blindWith(pub, message, salt, 1n);
  is('a blinding factor of 1 leaves the encoded message exposed', BV.encoded_message,
     unblinded.blinded.toString(16).toUpperCase());

  // The randomized variant, which is why two credentials for one key are not
  // the same bytes -- RFC 9474's choice and Pss's own header.
  const a = await blind(pub, message, webcrypto);
  const b = await blind(pub, message, webcrypto);
  is('blind() draws its own salt and factor, so two runs differ', true,
     a.blinded !== b.blinded);
  is('and neither equals the vector, which used the Java\'s', true,
     a.blinded !== session.blinded && b.blinded !== session.blinded);

  threwSync('modInverse refuses a non-invertible value', () => modInverse(2n, 4n));
  threwSync('toFixedLength refuses a value that does not fit',
            () => toFixedLength(256n, 1));
  await rejected('pssEncode refuses a salt of the wrong length',
                 () => pssEncode(message, emBits, new Uint8Array(16)));
  await rejected('blindWith refuses a factor outside (0, n)',
                 () => blindWith(pub, message, salt, pub.modulus));
  // ASYNC, so the refusal is a rejected promise and not a throw -- the trap
  // this file's own helper comment names, met again by its newest section.
  await rejected('blind refuses a missing random source',
                 () => blind(pub, message, null));
}

// --- the receipt: the log's hashes and the proofs a client checks ------------
//
// SEVEN LEAVES, which is the point of the fixture: seven is not a power of two,
// so every proof below walks the ragged right-hand side. An implementation that
// assumed a balanced tree passes all of these on eight leaves.
{
  const leafData = LV.leaf_data.map(hexToBytes);
  const leafHashes = LV.leaf_hashes.map(hexToBytes);
  const root = hexToBytes(LV.root);
  const hexOfBytes = (bytes) => payloadHex(bytes);

  is('H() is the empty tree\'s root', LV.empty_root, hexOfBytes(await emptyRoot()));
  is('H(0x00 || data) matches the Java for all seven leaves', LV.leaf_hashes.join(','),
     (await Promise.all(leafData.map((d) => leafHash(d)))).map(hexOfBytes).join(','));
  is('H(0x01 || left || right) matches the Java', LV.node_hash_0_1,
     hexOfBytes(await nodeHash(leafHashes[0], leafHashes[1])));
  is('the root over the published leaf hashes is the tree\'s root', LV.root,
     hexOfBytes(await rootFromLeafHashes(leafHashes)));
  is('the split point of 7 is 4', 4, largestPowerOfTwoBelow(7));
  threwSync('and there is no power of two below 1', () => largestPowerOfTwoBelow(1));

  // THE ACKNOWLEDGEMENT'S PROOF -- LOG-SPEC section 7, which a client must
  // check before telling a voter anything.
  const path = LV.inclusion_path_3_of_7.map(hexToBytes);
  is('an inclusion proof for leaf 3 of 7 verifies', true,
     await verifyInclusion(leafHashes[3], 3, 7, path, root));
  is('and the same proof is refused for the wrong leaf', false,
     await verifyInclusion(leafHashes[4], 3, 7, path, root));
  is('and for the wrong index', false,
     await verifyInclusion(leafHashes[3], 2, 7, path, root));
  // A SHORT PATH IS A FAILURE AND NOT A DIFFERENT ROOT, which is the refusal
  // easiest to leave out of a reimplementation.
  is('a path with a step removed is refused', false,
     await verifyInclusion(leafHashes[3], 3, 7, path.slice(1), root));
  is('a path with a step added is refused', false,
     await verifyInclusion(leafHashes[3], 3, 7, path.concat([leafHashes[0]]), root));
  is('a tree size of 0 is refused', false,
     await verifyInclusion(leafHashes[0], 0, 0, [], root));
  is('an index outside the tree is refused', false,
     await verifyInclusion(leafHashes[3], 7, 7, path, root));
  is('a path step of the wrong length is refused', false,
     await verifyInclusion(leafHashes[3], 3, 7, [new Uint8Array(16)].concat(path.slice(1)),
                           root));

  // THE CHECK A VOTER'S CLIENT ACTUALLY RUNS -- decision 56. Leaves 2,3,4 and
  // the frontier around them, and NO inclusion path for the one it cares about.
  const frontier = LV.range_frontier_2_5_of_7.map(hexToBytes);
  const chunk = leafHashes.slice(LV.range_lo, LV.range_hi);
  is('a range proof over leaves 2..4 of 7 rebuilds the root', LV.root,
     hexOfBytes(await rootFromRange(LV.range_lo, chunk, 7, frontier)));
  is('and verifyRange says so', true,
     await verifyRange(LV.range_lo, chunk, 7, frontier, root));
  is('a client finds its own confirmation hash in the chunk by looking', true,
     chunk.some((h) => bytesEqual(h, leafHashes[3])));
  is('a frontier with a hash left over is refused, not merely a different root', null,
     await rootFromRange(LV.range_lo, chunk, 7, frontier.concat([leafHashes[0]])));
  is('a chunk claiming to start elsewhere is refused', false,
     await verifyRange(1, chunk, 7, frontier, root));
  is('a chunk that runs past the tree is refused', null,
     await rootFromRange(5, chunk, 7, frontier));
  is('an empty chunk is refused', null, await rootFromRange(2, [], 7, frontier));

  // THE PROPERTY A SINGLE ROOT CANNOT CARRY: that nothing shown earlier was
  // rewritten.
  const consistency = LV.consistency_4_to_7.map(hexToBytes);
  is('the tree of 7 extends the tree of 4 without altering it', true,
     await verifyConsistency(4, 7, consistency, hexToBytes(LV.root_at_4), root));
  is('and a tampered old root is refused', false,
     await verifyConsistency(4, 7, consistency, leafHashes[0], root));
  is('m == n with no proof is the roots agreeing', true,
     await verifyConsistency(7, 7, [], root, root));
  is('m == n with a proof is refused, because none is owed', false,
     await verifyConsistency(7, 7, consistency, root, root));

  // THE LEAF, which is the submission and not the ballot -- question 36 -- and
  // since question 65 it is VERSIONED and its first field is a BALLOT FIELD of
  // one or two framed parts.
  const framed = submission({
    ballot: hexToBytes(LV.submission_ballot),
    publicKey: hexToBytes(LV.submission_public_key),
    blindSig: hexToBytes(LV.submission_blind_sig),
    credSig: hexToBytes(LV.submission_cred_sig),
  });
  is('the framed submission matches Admission.canonical() byte for byte',
     LV.submission_canonical, hexOfBytes(framed));
  is('and its leaf hash is the confirmation hash the Java computes',
     LV.submission_leaf_hash, hexOfBytes(await leafHash(framed)));
  is('THE VERSION IS THE FIRST BYTE, readable before any framing assumption',
     LV.submission_version, hexOfBytes(framed.slice(0, 1)));
  is('and the length that follows it is the BALLOT FIELD, four bytes big-endian',
     '0,0,0,34', String(framed.slice(1, 5)));

  // THE SECOND PART, which is where the cross-list proof rides now that it is
  // inside the signed leaf rather than beside the record under no signature.
  const framedTwo = submission({
    ballot: hexToBytes(LV.submission_ballot),
    crossList: hexToBytes(LV.submission_cross_list),
    publicKey: hexToBytes(LV.submission_public_key),
    blindSig: hexToBytes(LV.submission_blind_sig),
    credSig: hexToBytes(LV.submission_cred_sig),
  });
  is('a submission WITH a cross-list proof matches the Java byte for byte',
     LV.submission_canonical_two, hexOfBytes(framedTwo));
  is('and its leaf hash too, so the proof is covered by the signed tree head',
     LV.submission_leaf_hash_two, hexOfBytes(await leafHash(framedTwo)));
  is('the two differ, which is the point: the proof is INSIDE the leaf',
     true, LV.submission_canonical !== LV.submission_canonical_two);

  threwSync('a submission part that is not bytes is refused',
            () => submission({ ballot: 'a string', publicKey: new Uint8Array(1),
                               blindSig: new Uint8Array(1), credSig: new Uint8Array(1) }));
  threwSync('a cross-list proof that is not bytes is refused too',
            () => submission({ ballot: new Uint8Array(1), crossList: 'a string',
                               publicKey: new Uint8Array(1), blindSig: new Uint8Array(1),
                               credSig: new Uint8Array(1) }));
  // AN EMPTY PROOF IS NOT AN ABSENT ONE, and a client that framed one would be
  // writing a second encoding of a ballot with no proof.
  threwSync('a ZERO-BYTE cross-list proof is refused rather than framed',
            () => submission({ ballot: new Uint8Array(1), crossList: new Uint8Array(0),
                               publicKey: new Uint8Array(1), blindSig: new Uint8Array(1),
                               credSig: new Uint8Array(1) }));

  // THE HEX THE LOG DEMANDS IS LOWERCASE, and everything else here is upper.
  is('payloadHex is lowercase, which POST /submit requires', true,
     /^[0-9a-f]+$/.test(payloadHex(framed)));
  is('and eg.hex is NOT, which is why both exist', true,
     /[A-F]/.test(eg.hex(BigInt('0x' + LV.root))));
}

// ---- the range proof, against the Java that makes the records -------------
//
// QUESTION 64's BROWSER HALF, built 2026-11-29. The decision was "build it,
// record/ first and the browser mirroring it"; record/ landed 2026-11-27 and
// index.html has said "still missing" about this side ever since.
//
// WHAT THESE VECTORS ARE: record/src/.../RangeVectors.java emitted them from
// NAMED SEEDS, and Rand mirrors Eg.Rand, so both sides draw the same numbers
// and the proofs are comparable scalar by scalar. A proof made with fresh
// randomness can only be verified, not compared -- and comparing is what
// catches an encoding difference that still verifies on its own side.
{
  const k = BigInt('0x' + RV.k);
  const qbar = BigInt('0x' + RV.extended_base_hash);
  const listSelection = { pad: BigInt('0x' + RV.list_pad), data: BigInt('0x' + RV.list_data) };
  const marks = RV.marks.split(',').map(Number);

  // The guard, recomputed from the ballot's own ciphertexts rather than read.
  const rand = new Rand(RV.seed);
  await rand.q();                                  // the secret exponent
  await rand.q();                                  // the extended base hash
  const listNonce = await rand.q();
  const block = [];
  const nonces = [];
  for (const mark of marks) {
    const n = await rand.q();
    block.push(eg.encrypt(k, mark, n));
    nonces.push(n);
  }
  is('the list selection is the Java\'s', RV.list_pad, eg.hex(eg.encrypt(k, 1, listNonce).pad));
  const A = guard(listSelection, block);
  is('the guard pad matches CrossList.guard', RV.guard_pad, eg.hex(A.pad));
  is('the guard data matches CrossList.guard', RV.guard_data, eg.hex(A.data));
  is('zeta matches CrossList.nonce', RV.zeta, eg.hex(guardNonce(listNonce, nonces)));
  is('u matches CrossList.value', RV.guard_value, guardValue(1, marks));
  is('and the soundness condition holds for this bound', true,
     soundnessConditionHolds(Number(RV.guard_bound)));

  // The proof itself, scalar by scalar.
  const xl = await proveRange(SEPARATOR, k, qbar, Number(RV.xlist_index), A,
                              guardNonce(listNonce, nonces), guardValue(1, marks),
                              Number(RV.guard_bound), new Rand(RV.xlist_chain));
  is('the guard proof has a branch per value in [0, n]',
     RV.xlist_challenges.length, xl.challenges.length);
  is('every guard challenge matches the Java', RV.xlist_challenges.join(','),
     xl.challenges.map(eg.hex).join(','));
  is('every guard response matches the Java', RV.xlist_responses.join(','),
     xl.responses.map(eg.hex).join(','));
  is('and it verifies here', true,
     await verifyRange0to(SEPARATOR, k, qbar, Number(RV.xlist_index), A, xl,
                          Number(RV.guard_bound)));

  // THE LIMIT PROOF AT 1 AND AT 3. The second is the one question 63 made
  // necessary: an approval contest's limit is not 1, so a client that hardcoded
  // two branches passes every earlier vector and fails this.
  for (const limit of [1, 3]) {
    const name = `limit${limit}`;
    const chain = RV[`${name}_chain`];
    const ciphers = [];
    const ns = [];
    let marked = 0;
    const draw = new Rand(RV.seed);
    // Replay the emitter's chain up to this contest: secret, qbar, the list
    // nonce, the four block nonces, then each earlier contest's four.
    const skip = 3 + marks.length + (limit === 1 ? 0 : 4);
    for (let i = 0; i < skip; i += 1) await draw.q();
    for (let i = 0; i < 4; i += 1) {
      const n = await draw.q();
      const mark = i < limit ? 1 : 0;
      ciphers.push(eg.encrypt(k, mark, n));
      ns.push(n);
      marked += mark;
    }
    is(`${name}: the accumulation matches the Java`, RV[`${name}_acc_pad`],
       eg.hex(eg.accumulate(ciphers).pad));
    is(`${name}: the marked count is the limit, so the proof sits at the top of its range`,
       RV[`${name}_marked`], marked);
    const proof = await proveLimit(k, qbar, Number(RV[`${name}_index`]), ciphers, ns, marked,
                                   limit, new Rand(chain));
    is(`${name}: ${limit + 1} branches, one per value in [0, R]`,
       RV[`${name}_challenges`].length, proof.challenges.length);
    is(`${name}: every challenge matches the Java`, RV[`${name}_challenges`].join(','),
       proof.challenges.map(eg.hex).join(','));
    is(`${name}: every response matches the Java`, RV[`${name}_responses`].join(','),
       proof.responses.map(eg.hex).join(','));
    is(`${name}: and it verifies here`, true,
       await verifyLimit(k, qbar, Number(RV[`${name}_index`]), ciphers, proof, limit));

    // THE SEPARATORS ARE WHY THERE ARE TWO OF THEM: the same proof must be
    // refused in the other position, and at another contest index.
    is(`${name}: REFUSED under the cross-list separator`, false,
       await verifyRange0to(SEPARATOR, k, qbar, Number(RV[`${name}_index`]),
                            eg.accumulate(ciphers), proof, limit));
    is(`${name}: REFUSED at another contest index`, false,
       await verifyRange0to(LIMIT_SEPARATOR, k, qbar, Number(RV[`${name}_index`]) + 1,
                            eg.accumulate(ciphers), proof, limit));
    // And a tampered scalar must not verify.
    const bent = { challenges: [...proof.challenges], responses: [...proof.responses] };
    bent.responses[0] = eg.addQ(bent.responses[0], 1n);
    is(`${name}: REFUSED with one response moved by one`, false,
       await verifyLimit(k, qbar, Number(RV[`${name}_index`]), ciphers, bent, limit));
    is(`${name}: REFUSED against a smaller bound`, false,
       await verifyLimit(k, qbar, Number(RV[`${name}_index`]), ciphers, proof, limit - 1));
  }

  await rejected('a value outside the range is REFUSED rather than clamped',
                 () => proveRange(LIMIT_SEPARATOR, k, qbar, 1, A, 1n, 4, 3, new Rand('x')));
}


// ---- the ballot: a manifest and a voter's marks, encrypted and proved -------
//
// THE MANIFESTS ARE INLINE and not read from record/out/samples, which is build
// output and gitignored: a test that needed it would fail on a fresh clone. The
// shapes mirror the real sample sets field for field -- what is exercised is
// this module's reading of a manifest, not the sample generator.
{
  const ballot = await import('../src/ballot.js');
  const bk = BigInt('0x' + V.k);
  const bqbar = BigInt('0x' + PV.qbar);

  const referendum = {
    contests: [
      {
        object_id: 'contest-q1', sequence_order: 1, votes_allowed: 1, name: 'Question 1',
        ballot_selections: [
          { object_id: 'q1-c', sequence_order: 3, candidate_id: 'q1-c' },
          { object_id: 'q1-a', sequence_order: 1, candidate_id: 'q1-a' },
          { object_id: 'q1-b', sequence_order: 2, candidate_id: 'q1-b' },
        ],
      },
      {
        object_id: 'contest-q2', sequence_order: 2, votes_allowed: 1, name: 'Question 2',
        ballot_selections: [
          { object_id: 'q2-a', sequence_order: 1, candidate_id: 'q2-a' },
          { object_id: 'q2-b', sequence_order: 2, candidate_id: 'q2-b' },
        ],
      },
    ],
  };

  const list = ballot.contests(referendum);
  is('two contests, in sequence_order', '["contest-q1","contest-q2"]',
     JSON.stringify(list.map((c) => c.id)));
  // A client's contest index has to agree with a verifier's, and the record
  // orders by sequence_order -- so file order must not decide it.
  is('selections are sorted by sequence_order, not file order', '["q1-a","q1-b","q1-c"]',
     JSON.stringify(list[0].selections.map((s) => s.id)));
  is("the limit is the manifest's votes_allowed", 1, list[0].limit);

  threwSync('a contest declaring no votes_allowed is REFUSED, not defaulted',
            () => ballot.contests({ contests: [{ object_id: 'x', ballot_selections: [{ object_id: 'y' }] }] }));
  threwSync('a contest with no selections is REFUSED',
            () => ballot.contests({ contests: [{ object_id: 'x', votes_allowed: 1, ballot_selections: [] }] }));

  is('one mark inside the limit is castable', null, ballot.refusal(list[0], ['q1-a']));
  is('a blank contest is castable (decision 35)', null, ballot.refusal(list[0], []));
  is('two marks over a limit of one is refused', '2 marked where this contest allows 1',
     ballot.refusal(list[0], ['q1-a', 'q1-b']));
  is('the same selection twice is refused', 'the same selection was marked twice',
     ballot.refusal(list[0], ['q1-a', 'q1-a']));
  is('an unknown selection is refused', 'no selection q9-z in contest contest-q1',
     ballot.refusal(list[0], ['q9-z']));

  // A marked contest and a blank one, both encrypted, both self-verified.
  const marked = await ballot.encryptContest({
    k: bk, extendedBaseHash: bqbar, index: 0, contest: list[0], chosenIds: ['q1-b'],
    rand: new Rand('ballot-marked'),
  });
  const blank = await ballot.encryptContest({
    k: bk, extendedBaseHash: bqbar, index: 1, contest: list[1], chosenIds: [],
    rand: new Rand('ballot-blank'),
  });
  is('a marked contest reports one mark', 1, marked.marked);
  is('a blank contest reports none', 0, blank.marked);
  is('every selection of the contest is encrypted, marked or not', 3, marked.selections.length);
  is('the client verifies its own proofs -- marked and blank', '[]',
     JSON.stringify(await ballot.selfVerify({
       k: bk, extendedBaseHash: bqbar, encryptedContests: [marked, blank],
     })));

  // The self-check has to actually fail on something wrong, or it is a check
  // that always passes -- which is worse than no check. verifySelection returns
  // a LIST and verifyLimit a boolean, and conflating the two is exactly how a
  // self-check comes to always pass.
  const bentSelection = structuredClone(marked);
  bentSelection.selections[0].cipher = { pad: marked.selections[0].cipher.pad + 1n,
                                        data: marked.selections[0].cipher.data };
  is('a bent ciphertext is reported by the self-check', true,
     (await ballot.selfVerify({ k: bk, extendedBaseHash: bqbar,
                                encryptedContests: [bentSelection] })).length > 0);
  const bentLimit = structuredClone(marked);
  bentLimit.limitProof.responses[0] = bentLimit.limitProof.responses[0] + 1n;
  is('a bent selection-limit proof is reported by the self-check', true,
     (await ballot.selfVerify({ k: bk, extendedBaseHash: bqbar,
                                encryptedContests: [bentLimit] })).some(
       (f) => f.includes('selection-limit')));

  // The approval shape, whose limit is 3 -- question 63's reason the limit is
  // per contest and not one election-wide constant.
  const approval = {
    contests: [{
      object_id: 'contest-approve', sequence_order: 1, votes_allowed: 3, name: 'Approve',
      ballot_selections: [1, 2, 3, 4, 5].map((n) => ({
        object_id: `a${n}`, sequence_order: n, candidate_id: `a${n}`,
      })),
    }],
  };
  const approvalContest = ballot.contests(approval)[0];
  is('the approval shape carries a limit of three', 3, approvalContest.limit);
  is('three marks are castable there', null,
     ballot.refusal(approvalContest, ['a1', 'a3', 'a5']));
  is('and four are not', '4 marked where this contest allows 3',
     ballot.refusal(approvalContest, ['a1', 'a2', 'a3', 'a4']));
  const three = await ballot.encryptContest({
    k: bk, extendedBaseHash: bqbar, index: 0, contest: approvalContest,
    chosenIds: ['a1', 'a3', 'a5'], rand: new Rand('ballot-approval'),
  });
  is('a three-mark approval contest verifies against its own limit of three', '[]',
     JSON.stringify(await ballot.selfVerify({
       k: bk, extendedBaseHash: bqbar, encryptedContests: [three],
     })));

  // parameters() must hand back BIGINTS: eg.hash encodes a bigint as
  // minimal-width hex and a string as its own bytes, so a hex string here would
  // hash different bytes and every proof would verify against nothing.
  const params = ballot.parameters({
    elgamal_public_key: V.k, crypto_extended_base_hash: PV.qbar,
  });
  is('parameters() returns the key as a bigint', 'bigint', typeof params.k);
  is('and the extended base hash as a bigint', 'bigint', typeof params.extendedBaseHash);
  is('matching what the vectors use', true,
     params.k === bk && params.extendedBaseHash === bqbar);
}


// ---- the 1.91 writer: the bytes a leaf carries, against the Java's own -----
//
// THE ONE CHECK THAT MATTERS HERE IS BYTE EQUALITY. Question 65 says the first
// framed part of a submission is record/'s submitted_ballots/<code>.json byte
// for byte, so "it parses as the same object" is not the property: a field in
// another order, a hex width, a missing space after an index -- each produces a
// valid-looking JSON object and a different leaf hash, and the voter's receipt
// would name a ballot the record does not contain.
//
// testdata/java-ballot-vectors.json was emitted by `record/Generate --vectors`
// over a three-contest open-list ballot, and carries the inputs it was given
// plus the strings it wrote. Everything below feeds those inputs to our writer.
{
  const r191 = await import('../src/record191.js');
  const ballot = await import('../src/ballot.js');
  const big = (h) => BigInt('0x' + h);

  const contestsIn = BALLOT_V.contests.map((c) => ({
    objectId: c.object_id,
    sequenceOrder: c.sequence_order,
    limit: c.range_limit,
    accumulation: { pad: big(c.accumulation.pad), data: big(c.accumulation.data) },
    limitProof: {
      challenges: c.limit_proof.challenges.map(big),
      responses: c.limit_proof.responses.map(big),
    },
    selections: c.selections.map((s) => ({
      objectId: s.object_id,
      sequenceOrder: s.sequence_order,
      cipher: { pad: big(s.ciphertext.pad), data: big(s.ciphertext.data) },
      proof: {
        challenge: big(s.proof.challenge),
        zeroPad: big(s.proof.zero_pad),
        zeroData: big(s.proof.zero_data),
        zeroChallenge: big(s.proof.zero_challenge),
        zeroResponse: big(s.proof.zero_response),
        onePad: big(s.proof.one_pad),
        oneData: big(s.proof.one_data),
        oneChallenge: big(s.proof.one_challenge),
        oneResponse: big(s.proof.one_response),
      },
    })),
  }));
  const qbar191 = big(BALLOT_V.extended_base_hash);
  const mh191 = big(BALLOT_V.manifest_hash);

  // THE CONFIRMATION CODE IS COMPUTED HERE AND NOT COPIED, which is what lets a
  // client know the record published the ballot it cast.
  is('the confirmation code matches the one the Java wrote', BALLOT_V.code,
     await r191.confirmationCode({ extendedBaseHash: qbar191, contests: contestsIn }));

  const written = await r191.ballotJson({
    objectId: BALLOT_V.object_id,
    styleId: BALLOT_V.style_id,
    state: BALLOT_V.state,
    timestamp: BALLOT_V.timestamp,
    manifestHash: mh191,
    descriptionHash: mh191,
    extendedBaseHash: qbar191,
    contests: contestsIn,
  });
  is('THE BALLOT IS THE JAVA\'S BYTES, exactly', true, written === BALLOT_V.expected_ballot);
  is('and it is 1.91-shaped rather than merely equal in length',
     BALLOT_V.expected_ballot.length, written.length);
  if (written !== BALLOT_V.expected_ballot) {
    // The first differing offset, because a 50,000-character diff is unreadable
    // and the offset names the field.
    let at = 0;
    while (at < written.length && written[at] === BALLOT_V.expected_ballot[at]) {
      at += 1;
    }
    console.log(`  first difference at ${at}:\n    ours  ...${written.slice(at - 60, at + 60)}`
      + `\n    java  ...${BALLOT_V.expected_ballot.slice(at - 60, at + 60)}`);
  }

  const lists = BALLOT_V.cross_list.map((l) => ({
    listIndex: l.list_index,
    challenges: l.proof.challenges.map(big),
    responses: l.proof.responses.map(big),
  }));
  const xl = r191.crossListJson({
    objectId: BALLOT_V.object_id,
    bound: BALLOT_V.cross_list_bound,
    lists,
  });
  is("THE CROSS-LIST PROOF IS THE JAVA'S BYTES, exactly", true,
     xl === BALLOT_V.expected_cross_list);

  // The two parts of a ballot field, framed as receipt.js frames them -- the
  // join this writer existed to make possible.
  const frame = submission({
    ballot: r191.bytes(written),
    crossList: r191.bytes(xl),
    publicKey: new Uint8Array([1, 2, 3]),
    blindSig: new Uint8Array([4, 5]),
    credSig: new Uint8Array([6]),
  });
  is('the submission begins with the version byte', 1, frame[0]);
  is('and a leaf hash of it is 32 bytes', 32, (await leafHash(frame)).length);
  // A BALLOT FIELD OF ONE PART IS A DIFFERENT LEAF, which is why an absent
  // proof may never be written as an empty second part.
  const onePart = submission({
    ballot: r191.bytes(written),
    publicKey: new Uint8Array([1, 2, 3]),
    blindSig: new Uint8Array([4, 5]),
    credSig: new Uint8Array([6]),
  });
  is('one part and two parts are different leaves', false,
     bytesEqual(await leafHash(frame), await leafHash(onePart)));

  // ---- what it refuses, and every one of these would otherwise be silent ---
  const base = {
    objectId: 'ballot-x', styleId: 'style-demo', state: 'CAST', timestamp: 1,
    manifestHash: mh191, descriptionHash: mh191, extendedBaseHash: qbar191,
    contests: contestsIn,
  };
  // QUESTION 70, DECIDED 2026-12-01: an OMITTED object_id is the confirmation
  // code. An EMPTY one is still a refusal -- a caller that passed '' meant to
  // pass something.
  const defaulted = await r191.ballotJson({ ...base, objectId: undefined });
  is('an omitted object_id IS the confirmation code', true,
     defaulted.startsWith(`{"object_id":"${BALLOT_V.code}","code":"${BALLOT_V.code}"`));
  await rejected('an EMPTY object_id is still REFUSED, because it was meant to be something',
                 () => r191.ballotJson({ ...base, objectId: '' }));
  // AND THE TIMESTAMP COMES FROM THE SEALED WINDOW, NOT A CLOCK -- in
  // milliseconds there and seconds here, which is the one conversion to get
  // wrong.
  is('the casting instant becomes 1.91 seconds', 1764662400,
     r191.castingTimestamp({ casting_opens_at: 1764662400000 }));
  is('and a bigint column arriving as a string is accepted', 1764662400,
     r191.castingTimestamp({ casting_opens_at: '1764662400000' }));
  threwSync('a window with no casting_opens_at is REFUSED rather than stamped from a clock',
            () => r191.castingTimestamp({ digital_closes_at: 1764662400000 }));
  threwSync('and a casting instant that is not an instant is REFUSED',
            () => r191.castingTimestamp({ casting_opens_at: 'soon' }));
  await rejected('a ballot with no style_id is REFUSED',
                 () => r191.ballotJson({ ...base, styleId: undefined }));
  await rejected('a state outside CAST and SPOILED is REFUSED',
                 () => r191.ballotJson({ ...base, state: 'cast' }));
  await rejected('a ballot with no timestamp is REFUSED rather than stamped here',
                 () => r191.ballotJson({ ...base, timestamp: undefined }));
  await rejected('a ballot with no contests is REFUSED',
                 () => r191.ballotJson({ ...base, contests: [] }));
  // TWO CONTESTS AT ONE SEQUENCE ORDER: the limit proof is bound to it, so this
  // is two proofs claiming one index.
  await rejected('two contests at the same sequence_order are REFUSED',
                 () => r191.ballotJson({
                   ...base,
                   contests: [contestsIn[0], { ...contestsIn[1], sequenceOrder: contestsIn[0].sequenceOrder }],
                 }));
  await rejected('a limit proof without a branch per value in [0, R] is REFUSED',
                 () => r191.ballotJson({
                   ...base,
                   contests: [{
                     ...contestsIn[0],
                     limitProof: {
                       challenges: contestsIn[0].limitProof.challenges.slice(1),
                       responses: contestsIn[0].limitProof.responses.slice(1),
                     },
                   }],
                 }));
  await rejected('a confirmation code that disagrees with the ciphertexts is REFUSED',
                 () => r191.ballotJson({ ...base, expectCode: '00'.repeat(32) }));
  is('and the code it does agree with is accepted', true,
     typeof await r191.ballotJson({ ...base, expectCode: BALLOT_V.code }) === 'string');
  // A HEX STRING WHERE A BIGINT BELONGS is the mistake ballot.js's parameters()
  // exists to prevent, and it must not be written out as a quoted string.
  await rejected('a hash passed as a hex STRING instead of a BigInt is REFUSED',
                 () => r191.ballotJson({ ...base, manifestHash: BALLOT_V.manifest_hash }));
  threwSync('a cross-list proof over no lists is REFUSED, because absence is ONE part',
            () => r191.crossListJson({ objectId: 'b', bound: 4, lists: [] }));
  threwSync('a cross-list list whose branches do not match the bound is REFUSED',
            () => r191.crossListJson({
              objectId: 'b', bound: 4,
              lists: [{ listIndex: 0, challenges: lists[0].challenges.slice(1),
                        responses: lists[0].responses.slice(1) }],
            }));

  // ---- the two hashes are not interchangeable, which the vector cannot show -
  //
  // In every record this repository generates the description hash IS the
  // manifest hash, so the vector above would pass even if this writer put one
  // where the other belongs. These two assertions are what notice.
  const swapped = await r191.ballotJson({ ...base, descriptionHash: 1n });
  is('description_hash is written where the record writes it', true,
     swapped.includes('"description_hash":"' + '0'.repeat(63) + '1"'));
  is('and the manifest hash is still the ballot\'s own', true,
     swapped.includes('"manifest_hash":"' + BALLOT_V.manifest_hash + '"'));

  // ---- and it writes what ballot.js produces, not only what the Java did ----
  //
  // The vector proves agreement on bytes; this proves the two modules compose,
  // which is the whole point of the writer existing in this directory.
  const manifest191 = {
    contests: [{
      object_id: 'contest-live', sequence_order: 7, votes_allowed: 1, name: 'Live',
      ballot_selections: [
        { object_id: 'live-a', sequence_order: 1, candidate_id: 'live-a' },
        { object_id: 'live-b', sequence_order: 2, candidate_id: 'live-b' },
      ],
    }],
  };
  const encrypted = await ballot.encryptBallot({
    manifest: manifest191, k: big(V.k), extendedBaseHash: big(PV.qbar),
    chosen: { 'contest-live': ['live-b'] }, rand: new Rand('record191-live'),
  });
  const liveJson = await r191.ballotJson({
    objectId: 'ballot-live', styleId: 'style-live', state: 'CAST', timestamp: 1763000000,
    manifestHash: big(PV.qbar), descriptionHash: big(PV.qbar),
    extendedBaseHash: big(PV.qbar),
    contests: r191.contestsFrom(encrypted),
  });
  const parsed = JSON.parse(liveJson);
  is('a ballot written from ballot.js output parses', 1, parsed.contests.length);
  // THE SEQUENCE ORDER TRAVELS FROM THE MANIFEST THROUGH THE PROOF TO THE
  // RECORD. encryptBallot used to bind the limit proof to the contest's
  // POSITION (0), while the record publishes its sequence_order (7) -- so a
  // third party recomputing the challenge from the record would have refused
  // every contest's limit proof, and the client's own self-check would have
  // passed because it used the same wrong number.
  is("the contest's published sequence_order is the manifest's", 7,
     parsed.contests[0].sequence_order);
  is('and the limit proof was taken under that same number', true,
     await verifyLimit(big(V.k), big(PV.qbar), 7,
                       encrypted[0].selections.map((s) => s.cipher),
                       encrypted[0].limitProof, 1));
  is('and NOT under the position it happens to sit at', false,
     await verifyLimit(big(V.k), big(PV.qbar), 0,
                       encrypted[0].selections.map((s) => s.cipher),
                       encrypted[0].limitProof, 1));
  is("the selections carry the manifest's sequence orders", '1,2',
     parsed.contests[0].ballot_selections.map((s) => s.sequence_order).join(','));
  threwSync('a manifest contest with no sequence_order is REFUSED',
            () => ballot.contests({
              contests: [{ object_id: 'x', votes_allowed: 1,
                           ballot_selections: [{ object_id: 'y', sequence_order: 1 }] }],
            }));
  threwSync('a manifest selection with no sequence_order is REFUSED',
            () => ballot.contests({
              contests: [{ object_id: 'x', votes_allowed: 1, sequence_order: 1,
                           ballot_selections: [{ object_id: 'y' }] }],
            }));
}


// ---- the cross-list guard, built in the browser ----------------------------
//
// THE STRONGEST CHECK AVAILABLE WITHOUT NONCES, and the missing nonces are the
// point: java-ballot-vectors.json carries the Java's real cross-list proof over
// a real ballot and NOT the nonces it was taken under, because a vectors file
// that carried them would carry the means to decrypt that ballot. So the proof
// cannot be reproduced here -- it is VERIFIED here, from the ciphertexts alone,
// which is exactly the work record/check/CrossListCheck does over a published
// record. If this client assembled a list's block differently, took the index
// from somewhere else, or built the guard the other way round, the Java's own
// proof would not verify. Nothing else in this file pins the ASSEMBLY.
{
  const ballot = await import('../src/ballot.js');
  const r191 = await import('../src/record191.js');
  const big = (h) => BigInt('0x' + h);

  // A manifest in the shape a client is served, from the vector's own ids.
  const vectorManifest = {
    contests: BALLOT_V.contests.map((c) => ({
      object_id: c.object_id,
      sequence_order: c.sequence_order,
      votes_allowed: c.range_limit,
      ballot_selections: c.selections.map((sel) => ({
        object_id: sel.object_id, sequence_order: sel.sequence_order,
      })),
    })),
  };
  const ciphersById = new Map();
  for (const c of BALLOT_V.contests) {
    for (const sel of c.selections) {
      ciphersById.set(sel.object_id,
        { pad: big(sel.ciphertext.pad), data: big(sel.ciphertext.data) });
    }
  }

  const blocks = ballot.listBlocks(vectorManifest);
  is('one list block in the vector ballot', 1, blocks.length);
  is('and it is list 0', 0, blocks[0].listIndex);
  is('guarded against its own list selection', 'selection-list-0', blocks[0].listSelectionId);
  is('over the par and pret of both candidates',
     'contest-cand-0-0-par,contest-cand-0-0-pret,contest-cand-0-1-par,contest-cand-0-1-pret',
     blocks[0].block.join(','));
  is("a manifest with no list ids has no blocks, so the ballot field has one part", 0,
     ballot.listBlocks({ contests: [{ object_id: 'q', sequence_order: 1, votes_allowed: 1,
       ballot_selections: [{ object_id: 'yes', sequence_order: 1 }] }] }).length);
  threwSync('candidate marks with no list selection to guard them are REFUSED',
            () => ballot.listBlocks({ contests: [{ object_id: 'c', sequence_order: 1,
              votes_allowed: 1,
              ballot_selections: [{ object_id: 'contest-cand-0-0-par', sequence_order: 1 }] }] }));

  const published = BALLOT_V.cross_list.map((l) => ({
    listIndex: l.list_index,
    challenges: l.proof.challenges.map(big),
    responses: l.proof.responses.map(big),
  }));
  is("THE JAVA'S OWN CROSS-LIST PROOF VERIFIES UNDER THIS CLIENT'S ASSEMBLY", '[]',
     JSON.stringify(await ballot.verifyCrossLists({
       k: big(BALLOT_V.election_key), extendedBaseHash: big(BALLOT_V.extended_base_hash),
       manifest: vectorManifest, ciphersById,
       bound: BALLOT_V.cross_list_bound, lists: published,
     })));
  // THE BLOCK'S ORDER DOES NOT MATTER, which is the claim listBlocks makes when
  // it sorts by sequence_order where the Java reads file order: the guard is a
  // product and the value a sum, so the SAME Java proof verifies over the
  // reversed block. If that were false, the two readers would disagree on every
  // open-list ballot.
  {
    const reversed = [...blocks[0].block].reverse().map((id) => ciphersById.get(id));
    const subject = guard(ciphersById.get('selection-list-0'), reversed);
    is('the Java proof verifies with the block in the other order', true,
       await verifyRange0to(SEPARATOR, big(BALLOT_V.election_key),
                            big(BALLOT_V.extended_base_hash), 0, subject, published[0],
                            BALLOT_V.cross_list_bound));
  }

  // AND IT MUST NOT VERIFY AGAINST A BALLOT THAT IS NOT THAT BALLOT: the guard
  // is recomputed from the ciphertexts, so moving one breaks it.
  const bentCiphers = new Map(ciphersById);
  bentCiphers.set('contest-cand-0-1-pret',
    { pad: ciphersById.get('contest-cand-0-1-pret').pad,
      data: eg.mulP(ciphersById.get('contest-cand-0-1-pret').data, eg.G) });
  is('and is REFUSED when one ciphertext of the block is moved', 1,
     (await ballot.verifyCrossLists({
       k: big(BALLOT_V.election_key), extendedBaseHash: big(BALLOT_V.extended_base_hash),
       manifest: vectorManifest, ciphersById: bentCiphers,
       bound: BALLOT_V.cross_list_bound, lists: published,
     })).length);
  is('and REFUSED at a published bound the block does not have', 1,
     (await ballot.verifyCrossLists({
       k: big(BALLOT_V.election_key), extendedBaseHash: big(BALLOT_V.extended_base_hash),
       manifest: vectorManifest, ciphersById,
       bound: BALLOT_V.cross_list_bound - 1, lists: published,
     })).length);
  is('and a block with no proof at all is a failure and not a pass', 1,
     (await ballot.verifyCrossLists({
       k: big(BALLOT_V.election_key), extendedBaseHash: big(BALLOT_V.extended_base_hash),
       manifest: vectorManifest, ciphersById,
       bound: BALLOT_V.cross_list_bound, lists: [],
     })).length);

  // ---- and the browser builds its own, over a ballot it encrypted ----------
  //
  // One list, two candidate slots, in the record's own naming. Two marks inside
  // the voted list is the honest case; the same mark with the list unvoted is
  // the violation the guard exists to catch.
  const openList = {
    contests: [
      { object_id: 'contest-lists', sequence_order: 1, votes_allowed: 1,
        ballot_selections: [
          { object_id: 'selection-list-0', sequence_order: 1 },
          { object_id: 'selection-blank', sequence_order: 2 },
        ] },
      { object_id: 'contest-cand-0-0', sequence_order: 2, votes_allowed: 1,
        ballot_selections: [
          { object_id: 'contest-cand-0-0-par', sequence_order: 1 },
          { object_id: 'contest-cand-0-0-pret', sequence_order: 2 },
        ] },
      { object_id: 'contest-cand-0-1', sequence_order: 3, votes_allowed: 1,
        ballot_selections: [
          { object_id: 'contest-cand-0-1-par', sequence_order: 1 },
          { object_id: 'contest-cand-0-1-pret', sequence_order: 2 },
        ] },
    ],
  };
  const bk2 = big(V.k);
  const bq2 = big(PV.qbar);
  const honest = {
    'contest-lists': ['selection-list-0'],
    'contest-cand-0-0': ['contest-cand-0-0-par'],
    'contest-cand-0-1': ['contest-cand-0-1-pret'],
  };
  const enc = await ballot.encryptBallot({
    manifest: openList, k: bk2, extendedBaseHash: bq2, chosen: honest,
    rand: new Rand('crosslist-honest'),
  });
  const built = await ballot.proveCrossLists({
    k: bk2, extendedBaseHash: bq2, manifest: openList, encryptedContests: enc,
    chosen: honest, rand: new Rand('crosslist-proof'),
  });
  is('the published bound is the block size', 4, built.bound);
  is('one proof, for list 0', '0', built.lists.map((l) => l.listIndex).join(','));
  is('with a branch per value in [0, n]', 5, built.lists[0].challenges.length);
  const ownCiphers = new Map();
  for (const c of enc) {
    for (const sel of c.selections) {
      ownCiphers.set(sel.id, sel.cipher);
    }
  }
  is("THE BROWSER'S OWN CROSS-LIST PROOF VERIFIES FROM THE CIPHERTEXTS ALONE", '[]',
     JSON.stringify(await ballot.verifyCrossLists({
       k: bk2, extendedBaseHash: bq2, manifest: openList, ciphersById: ownCiphers,
       bound: built.bound, lists: built.lists,
     })));
  // AND IT IS WRITABLE: the second framed part of a ballot field, in the bytes
  // the record publishes.
  const ownXl = r191.crossListJson({
    objectId: 'ballot-live', bound: built.bound, lists: built.lists,
  });
  const parsedXl = JSON.parse(ownXl);
  is('the written proof names the specification', 'docs/CROSS-LIST-PROOF.md 0.3.0',
     parsedXl.specification);
  is('and its list selection id', 'selection-list-0', parsedXl.lists[0].list_selection_id);
  is('and carries 2(n+1) scalars', 10,
     parsedXl.lists[0].challenges.length + parsedXl.lists[0].responses.length);

  // THE VIOLATION, REFUSED RATHER THAN CLAIMED AS ZERO. record/Generate's
  // --cross-list-violation path claims 0 on purpose to produce a wrong record;
  // a client doing that would prove something false about the voter's marks.
  const violating = {
    'contest-lists': ['selection-blank'],
    'contest-cand-0-0': ['contest-cand-0-0-par'],
  };
  const encBad = await ballot.encryptBallot({
    manifest: openList, k: bk2, extendedBaseHash: bq2, chosen: violating,
    rand: new Rand('crosslist-violating'),
  });
  await rejected('a candidate marked on a list this ballot does not vote for is REFUSED',
                 () => ballot.proveCrossLists({
                   k: bk2, extendedBaseHash: bq2, manifest: openList,
                   encryptedContests: encBad, chosen: violating,
                   rand: new Rand('crosslist-violating-proof'),
                 }));
  // A BLANK LIST VOTE WITH NO CANDIDATE MARKS IS HONEST and must still prove:
  // u = n*0 - 0 = 0, which is in range. Decision 35's declared blank.
  const blankOnly = { 'contest-lists': ['selection-blank'] };
  const encBlank = await ballot.encryptBallot({
    manifest: openList, k: bk2, extendedBaseHash: bq2, chosen: blankOnly,
    rand: new Rand('crosslist-blank'),
  });
  const blankProof = await ballot.proveCrossLists({
    k: bk2, extendedBaseHash: bq2, manifest: openList, encryptedContests: encBlank,
    chosen: blankOnly, rand: new Rand('crosslist-blank-proof'),
  });
  const blankCiphers = new Map();
  for (const c of encBlank) {
    for (const sel of c.selections) {
      blankCiphers.set(sel.id, sel.cipher);
    }
  }
  is('a declared blank proves too, at u = 0', '[]',
     JSON.stringify(await ballot.verifyCrossLists({
       k: bk2, extendedBaseHash: bq2, manifest: openList, ciphersById: blankCiphers,
       bound: blankProof.bound, lists: blankProof.lists,
     })));
  // And the empty case is one SHAPE and not a bare array, so a caller reading
  // .lists of it finds a list.
  const none = await ballot.proveCrossLists({
    k: bk2, extendedBaseHash: bq2,
    manifest: { contests: [{ object_id: 'q', sequence_order: 1, votes_allowed: 1,
      ballot_selections: [{ object_id: 'yes', sequence_order: 1 }] }] },
    encryptedContests: [], chosen: {},
  });
  is('no blocks returns {bound: 0, lists: []} rather than a bare array', '0 0',
     `${none.bound} ${none.lists.length}`);
}

console.log(`${checks} checks, ${failures} failures`);
process.exit(failures > 0 ? 1 : 0);
