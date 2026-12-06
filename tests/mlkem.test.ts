import { createHash, randomBytes } from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { expect, test } from 'vitest';
import { sha3_256, sha3_512, shake128, shake256 } from '../src/crypto/keccak';
import { leftoverNoise, mlkem768, pkeDecrypt, pkeEncrypt, pkeKeygen, type Ring } from '../src/crypto/mlkem';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

test('Keccak: SHA-3 and SHAKE match OpenSSL on empty, short and multi-block input', () => {
  for (const len of [0, 3, 135, 136, 137, 1000]) {
    const m = randomBytes(len);
    expect(hex(sha3_256(m))).toBe(createHash('sha3-256').update(m).digest('hex'));
    expect(hex(sha3_512(m))).toBe(createHash('sha3-512').update(m).digest('hex'));
    expect(hex(shake128(m, 500))).toBe(createHash('shake128', { outputLength: 500 }).update(m).digest('hex'));
    expect(hex(shake256(m, 77))).toBe(createHash('shake256', { outputLength: 77 }).update(m).digest('hex'));
  }
});

test('Keccak: official FIPS 202 answer for the empty message', () => {
  expect(hex(sha3_256(new Uint8Array()))).toBe('a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
});

test('full size: ML-KEM-768 keys, ciphertexts and shared keys are byte-identical to an established library', () => {
  for (let i = 0; i < 3; i++) {
    const [d, z, m] = [randomBytes(32), randomBytes(32), randomBytes(32)];
    const ours = mlkem768.keygen(d, z);
    const theirs = ml_kem768.keygen(Buffer.concat([d, z]));
    expect(hex(ours.ek)).toBe(hex(theirs.publicKey));
    expect(hex(ours.dk)).toBe(hex(theirs.secretKey));
    const enc = mlkem768.encaps(ours.ek, m);
    const ref = ml_kem768.encapsulate(theirs.publicKey, m);
    expect(hex(enc.c)).toBe(hex(ref.cipherText));
    expect(hex(enc.key)).toBe(hex(ref.sharedSecret));
    expect(hex(mlkem768.decaps(ours.dk, enc.c))).toBe(hex(enc.key));
    // A tampered ciphertext gives an unrelated key, the same one the library gives.
    const bad = Uint8Array.from(enc.c);
    bad[5] ^= 1;
    expect(hex(mlkem768.decaps(ours.dk, bad))).not.toBe(hex(enc.key));
    expect(hex(mlkem768.decaps(ours.dk, bad))).toBe(hex(ml_kem768.decapsulate(bad, theirs.secretKey)));
  }
});

// The toy size on the page: one number per slot, a clock of 97.
const toy: Ring = { n: 1, q: 97 };
const A = [[[23], [61]], [[88], [5]]];
const s = [[1], [96]];
const e = [[1], [0]];
const r = [[96], [1]];
const e1 = [[0], [1]];

test('toy size: the same core functions round-trip both bit values', () => {
  const t = pkeKeygen(toy, A, s, e);
  for (const bit of [0, 1]) {
    const { u, v } = pkeEncrypt(toy, A, t, r, e1, [1], [bit]);
    expect(pkeDecrypt(toy, s, u, v).m).toEqual([bit]);
  }
});

test('decryption is right while leftover noise is under a quarter turn, and fails once it passes', () => {
  const t = pkeKeygen(toy, A, s, e);
  const seen = new Set<boolean>();
  for (let e2 = 0; e2 < toy.q; e2++) {
    const { u, v } = pkeEncrypt(toy, A, t, r, e1, [e2], [1]);
    const noise = Math.abs(leftoverNoise(toy, s, e, r, e1, [e2])[0]);
    const right = pkeDecrypt(toy, s, u, v).m[0] === 1;
    seen.add(right);
    // Half a turn of a 97-position clock is rounded to 49, so the edge sits within one position of a quarter turn.
    if (noise < toy.q / 4 - 1) expect(right, `noise ${noise}`).toBe(true);
    if (noise > toy.q / 4 + 1) expect(right, `noise ${noise}`).toBe(false);
  }
  expect(seen.size).toBe(2);
});
