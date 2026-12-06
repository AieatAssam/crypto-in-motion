import { createHash, randomBytes } from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { expect, test } from 'vitest';
import { modinv } from '../src/crypto/rsa';
import { sha3_256, sha3_512, shake128, shake256 } from '../src/crypto/keccak';
import { leftoverNoise, centred, half, mlkem768, pkeDecrypt, pkeEncrypt, pkeKeygen, sampleToy, type Ring } from '../src/crypto/mlkem';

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

test('toy size with drawn randomness: every seed round-trips both bit values, and leftover noise stays under a quarter turn', () => {
  for (let i = 0; i < 200; i++) {
    const d = sampleToy(toy, 2, 2, `seed ${i}`);
    const t = pkeKeygen(toy, d.A, d.s, d.e);
    expect(Math.abs(leftoverNoise(toy, d.s, d.e, d.r, d.e1, d.e2)[0])).toBeLessThan(toy.q / 4 - 1);
    for (const bit of [0, 1]) {
      const { u, v } = pkeEncrypt(toy, d.A, t, d.r, d.e1, d.e2, [bit]);
      expect(pkeDecrypt(toy, d.s, u, v).m).toEqual([bit]);
    }
  }
});

test('at toy size the secret is easy to find by trying every small list', () => {
  const d = sampleToy(toy, 2, 2, 'seed 1');
  const t = pkeKeygen(toy, d.A, d.s, d.e);
  const fits: number[][] = [];
  for (let a = -2; a <= 2; a++)
    for (let b = -2; b <= 2; b++) {
      const guess = pkeKeygen(toy, d.A, [[a], [b]], [[0], [0]]);
      if (guess.every((g, i) => Math.abs(centred(g[0] - t[i][0], toy.q)) <= 2)) fits.push([a, b]);
    }
  expect(fits).toContainEqual(d.s.map((x) => centred(x[0], toy.q)));
});

test('for the seed the page draws, trying every small secret finds exactly one fit, the real secret', () => {
  const d = sampleToy(toy, 2, 2, 'page 287');
  const t = pkeKeygen(toy, d.A, d.s, d.e);
  const fits: number[][] = [];
  for (let a = -2; a <= 2; a++)
    for (let b = -2; b <= 2; b++) {
      const guess = pkeKeygen(toy, d.A, [[a], [b]], [[0], [0]]);
      if (guess.every((g, i) => Math.abs(centred(g[0] - t[i][0], toy.q)) <= 2)) fits.push([a, b]);
    }
  expect(fits).toEqual([d.s.map((x) => centred(x[0], toy.q))]);
});

test('the real ciphertext rounds each number to 10 or 4 binary digits instead of 12, which the page leaves out', () => {
  const k = mlkem768.keygen(randomBytes(32), randomBytes(32));
  const { c } = mlkem768.encaps(k.ek, randomBytes(32));
  // Three slots of 256 numbers at 10 digits, then one slot of 256 at 4 digits.
  expect(c.length).toBe(1088);
  expect(c.length).toBe((3 * 256 * 10) / 8 + (256 * 4) / 8);
  expect(c.length).toBeLessThan((4 * 256 * 12) / 8);
});

test('the real sizes: 256 numbers per slot on a clock of 3329, a 32-byte message and a 32-byte key', () => {
  const k = mlkem768.keygen(randomBytes(32), randomBytes(32));
  expect(k.ek.length).toBe(3 * 256 * 12 / 8 + 32);
  expect(mlkem768.encaps(k.ek, randomBytes(32)).key.length).toBe(32);
});

test('what remains after taking away the secret share is the half turn (or nothing) plus exactly the leftover errors', () => {
  for (let i = 0; i < 100; i++) {
    const d = sampleToy(toy, 2, 2, `seed ${i}`);
    const t = pkeKeygen(toy, d.A, d.s, d.e);
    for (const bit of [0, 1]) {
      const { u, v } = pkeEncrypt(toy, d.A, t, d.r, d.e1, d.e2, [bit]);
      const { w } = pkeDecrypt(toy, d.s, u, v);
      expect(centred(w[0] - bit * half(toy), toy.q)).toBe(leftoverNoise(toy, d.s, d.e, d.r, d.e1, d.e2)[0]);
    }
  }
});

test('without the errors, school algebra gives the secret back from the public totals', () => {
  let solved = 0;
  for (let i = 0; i < 50; i++) {
    const d = sampleToy(toy, 2, 2, `seed ${i}`);
    const [[a, b], [c, e]] = d.A.map((row) => row.map((x) => BigInt(x[0])));
    const q = BigInt(toy.q);
    const det = (((a * e - b * c) % q) + q) % q;
    if (det === 0n) continue;
    const [t0, t1] = pkeKeygen(toy, d.A, d.s, [[0], [0]]).map((x) => BigInt(x[0]));
    const inv = modinv(det, q);
    const s0 = (((t0 * e - b * t1) * inv) % q + q) % q;
    const s1 = (((a * t1 - c * t0) * inv) % q + q) % q;
    expect([Number(s0), Number(s1)]).toEqual([d.s[0][0], d.s[1][0]]);
    solved++;
  }
  expect(solved).toBeGreaterThan(40);
});
