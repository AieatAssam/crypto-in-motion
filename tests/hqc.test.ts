import { createCipheriv } from 'node:crypto';
import { expect, test } from 'vitest';
import * as hqc from '../src/crypto/hqc';
import { codeLength, decaps, decrypt, encaps, encrypt, HQC1, kemKeygen, keygen, leftover, pkeDecrypt, pkeEncrypt, pkeKeygen, primitivePrimeAbove, qcMul, rmDecode, rmEncode, rsDecode, rsEncode, rsGenerator, sampleToy, weight, xor, type Bits, type HqcParams } from '../src/crypto/hqc';
import { sha3_256, shake256 } from '../src/crypto/keccak';
import fixture from './fixtures/hqc1-kat.json';

// The toy on the page: rows of 37 switches, a code of 4 message bits written as 8 switches, 4 times over.
const P: HqcParams = { n: 37, m: 3, mult: 4, w: 2, wr: 2, we: 2 };
const msgOf = (i: number): Bits => [0, 1, 2, 3].map((b) => (i >> b) & 1);
const run = (seed: string, msg: Bits) => {
  const d = sampleToy(P, seed);
  const k = keygen(d.h, d.x, d.y);
  const c = encrypt(P, k.h, k.s, msg, d.r1, d.r2, d.e);
  return { d, k, c, out: decrypt(P, d.y, c.u, c.v), flips: leftover(P, d.x, d.y, d.r1, d.r2, d.e) };
};

test("n follows HQC's rule: 17669, 35851 and 57637 for the three published code lengths, and 37 for the toy's 32", () => {
  // HQC v5.1 Table 8: n1 times the duplicated Reed-Muller length (384 or 640 switches).
  expect(primitivePrimeAbove(46 * 384)).toBe(17669);
  expect(primitivePrimeAbove(56 * 640)).toBe(35851);
  expect(primitivePrimeAbove(90 * 640)).toBe(57637);
  expect(codeLength(P)).toBe(32);
  // The pattern for four choices is 8 switches, written 4 times over.
  const cw = rmEncode(P, [1, 0, 1, 1]);
  expect(cw.length).toBe(32);
  for (let c = 1; c < 4; c++) expect(cw.slice(8 * c, 8 * c + 8)).toEqual(cw.slice(0, 8));
  expect(primitivePrimeAbove(codeLength(P))).toBe(P.n);
});

test('multiplying rows is the same in either order and adds rotated copies', () => {
  const { h, y } = sampleToy(P, 'mul');
  expect(qcMul(h, y)).toEqual(qcMul(y, h));
  const one = Array(P.n).fill(0);
  one[3] = 1;
  expect(qcMul(h, one)).toEqual([...h.slice(-3), ...h.slice(0, -3)]);
});

test('toy: sampled secrets have exactly the stated number of switches on', () => {
  const d = sampleToy(P, 'weights');
  expect([d.x, d.y, d.r1, d.r2, d.e].map(weight)).toEqual([2, 2, 2, 2, 2]);
  expect(d.h.length).toBe(37);
  // s is x plus one rotated copy of h for each switch on in y.
  const copies = d.y.flatMap((b, j) => (b ? [[...d.h.slice(-j || d.h.length), ...d.h.slice(0, -j || d.h.length)]] : []));
  expect(keygen(d.h, d.x, d.y).s).toEqual(copies.reduce(xor, d.x));
});

test('what remains after taking away u·y is the codeword with exactly the leftover flips', () => {
  for (let i = 0; i < 200; i++) {
    const { c, out, flips } = run(`seed ${i}`, msgOf(i));
    expect(out.received).toEqual(xor(c.codeword, flips));
  }
});

test('toy: decryption gives the message back whenever the leftover flips number 7 or fewer', () => {
  let checked = 0;
  for (let i = 0; i < 1000; i++) {
    const { out, flips } = run(`seed ${i}`, msgOf(i));
    if (weight(flips) <= 7) {
      expect(out.msg, `seed ${i}`).toEqual(msgOf(i));
      checked++;
    }
  }
  expect(checked).toBeGreaterThan(300);
});

test('toy: with the stated weights some runs fail, and every failure had more than 7 flips', () => {
  let fails = 0;
  for (let i = 0; i < 1000; i++) {
    const { out, flips } = run(`seed ${i}`, msgOf(i));
    if (out.msg.join() !== msgOf(i).join()) {
      fails++;
      expect(weight(flips)).toBeGreaterThan(7);
    }
  }
  expect(fails).toBeGreaterThan(0);
  expect(fails).toBeLessThan(50);
});

test('the code corrects any 7 flipped switches', () => {
  // The decoder reads only how many copies of each column are on, so it is enough to try every way of
  // spreading 7 or fewer flips over the 8 columns (at most 4 per column): that covers every pattern.
  const spreads: number[][] = [[]];
  for (let col = 0; col < 8; col++) spreads.splice(0, spreads.length, ...spreads.flatMap((d) => [0, 1, 2, 3, 4].map((k) => [...d, k]).filter((x) => x.reduce((a, b) => a + b, 0) <= 7)));
  expect(spreads.length).toBeGreaterThan(5000);
  for (let m = 0; m < 16; m++) {
    const cw = rmEncode(P, msgOf(m));
    for (const d of spreads) {
      const word = [...cw];
      d.forEach((k, col) => {
        for (let c = 0; c < k; c++) word[c * 8 + col] ^= 1;
      });
      expect(rmDecode(P, word).msg).toEqual(msgOf(m));
    }
  }
});

test('too many errors: flipping 9 of the 16 switches where two codewords differ decodes to the wrong message', () => {
  for (let m = 0; m < 16; m++) {
    const [a, b] = [rmEncode(P, msgOf(m)), rmEncode(P, msgOf(m ^ 1 ^ 2))];
    const differ = a.flatMap((v, i) => (v !== b[i] ? [i] : []));
    expect(differ.length).toBe(16);
    const word = [...a];
    for (const i of differ.slice(0, 9)) word[i] ^= 1;
    expect(rmDecode(P, word).msg).toEqual(msgOf(m ^ 1 ^ 2));
  }
});

test('at toy size the secret y is found by trying every pair of positions', () => {
  const d = sampleToy(P, 'seed 1');
  const { h, s } = keygen(d.h, d.x, d.y);
  const found: Bits[] = [];
  for (let i = 0; i < P.n; i++)
    for (let j = i + 1; j < P.n; j++) {
      const guess = Array.from({ length: P.n }, (_, k) => (k === i || k === j ? 1 : 0));
      if (weight(xor(s, qcMul(h, guess))) === P.w) found.push(guess);
    }
  expect(found).toContainEqual(d.y);
});

// A row turned round by j places, built without qcMul, so the tests below check qcMul's use rather than reuse it.
const turn = (a: Bits, j: number) => a.map((_, i) => a[(i - j + a.length) % a.length]);
const times = (a: Bits, b: Bits) => b.flatMap((bit, j) => (bit ? [turn(a, j)] : [])).reduce(xor, Array(a.length).fill(0));

test('the key: s is x plus a copy of h turned round by each switch on in y', () => {
  for (let i = 0; i < 50; i++) {
    const d = sampleToy(P, `key ${i}`);
    expect(keygen(d.h, d.x, d.y).s).toEqual(xor(d.x, times(d.h, d.y)));
  }
});

test('the pattern: for each of the 16 choices it is one block of 8 switches written 4 times', () => {
  for (let m = 0; m < 16; m++) {
    const cw = rmEncode(P, msgOf(m));
    expect(cw.length).toBe(32);
    for (let c = 1; c < 4; c++) expect(cw.slice(8 * c, 8 * c + 8)).toEqual(cw.slice(0, 8));
  }
});

test('the sent rows: u is r1 plus h times r2, and v is the pattern plus s times r2 plus e, cut to the pattern length', () => {
  for (let i = 0; i < 50; i++) {
    const d = sampleToy(P, `send ${i}`);
    const { s } = keygen(d.h, d.x, d.y);
    const c = encrypt(P, d.h, s, msgOf(i), d.r1, d.r2, d.e);
    expect(c.codeword).toEqual(rmEncode(P, msgOf(i)));
    expect(c.u).toEqual(xor(d.r1, times(d.h, d.r2)));
    expect(c.v).toEqual(xor(c.codeword, xor(times(s, d.r2), d.e).slice(0, 32)));
  }
});

test("the toy's shape: one inner pattern of 8 switches written 4 times, no outer code, and opening gives the four choices, not a shared key", () => {
  expect(P.n1).toBeUndefined();
  expect(codeLength(P)).toBe(2 ** P.m * P.mult);
  const { out } = run('the shape', [1, 0, 1, 1]);
  expect(Object.keys(out).sort()).toEqual(['msg', 'received', 'scores', 'sums', 'uy']);
  expect(out.msg).toEqual([1, 0, 1, 1]);
  expect(out.sums.length).toBe(8);
  // The toy run uses the row functions and HQC-PKE only; the KEM functions take the outer code's byte sizes and are run at HQC-1 below.
  expect(Object.keys(hqc).sort()).toEqual(['HQC1', 'bitsToBytes', 'bytesToBits', 'codeLength', 'decaps', 'decrypt', 'encaps', 'encrypt', 'gfMul', 'kemKeygen', 'keygen', 'leftover', 'pkeDecrypt', 'pkeEncrypt', 'pkeKeygen', 'primitivePrimeAbove', 'qcMul', 'rmDecode', 'rmEncode', 'rsDecode', 'rsEncode', 'rsGenerator', 'sampleFixedWeight', 'sampleFixedWeightUniform', 'sampleToy', 'sampleVect', 'truncate', 'weight', 'xor']);
});

// ---------- HQC-1 at full size ----------

// Official known-answer values from the HQC team's reference package, tag v5.1.0 (commit 06567ccbad10580d78dd7863b15d23f41076d57f),
// https://gitlab.com/pqc-hqc/hqc/-/archive/v5.1.0/hqc-v5.1.0.tar.gz, which matches HQC specification v5.1:
//   kat: https://gitlab.com/pqc-hqc/hqc/-/raw/v5.1.0/kats/ref/hqc-1/PQCkemKAT_32.rsp, entries count = 0 to 4 (seed, pk, sk, ct, ss copied unchanged).
//   rs:  https://gitlab.com/pqc-hqc/hqc/-/raw/v5.1.0/kats/rs/hqc-1/rs.tv, the first 3 samples of each of its 8 scenarios.
// @noble/post-quantum 0.7.1 has no HQC, so there is no library cross-check.
const h2b = (s: string) => Uint8Array.from(Buffer.from(s, 'hex'));
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex').toUpperCase();

/**
 * The randomness the KAT program used: NIST's AES-256 CTR_DRBG (lib/nist-rng/rng.c in the package), started from each
 * entry's 48-byte seed. Each call encrypts a counter V for each 16 bytes, then refreshes the key and V.
 */
function nistDrbg(seed: Uint8Array) {
  let [key, v] = [Buffer.alloc(32), Buffer.alloc(16)];
  const block = () => {
    for (let j = 15; j >= 0; j--) if (++v[j] !== 256) break;
    const c = createCipheriv('aes-256-ecb', key, null).setAutoPadding(false);
    return c.update(v);
  };
  const update = (data?: Uint8Array) => {
    const t = Buffer.concat([block(), block(), block()]);
    if (data) t.forEach((_, i) => (t[i] ^= data[i]));
    [key, v] = [t.subarray(0, 32), Buffer.from(t.subarray(32))];
  };
  update(seed);
  return (n: number) => {
    const out = Buffer.concat(Array.from({ length: Math.ceil(n / 16) }, block)).subarray(0, n);
    update();
    return Uint8Array.from(out);
  };
}

test('full size: HQC-1 keygen, encaps and decaps match the official known-answer values byte for byte (5 entries)', () => {
  for (const k of fixture.kat) {
    // The KAT program asks for 32 bytes for keygen, then 16 for the message and 16 for the salt, in three calls.
    const rb = nistDrbg(h2b(k.seed));
    const { ek, dk } = kemKeygen(HQC1, rb(32));
    expect(hex(ek), `count ${k.count} pk`).toBe(k.pk);
    expect(hex(dk), `count ${k.count} sk`).toBe(k.sk);
    const { key, c } = encaps(HQC1, ek, rb(16), rb(16));
    expect(hex(c), `count ${k.count} ct`).toBe(k.ct);
    expect(hex(key), `count ${k.count} ss`).toBe(k.ss);
    expect(hex(decaps(HQC1, h2b(k.sk), h2b(k.ct))), `count ${k.count} decaps`).toBe(k.ss);
  }
  // Sizes from spec Table 9.
  const k = fixture.kat[0];
  expect([k.pk, k.sk, k.ct, k.ss].map((s) => s.length / 2)).toEqual([2241, 32, 4433, 32]);
});

test('full size: a changed ciphertext gives a different key, the one implicit rejection specifies: J(H(pk) || sigma || ciphertext)', () => {
  const k = fixture.kat[0];
  const [ek, dk, ct] = [h2b(k.pk), h2b(k.sk), h2b(k.ct)];
  const sigma = shake256(Uint8Array.from([...dk, 16]), 48).slice(32);
  const Hpk = sha3_256(Uint8Array.from([...ek, 1]));
  // A byte of u, a byte of v, a byte of the salt, and a padding bit above switch n in u's last byte (2209 bytes of u).
  for (const [at, bit] of [[0, 1], [100, 0x10], [2209 + 50, 4], [4433 - 1, 0x80], [2208, 0x80]]) {
    const bad = Uint8Array.from(ct);
    bad[at] ^= bit;
    const got = hex(decaps(HQC1, dk, bad));
    expect(got, `byte ${at}`).not.toBe(k.ss);
    expect(got, `byte ${at}`).toBe(hex(sha3_256(Uint8Array.from([...Hpk, ...sigma, ...bad, 3]))));
  }
  // A different key opens to a different shared key too.
  expect(hex(decaps(HQC1, h2b(fixture.kat[1].sk), ct))).not.toBe(k.ss);
});

test('full size: the outer Reed-Solomon code matches the official vectors, including words with more than 15 wrong bytes', () => {
  // The generator polynomial printed in spec section 3.5.2, rebuilt from alpha = 3.
  expect(rsGenerator(HQC1)).toEqual([74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87, 113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1]);
  expect(new Set(fixture.rs.map((v) => v.scenario)).size).toBe(8);
  for (const v of fixture.rs) {
    expect(hex(rsEncode(HQC1, h2b(v.message))), v.scenario).toBe(v.codeword.toUpperCase());
    expect(hex(rsDecode(HQC1, h2b(v.corrupted))), v.scenario).toBe(v.decoded.toUpperCase());
  }
  // Any 15 wrong bytes anywhere are repaired.
  const msg = Uint8Array.from({ length: 16 }, (_, i) => 7 * i + 1);
  const cw = rsEncode(HQC1, msg);
  for (let start = 0; start < 46; start += 5) {
    const bad = Uint8Array.from(cw);
    for (let i = 0; i < 15; i++) bad[(start + 3 * i) % 46] ^= 1 + i;
    expect([...rsDecode(HQC1, bad)]).toEqual([...msg]);
  }
});

test('full size: HQC-PKE opens what it sealed: the two codes repair the thousands of flips a real encryption leaves', () => {
  const k = fixture.kat[2];
  const { ek, dk } = pkeKeygen(HQC1, h2b(k.seed).slice(0, 32));
  const m = Uint8Array.from({ length: 16 }, (_, i) => i * 17);
  const c = pkeEncrypt(HQC1, ek, m, h2b(k.seed).slice(16, 48));
  expect(c.length).toBe(2209 + 2208);
  expect([...pkeDecrypt(HQC1, dk, c)]).toEqual([...m]);
  // 46 bytes, each a block of 128 switches written 3 times: 17664 switches, cut from rows of 17669.
  expect(codeLength(HQC1)).toBe(17664);
  expect(primitivePrimeAbove(codeLength(HQC1))).toBe(HQC1.n);
});
