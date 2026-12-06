import { expect, test } from 'vitest';
import * as hqc from '../src/crypto/hqc';
import { codeLength, decrypt, encrypt, keygen, leftover, primitivePrimeAbove, qcMul, rmDecode, rmEncode, sampleToy, weight, xor, type Bits, type HqcParams } from '../src/crypto/hqc';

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

test("the model's shape: one inner pattern of 8 switches written 4 times, no outer code, and opening gives the four choices, not a shared key", () => {
  expect(codeLength(P)).toBe(2 ** P.m * P.mult);
  const { out } = run('shape', [1, 0, 1, 1]);
  expect(Object.keys(out).sort()).toEqual(['msg', 'peak', 'received', 'scores', 'sums', 'uy']);
  expect(out.msg).toEqual([1, 0, 1, 1]);
  // Everything the module offers: the row arithmetic, the Reed-Muller pattern and HQC-PKE. Nothing derives a shared key.
  expect(Object.keys(hqc).sort()).toEqual(['codeLength', 'decrypt', 'encrypt', 'keygen', 'leftover', 'primitivePrimeAbove', 'qcMul', 'rmDecode', 'rmEncode', 'sampleToy', 'truncate', 'weight', 'xor']);
});
