import { createHash, randomBytes } from 'node:crypto';
import { expect, test } from 'vitest';
import { H0, K, PRIMES, sha256 } from '../src/crypto/sha2';
import { P_SEEDS, TOY_P, TOY_W, addPoints, dualEc, isProbablePrime, lift, makeQ, offsetsTried, predictNext, seedFromClock, times } from '../src/crypto/trust';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

test('SHA-256 with constants computed from prime roots matches the official answer and OpenSSL', () => {
  expect(hex(sha256(new TextEncoder().encode('abc')))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  for (const len of [0, 55, 56, 64, 119, 1000]) {
    const m = randomBytes(len);
    expect(hex(sha256(m))).toBe(createHash('sha256').update(m).digest('hex'));
  }
});

test('the first constants are the values printed in FIPS 180-4', () => {
  expect(PRIMES.slice(0, 4)).toEqual([2n, 3n, 5n, 7n]);
  expect(K.slice(0, 4).map((k) => k.toString(16))).toEqual(['428a2f98', '71374491', 'b5c0fbcf', 'e9b5dba5']);
  expect(H0[0].toString(16)).toBe('6a09e667');
  expect(K.length).toBe(64);
  // The last one too, and all 64 are in use: SHA-256 above only matches OpenSSL if every constant is right.
  expect(K[63].toString(16)).toBe('c67178f2');
});

test('all five published P-curve seeds come out of lrand48 started from the reported clock times', () => {
  for (const [name, { seed, time, candidate }] of Object.entries(P_SEEDS)) {
    expect(seedFromClock(Date.parse(time) / 1000, candidate), name).toBe(seed);
  }
});

test('failure case: one second earlier, or the neighbouring candidate, gives a different seed', () => {
  const { seed, time, candidate } = P_SEEDS['P-256'];
  const t = Date.parse(time) / 1000;
  expect(seedFromClock(t - 1, candidate)).not.toBe(seed);
  expect(seedFromClock(t, candidate + 1)).not.toBe(seed);
});

test('counting down from 2^255, the first prime is at offset 19, and 2^255 - 19 is the Curve25519 clock', () => {
  const tried = offsetsTried(255);
  expect(tried.at(-1)).toEqual({ offset: 19, prime: true });
  expect(tried.slice(0, -1).every((t) => !t.prime)).toBe(true);
  expect(isProbablePrime(2n ** 127n - 1n)).toBe(true);
  expect(isProbablePrime(2n ** 127n - 3n)).toBe(false);
});

test('toy curve: the stated number of points, and P generates all of them', () => {
  let count = 1;
  for (let x = 0n; x < TOY_W.p; x++) {
    const P = lift(TOY_W, x);
    if (P) count += P[1] === 0n ? 1 : 2;
  }
  expect(BigInt(count)).toBe(TOY_W.order);
  expect(times(TOY_W, TOY_W.order, TOY_P)).toBeNull();
  expect(addPoints(TOY_W, TOY_P, times(TOY_W, TOY_W.order - 1n, TOY_P))).toBeNull();
});

test('toy Dual_EC: whoever knows d predicts every later output from a single output, for every seed and every d', () => {
  for (let d = 2n; d < 20n; d++) {
    const Q = makeQ(TOY_W, TOY_P, d);
    expect(times(TOY_W, d, Q)).toEqual(TOY_P);
    for (let seed = 1n; seed < 40n; seed++) {
      const real = dualEc(TOY_W, TOY_P, Q, seed, 6);
      expect(predictNext(TOY_W, TOY_P, Q, d, real[0].output, 5)).toEqual(real.slice(1));
    }
  }
});

test('toy Dual_EC failure case: the wrong d predicts wrongly', () => {
  const Q = makeQ(TOY_W, TOY_P, 7n);
  const real = dualEc(TOY_W, TOY_P, Q, 5n, 6);
  expect(predictNext(TOY_W, TOY_P, Q, 8n, real[0].output, 5)).not.toEqual(real.slice(1));
});
