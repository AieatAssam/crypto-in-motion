import { expect, test } from 'vitest';
import { chacha20 } from '../src/crypto/chacha';
import { dhPublic } from '../src/crypto/dh';
import { bitsOf, euclid, nudges, place, read, undoSearch } from '../src/crypto/maths';
import { ctr, xorBytes } from '../src/crypto/modes';
import { encrypt, gcd, isPrime, keygen, modinv, modpow } from '../src/crypto/rsa';
import { chapters } from '../src/journey';
import { dhClock } from '../src/scenes/exchange';
import { mathsDoubling, mathsEuclid, mathsNoise, mathsPowers, mathsRemainder, mathsSwap, mathsUndo, mathsXor } from '../src/scenes/maths';

const RSA = keygen(7n, 11n, 7n);
/** Multiply by `g` `times` times from 1, keeping only the remainder each time. */
const walk = (g: bigint, times: bigint, p: bigint) => {
  let at = 1n;
  for (let i = 0n; i < times; i++) at = (at * g) % p;
  return at;
};

test('maths.moment: the maths tab comes last and holds the eight lessons', () => {
  const last = chapters.at(-1)!;
  expect(last.id).toBe('maths');
  expect(last.scenes).toEqual([mathsRemainder, mathsPowers, mathsSwap, mathsEuclid, mathsUndo, mathsXor, mathsDoubling, mathsNoise]);
});

test('maths.remainder: 17 on a clock of 7 is 2 laps and 3 over, and every step adds up', () => {
  const steps = mathsRemainder.trace();
  expect(steps.at(-1)).toMatchObject({ counted: 17n, hours: 7n, laps: 2n, at: 3n });
  for (const s of steps) expect(s.laps * s.hours + s.at).toBe(s.counted);
});

test('maths.remainder.used, maths.powers.used: key agreement and RSA are walks that keep only the remainder', () => {
  expect(dhPublic(5n, 6n, 23n)).toBe(walk(5n, 6n, 23n));
  expect(encrypt(9n, RSA)).toBe(walk(9n, RSA.e, RSA.n));
});

test('maths.powers: the numbers stay on the clock and the walk on 7 returns to 1 after 6', () => {
  const steps = mathsPowers.trace();
  expect(steps.map((s) => s.at)).toEqual([3n, 2n, 6n, 4n, 5n, 1n]);
  for (const s of steps) expect(s.at < s.hours).toBe(true);
  for (const s of steps) expect(s.at).toBe(modpow(s.base, BigInt(s.times), s.hours));
});

test('maths.powers.loop: on every prime clock below 60 every walk returns to 1 in a count dividing one less than the hours', () => {
  for (let p = 2n; p < 60n; p++) {
    if (!isPrime(p)) continue;
    for (let a = 1n; a < p; a++) {
      let [at, count] = [a, 1n];
      for (; at !== 1n; at = (at * a) % p) count++;
      expect((p - 1n) % count, `${a} on ${p}`).toBe(0n);
    }
  }
});

test('maths.swap: rows first, columns first and all at once agree', () => {
  const end = mathsSwap.trace().at(-1)!;
  expect(end.a * end.b).toBe(12);
  expect(end.browser).toBe(end.server);
  for (let p = 2n; p < 30n; p++)
    for (let g = 1n; g < p; g++)
      for (let a = 1n; a < 6n; a++)
        for (let b = 1n; b < 6n; b++) {
          expect(modpow(modpow(g, b, p), a, p)).toBe(walk(g, a * b, p));
          expect(modpow(modpow(g, a, p), b, p)).toBe(walk(g, a * b, p));
        }
});

test('maths.swap.used: the key agreement scene uses a clock of 23, fives, 6 and 15', () => {
  expect(dhClock.trace()[0]).toMatchObject({ p: 23n, g: 5n, a: 6n, b: 15n });
});

test('maths.euclid: the method finds the largest common divisor of every pair up to 60', () => {
  for (let a = 1n; a <= 60n; a++)
    for (let b = 1n; b <= 60n; b++) {
      let best = 1n;
      for (let d = 1n; d <= a; d++) if (a % d === 0n && b % d === 0n) best = d;
      expect(euclid(a, b).at(-1)!.small).toBe(best);
    }
});

test('maths.euclid.one: the scene splits 60 and 7, which share no factor, and a partner exists only then', () => {
  expect(mathsEuclid.trace()[0]).toMatchObject({ big: RSA.phi, small: RSA.e });
  expect([RSA.phi, RSA.e]).toEqual([60n, 7n]);
  expect(mathsEuclid.trace().at(-1)!.small).toBe(1n);
  for (let e = 2n; e < 60n; e++) gcd(e, 60n) === 1n ? expect((e * modinv(e, 60n)) % 60n).toBe(1n) : expect(() => modinv(e, 60n)).toThrow();
});

test('maths.euclid.used: the slowest 617-digit pair takes fewer than three thousand divisions', () => {
  // Neighbouring Fibonacci numbers are the slowest case (Lame, 1844): every lot is a single one.
  let [a, b] = [1n, 1n];
  while ((a + b).toString().length <= 617) [a, b] = [b, a + b];
  expect([a, b].map((n) => n.toString().length)).toEqual([617, 617]);
  const steps = euclid(b, a);
  expect(steps.slice(0, -1).every((s) => s.lots === 1n)).toBe(true);
  expect(steps.length).toBeLessThan(3000);
  expect(RSA.n.toString().length < 617 && (2n ** 2047n).toString().length).toBe(617);
});

test('maths.undo.loop: on a clock of 77 every number is back on itself after 60 more multiplications', () => {
  expect([RSA.n, RSA.phi]).toEqual([77n, 60n]);
  for (let m = 0n; m < RSA.n; m++) expect(walk(m, RSA.phi, RSA.n) * m % RSA.n).toBe(m);
});

test('maths.undo.find, maths.undo.fast: the search tries 61, 121, 181 ... and ends on the private number', () => {
  const tries = mathsUndo.trace();
  expect(tries.map((t) => t.total)).toEqual([61n, 121n, 181n, 241n, 301n]);
  expect(tries.at(-1)!.d).toBe(modinv(RSA.e, RSA.phi));
  expect(RSA.e * RSA.d).toBe(5n * 60n + 1n);
  for (let m = 0n; m < RSA.n; m++) expect(walk(m, RSA.e * RSA.d, RSA.n)).toBe(m);
  for (let loop = 2n; loop < 80n; loop++)
    for (let e = 2n; e < 30n; e++) if (gcd(e, loop) === 1n) expect(undoSearch(e, loop).at(-1)!.total / e).toBe(modinv(e, loop));
});

test('maths.xor: flip where the key is 1, and flipping twice gives the message back', () => {
  const steps = mathsXor.trace();
  const { message, key, locked } = steps[7];
  expect([message.join(''), key.join('')]).toEqual(['01000001', '01101011']);
  expect(bitsOf(65)).toEqual(message);
  locked.forEach((bit, i) => expect(bit).toBe(key[i] ? 1 - message[i] : message[i]));
  expect(steps.at(-1)!.opened).toEqual(message);
  // A fair key switch makes the locked switch 0 once and 1 once, whatever the message switch.
  for (const m of [0, 1]) expect([m ^ 0, m ^ 1].sort()).toEqual([0, 1]);
  // Over all 256 keys, each locked switch of the scene's letter is 1 exactly half the time.
  const ones = Array(8).fill(0);
  for (let k = 0; k < 256; k++) bitsOf(65 ^ k).forEach((bit, i) => (ones[i] += bit));
  expect(ones).toEqual(Array(8).fill(128));
});

test('maths.xor.used: ChaCha20 and counter mode flip a row made from the key into the message', () => {
  const key = Array.from({ length: 32 }, (_, i) => i);
  const data = Array.from({ length: 80 }, (_, i) => (i * 7) & 255);
  const zeros = data.map(() => 0);
  const nonce = Array(12).fill(1);
  expect(chacha20(key, 1, nonce, data)).toEqual(xorBytes(data, chacha20(key, 1, nonce, zeros)));
  const counter = Array(16).fill(2);
  expect(ctr(key.slice(0, 16), counter, data)).toEqual(xorBytes(data, ctr(key.slice(0, 16), counter, zeros)));
});

test('maths.double: each switch doubles the settings, and 128 switches outlast ten thousand billion years', () => {
  const steps = mathsDoubling.trace();
  expect(steps.slice(0, 2).map((s) => s.settings)).toEqual([2n, 4n]);
  for (let i = 1; i < 7; i++) expect(steps[i].settings).toBe(2n * steps[i - 1].settings);
  const big = steps.find((s) => s.switches === 128)!;
  expect(big.digits).toBe(39);
  const perYear = 10n ** 18n * 31557600n;
  expect(big.settings / perYear).toBeGreaterThan(10n ** 13n);
});

test('maths.noise: nudges up to 831 either way are read correctly, 832 is not, and the last switch drawn is read wrongly', () => {
  const q = 3329;
  expect(place(1, q)).toBe(1665);
  for (const bit of [0, 1]) for (let e = -831; e <= 831; e++) expect(read(place(bit, q) + e, q)).toBe(bit);
  expect(read(place(1, q) + 832, q)).toBe(0);
  const steps = mathsNoise.trace().filter((s) => s.phase === 'read');
  expect(steps.map((s) => s.read === s.bit)).toEqual([true, true, true, true, false]);
  expect(steps.slice(0, 4).map((s) => s.nudge)).toEqual(nudges(4, q));
  expect(Math.abs(steps[4].nudge)).toBeGreaterThan(q / 4);
});
