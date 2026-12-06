import { constants, generateKeyPairSync, privateDecrypt, publicEncrypt, randomBytes } from 'node:crypto';
import { expect, test } from 'vitest';
import { decrypt, encrypt, factorsFromLoop, keygen, loopLength, longMultiply, modpow, semiprime, trialDivide } from '../src/crypto/rsa';

const big = (b: Buffer | string) => BigInt('0x' + (typeof b === 'string' ? Buffer.from(b, 'base64url') : b).toString('hex'));
const bytes = (n: bigint, len: number) => Buffer.from(n.toString(16).padStart(len * 2, '0'), 'hex');

test('toy size: multiplying gives the rectangle, and the round trip returns every message', () => {
  const k = keygen(7n, 11n, 7n);
  expect(k.n).toBe(77n);
  expect(k.phi).toBe(60n);
  // The two key numbers are partners: their product leaves one over in rows of phi.
  expect((k.e * k.d) % k.phi).toBe(1n);
  for (let m = 0n; m < k.n; m++) expect(decrypt(encrypt(m, k), k)).toBe(m);
});

test('full size: 2048-bit keys from OpenSSL give the same results through the same code', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = privateKey.export({ format: 'jwk' });
  const k = keygen(big(jwk.p!), big(jwk.q!), big(jwk.e!));
  expect(k.n).toBe(big(jwk.n!));
  // Real sizes stated on the page: primes of about 309 digits, a product of about 617.
  expect([616, 617]).toContain(k.n.toString().length);
  expect([308, 309]).toContain(k.p.toString().length);
  const m = randomBytes(255);
  const pad = { padding: constants.RSA_NO_PADDING };
  // Our encryption equals OpenSSL's, and each side decrypts the other's output.
  const theirs = publicEncrypt({ key: publicKey, ...pad }, bytes(big(m), 256));
  expect(encrypt(big(m), k)).toBe(big(theirs));
  expect(decrypt(big(theirs), k)).toBe(big(m));
  expect(big(privateDecrypt({ key: privateKey, ...pad }, bytes(encrypt(big(m), k), 256)))).toBe(big(m));
  // OpenSSL's own private exponent also undoes our encryption.
  expect(modpow(encrypt(big(m), k), big(jwk.d!), k.n)).toBe(big(m));
});

test('failure case: a wrong private number does not return the message', () => {
  const k = keygen(7n, 11n, 7n);
  expect(decrypt(encrypt(5n, k), { n: k.n, d: k.d + 1n })).not.toBe(5n);
});

test('without padding the same message always encrypts to the same number', () => {
  const k = keygen(61n, 53n, 17n);
  expect(encrypt(42n, k)).toBe(encrypt(42n, k));
});

test('trial division finds the width with nothing left over, and every earlier width leaves a remainder', () => {
  const { attempts, width, rows, tried } = trialDivide(77n);
  expect([width, rows]).toEqual([7n, 11n]);
  expect(tried).toBe(6);
  expect(attempts.map((a) => a.width)).toEqual([2n, 3n, 4n, 5n, 6n, 7n]);
  expect(attempts.slice(0, -1).every((a) => a.leftover > 0n)).toBe(true);
  for (const a of attempts) expect(a.width * a.rows + a.leftover).toBe(77n);
});

test('trial division grows about tenfold for every two more digits, up to the twelve-digit run shown on the page', () => {
  const tried = [4, 6, 8, 10, 12].map((d) => trialDivide(semiprime(d).n, 0).tried);
  for (let i = 1; i < tried.length; i++) {
    expect(tried[i] / tried[i - 1]).toBeGreaterThan(8);
    expect(tried[i] / tried[i - 1]).toBeLessThan(12);
  }
});

test('the loop length gives the factors (the classical half of Shor)', () => {
  const r = loopLength(2n, 77n);
  expect(modpow(2n, r, 77n)).toBe(1n);
  expect(factorsFromLoop(2n, r, 77n)!.sort()).toEqual([11n, 7n]);
});

test('long multiplication rebuilds the number digit by digit, one product per pair of digits', () => {
  for (const d of [2, 6, 12]) {
    const { p, q, n } = semiprime(d);
    expect(longMultiply(p, q)).toEqual({ product: n, products: (d / 2) ** 2 });
  }
  expect(longMultiply(7n, 11n).product).toBe(keygen(7n, 11n, 7n).n);
});
