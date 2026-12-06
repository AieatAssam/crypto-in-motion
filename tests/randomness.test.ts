import { generateKeyPairSync, randomBytes, randomInt, createPublicKey, verify } from 'node:crypto';
import { expect, test } from 'vitest';
import { times } from '../src/crypto/trust';
import { P256, P256_G, TOY, ecdsaFingerprint, ecdsaSignWith, ecdsaVerify } from '../src/crypto/signatures';
import {
  type DrbgCall,
  clockSession,
  drbgGenerate,
  drbgStart,
  drbgInstantiate,
  recoverFromRepeat,
  scalarFromBytes,
  searchClock,
  toBytes,
} from '../src/crypto/randomness';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, 'hex'));
const utf8 = (s: string) => new TextEncoder().encode(s);
const big = (b: string) => BigInt('0x' + Buffer.from(b, 'base64url').toString('hex'));

// ---------- 1. A generator stretched from a seed ----------

// NIST CAVP HMAC_DRBG.rsp, [SHA-256] [PredictionResistance = False] [EntropyInputLen = 256] [NonceLen = 128]
// [PersonalizationStringLen = 0] [AdditionalInputLen = 0] [ReturnedBitsLen = 1024], COUNT = 0 and 1 (no reseed).
// Compared with NIST's own file: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/drbgtestvectors.zip,
// drbgvectors_no_reseed.zip, HMAC_DRBG.rsp.
// CAVP procedure: instantiate, generate 1024 bits and discard, generate 1024 bits and compare.
const CAVP = [
  {
    entropy: 'ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488',
    nonce: '659ba96c601dc69fc902940805ec0ca8',
    out: 'e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8',
  },
  {
    entropy: '79737479ba4e7642a221fcfd1b820b134e9e3540a35bb48ffae29c20f5418ea3',
    nonce: '3593259c092bef4129bc2c6c9e19f343',
    out: 'cf5ad5984f9e43917aa9087380dac46e410ddc8a7731859c84e9d0f31bd43655b924159413e2293b17610f211e09f770f172b8fb693a35b85d3b9e5e63b1dc252ac0e115002e9bedfb4b5b6fd43f33b8e0eafb2d072e1a6fee1f159df9b51e6c8da737e60d5032dd30544ec51558c6f080bdbdab1de8a939e961e06b5f1aca37',
  },
];

test('HMAC_DRBG with SHA-256 matches the NIST CAVP vectors (counts 0 and 1, no reseed)', () => {
  for (const v of CAVP) {
    const s = drbgInstantiate(unhex(v.entropy), unhex(v.nonce));
    const first = drbgGenerate(s, 128);
    expect(hex(drbgGenerate(first.state, 128).out)).toBe(v.out);
  }
});

test('same seed, same output: two generators started from the same 32 bytes agree on every byte', () => {
  const seed = randomBytes(32);
  const a = drbgGenerate(drbgInstantiate(seed), 1000).out;
  expect(hex(drbgGenerate(drbgInstantiate(Uint8Array.from(seed)), 1000).out)).toBe(hex(a));
});

test('failure case: a seed that differs in one switch gives output that differs in about half the switches', () => {
  const seed = randomBytes(32);
  const flipped = Uint8Array.from(seed);
  flipped[0] ^= 1;
  const a = drbgGenerate(drbgInstantiate(seed), 128).out;
  const b = drbgGenerate(drbgInstantiate(flipped), 128).out;
  const differ = a.reduce((n, x, i) => n + [...(x ^ b[i]).toString(2)].filter((c) => c === '1').length, 0);
  expect(differ).toBeGreaterThan(400);
  expect(differ).toBeLessThan(624);
});

test('the generator keeps only K and V: instantiate makes 4 HMAC calls, a 64-byte request makes 2 outputs then 2 updates', () => {
  const calls: DrbgCall[] = [];
  const s = drbgInstantiate(utf8('seed'), undefined, undefined, (c) => calls.push(c));
  expect(calls.map((c) => c.made)).toEqual(['K', 'V', 'K', 'V']);
  expect([...drbgStart().K, ...drbgStart().V]).toEqual([...Array(32).fill(0), ...Array(32).fill(1)]);
  calls.length = 0;
  const g = drbgGenerate(s, 64, (c) => calls.push(c));
  expect(calls.map((c) => c.made)).toEqual(['V', 'V', 'K', 'V']);
  expect(hex(g.out)).toBe(hex(Uint8Array.from([...calls[0].value, ...calls[1].value])));
});

// ---------- 2. A repeated per-signature number ----------

test('toy curve: two signatures with the same k give the private number back, for every d and k tried', () => {
  const { C, G } = TOY;
  const [z1, z2] = [ecdsaFingerprint(C, utf8('Pay Bob 5')), ecdsaFingerprint(C, utf8('Pay Eve 9'))];
  expect(z1 % C.order).not.toBe(z2 % C.order);
  let recovered = 0;
  for (let d = 1n; d < C.order; d++)
    for (let k = 1n; k < C.order; k += 5n) {
      const a = ecdsaSignWith(C, G, d, z1, k);
      const b = ecdsaSignWith(C, G, d, z2, k);
      if (!a || !b) continue;
      expect(a.r).toBe(b.r);
      const rec = recoverFromRepeat(C.order, a.r, z1, a.s, z2, b.s);
      expect([rec.k, rec.d]).toEqual([k, d]);
      recovered++;
    }
  expect(recovered).toBeGreaterThan(1500);
});

test('full size P-256: two signatures that OpenSSL accepts, made with one repeated k, give the private number by school algebra', () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = privateKey.export({ format: 'jwk' });
  const d = big(jwk.d!);
  const Q = times(P256, d, P256_G);
  const k = scalarFromBytes(randomBytes(32), P256.order);
  const [m1, m2] = [utf8('Pay Bob 5'), utf8('Pay Eve 9')];
  const [z1, z2] = [ecdsaFingerprint(P256, m1), ecdsaFingerprint(P256, m2)];
  const a = ecdsaSignWith(P256, P256_G, d, z1, k)!;
  const b = ecdsaSignWith(P256, P256_G, d, z2, k)!;
  const pub = createPublicKey(privateKey);
  for (const [m, s] of [[m1, a], [m2, b]] as const) {
    const wire = Buffer.concat([toBytes(s.r, 32), toBytes(s.s, 32)]);
    expect(verify('sha256', m, { key: pub, dsaEncoding: 'ieee-p1363' }, wire)).toBe(true);
  }
  // What a listener sees: the two messages, the two signatures, and that r is the same in both.
  expect(a.r).toBe(b.r);
  const rec = recoverFromRepeat(P256.order, a.r, z1, a.s, z2, b.s);
  expect(rec.d).toBe(d);
  expect(times(P256, rec.d, P256_G)).toEqual(Q);
});

test('failure cases: different k values give a wrong answer, and equal fingerprints give no equation to solve', () => {
  const { C, G } = TOY;
  const a = ecdsaSignWith(C, G, 23n, 40n, 37n)!;
  const b = ecdsaSignWith(C, G, 23n, 41n, 38n)!;
  expect(recoverFromRepeat(C.order, a.r, 40n, a.s, 41n, b.s).d).not.toBe(23n);
  const c = ecdsaSignWith(C, G, 23n, 40n + C.order, 37n)!;
  expect(() => recoverFromRepeat(C.order, a.r, 40n, a.s, 40n + C.order, c.s)).toThrow();
  // At full size two different messages have the same fingerprint with chance about one in 2^256.
  expect(ecdsaVerify(C, G, times(C, 23n, G), 40n, a).ok).toBe(true);
});

// ---------- 3. A seed someone can guess ----------

test('clock-seeded generator: from the bytes sent in the open and a one-hour window, the search finds the second and the private key', () => {
  const t = 1_700_000_000 + randomInt(3600);
  const { sent, secret } = clockSession(t);
  const d = scalarFromBytes(secret, P256.order);
  const Q = times(P256, d, P256_G);
  const found = searchClock(sent, 1_700_000_000, 1_700_003_599);
  expect(found.second).toBe(t);
  expect(found.tries).toBe(t - 1_700_000_000 + 1);
  const again = scalarFromBytes(clockSession(found.second!).secret, P256.order);
  expect(times(P256, again, P256_G)).toEqual(Q);
});

test('failure case: outside the window the search finds nothing, and a fully random seed is not covered by any clock second', () => {
  const { sent } = clockSession(1_700_000_000);
  expect(searchClock(sent, 1_700_000_001, 1_700_000_100)).toEqual({ second: null, tries: 100 });
  const random = drbgGenerate(drbgInstantiate(randomBytes(32)), 32).out;
  expect(searchClock(random, 1_700_000_000, 1_700_000_100).second).toBeNull();
});

test('the seconds in a day and a year, and the size of a 32-byte seed, as stated on the page', () => {
  expect(24 * 60 * 60).toBe(86400);
  expect(365 * 86400).toBe(31_536_000);
  expect((2n ** 256n).toString().length).toBe(78);
});
