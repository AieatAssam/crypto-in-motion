import { createHash, randomBytes } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { expect, test } from 'vitest';
import { centred } from '../src/crypto/mlkem';
import { shake256 } from '../src/crypto/keccak';
import { biggest, highBits, keygen, keygenCore, limits, ML_DSA_65, sampleInBall, sign, signCore, sizes, TOY, verify, verifyDetail, type Attempt } from '../src/crypto/mldsa';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const text = (s: string) => new TextEncoder().encode(s);

test('full size: ML-DSA-65 public key matches the official NIST ACVP keyGen vector (tgId 2, tcId 26)', () => {
  // https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
  const seed = Buffer.from('89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7', 'hex');
  const pk = hex(keygen(ML_DSA_65, seed).pk).toUpperCase();
  expect(pk.startsWith('27E3AEB52F14AB40D7C3650E4958D93AB6258114C62E0F434F48D5EC942AE99D74E1FA22095F02CEA057D9CA55C11B41DAC0652CDBF1517A26C1B8E3239FA')).toBe(true);
  // The whole 1952-byte key, by its SHA-256, taken from the vector file itself.
  expect(createHash('sha256').update(Buffer.from(pk, 'hex')).digest('hex')).toBe('2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7');
  expect(pk).toBe(hex(ml_dsa65.keygen(seed).publicKey).toUpperCase());
});

test('full size: ML-DSA-65 keys and deterministic signatures are byte-identical to an established library, and both verify each other', () => {
  for (let i = 0; i < 2; i++) {
    const seed = new Uint8Array(32).fill(i + 1);
    const msg = text(`fixed message ${i}`);
    const ours = keygen(ML_DSA_65, seed);
    const theirs = ml_dsa65.keygen(seed);
    expect(hex(ours.pk)).toBe(hex(theirs.publicKey));
    expect(hex(ours.sk)).toBe(hex(theirs.secretKey));
    const sig = sign(ML_DSA_65, ours.sk, msg).sig;
    expect(hex(sig)).toBe(hex(ml_dsa65.sign(msg, theirs.secretKey, { extraEntropy: false })));
    expect(verify(ML_DSA_65, ours.pk, msg, sig)).toBe(true);
    // A hedged signature from the library (fresh randomness) also verifies with our code.
    expect(verify(ML_DSA_65, ours.pk, msg, ml_dsa65.sign(msg, theirs.secretKey))).toBe(true);
  }
});

test('full size: verification fails on a changed message, a changed signature byte and a different key', () => {
  const { pk, sk } = keygen(ML_DSA_65, randomBytes(32));
  const msg = text('pay 10 to Bob');
  const sig = sign(ML_DSA_65, sk, msg).sig;
  expect(verify(ML_DSA_65, pk, text('pay 99 to Bob'), sig)).toBe(false);
  for (const at of [0, 100, 3000]) {
    const bad = Uint8Array.from(sig);
    bad[at] ^= 1;
    expect(verify(ML_DSA_65, pk, msg, bad)).toBe(false);
  }
  expect(verify(ML_DSA_65, keygen(ML_DSA_65, randomBytes(32)).pk, msg, sig)).toBe(false);
});

test('the real sizes: ML-DSA-65 has 256 numbers per slot on a clock of 8380417, a 1952-byte public key and a 3309-byte signature', () => {
  expect(ML_DSA_65.n).toBe(256);
  expect(ML_DSA_65.q).toBe(8380417);
  expect(sizes(ML_DSA_65)).toEqual({ pk: 1952, sk: 4032, sig: 3309 });
  expect(ml_dsa65.lengths.signature).toBe(3309);
});

test('the real grid and challenge: six rows by five columns, 49 of 256 places set to plus or minus one (a choice count 68 digits long), 13 low binary digits dropped', () => {
  expect([ML_DSA_65.k, ML_DSA_65.l, ML_DSA_65.tau, ML_DSA_65.d]).toEqual([6, 5, 49, 13]);
  let choose = 1n;
  for (let i = 0n; i < 49n; i++) choose = (choose * (256n - i)) / (i + 1n);
  expect(String(choose * 2n ** 49n).length).toBe(68);
  // Every challenge drawn has exactly 49 places set.
  const c = sampleInBall(ML_DSA_65, new Uint8Array(48));
  expect(c.filter((x) => x !== 0).length).toBe(49);
  expect(c.every((x) => x === 0 || x === 1 || x === ML_DSA_65.q - 1)).toBe(true);
});

test('full size signing throws answers away too: across 20 messages some signatures needed more than one try', () => {
  const { sk } = keygen(ML_DSA_65, new Uint8Array(32));
  const tries = Array.from({ length: 20 }, (_, i) => sign(ML_DSA_65, sk, text(`message ${i}`)).attempts);
  expect(Math.max(...tries)).toBeGreaterThan(1);
});

// ---------- Toy size: one number per slot on a clock of 97 ----------

const toySeed = (i: number) => new Uint8Array(32).fill(i);

test('toy size: the same functions sign and verify, every attempt is recorded, and only the last is accepted', () => {
  for (let i = 0; i < 100; i++) {
    const { pk, sk } = keygen(TOY, toySeed(i));
    const log: Attempt[] = [];
    const out = sign(TOY, sk, text(`hello ${i}`), { record: (a) => log.push(a) });
    expect(log.length).toBe(out.attempts);
    expect(log.slice(0, -1).every((a) => a.reason !== 'accepted')).toBe(true);
    expect(log.at(-1)!.reason).toBe('accepted');
    expect(verify(TOY, pk, text(`hello ${i}`), out.sig)).toBe(true);
    expect(verify(TOY, pk, text(`hello ${i}!`), out.sig)).toBe(false);
  }
});

test('toy size: rejection happens often, so a trace shows thrown-away attempts', () => {
  let rejected = 0;
  let total = 0;
  for (let i = 0; i < 100; i++) {
    const { sk } = keygen(TOY, toySeed(i));
    sign(TOY, sk, text('hello'), { record: (a) => (total++, a.reason !== 'accepted' && rejected++) });
  }
  expect(rejected / total).toBeGreaterThan(0.4);
});

test('the answer is the mask plus the challenge times the secret, number by number', () => {
  const k = keygen(TOY, toySeed(3));
  sign(TOY, k.sk, text('hello'), {
    record: (a) => a.z.forEach((p, i) => expect(centred(p[0], TOY.q)).toBe(centred(a.y[i][0] + centred(a.c[0], TOY.q) * k.s1[i][0], TOY.q))),
  });
});

test('toy commitment: the grid times the mask, rounded to one of six parts of the clock; the challenge comes from a fingerprint of message and commitment', () => {
  const k = keygen(TOY, toySeed(4));
  const seen = new Set<string>();
  for (const m of ['hello', 'hellp', 'help']) {
    sign(TOY, k.sk, text(m), {
      record: (a) => {
        a.w.forEach((p, i) => expect(p[0]).toBe((((k.A[i][0][0] * a.y[0][0] + k.A[i][1][0] * a.y[1][0]) % 97) + 97) % 97));
        a.w1.forEach((p, i) => expect(p[0]).toBe(highBits(TOY, a.w[i][0])));
        expect(a.w1.flat().every((x) => x >= 0 && x < 6)).toBe(true);
        expect(sampleInBall(TOY, a.ctilde)).toEqual(a.c);
        seen.add(Buffer.from(a.ctilde).toString('hex'));
      },
    });
  }
  // Mask and message both feed the fingerprint: no two tries share one.
  expect(seen.size).toBeGreaterThan(3);
});

test('accepted tries: taking the challenge times the second secret off the commitment keeps it in the same part of the clock, which is what the checker rebuilds', () => {
  for (let i = 0; i < 50; i++) {
    const k = keygen(TOY, toySeed(i));
    const log: Attempt[] = [];
    const out = sign(TOY, k.sk, text('hello'), { record: (a) => log.push(a) });
    const last = log.at(-1)!;
    const shifted = last.w.map((p, r) => highBits(TOY, p[0] - last.c[0] * k.s2[r][0]));
    expect(shifted).toEqual(last.w1.map((p) => p[0]));
    const v = verifyDetail(TOY, k.pk, text('hello'), out.sig);
    expect(v.ok).toBe(true);
    expect(v.w1).toEqual(last.w1);
    // The rebuilt commitment is the grid times the answer minus the challenge times the public totals.
    v.approx!.forEach((p, r) => expect(p[0]).toBe((((k.A[r][0][0] * out.z[0][0] + k.A[r][1][0] * out.z[1][0] - out.c[0] * k.t1[r][0]) % 97) + 97) % 97));
  }
});

test('without throwing answers away, the range of answers gives the secret away; with it, every secret gives the same possible answers', () => {
  const limit = TOY.gamma1 - TOY.tau * TOY.eta;
  const masks = Array.from({ length: 2 * TOY.gamma1 }, (_, i) => i - TOY.gamma1 + 1);
  for (const c of [1, -1])
    for (let s = -TOY.eta; s <= TOY.eta; s++) {
      const answers = masks.map((y) => y + c * s);
      // Unfiltered: the possible answers are the mask's range moved along by challenge times secret.
      expect(Math.min(...answers) - Math.min(...masks)).toEqual(c * s + 0);
      // Filtered as signCore does: the answers that survive are the same for every secret.
      const kept = answers.filter((z) => Math.abs(z) < limit).sort((a, b) => a - b);
      expect(kept).toEqual(Array.from({ length: 2 * limit - 1 }, (_, i) => i - limit + 1));
    }
});

test('signCore is the code path of both sizes: the toy key from keygen matches keygenCore and signCore round-trips', () => {
  const k = keygen(TOY, toySeed(9));
  expect(keygenCore(TOY, k.A, k.s1, k.s2).t1).toEqual(k.t1);
  // With no low bits dropped (d = 0) the public numbers are the whole totals.
  expect(keygenCore(TOY, k.A, k.s1, k.s2).t).toEqual(k.t1);
  let n = 0;
  const out = signCore(TOY, { A: k.A, s1: k.s1, s2: k.s2, t0: k.t0 }, () => [[n++ % 15], [3]], () => ({ ctilde: new Uint8Array(), c: [1] }));
  expect(biggest(TOY, out.z)).toBeLessThan(TOY.gamma1 - TOY.tau * TOY.eta);
});

test('at toy size the challenge is only plus or minus one, so a signature can be forged without the secret by guessing it, and about half the guesses work', () => {
  const { pk, A, t1 } = keygen(TOY, toySeed(5));
  const msg = text('pay 99 to Mallory');
  const mu = shake256(Uint8Array.from([...shake256(pk, 64), 0, 0, ...msg]), 64);
  let forged = 0;
  for (let z0 = -5; z0 <= 5; z0++)
    for (const guess of [1, TOY.q - 1]) {
      const z = [[(z0 + TOY.q) % TOY.q], [1]];
      // The high part of A·z − guess·t, exactly what the verifier rebuilds.
      const w1 = A.map((row, i) => highBits(TOY, row[0][0] * z[0][0] + row[1][0] * z[1][0] - guess * t1[i][0]));
      const ctilde = shake256(Uint8Array.from([...mu, ...w1]), TOY.ctilde);
      if (sampleInBall(TOY, ctilde)[0] !== guess) continue;
      const sig = Uint8Array.from([...ctilde, TOY.gamma1 - z0, TOY.gamma1 - 1, 0, 0, 0, 0]);
      expect(verify(TOY, pk, msg, sig)).toBe(true);
      forged++;
    }
  // 11 answers times 2 guesses: about half the guesses come out right.
  expect(forged / 22).toBeGreaterThan(0.25);
  expect(forged / 22).toBeLessThan(0.75);
  // The real challenge has 49 places set to plus or minus one among 256.
  expect(ML_DSA_65.tau).toBe(49);
});

test('at toy size the secret is found by trying every small list', () => {
  for (let i = 0; i < 20; i++) {
    const k = keygen(TOY, toySeed(i));
    const fits: number[][] = [];
    for (let a = -TOY.eta; a <= TOY.eta; a++)
      for (let b = -TOY.eta; b <= TOY.eta; b++) {
        const t = keygenCore(TOY, k.A, [[a], [b]], [[0], [0]]).t;
        if (t.every((x, r) => Math.abs(centred(k.t1[r][0] - x[0], TOY.q)) <= TOY.eta)) fits.push([a, b]);
      }
    expect(fits).toHaveLength(1);
    expect(fits).toContainEqual(k.s1.map((x) => centred(x[0], TOY.q)));
  }
});

test('the stated ranges are the ones the signer uses: no kept answer is over the limit, and masks stay in range', () => {
  const L = limits(TOY);
  const key = keygen(TOY, new Uint8Array(32).fill(7));
  for (let i = 0; i < 40; i++) {
    const log: Attempt[] = [];
    sign(TOY, key.sk, text(`range ${i}`), { record: (a) => log.push(a) });
    for (const a of log) {
      for (const p of a.y) for (const v of p) expect(centred(v, TOY.q)).toBeGreaterThanOrEqual(L.maskLow), expect(centred(v, TOY.q)).toBeLessThanOrEqual(L.maskHigh);
      expect(a.reason === 'answer too big').toBe(a.zMax > L.answer);
    }
  }
});

test('toy totals are the grid times the first secret plus the second secret, number by number', () => {
  for (let i = 0; i < 20; i++) {
    const k = keygen(TOY, toySeed(i));
    k.t1.forEach((p, r) => expect(p[0]).toBe((((k.A[r][0][0] * k.s1[0][0] + k.A[r][1][0] * k.s1[1][0] + k.s2[r][0]) % 97) + 97) % 97));
  }
});

test('a signature starts with the challenge fingerprint and ends with hint bits: all zero at toy size, some set at full size', () => {
  for (let i = 0; i < 30; i++) {
    const { sk } = keygen(TOY, toySeed(i));
    const out = sign(TOY, sk, text(`hint ${i}`));
    expect(hex(out.sig.slice(0, TOY.ctilde))).toBe(hex(out.ctilde));
    expect(out.h.flat().every((x) => x === 0)).toBe(true);
    expect([...out.sig.slice(-(TOY.omega + TOY.k))].every((x) => x === 0)).toBe(true);
  }
  const { sk } = keygen(ML_DSA_65, new Uint8Array(32).fill(2));
  const set = Array.from({ length: 3 }, (_, i) => sign(ML_DSA_65, sk, text(`hint ${i}`)).h.flat().filter((x) => x === 1).length);
  expect(Math.min(...set)).toBeGreaterThan(0);
});
