import { readFileSync } from 'node:fs';
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { expect, test } from 'vitest';
import { babai, corner, decodePublicKey, det, FALCON512, falcon512Verify, gridPoints, hashToPoint, reduce2, toyBound, toyKeygen, toySign, verify, type Basis } from '../src/crypto/falcon';
import { centred, type Ring } from '../src/crypto/mlkem';

// Full size: keys and signatures come from @noble/post-quantum (which states it passes the NIST round 3 answer files).
// Checking them goes only through our code. Seeds are fixed so every run is the same.
const seed = (i: number, len: number) => Uint8Array.from({ length: len }, (_, j) => (i * 31 + j * 7) & 255);
const enc = (s: string) => new TextEncoder().encode(s);
const keys = [0, 1].map((i) => falcon512.keygen(seed(i, 48)));
const signed = keys.flatMap((k, i) => ['hello', 'a longer message about lattices', ''].map((m, j) => ({ k, m: enc(m), sig: falcon512.sign(enc(m), k.secretKey, { extraEntropy: seed(10 * i + j, 48) }) })));

test('full size: our Falcon-512 verify accepts every library signature, and the pair is inside the bound', () => {
  for (const { k, m, sig } of signed) {
    const r = falcon512Verify(k.publicKey, sig, m)!;
    expect(r.ok).toBe(true);
    expect(r.norm).toBeLessThanOrEqual(FALCON512.bound);
    expect(falcon512.verify(sig, m, k.publicKey)).toBe(true);
  }
});

test('full size: a changed message or another key is rejected', () => {
  const { k, m, sig } = signed[0];
  expect(falcon512Verify(k.publicKey, sig, enc('hellp'))!.ok).toBe(false);
  expect(falcon512Verify(keys[1].publicKey, sig, m)!.ok).toBe(false);
});

test('full size: our verify agrees with the library on 300 single-bit changes to signatures and keys', () => {
  let rejected = 0;
  for (let i = 0; i < 300; i++) {
    const { k, m, sig } = signed[i % signed.length];
    const [s, pk] = [Uint8Array.from(sig), Uint8Array.from(k.publicKey)];
    const target = i % 3 === 0 ? pk : s;
    target[(i * 97) % target.length] ^= 1 << (i % 8);
    const ours = falcon512Verify(pk, s, m)?.ok ?? false;
    expect(ours, `change ${i}`).toBe(falcon512.verify(s, m, pk));
    if (!ours) rejected++;
  }
  expect(rejected).toBe(300);
});

test('full size: hashing to a point gives 512 numbers on the clock of 12289, and the same nonce and message give the same point', () => {
  const c = hashToPoint(FALCON512.R, seed(3, 40), enc('x'));
  expect(c.length).toBe(512);
  expect(c.every((v) => v >= 0 && v < 12289)).toBe(true);
  expect(hashToPoint(FALCON512.R, seed(3, 40), enc('x'))).toEqual(c);
});

test('full size: the signature that needs no secret, (hash, 0), is far outside the bound', () => {
  const { k, m, sig } = signed[0];
  const r = falcon512Verify(k.publicKey, sig, m)!;
  const trivial = verify(FALCON512.R, decodePublicKey(k.publicKey), r.c, Array(512).fill(0), FALCON512.bound);
  expect(trivial.ok).toBe(false);
  expect(trivial.norm / FALCON512.bound).toBeGreaterThan(100);
});

test('the real sizes: 512 numbers per slot on a clock of 12289, an 897-byte public key, and signatures under 752 bytes', () => {
  expect(FALCON512.R).toEqual({ n: 512, q: 12289 });
  expect(falcon512.lengths.publicKey).toBe(897);
  expect(decodePublicKey(keys[0].publicKey).length).toBe(512);
  for (const { sig } of signed) expect(sig.length).toBeLessThanOrEqual(FALCON512.maxSigBytes);
});

// The toy on the page: Falcon at one number per slot, on a clock of 97, from f = 3 and g = 8.
const Q = 97;
const K = toyKeygen(Q, 3, 8);
const R1: Ring = { n: 1, q: Q };
const BOUND = toyBound(K.secret);
const norm2 = (s: number[]) => s[0] ** 2 + s[1] ** 2;

test('toy: the secret rows and the public rows make the same grid', () => {
  expect(K).toMatchObject({ h: 35, F: -11, G: 3 });
  expect(K.f * K.G - K.g * K.F).toBe(Q);
  expect(Math.abs(det(K.secret))).toBe(Q);
  expect(Math.abs(det(K.pub))).toBe(Q);
  // Every row of each basis is a grid point: s1 + s2·h lands on 0.
  for (const row of [...K.secret, ...K.pub]) expect((((row[0] + row[1] * K.h) % Q) + Q) % Q).toBe(0);
  // And each basis reaches the other's rows in whole steps.
  for (const row of K.pub) expect(babai(K.secret, row).s).toEqual([0, 0]);
  for (const row of K.secret) expect(babai(K.pub, row).s).toEqual([0, 0]);
});

test('toy: signing every possible hash with the secret rows gives a short pair that the shared verify accepts', () => {
  expect(BOUND).toBe(55);
  for (let c = 0; c < Q; c++) {
    const { s } = toySign(K.secret, Q, c);
    const r = verify(R1, [K.h], [c], [s[1]], BOUND);
    expect(r.s1).toEqual([s[0]]);
    expect(r.ok, `hash ${c}`).toBe(true);
  }
});

test('toy: signing counts the target in secret steps, rounds each count, and the signature is target minus the point reached', () => {
  for (let c = 0; c < Q; c++) {
    const g = toySign(K.secret, Q, c);
    expect(g.target).toEqual([centred(c, Q), 0]);
    // The counts reach the target exactly: num[0] of the first row plus num[1] of the second is det times the target.
    for (const k of [0, 1]) expect(g.num[0] * K.secret[0][k] + g.num[1] * K.secret[1][k]).toBe(g.det * g.target[k]);
    expect(g.counts).toEqual([g.num[0] / g.det, g.num[1] / g.det]);
    // Each count is rounded to the nearest whole number.
    for (const k of [0, 1]) expect(Math.abs(g.counts[k] - g.z[k])).toBeLessThanOrEqual(0.5);
    expect(g.point).toEqual([0, 1].map((k) => g.z[0] * K.secret[0][k] + g.z[1] * K.secret[1][k]));
    expect(g.s).toEqual([g.target[0] - g.point[0], g.target[1] - g.point[1]]);
    // Only the second number is needed: the checker recovers the first from it.
    expect(verify(R1, [K.h], [c], [g.s[1]], BOUND).s1).toEqual([g.s[0]]);
  }
});

test('toy: the box drawn for the secret rows has its far corner at one of each row added, a grid point', () => {
  expect(corner(K.secret)).toEqual([11, 8]);
  const pts = gridPoints(Q, K.h, 50);
  expect(pts).toContainEqual(corner(K.secret));
});

test('toy: with the public rows, rounding finds a point on the line s2 = 0, so the signature is the hash itself, rejected for most hashes', () => {
  let passed = 0;
  for (let c = 0; c < Q; c++) {
    const { s } = toySign(K.pub, Q, c);
    expect(s[1]).toBe(0);
    expect(Math.abs(s[0])).toBeLessThanOrEqual(Q / 2);
    if (verify(R1, [K.h], [c], [0], BOUND).ok) passed++;
  }
  expect(passed).toBe(15);
});

test('toy: changing the published s2 by one moves s1 by h and the signature fails', () => {
  for (let c = 0; c < Q; c++) {
    const { s } = toySign(K.secret, Q, c);
    const moved = verify(R1, [K.h], [c], [s[1] + 1], BOUND);
    expect(moved.s1).toEqual([centred(s[0] - K.h, Q)]);
    expect(moved.ok).toBe(false);
  }
});

test('toy: in two dimensions the public number h alone gives a short basis in a few steps, and that basis signs every hash', () => {
  const { basis, steps } = reduce2(K.pub);
  expect(steps).toBeLessThanOrEqual(3);
  expect(basis.map(norm2).sort((a, b) => a - b)).toEqual(K.secret.map(norm2).sort((a, b) => a - b));
  for (let c = 0; c < Q; c++) expect(verify(R1, [K.h], [c], [toySign(basis, Q, c).s[1]], BOUND).ok).toBe(true);
});

test('toy leak: the spread of rounding signatures over all hashes has the shape of the secret rows, not of the public ones', () => {
  const sigs = Array.from({ length: Q }, (_, c) => toySign(K.secret, Q, c).s);
  const cov = [0, 1].map((i) => [0, 1].map((j) => sigs.reduce((a, s) => a + s[i] * s[j], 0) / Q));
  const gram = (B: Basis) => [0, 1].map((i) => [0, 1].map((j) => (B[0][i] * B[0][j] + B[1][i] * B[1][j]) / 12));
  const off = (a: number[][], b: number[][]) => Math.max(...[0, 1].flatMap((i) => [0, 1].map((j) => Math.abs(a[i][j] - b[i][j]) / Math.max(Math.abs(b[0][0]), Math.abs(b[1][1])))));
  // Uniform rounding errors spread the signatures over the box of the secret rows: their spread is one twelfth of its Gram matrix.
  expect(off(cov, gram(K.secret))).toBeLessThan(0.05);
  expect(off(cov, gram(K.pub))).toBeGreaterThan(0.9);
  // A different secret basis for a different key gives a visibly different spread.
  expect(off(cov, gram([[K.secret[0][1], K.secret[0][0]], [K.secret[1][1], K.secret[1][0]]]))).toBeGreaterThan(0.3);
});

test('toy: with 97 positions on the clock, different messages share a hash and so a signature', () => {
  const zero = new Uint8Array(40);
  expect(hashToPoint(R1, zero, enc('pay Alice 5'))).toEqual([17]);
  const seen = new Map<number, string>();
  let shared = 0;
  for (let i = 0; i < 30; i++) {
    const c = hashToPoint(R1, zero, enc(`message ${i}`))[0];
    if (seen.has(c)) shared++;
    seen.set(c, `message ${i}`);
  }
  expect(shared).toBeGreaterThan(0);
});

test('toy: the grid drawn on the page has a point at every whole-number pair with s1 + s2·h = 0', () => {
  const pts = gridPoints(Q, K.h, 50);
  expect(pts).toContainEqual([0, 0]);
  for (const row of K.secret) expect(pts).toContainEqual(row);
  expect(pts.length).toBeGreaterThan(90);
});

// Official vectors: counts 0 to 2 of falcon512-KAT.rsp in https://falcon-sign.info/falcon-round3.zip (the NIST round 3 submission).
// There a signed message is: 2 bytes of signature length, the 40-byte nonce, the message, then byte 0x29 and the compressed s2.
test('full size: our Falcon-512 verify accepts the official round 3 vectors, and rejects them on a changed message', () => {
  const kat = JSON.parse(readFileSync(new URL('./fixtures/falcon512-kat.json', import.meta.url), 'utf8')) as { msg: string; pk: string; sm: string }[];
  expect(kat.length).toBe(3);
  for (const v of kat) {
    const [pk, sm, msg] = [v.pk, v.sm, v.msg].map((h) => Uint8Array.from(Buffer.from(h, 'hex')));
    const sigLen = (sm[0] << 8) | sm[1];
    const body = sm.subarray(42 + msg.length);
    expect(body.length).toBe(sigLen);
    expect(body[0]).toBe(0x29);
    expect(Buffer.from(sm.subarray(42, 42 + msg.length)).equals(Buffer.from(msg))).toBe(true);
    const sig = Uint8Array.from([0x39, ...sm.subarray(2, 42), ...body.subarray(1)]);
    expect(falcon512Verify(pk, sig, msg)?.ok).toBe(true);
    expect(falcon512Verify(pk, sig, Uint8Array.from([...msg, 0]))?.ok).toBe(false);
  }
});
