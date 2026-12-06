// ML-KEM (FIPS 203). The arithmetic core at the top is shared: the page runs it with one number
// per slot on a small clock, and mlkem768() runs it with 256 numbers per slot on a clock of 3329.
import { sha3_256, sha3_512, shake128, shake256 } from './keccak';

export type Poly = number[];
/** n numbers per slot, on a clock with q positions. */
export interface Ring {
  n: number;
  q: number;
}

const mod = (a: number, q: number) => ((a % q) + q) % q;
/** Distance from 0 going the short way round the clock. */
export const centred = (a: number, q: number) => (mod(a, q) > q / 2 ? mod(a, q) - q : mod(a, q));
export const add = (R: Ring, a: Poly, b: Poly) => a.map((v, i) => mod(v + b[i], R.q));
export const sub = (R: Ring, a: Poly, b: Poly) => a.map((v, i) => mod(v - b[i], R.q));

/** Multiply two slots. Terms that run off the end wrap round with their sign flipped (the rule x^n = -1). */
export function mul(R: Ring, a: Poly, b: Poly): Poly {
  const out = Array(R.n).fill(0);
  for (let i = 0; i < R.n; i++)
    for (let j = 0; j < R.n; j++) {
      const k = i + j;
      out[k % R.n] = mod(out[k % R.n] + (k < R.n ? 1 : -1) * a[i] * b[j], R.q);
    }
  return out;
}

export const dot = (R: Ring, a: Poly[], b: Poly[]) => a.reduce((acc, v, i) => add(R, acc, mul(R, v, b[i])), Array(R.n).fill(0) as Poly);
const transpose = <T>(m: T[][]) => m[0].map((_, j) => m.map((row) => row[j]));
/** Half a turn of the clock: what a 1 bit adds. */
export const half = (R: Ring) => Math.round(R.q / 2);

/** Public key: t = A·s + e. A is public random numbers, s the secret, e small errors. */
export const pkeKeygen = (R: Ring, A: Poly[][], s: Poly[], e: Poly[]) => A.map((row, i) => add(R, dot(R, row, s), e[i]));

/** Encrypt bits m: u = Aᵀ·r + e1, and v = t·r + e2 + (half a turn for each 1 bit). */
export function pkeEncrypt(R: Ring, A: Poly[][], t: Poly[], r: Poly[], e1: Poly[], e2: Poly, m: number[]) {
  const u = transpose(A).map((col, i) => add(R, dot(R, col, r), e1[i]));
  const v = add(R, add(R, dot(R, t, r), e2), m.map((bit) => bit * half(R)));
  return { u, v };
}

/** Decrypt: take away the secret's contribution, then see which half of the clock each number lands in. */
export function pkeDecrypt(R: Ring, s: Poly[], u: Poly[], v: Poly) {
  const w = sub(R, v, dot(R, s, u));
  return { w, m: w.map((x) => Math.round((2 * x) / R.q) % 2) };
}

/** The leftover noise after decryption. Decryption is right exactly while this stays under a quarter turn. */
export const leftoverNoise = (R: Ring, s: Poly[], e: Poly[], r: Poly[], e1: Poly[], e2: Poly) => add(R, sub(R, dot(R, e, r), dot(R, s, e1)), e2).map((x) => centred(x, R.q));

// ---------- Full-size ML-KEM-768: sampling, byte formats and the re-encryption check ----------

const R768: Ring = { n: 256, q: 3329 };
const P = { k: 3, eta1: 2, eta2: 2, du: 10, dv: 4 };
const Q = 3329;

const cat = (...parts: (Uint8Array | number[])[]) => Uint8Array.from(parts.flatMap((p) => [...p]));
const bits = (b: Uint8Array) => [...b].flatMap((byte) => Array.from({ length: 8 }, (_, i) => (byte >> i) & 1));
const compress = (d: number, x: number) => Math.round((2 ** d * x) / Q) % 2 ** d;
const decompress = (d: number, y: number) => Math.round((Q * y) / 2 ** d);

function encode(d: number, f: Poly): Uint8Array {
  const out = new Uint8Array((f.length * d) / 8);
  f.forEach((c, i) => {
    for (let j = 0; j < d; j++) out[(i * d + j) >> 3] |= ((c >> j) & 1) << ((i * d + j) & 7);
  });
  return out;
}
function decode(d: number, b: Uint8Array): Poly {
  const bs = bits(b);
  return Array.from({ length: bs.length / d }, (_, i) => bs.slice(i * d, i * d + d).reduce((acc, bit, j) => acc + bit * 2 ** j, 0));
}

// The standard stores keys in a transformed form (the NTT) that makes multiplying fast.
// It is a relabelling of the same numbers, so we convert at the byte boundary and multiply the plain way.
const ZETAS = Array.from({ length: 128 }, (_, i) => {
  const rev = parseInt(i.toString(2).padStart(7, '0').split('').reverse().join(''), 2);
  let z = 1;
  for (let j = 0; j < rev; j++) z = (z * 17) % Q;
  return z;
});
function ntt(f: Poly): Poly {
  f = [...f];
  let i = 1;
  for (let len = 128; len >= 2; len /= 2)
    for (let start = 0; start < 256; start += 2 * len) {
      const z = ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = (z * f[j + len]) % Q;
        [f[j], f[j + len]] = [mod(f[j] + t, Q), mod(f[j] - t, Q)];
      }
    }
  return f;
}
function invNtt(f: Poly): Poly {
  f = [...f];
  let i = 127;
  for (let len = 2; len <= 128; len *= 2)
    for (let start = 0; start < 256; start += 2 * len) {
      const z = ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = f[j];
        [f[j], f[j + len]] = [mod(t + f[j + len], Q), mod(z * (f[j + len] - t), Q)];
      }
    }
  return f.map((c) => (c * 3303) % Q);
}

function sampleUniform(seed: Uint8Array): Poly {
  const b = shake128(seed, 1344);
  const out: Poly = [];
  for (let i = 0; out.length < 256; i += 3) {
    const d1 = b[i] + 256 * (b[i + 1] % 16);
    const d2 = (b[i + 1] >> 4) + 16 * b[i + 2];
    if (d1 < Q) out.push(d1);
    if (d2 < Q && out.length < 256) out.push(d2);
  }
  return out;
}
/** Small numbers: the difference between two counts of eta coin flips. */
function sampleSmall(eta: number, seed: Uint8Array, nonce: number): Poly {
  const b = bits(shake256(cat(seed, [nonce]), 64 * eta));
  const sum = (from: number) => b.slice(from, from + eta).reduce((a, x) => a + x, 0);
  return Array.from({ length: 256 }, (_, i) => mod(sum(2 * i * eta) - sum(2 * i * eta + eta), Q));
}
const matrix = (rho: Uint8Array) => Array.from({ length: P.k }, (_, i) => Array.from({ length: P.k }, (_, j) => invNtt(sampleUniform(cat(rho, [j, i])))));
const range = (n: number) => Array.from({ length: n }, (_, i) => i);

function pkeKeygenBytes(d: Uint8Array) {
  const g = sha3_512(cat(d, [P.k]));
  const [rho, sigma] = [g.slice(0, 32), g.slice(32)];
  const s = range(P.k).map((i) => sampleSmall(P.eta1, sigma, i));
  const e = range(P.k).map((i) => sampleSmall(P.eta1, sigma, P.k + i));
  const t = pkeKeygen(R768, matrix(rho), s, e);
  return { ek: cat(...t.map((p) => encode(12, ntt(p))), rho), dk: cat(...s.map((p) => encode(12, ntt(p)))) };
}

function pkeEncryptBytes(ek: Uint8Array, m: Uint8Array, coins: Uint8Array) {
  const t = range(P.k).map((i) => invNtt(decode(12, ek.slice(384 * i, 384 * i + 384))));
  const r = range(P.k).map((i) => sampleSmall(P.eta1, coins, i));
  const e1 = range(P.k).map((i) => sampleSmall(P.eta2, coins, P.k + i));
  const e2 = sampleSmall(P.eta2, coins, 2 * P.k);
  const { u, v } = pkeEncrypt(R768, matrix(ek.slice(384 * P.k)), t, r, e1, e2, bits(m));
  // The standard rounds the ciphertext to fewer bits to save space. This adds a little more noise.
  return cat(...u.map((p) => encode(P.du, p.map((c) => compress(P.du, c)))), encode(P.dv, v.map((c) => compress(P.dv, c))));
}

function pkeDecryptBytes(dk: Uint8Array, c: Uint8Array) {
  const uLen = 32 * P.du;
  const u = range(P.k).map((i) => decode(P.du, c.slice(uLen * i, uLen * i + uLen)).map((y) => decompress(P.du, y)));
  const v = decode(P.dv, c.slice(uLen * P.k)).map((y) => decompress(P.dv, y));
  const s = range(P.k).map((i) => invNtt(decode(12, dk.slice(384 * i, 384 * i + 384))));
  return encode(1, pkeDecrypt(R768, s, u, v).m);
}

export const mlkem768 = {
  keygen(d: Uint8Array, z: Uint8Array) {
    const { ek, dk } = pkeKeygenBytes(d);
    return { ek, dk: cat(dk, ek, sha3_256(ek), z) };
  },
  encaps(ek: Uint8Array, m: Uint8Array) {
    const g = sha3_512(cat(m, sha3_256(ek)));
    return { key: g.slice(0, 32), c: pkeEncryptBytes(ek, m, g.slice(32)) };
  },
  decaps(dk: Uint8Array, c: Uint8Array) {
    const [dkPke, ek, h, z] = [dk.slice(0, 1152), dk.slice(1152, 2336), dk.slice(2336, 2368), dk.slice(2368)];
    const m = pkeDecryptBytes(dkPke, c);
    const g = sha3_512(cat(m, h));
    // Re-encrypt and compare. A ciphertext that was tampered with gets an unrelated key instead of an error.
    const same = pkeEncryptBytes(ek, m, g.slice(32)).every((b, i) => b === c[i]);
    return same ? g.slice(0, 32) : shake256(cat(z, c), 32);
  },
};

/** Every random draw one toy run needs, taken from SHAKE-256 of a seed the way the standard draws its own. */
export function sampleToy(R: Ring, k: number, eta: number, seed: string) {
  const stream = shake256(new TextEncoder().encode(seed), 4096);
  let at = 0;
  const uniform = (): number => {
    const v = stream[at++] | (stream[at++] << 8);
    return v < Math.floor(65536 / R.q) * R.q ? v % R.q : uniform();
  };
  const flips = (n: number) => bits(stream.slice(at, (at += n))).slice(0, n).reduce((a, b) => a + b, 0);
  const small = (): Poly => Array.from({ length: R.n }, () => mod(flips(eta) - flips(eta), R.q));
  const poly = (f: () => number): Poly => Array.from({ length: R.n }, f);
  const vec = () => range(k).map(small);
  return { A: range(k).map(() => range(k).map(() => poly(uniform))), s: vec(), e: vec(), r: vec(), e1: vec(), e2: small() };
}
