// HQC (HQC specification v5.1, 2026-11-09, https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf, section 3).
// Vectors are rows of n switches (0 or 1). Adding is flipping (exclusive or). Multiplying turns one row
// into a sum of rotated copies of the other: the quasi-cyclic product, the rule x^n = 1.
// The same functions run the toy on the page and HQC-1 at full size. The toy has no outer Reed-Solomon code
// (its message is one Reed-Muller block) and its scene uses HQC-PKE only; HQC-1 adds the outer code and the KEM.
import { sha3_256, sha3_512, shake256 } from './keccak';

export type Bits = number[];

export interface HqcParams {
  /** Switches per row: the smallest prime above the code length for which 2 cycles through every non-zero position. */
  n: number;
  /** The inner code is RM(1, m), m + 1 message bits in 2^m switches, written out `mult` times. */
  m: number;
  mult: number;
  /** Switches on in the secrets x and y, in r1 and r2, and in e. */
  w: number;
  wr: number;
  we: number;
  /** Outer Reed-Solomon code over bytes: n1 bytes sent, k1 of them the message. Absent in the toy. */
  n1?: number;
  k1?: number;
}

/** HQC-1, spec Tables 6, 7 and 8. */
export const HQC1: HqcParams = { n: 17669, m: 7, mult: 3, w: 67, wr: 76, we: 76, n1: 46, k1: 16 };

export const codeLength = (P: HqcParams) => 2 ** P.m * P.mult * (P.n1 ?? 1);
export const xor = (a: Bits, b: Bits) => a.map((v, i) => v ^ b[i]);
export const weight = (a: Bits) => a.reduce((s, v) => s + v, 0);
export const truncate = (a: Bits, len: number) => a.slice(0, len);

/** Bytes to switches and back: switch i is bit i % 8 (0 = lowest) of byte i / 8. */
export const bytesToBits = (b: Uint8Array, len = 8 * b.length): Bits => Array.from({ length: len }, (_, i) => (b[i >> 3] >> (i & 7)) & 1);
export function bitsToBytes(a: Bits) {
  const out = new Uint8Array(Math.ceil(a.length / 8));
  a.forEach((v, i) => (out[i >> 3] |= v << (i & 7)));
  return out;
}

/** Quasi-cyclic product: for each switch on in b, add a copy of a rotated by that position. Keep the sparse row second. */
export function qcMul(a: Bits, b: Bits): Bits {
  const n = a.length;
  const out: Bits = Array(n).fill(0);
  b.forEach((bit, j) => {
    if (bit) for (let i = 0; i < n; i++) out[(i + j) % n] ^= a[i];
  });
  return out;
}

const isPrime = (p: number) => p > 1 && Array.from({ length: Math.floor(Math.sqrt(p)) - 1 }, (_, i) => i + 2).every((d) => p % d);
/** HQC's rule for n: the smallest prime above the code length such that doubling, on a clock of n, visits every non-zero position. */
export function primitivePrimeAbove(len: number) {
  for (let p = len + 1; ; p++) {
    if (!isPrime(p)) continue;
    let [x, order] = [2 % p, 1];
    while (x !== 1) [x, order] = [(2 * x) % p, order + 1];
    if (order === p - 1) return p;
  }
}

// ---------- Drawing random rows from SHAKE-256 (spec 3.3) ----------

/** SHAKE-256 of a seed, read a few bytes at a time like the spec's XOF.GetBytes. */
function xof(seed: Uint8Array) {
  let out: Uint8Array = new Uint8Array(0);
  let at = 0;
  // ponytail: squeezes again from the start when more bytes are needed; the earlier bytes come out the same.
  return (k: number) => {
    if (at + k > out.length) out = shake256(seed, Math.max(2 * out.length, at + k, 1024));
    return out.subarray(at, (at += k));
  };
}
type Read = ReturnType<typeof xof>;

const fromSupport = (n: number, support: number[]): Bits => {
  const v: Bits = Array(n).fill(0);
  for (const p of support) v[p] = 1;
  return v;
};

/** SampleVect: ceil(n/8) bytes, with the switches past n in the last byte cleared. */
export const sampleVect = (n: number, read: Read) => bytesToBits(read(Math.ceil(n / 8)), n);

/**
 * SampleFixedWeightVect$ (for the secrets x and y): read 3 bytes as a number below 2^24, throw it away if it is at or
 * above the largest multiple of n that fits (so every position is equally likely), take it modulo n, and skip repeats.
 */
export function sampleFixedWeightUniform(n: number, w: number, read: Read) {
  const limit = Math.floor(2 ** 24 / n) * n;
  const support: number[] = [];
  while (support.length < w) {
    const [a, b, c] = read(3);
    const v = a | (b << 8) | (c << 16);
    if (v < limit && !support.includes(v % n)) support.push(v % n);
  }
  return fromSupport(n, support);
}

/**
 * SampleFixedWeightVect (for r1, r2 and e): w numbers of 4 bytes, the i-th scaled into i..n-1 without division.
 * A position that a later one repeats is replaced by i, which no later position can be. Never throws anything away.
 */
export function sampleFixedWeight(n: number, w: number, read: Read) {
  const r = read(4 * w);
  const support = Array.from({ length: w }, (_, i) => i + Math.floor(((r[4 * i] + 2 ** 8 * r[4 * i + 1] + 2 ** 16 * r[4 * i + 2] + 2 ** 24 * r[4 * i + 3]) * (n - i)) / 2 ** 32));
  for (let i = w - 1; i >= 0; i--) for (let j = i + 1; j < w; j++) if (support[i] === support[j]) support[i] = i;
  return fromSupport(n, support);
}

// ---------- The inner code: first-order Reed-Muller, duplicated (spec 3.5.3) ----------

/**
 * Each block of m + 1 message bits becomes 2^m switches, written `mult` times. Pattern position p is bit 0 of the
 * block, flipped by block bit i+1 wherever bit i of p is on. The standard fills each byte from its high switch down,
 * so position p sits at switch p XOR 7.
 */
export function rmEncode(P: HqcParams, msg: Bits): Bits {
  const out: Bits = [];
  for (let b = 0; b < msg.length; b += P.m + 1) {
    const blk = msg.slice(b, b + P.m + 1);
    const word = Array.from({ length: 2 ** P.m }, (_, j) => blk.slice(1).reduce((acc, bit, i) => acc ^ (bit & ((j ^ 7) >> i) & 1), blk[0]));
    for (let c = 0; c < P.mult; c++) out.push(...word);
  }
  return out;
}

/**
 * Decode each block by voting: count the copies of each switch that are on, score every possible message by how
 * well it agrees with the counts (a Hadamard transform), and keep the first best. A positive score means bit 0 is on.
 */
export function rmDecode(P: HqcParams, received: Bits) {
  const len = 2 ** P.m;
  const [sums, scores, msg]: Bits[] = [[], [], []];
  for (let b = 0; b < received.length; b += len * P.mult) {
    const s = Array.from({ length: len }, (_, j) => Array.from({ length: P.mult }, (_, c) => received[b + c * len + j]).reduce((x, y) => x + y, 0));
    const t = Array.from({ length: len }, (_, u) => s.reduce((acc, v, j) => acc + (popcount(u & (j ^ 7)) % 2 ? -v : v), u ? 0 : -(len / 2) * P.mult));
    const peak = t.reduce((best, v, u) => (Math.abs(v) > Math.abs(t[best]) ? u : best), 0);
    sums.push(...s);
    scores.push(...t);
    msg.push(t[peak] > 0 ? 1 : 0, ...Array.from({ length: P.m }, (_, i) => (peak >> i) & 1));
  }
  return { sums, scores, msg };
}
const popcount = (x: number) => x.toString(2).replaceAll('0', '').length;

// One byte is one RM(1, 7) block: its high bit is block bit 0, its bits 0 to 6 are block bits 1 to 7.
const bytesToBlocks = (bytes: Uint8Array) => [...bytes].flatMap((v) => [v >> 7, ...Array.from({ length: 7 }, (_, i) => (v >> i) & 1)]);
const blocksToBytes = (a: Bits) => Uint8Array.from({ length: a.length / 8 }, (_, k) => a.slice(8 * k + 1, 8 * k + 8).reduce((acc, v, i) => acc | (v << i), a[8 * k] << 7));

// ---------- The outer code: shortened Reed-Solomon over bytes (spec 3.5.2) ----------

/** Bytes as the field of 256 elements: multiply as polynomials modulo X^8 + X^4 + X^3 + X + 1. */
export function gfMul(a: number, b: number) {
  let r = 0;
  for (; b; b >>= 1, a = (a << 1) ^ (a & 0x80 ? 0x11b : 0)) if (b & 1) r ^= a;
  return r;
}
const gfPow = (a: number, e: number) => Array.from({ length: e }).reduce<number>((acc) => gfMul(acc, a), 1);
const gfInv = (a: number) => gfPow(a, 254);
/** alpha = 3 steps through all 255 non-zero bytes (2 does not, for this modulus). */
const ALPHA = 3;
const evalPoly = (p: number[], x: number) => p.reduceRight((acc, c) => gfMul(acc, x) ^ c, 0);

/** g(X) = (X + alpha)(X + alpha^2)...(X + alpha^(n1-k1)), lowest coefficient first. */
export function rsGenerator(P: HqcParams) {
  let g = [1];
  for (let i = 1; i <= P.n1! - P.k1!; i++) {
    const a = gfPow(ALPHA, i);
    g = [...g, 0].map((c, j) => gfMul(c, a) ^ (j ? g[j - 1] : 0));
  }
  return g;
}

/** RS.Encode: the message in the last k1 bytes, the remainder of message times X^(n1-k1) divided by g in front. */
export function rsEncode(P: HqcParams, msg: Uint8Array) {
  const [n1, k1, g] = [P.n1!, P.k1!, rsGenerator(P)];
  const cw = new Uint8Array(n1);
  for (let i = 0; i < k1; i++) {
    const gate = msg[k1 - 1 - i] ^ cw[n1 - k1 - 1];
    for (let j = n1 - k1 - 1; j > 0; j--) cw[j] = cw[j - 1] ^ gfMul(gate, g[j]);
    cw[0] = gfMul(gate, g[0]);
  }
  cw.set(msg, n1 - k1);
  return cw;
}

/**
 * RS.Decode, step by step as the spec writes it: syndromes, Berlekamp's error locator sigma, its roots among the
 * message positions, and the error values from Forney's formula. Corrects up to t = (n1-k1)/2 wrong bytes; past that
 * it returns its best guess without saying so.
 */
export function rsDecode(P: HqcParams, word: Uint8Array) {
  const [n1, k1] = [P.n1!, P.k1!];
  const t = (n1 - k1) / 2;
  const syn = Array.from({ length: 2 * t }, (_, i) => evalPoly([...word], gfPow(ALPHA, i + 1)));
  // Berlekamp (spec RS.Decode.ComputeErrorLocatorPolynomial).
  const sigma = Array(t + 1).fill(0);
  let [d, sigmaRho, degRho, rho, dRho, dMu] = [0, Array(t + 1).fill(0), 0, -1, 1, syn[0]];
  [sigma[0], sigmaRho[0]] = [1, 1];
  for (let mu = 0; mu < 2 * t; mu++) {
    if (dMu !== 0) {
      const [sigmaMu, degMu] = [[...sigma], d];
      const f = gfMul(dMu, gfInv(dRho));
      for (let i = 0; i <= Math.min(degRho, t - (mu - rho)); i++) sigma[i + mu - rho] ^= gfMul(f, sigmaRho[i]);
      d = Math.min(t, Math.max(d, mu - rho + degRho));
      if (mu - degMu > rho - degRho) [sigmaRho, degRho, rho, dRho] = [sigmaMu, degMu, mu, dMu];
    }
    if (mu + 1 < 2 * t) {
      dMu = syn[mu + 1];
      for (let i = 1; i <= d; i++) dMu ^= gfMul(sigma[i], syn[mu + 1 - i]);
    }
  }
  // Error evaluator z and the odd part of sigma (spec RS.Decode.CorrectErrors).
  const z = [1, ...Array.from({ length: t }, (_, i) => Array.from({ length: i }, (_, j) => gfMul(sigma[j + 1], syn[i - 1 - j])).reduce((a, b) => a ^ b, syn[i] ^ sigma[i + 1]))];
  const sigmaOdd = sigma.map((c, i) => (i % 2 ? c : 0));
  return Uint8Array.from({ length: k1 }, (_, i) => {
    const x = gfInv(gfPow(ALPHA, n1 - k1 + i));
    const den = evalPoly(sigmaOdd, x);
    return word[n1 - k1 + i] ^ (evalPoly(sigma, x) === 0 && den !== 0 ? gfMul(evalPoly(z, x), gfInv(den)) : 0);
  });
}

// ---------- HQC-PKE on rows (spec 3.6) ----------

/** Key: h is public random switches; x and y are secret rows with few switches on. s = x + h·y is published. */
export const keygen = (h: Bits, x: Bits, y: Bits) => ({ h, s: xor(x, qcMul(h, y)) });

/** The message as a codeword: outer Reed-Solomon over bytes first when the parameters have it, then the inner pattern. */
const codeEncode = (P: HqcParams, msg: Bits) => rmEncode(P, P.n1 ? bytesToBlocks(rsEncode(P, bitsToBytes(msg))) : msg);

/** u = r1 + h·r2, v = codeword + (s·r2 + e cut to the code length). */
export function encrypt(P: HqcParams, h: Bits, s: Bits, msg: Bits, r1: Bits, r2: Bits, e: Bits) {
  const codeword = codeEncode(P, msg);
  const mask = truncate(xor(qcMul(s, r2), e), codeLength(P));
  return { codeword, mask, u: xor(r1, qcMul(h, r2)), v: xor(codeword, mask) };
}

/** Take away u·y: what is left is the codeword with x·r2 + r1·y + e flipped into it. The codes correct those flips. */
export function decrypt(P: HqcParams, y: Bits, u: Bits, v: Bits) {
  const uy = truncate(qcMul(u, y), codeLength(P));
  const received = xor(v, uy);
  const inner = rmDecode(P, received);
  return { uy, received, ...inner, msg: P.n1 ? bytesToBits(rsDecode(P, blocksToBytes(inner.msg))) : inner.msg };
}

/** The flips decryption has to correct: x·r2 + r1·y + e, cut to the code length. */
export const leftover = (P: HqcParams, x: Bits, y: Bits, r1: Bits, r2: Bits, e: Bits) => truncate(xor(xor(qcMul(x, r2), qcMul(r1, y)), e), codeLength(P));

/** Every random draw one toy run needs, with the standard's samplers in its order, all from SHAKE-256 of one seed text. */
export function sampleToy(P: HqcParams, seed: string) {
  const read = xof(new TextEncoder().encode(seed));
  const h = sampleVect(P.n, read);
  const y = sampleFixedWeightUniform(P.n, P.w, read);
  const x = sampleFixedWeightUniform(P.n, P.w, read);
  const r2 = sampleFixedWeight(P.n, P.wr, read);
  const e = sampleFixedWeight(P.n, P.we, read);
  const r1 = sampleFixedWeight(P.n, P.wr, read);
  return { h, x, y, r1, r2, e };
}

// ---------- HQC-PKE and HQC-KEM on bytes (spec 3.6, 3.7, 4.2) ----------

const cat = (...parts: (Uint8Array | number[])[]) => Uint8Array.from(parts.flatMap((p) => [...p]));
const SEED = 32;
// Hash functions with their domain separator byte last (spec Table 3).
const G = (m: Uint8Array) => sha3_512(cat(m, [0]));
const H = (m: Uint8Array) => sha3_256(cat(m, [1]));
const I = (m: Uint8Array) => sha3_512(cat(m, [2]));
const J = (m: Uint8Array) => sha3_256(cat(m, [3]));

/** Two seeds from one: y then x from the first, h from the second. ek = (seed for h, s); dk = the seed for y and x. */
export function pkeKeygen(P: HqcParams, seed: Uint8Array) {
  const seeds = I(seed);
  const [dk, ekSeed] = [seeds.slice(0, SEED), seeds.slice(SEED)];
  const read = xof(dk);
  const y = sampleFixedWeightUniform(P.n, P.w, read);
  const x = sampleFixedWeightUniform(P.n, P.w, read);
  const { s } = keygen(sampleVect(P.n, xof(ekSeed)), x, y);
  return { ek: cat(ekSeed, bitsToBytes(s)), dk };
}

/** r2, e, r1 drawn from theta; the ciphertext is u then v as bytes. */
export function pkeEncrypt(P: HqcParams, ek: Uint8Array, m: Uint8Array, theta: Uint8Array) {
  const h = sampleVect(P.n, xof(ek.slice(0, SEED)));
  const read = xof(theta);
  const r2 = sampleFixedWeight(P.n, P.wr, read);
  const e = sampleFixedWeight(P.n, P.we, read);
  const r1 = sampleFixedWeight(P.n, P.wr, read);
  const c = encrypt(P, h, bytesToBits(ek.slice(SEED), P.n), bytesToBits(m), r1, r2, e);
  return cat(bitsToBytes(c.u), bitsToBytes(c.v));
}

export function pkeDecrypt(P: HqcParams, dk: Uint8Array, c: Uint8Array) {
  const y = sampleFixedWeightUniform(P.n, P.w, xof(dk));
  const nb = Math.ceil(P.n / 8);
  return bitsToBytes(decrypt(P, y, bytesToBits(c.slice(0, nb), P.n), bytesToBits(c.slice(nb), codeLength(P))).msg);
}

/** SHAKE-256 of the KEM seed and the byte k1 gives the PKE seed, then sigma, the secret for implicit rejection. */
const expandKemSeed = (P: HqcParams, seed: Uint8Array) => {
  const r = shake256(cat(seed, [P.k1!]), SEED + P.k1!);
  return { pkeSeed: r.slice(0, SEED), sigma: r.slice(SEED) };
};

/** HQC-KEM.Keygen from its 32 random bytes. The decapsulation key is just that seed. */
export const kemKeygen = (P: HqcParams, seed: Uint8Array) => ({ ek: pkeKeygen(P, expandKemSeed(P, seed).pkeSeed).ek, dk: seed });

/** HQC-KEM.Encaps from its random message m (k1 bytes) and salt (16 bytes): (K, theta) = G(H(ek) || m || salt). */
export function encaps(P: HqcParams, ek: Uint8Array, m: Uint8Array, salt: Uint8Array) {
  const kt = G(cat(H(ek), m, salt));
  return { key: kt.slice(0, SEED), c: cat(pkeEncrypt(P, ek, m, kt.slice(SEED)), salt) };
}

/**
 * HQC-KEM.Decaps: open the message, encapsulate it again with the same salt, and compare every byte with what came in.
 * A mismatch gives J(H(ek) || sigma || c) instead, a key that looks just as random but says nothing about the secret.
 */
export function decaps(P: HqcParams, dk: Uint8Array, c: Uint8Array) {
  const { pkeSeed, sigma } = expandKemSeed(P, dk);
  const { ek, dk: pkeDk } = pkeKeygen(P, pkeSeed);
  const salt = c.slice(c.length - 16);
  const again = encaps(P, ek, pkeDecrypt(P, pkeDk, c.slice(0, c.length - 16)), salt);
  const same = again.c.length === c.length && again.c.every((v, i) => v === c[i]);
  return same ? again.key : J(cat(H(ek), sigma, c));
}
