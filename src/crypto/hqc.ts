// HQC-PKE (HQC specification v5.1, 2026-11-09, https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf, section 3.6).
// Vectors are rows of n switches (0 or 1). Adding is flipping (exclusive or). Multiplying turns one row
// into a sum of rotated copies of the other: the quasi-cyclic product, the rule x^n = 1.
// What is reduced: one duplicated Reed-Muller block stands for HQC's concatenated Reed-Solomon and Reed-Muller code,
// switch positions are drawn by a simpler sampler than the standard's, and the KEM layer around HQC-PKE is left out.
import { shake256 } from './keccak';

export type Bits = number[];

export interface HqcParams {
  /** Switches per row: the smallest prime above the code length for which 2 cycles through every non-zero position. */
  n: number;
  /** The code is RM(1, m), m + 1 message bits in 2^m switches, written out `mult` times. */
  m: number;
  mult: number;
  /** Switches on in the secrets x and y, in r1 and r2, and in e. */
  w: number;
  wr: number;
  we: number;
}

export const codeLength = (P: HqcParams) => 2 ** P.m * P.mult;
export const xor = (a: Bits, b: Bits) => a.map((v, i) => v ^ b[i]);
export const weight = (a: Bits) => a.reduce((s, v) => s + v, 0);
export const truncate = (a: Bits, len: number) => a.slice(0, len);

/** Quasi-cyclic product: for each switch on in b, add a copy of a rotated by that position. */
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

// ---------- The code: first-order Reed-Muller, duplicated ----------

/** Codeword switch j is bit 0 of the message, flipped by message bit i+1 wherever bit i of j is on. Then the word is written `mult` times. */
export function rmEncode(P: HqcParams, msg: Bits): Bits {
  const word = Array.from({ length: 2 ** P.m }, (_, j) => msg.slice(1).reduce((acc, b, i) => acc ^ (b & (j >> i) & 1), msg[0]));
  return Array.from({ length: P.mult }, () => word).flat();
}

/**
 * Decode by voting: count the copies of each switch that are on, score every possible message by how well it
 * agrees with the counts (a Hadamard transform), and keep the best. HQC spec section 3.5.3.
 */
export function rmDecode(P: HqcParams, received: Bits) {
  const len = 2 ** P.m;
  const sums = Array.from({ length: len }, (_, j) => Array.from({ length: P.mult }, (_, c) => received[c * len + j]).reduce((a, b) => a + b, 0));
  const score = (u: number) => sums.reduce((acc, s, j) => acc + (P.mult - 2 * s) * (popcount(u & j) % 2 ? -1 : 1), 0);
  const scores = Array.from({ length: len }, (_, u) => score(u));
  const peak = scores.reduce((best, s, u) => (Math.abs(s) > Math.abs(scores[best]) ? u : best), 0);
  const msg: Bits = [scores[peak] < 0 ? 1 : 0, ...Array.from({ length: P.m }, (_, i) => (peak >> i) & 1)];
  return { sums, scores, peak, msg };
}
const popcount = (x: number) => x.toString(2).replaceAll('0', '').length;

// ---------- HQC-PKE ----------

/** Key: h is public random switches; x and y are secret rows with few switches on. s = x + h·y is published. */
export const keygen = (h: Bits, x: Bits, y: Bits) => ({ h, s: xor(x, qcMul(h, y)) });

/** u = r1 + h·r2, v = codeword + (s·r2 + e cut to the code length). */
export function encrypt(P: HqcParams, h: Bits, s: Bits, msg: Bits, r1: Bits, r2: Bits, e: Bits) {
  const codeword = rmEncode(P, msg);
  const mask = truncate(xor(qcMul(s, r2), e), codeLength(P));
  return { codeword, mask, u: xor(r1, qcMul(h, r2)), v: xor(codeword, mask) };
}

/** Take away u·y: what is left is the codeword with x·r2 + r1·y + e flipped into it. The code corrects those flips. */
export function decrypt(P: HqcParams, y: Bits, u: Bits, v: Bits) {
  const uy = truncate(qcMul(u, y), codeLength(P));
  const received = xor(v, uy);
  return { uy, received, ...rmDecode(P, received) };
}

/** The flips decryption has to correct: x·r2 + r1·y + e, cut to the code length. */
export const leftover = (P: HqcParams, x: Bits, y: Bits, r1: Bits, r2: Bits, e: Bits) => truncate(xor(xor(qcMul(x, r2), qcMul(r1, y)), e), codeLength(P));

/** Every random draw one run needs, from SHAKE-256 of a seed. Positions are drawn without repeats, uniformly. */
export function sampleToy(P: HqcParams, seed: string) {
  const stream = shake256(new TextEncoder().encode(seed), 512);
  let at = 0;
  const limit = Math.floor(65536 / P.n) * P.n;
  const position = (): number => {
    if (at + 2 > stream.length) throw new Error('ran out of random bytes');
    const v = (stream[at++] << 8) | stream[at++];
    return v < limit ? v % P.n : position();
  };
  const fixed = (w: number): Bits => {
    const on = new Set<number>();
    while (on.size < w) on.add(position());
    return Array.from({ length: P.n }, (_, i) => (on.has(i) ? 1 : 0));
  };
  const h = Array.from({ length: P.n }, (_, i) => (stream[at + (i >> 3)] >> (i & 7)) & 1);
  at += Math.ceil(P.n / 8);
  // Same order as the standard: y then x for the key, r2, e, r1 for encryption.
  const y = fixed(P.w);
  const x = fixed(P.w);
  const r2 = fixed(P.wr);
  const e = fixed(P.we);
  const r1 = fixed(P.wr);
  return { h, x, y, r1, r2, e };
}
