// ML-DSA (FIPS 204). Every function takes the parameter set, so the page's toy (one number per slot on a
// clock of 97) and ML-DSA-65 (256 numbers per slot on a clock of 8380417) run the same code, hashing included.
// The ring arithmetic is the one ML-KEM uses.
import { shake128, shake256 } from './keccak';
import { add, centred, dot, mul, sub, type Poly, type Ring } from './mlkem';

export interface Params extends Ring {
  k: number;
  l: number;
  eta: number;
  tau: number;
  gamma1: number;
  gamma2: number;
  /** Low bits dropped from each public number. */
  d: number;
  omega: number;
  /** Bytes in the challenge fingerprint. */
  ctilde: number;
}
const beta = (P: Params) => P.tau * P.eta;
/** The ranges the signer works in: the largest answer it keeps, and the smallest and largest mask number it can draw. */
export const limits = (P: Params) => ({ answer: P.gamma1 - beta(P) - 1, maskLow: 1 - P.gamma1, maskHigh: P.gamma1 });

export const ML_DSA_65: Params = { n: 256, q: 8380417, k: 6, l: 5, eta: 4, tau: 49, gamma1: 2 ** 19, gamma2: (8380417 - 1) / 32, d: 13, omega: 55, ctilde: 48 };
/** The page's toy: one number per slot, a clock of 97, a two-by-two grid, one plus-or-minus-one challenge. */
export const TOY: Params = { n: 1, q: 97, k: 2, l: 2, eta: 2, tau: 1, gamma1: 8, gamma2: 8, d: 0, omega: 2, ctilde: 32 };

const mod = (a: number, q: number) => ((a % q) + q) % q;
const cat = (...parts: (Uint8Array | number[])[]) => Uint8Array.from(parts.flatMap((p) => [...p]));
const range = (n: number) => Array.from({ length: n }, (_, i) => i);
const bitlen = (x: number) => (x ? x.toString(2).length : 0);
/** Largest distance from 0 the short way round the clock, over every number in the list. */
export const biggest = (P: Params, v: Poly[]) => Math.max(...v.flat().map((x) => Math.abs(centred(x, P.q))));
const centredMod = (r: number, a: number) => {
  const m = mod(r, a);
  return m > a / 2 ? m - a : m;
};

// ---------- Rounding: split a number on the clock into a coarse part and a remainder ----------

export function power2Round(P: Params, r: number) {
  const r0 = centredMod(r, 2 ** P.d);
  return { r1: (mod(r, P.q) - r0) / 2 ** P.d, r0 };
}
export function decompose(P: Params, r: number) {
  const rp = mod(r, P.q);
  const r0 = centredMod(rp, 2 * P.gamma2);
  return rp - r0 === P.q - 1 ? { r1: 0, r0: r0 - 1 } : { r1: (rp - r0) / (2 * P.gamma2), r0 };
}
export const highBits = (P: Params, r: number) => decompose(P, r).r1;
export const lowBits = (P: Params, r: number) => decompose(P, r).r0;
const makeHint = (P: Params, z: number, r: number): number => (highBits(P, r) !== highBits(P, r + z) ? 1 : 0);
function useHint(P: Params, h: number, r: number) {
  const m = (P.q - 1) / (2 * P.gamma2);
  const { r1, r0 } = decompose(P, r);
  return h === 1 ? mod(r0 > 0 ? r1 + 1 : r1 - 1, m) : r1;
}

// ---------- The core: key, signing loop with rejection, verification ----------

/** Public numbers t = A·s1 + s2, split into the published high part t1 and the kept low part t0. */
export function keygenCore(P: Params, A: Poly[][], s1: Poly[], s2: Poly[]) {
  const t = A.map((row, i) => add(P, dot(P, row, s1), s2[i]));
  const split = t.map((p) => p.map((c) => power2Round(P, c)));
  return { t, t1: split.map((p) => p.map((x) => x.r1)), t0: split.map((p) => p.map((x) => x.r0)) };
}

export type Reason = 'accepted' | 'answer too big' | 'commitment would shift' | 'hint too big';
export interface Attempt {
  /** 1 for the first try. */
  attempt: number;
  y: Poly[];
  w: Poly[];
  w1: Poly[];
  /** Fingerprint of the message and the commitment's high part; the challenge is drawn from it. */
  ctilde: Uint8Array;
  c: Poly;
  z: Poly[];
  /** Largest answer number (short way round), checked against gamma1 - beta. */
  zMax: number;
  /** Largest remainder of the commitment after taking away c·s2, checked against gamma2 - beta. */
  r0Max: number | null;
  reason: Reason;
}

/**
 * Commit to a masked value, get a challenge from the message and the commitment, answer with mask plus
 * challenge times secret, and throw the answer away if it would leak the secret. Every try goes to `record`.
 */
export function signCore(
  P: Params,
  key: { A: Poly[][]; s1: Poly[]; s2: Poly[]; t0: Poly[] },
  mask: (attempt: number) => Poly[],
  challenge: (w1: Poly[]) => { ctilde: Uint8Array; c: Poly },
  record: (a: Attempt) => void = () => {},
) {
  const b = beta(P);
  for (let attempt = 1; ; attempt++) {
    const y = mask(attempt - 1);
    const w = key.A.map((row) => dot(P, row, y));
    const w1 = w.map((p) => p.map((x) => highBits(P, x)));
    const { ctilde, c } = challenge(w1);
    const z = y.map((p, i) => add(P, p, mul(P, c, key.s1[i])));
    const base = { attempt, y, w, w1, ctilde, c, z, zMax: biggest(P, z) };
    if (base.zMax >= P.gamma1 - b) {
      record({ ...base, r0Max: null, reason: 'answer too big' });
      continue;
    }
    const wcs2 = w.map((p, i) => sub(P, p, mul(P, c, key.s2[i])));
    const r0Max = Math.max(...wcs2.flat().map((x) => Math.abs(lowBits(P, x))));
    if (r0Max >= P.gamma2 - b) {
      record({ ...base, r0Max, reason: 'commitment would shift' });
      continue;
    }
    const ct0 = key.t0.map((p) => mul(P, c, p));
    const h = ct0.map((p, i) => p.map((x, j) => makeHint(P, mod(-x, P.q), mod(wcs2[i][j] + x, P.q))));
    if (biggest(P, ct0) >= P.gamma2 || h.flat().reduce((a, x) => a + x, 0) > P.omega) {
      record({ ...base, r0Max, reason: 'hint too big' });
      continue;
    }
    record({ ...base, r0Max, reason: 'accepted' });
    return { ctilde, c, z, h, attempts: attempt };
  }
}

/** Rebuild the commitment from public values only (A·z − c·t1·2^d, repaired by the hints) and re-derive the challenge. */
export function verifyCore(P: Params, A: Poly[][], t1: Poly[], z: Poly[], h: number[][], ctilde: Uint8Array, challenge: (w1: Poly[]) => { ctilde: Uint8Array; c: Poly }) {
  const c = sampleInBall(P, ctilde);
  if (biggest(P, z) >= P.gamma1 - beta(P)) return { ok: false, c, approx: null, w1: null, again: null };
  const approx = A.map((row, i) => sub(P, dot(P, row, z), mul(P, c, t1[i].map((x) => mod(x * 2 ** P.d, P.q)))));
  const w1 = approx.map((p, i) => p.map((x, j) => useHint(P, h[i][j], x)));
  const again = challenge(w1).ctilde;
  return { ok: again.every((x, i) => x === ctilde[i]), c, approx, w1, again };
}

// ---------- Sampling from SHAKE, as the standard does ----------

/** A byte reader over SHAKE output that asks for more when it runs out. */
function reader(f: (m: Uint8Array, n: number) => Uint8Array, seed: Uint8Array, start: number) {
  let len = start;
  let buf = f(seed, len);
  let at = 0;
  return () => {
    if (at >= buf.length) buf = f(seed, (len *= 2));
    return buf[at++];
  };
}

/** Uniform numbers on the clock: three bytes, keep bitlen(q) bits, reject anything past the clock. */
function rejUniform(P: Params, seed: Uint8Array): Poly {
  const next = reader(shake128, seed, 840);
  const mask = 2 ** bitlen(P.q - 1) - 1;
  const out: Poly = [];
  while (out.length < P.n) {
    const v = (next() | (next() << 8) | (next() << 16)) & mask;
    if (v < P.q) out.push(v);
  }
  return out;
}
/** Small secret numbers between -eta and eta, from half-bytes. */
function rejBounded(P: Params, seed: Uint8Array): Poly {
  const next = reader(shake256, seed, 272);
  const out: Poly = [];
  const take = (z: number) => {
    if (out.length >= P.n) return;
    if (P.eta === 2 && z < 15) out.push(mod(2 - (z % 5), P.q));
    if (P.eta === 4 && z < 9) out.push(mod(4 - z, P.q));
  };
  while (out.length < P.n) {
    const b = next();
    take(b & 15);
    take(b >> 4);
  }
  return out;
}
/** The challenge: tau places set to plus or minus one, the rest zero, chosen by the fingerprint. */
export function sampleInBall(P: Params, rho: Uint8Array): Poly {
  const next = reader(shake256, rho, 136);
  const signs = range(8).map(next);
  const c: Poly = Array(P.n).fill(0);
  for (let i = P.n - P.tau; i < P.n; i++) {
    let j = next();
    while (j > i) j = next();
    const bit = i + P.tau - P.n;
    c[i] = c[j];
    c[j] = (signs[bit >> 3] >> (bit & 7)) & 1 ? P.q - 1 : 1;
  }
  return c;
}

// ---------- Bit packing ----------

function pack(coeffs: number[], bits: number): Uint8Array {
  const out = new Uint8Array(Math.ceil((coeffs.length * bits) / 8));
  coeffs.forEach((c, i) => {
    for (let j = 0; j < bits; j++) out[(i * bits + j) >> 3] |= ((c >> j) & 1) << ((i * bits + j) & 7);
  });
  return out;
}
function unpack(b: Uint8Array, bits: number, count: number): number[] {
  return range(count).map((i) => range(bits).reduce((acc, j) => acc + ((b[(i * bits + j) >> 3] >> ((i * bits + j) & 7)) & 1) * 2 ** j, 0));
}
const polyBytes = (P: Params, bits: number) => Math.ceil((P.n * bits) / 8);
/** Pack numbers between -a and b as b - x. */
const packBounded = (P: Params, p: Poly, a: number, b: number) => pack(p.map((x) => b - centred(x, P.q)), bitlen(a + b));
const unpackBounded = (P: Params, bytes: Uint8Array, a: number, b: number) => unpack(bytes, bitlen(a + b), P.n).map((v) => mod(b - v, P.q));
function slices(b: Uint8Array, ...lens: number[]) {
  let at = 0;
  return lens.map((len) => b.slice(at, (at += len)));
}

const t1Bits = (P: Params) => bitlen(P.q - 1) - P.d;
/** The kept low part t0 lies between -(2^(d-1) - 1) and 2^(d-1); with d = 0 nothing is kept. */
const t0Bound = (P: Params) => (P.d ? [2 ** (P.d - 1) - 1, 2 ** (P.d - 1)] : [0, 0]) as [number, number];
const zBits = (P: Params) => 1 + bitlen(P.gamma1 - 1);
const w1Encode = (P: Params, w1: Poly[]) => cat(...w1.map((p) => pack(p, bitlen((P.q - 1) / (2 * P.gamma2) - 1))));

function hintPack(P: Params, h: number[][]) {
  const y = new Uint8Array(P.omega + P.k);
  let index = 0;
  h.forEach((p, i) => {
    p.forEach((bit, j) => bit && (y[index++] = j));
    y[P.omega + i] = index;
  });
  return y;
}
function hintUnpack(P: Params, y: Uint8Array): number[][] | null {
  const h = range(P.k).map(() => Array(P.n).fill(0));
  let index = 0;
  for (let i = 0; i < P.k; i++) {
    const end = y[P.omega + i];
    if (end < index || end > P.omega) return null;
    for (let first = index; index < end; index++) {
      if (index > first && y[index - 1] >= y[index]) return null;
      h[i][y[index]] = 1;
    }
  }
  for (let i = index; i < P.omega; i++) if (y[i] !== 0) return null;
  return h;
}

// ---------- Keys and signatures as bytes ----------

/** The standard samples the grid in the transformed (NTT) form that makes multiplying fast. We convert it back and multiply the plain way. */
const Q = 8380417;
const ZETAS = range(256).map((k) => {
  const rev = parseInt(k.toString(2).padStart(8, '0').split('').reverse().join(''), 2);
  let z = 1;
  for (let j = 0; j < rev; j++) z = (z * 1753) % Q;
  return z;
});
function invNtt(f: Poly): Poly {
  const w = [...f];
  let m = 256;
  for (let len = 1; len < 256; len *= 2)
    for (let start = 0; start < 256; start += 2 * len) {
      const z = Q - ZETAS[--m];
      for (let j = start; j < start + len; j++) {
        const t = w[j];
        w[j] = mod(t + w[j + len], Q);
        w[j + len] = mod(z * mod(t - w[j + len], Q), Q);
      }
    }
  return w.map((c) => (c * 8347681) % Q);
}

/** The public grid from its 32-byte seed. With one number per slot the transformed form is the plain form. */
export function expandA(P: Params, rho: Uint8Array): Poly[][] {
  const plain = P.n === 256 ? invNtt : (p: Poly) => p;
  return range(P.k).map((i) => range(P.l).map((j) => plain(rejUniform(P, cat(rho, [j, i])))));
}
const expandS = (P: Params, rhoP: Uint8Array) => {
  const s = range(P.l + P.k).map((r) => rejBounded(P, cat(rhoP, [r & 255, r >> 8])));
  return { s1: s.slice(0, P.l), s2: s.slice(P.l) };
};
function expandMask(P: Params, rhoPP: Uint8Array, kappa: number): Poly[] {
  const bits = zBits(P);
  return range(P.l).map((r) => unpack(shake256(cat(rhoPP, [(kappa + r) & 255, (kappa + r) >> 8]), polyBytes(P, bits)), bits, P.n).map((v) => mod(P.gamma1 - v, P.q)));
}
const challengeFrom = (P: Params, mu: Uint8Array) => (w1: Poly[]) => {
  const ctilde = shake256(cat(mu, w1Encode(P, w1)), P.ctilde);
  return { ctilde, c: sampleInBall(P, ctilde) };
};

const lengths = (P: Params) => {
  const eta = polyBytes(P, bitlen(2 * P.eta));
  return {
    pk: 32 + P.k * polyBytes(P, t1Bits(P)),
    sk: 128 + (P.l + P.k) * eta + P.k * polyBytes(P, P.d),
    sig: P.ctilde + P.l * polyBytes(P, zBits(P)) + P.omega + P.k,
    eta,
  };
};

function decodeSk(P: Params, sk: Uint8Array) {
  const L = lengths(P);
  const [rho, K, tr, ...rest] = slices(sk, 32, 32, 64, ...Array(P.l + P.k).fill(L.eta), ...Array(P.k).fill(polyBytes(P, P.d)));
  const s = rest.slice(0, P.l + P.k).map((b) => unpackBounded(P, b, P.eta, P.eta));
  const t0 = rest.slice(P.l + P.k).map((b) => unpackBounded(P, b, ...t0Bound(P)));
  return { rho, K, tr, s1: s.slice(0, P.l), s2: s.slice(P.l), t0 };
}
function decodePk(P: Params, pk: Uint8Array) {
  const [rho, ...t] = slices(pk, 32, ...Array(P.k).fill(polyBytes(P, t1Bits(P))));
  return { rho, t1: t.map((b) => unpack(b, t1Bits(P), P.n)) };
}
/** The message as signed: a zero byte, the context length, the context, then the message (pure ML-DSA). */
const formatted = (msg: Uint8Array, ctx: Uint8Array) => cat([0, ctx.length], ctx, msg);

export function keygen(P: Params, xi: Uint8Array) {
  const [rho, rhoP, K] = slices(shake256(cat(xi, [P.k, P.l]), 128), 32, 64, 32);
  const A = expandA(P, rho);
  const { s1, s2 } = expandS(P, rhoP);
  const { t1, t0 } = keygenCore(P, A, s1, s2);
  const pk = cat(rho, ...t1.map((p) => pack(p, t1Bits(P))));
  const tr = shake256(pk, 64);
  const sk = cat(rho, K, tr, ...[...s1, ...s2].map((p) => packBounded(P, p, P.eta, P.eta)), ...t0.map((p) => packBounded(P, p, ...t0Bound(P))));
  return { pk, sk, A, s1, s2, t1, t0 };
}

/** Deterministic signing when `rnd` is 32 zero bytes (the default), hedged when it is fresh random bytes. */
export function sign(P: Params, sk: Uint8Array, msg: Uint8Array, opts: { ctx?: Uint8Array; rnd?: Uint8Array; record?: (a: Attempt) => void } = {}) {
  const { rho, K, tr, s1, s2, t0 } = decodeSk(P, sk);
  const mu = shake256(cat(tr, formatted(msg, opts.ctx ?? new Uint8Array())), 64);
  const rhoPP = shake256(cat(K, opts.rnd ?? new Uint8Array(32), mu), 64);
  const out = signCore(P, { A: expandA(P, rho), s1, s2, t0 }, (i) => expandMask(P, rhoPP, i * P.l), challengeFrom(P, mu), opts.record);
  const sig = cat(out.ctilde, ...out.z.map((p) => packBounded(P, p, P.gamma1 - 1, P.gamma1)), hintPack(P, out.h));
  return { sig, ...out };
}

/** Verification with its working: the challenge, the rebuilt commitment and its high part. */
export function verifyDetail(P: Params, pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx = new Uint8Array()) {
  const no = { ok: false, c: null, approx: null, w1: null, again: null, z: null };
  if (sig.length !== lengths(P).sig || pk.length !== lengths(P).pk) return no;
  const { rho, t1 } = decodePk(P, pk);
  const [ctilde, ...rest] = slices(sig, P.ctilde, ...Array(P.l).fill(polyBytes(P, zBits(P))), P.omega + P.k);
  const z = rest.slice(0, P.l).map((b) => unpackBounded(P, b, P.gamma1 - 1, P.gamma1));
  const h = hintUnpack(P, rest[P.l]);
  if (!h) return no;
  const mu = shake256(cat(shake256(pk, 64), formatted(msg, ctx)), 64);
  return { ...verifyCore(P, expandA(P, rho), t1, z, h, ctilde, challengeFrom(P, mu)), z };
}
export const verify = (P: Params, pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx = new Uint8Array()) => verifyDetail(P, pk, msg, sig, ctx).ok;

export const sizes = (P: Params) => {
  const { pk, sk, sig } = lengths(P);
  return { pk, sk, sig };
};
