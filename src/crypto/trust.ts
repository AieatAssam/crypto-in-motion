// "Who chose the numbers": the constructions behind constants that standards ask everyone to trust.
import { modinv, modpow } from './rsa';

// ---------- The NIST P-curve seeds ----------

/** Seeds as published in FIPS 186-4 Appendix D.1.2, with the clock time (UTC) and candidate number reported in 2026 to reproduce each. */
export const P_SEEDS = {
  'P-192': { seed: '3045ae6fc8422f64ed579528d38120eae12196d5', time: '1997-05-18T14:45:34Z', candidate: 139 },
  'P-224': { seed: 'bd71344799d5c7fcdc45b59fa3b9ab8f6a948bc5', time: '1998-04-03T12:52:07Z', candidate: 7026 },
  'P-256': { seed: 'c49d360886e704936a6678e1139d26b7819f7e90', time: '1997-08-16T01:52:34Z', candidate: 1842 },
  'P-384': { seed: 'a335926aa319a27a1d00896a6773a4827acdac73', time: '1997-08-30T14:50:08Z', candidate: 2688 },
  'P-521': { seed: 'd09e8800291cb85396cc6717393284aaa0da64ba', time: '1997-08-08T01:12:04Z', candidate: 1136 },
} as const;

const MASK48 = (1n << 48n) - 1n;
/** The standard C generator lrand48 (POSIX): one step of its 48-bit state. */
export const lrand48Step = (x: bigint) => (0x5deece66dn * x + 0xbn) & MASK48;
/** How srand48 turns a clock time in seconds into the starting state. */
export const lrand48Start = (unixSeconds: number) => (BigInt(unixSeconds) << 16n) | 0x330en;

/**
 * Start the generator from a clock time, take one byte (the top 8 bits of the state) per step,
 * and cut the stream into 20-byte candidates. Returns candidate number `n` (counting from 1) as hex.
 * `record` receives each byte of that candidate as it is produced.
 */
export function seedFromClock(unixSeconds: number, n: number, record: (state: bigint, byte: number) => void = () => {}): string {
  let x = lrand48Start(unixSeconds);
  let out = '';
  for (let i = 0; i < 20 * n; i++) {
    x = lrand48Step(x);
    if (i < 20 * (n - 1)) continue;
    const byte = Number(x >> 40n);
    record(x, byte);
    out += byte.toString(16).padStart(2, '0');
  }
  return out;
}

// ---------- Choosing the smallest that works (Curve25519's prime) ----------

/** Miller-Rabin with fixed bases: a number that passes is prime beyond reasonable doubt. */
export function isProbablePrime(n: bigint): boolean {
  if (n < 2n) return false;
  const bases = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n];
  for (const p of bases) if (n % p === 0n) return n === p;
  let [d, r] = [n - 1n, 0];
  for (; d % 2n === 0n; d /= 2n) r++;
  return bases.every((a) => {
    let x = modpow(a, d, n);
    if (x === 1n || x === n - 1n) return true;
    for (let i = 1; i < r; i++) if ((x = (x * x) % n) === n - 1n) return true;
    return false;
  });
}

/** Walk down from 2^bits one at a time and report each number tried until the first prime. */
export function offsetsTried(bits: number): { offset: number; prime: boolean }[] {
  const out: { offset: number; prime: boolean }[] = [];
  for (let c = 1; !out.at(-1)?.prime; c++) out.push({ offset: c, prime: isProbablePrime(2n ** BigInt(bits) - BigInt(c)) });
  return out;
}

// ---------- A toy Dual_EC_DRBG ----------

export type Point = [bigint, bigint] | null;
/** A curve y² = x³ + a·x + b on a clock of size p, with `order` points. */
export interface Weier {
  p: bigint;
  a: bigint;
  b: bigint;
  order: bigint;
}
/** Small curve with the same shape as P-256 (a = -3) and a prime number of points. */
export const TOY_W: Weier = { p: 107n, a: -3n, b: 5n, order: 101n };
export const TOY_P: Point = [1n, 18n];

const m = (x: bigint, p: bigint) => ((x % p) + p) % p;
export function addPoints(C: Weier, P: Point, Q: Point): Point {
  if (!P) return Q;
  if (!Q) return P;
  const [x1, y1] = P;
  const [x2, y2] = Q;
  if (x1 === x2 && m(y1 + y2, C.p) === 0n) return null;
  const slope = x1 === x2 ? m((3n * x1 * x1 + C.a) * modinv(2n * y1, C.p), C.p) : m((y2 - y1) * modinv(m(x2 - x1, C.p), C.p), C.p);
  const x3 = m(slope * slope - x1 - x2, C.p);
  return [x3, m(slope * (x1 - x3) - y1, C.p)];
}
export function times(C: Weier, k: bigint, P: Point): Point {
  let out: Point = null;
  for (k = m(k, C.order); k > 0n; k >>= 1n, P = addPoints(C, P, P)) if (k & 1n) out = addPoints(C, out, P);
  return out;
}
/** A point with this left-right position (either of the two mirror images). Needs p = 3 mod 4. */
export function lift(C: Weier, x: bigint): Point {
  const rhs = m(x * x * x + C.a * x + C.b, C.p);
  const y = modpow(rhs, (C.p + 1n) / 4n, C.p);
  return (y * y) % C.p === rhs ? [x, y] : null;
}

/** Whoever publishes Q can pick it as a known multiple of P. Then P = d·Q for a d only they know. */
export function makeQ(C: Weier, P: Point, d: bigint): Point {
  return times(C, modinv(d, C.order), P);
}

export interface DualEcStep {
  state: bigint;
  output: bigint;
}
/**
 * The generator: new state = x of (state·P); output = x of (new state·Q).
 * The real one also drops the top 16 bits of each output, so the attack has to try 65536 candidates.
 */
export function dualEc(C: Weier, P: Point, Q: Point, seed: bigint, count: number): DualEcStep[] {
  const out: DualEcStep[] = [];
  let state = seed;
  for (let i = 0; i < count; i++) {
    state = times(C, state, P)![0];
    out.push({ state, output: times(C, state, Q)![0] });
  }
  return out;
}

/** The shortcut: from ONE output and the secret d, compute the generator's next state, then every later output. */
export function predictNext(C: Weier, P: Point, Q: Point, d: bigint, output: bigint, count: number): DualEcStep[] {
  const R = lift(C, output);
  if (!R) throw new Error('that output is not the left-right position of any point');
  const nextState = times(C, d, R)![0];
  const out: DualEcStep[] = [{ state: nextState, output: times(C, nextState, Q)![0] }];
  return [...out, ...dualEc(C, P, Q, nextState, count - 1)];
}
