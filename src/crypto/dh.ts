// Key agreement. Classic Diffie-Hellman is modpow from rsa.ts; this file adds the curve version (RFC 7748).
// Not constant time: this code is for explanation and tests, not for protecting real secrets.
import { modinv, modpow } from './rsa';

/** Classic Diffie-Hellman on a clock of size p: what you send, and what both sides end up with. */
export const dhPublic = (g: bigint, secret: bigint, p: bigint) => modpow(g, secret, p);
export const dhShared = (theirPublic: bigint, secret: bigint, p: bigint) => modpow(theirPublic, secret, p);

/** A curve v² = u³ + a·u² + u, with all numbers on a clock of size p. `bits` is the length of a secret. */
export interface Curve {
  p: bigint;
  a: bigint;
  bits: number;
}
export const CURVE25519: Curve = { p: 2n ** 255n - 19n, a: 486662n, bits: 255 };

export interface LadderStep {
  bit: number;
  /** The two neighbouring multiples the ladder carries, as u-coordinates (null is the point at infinity). */
  low: bigint | null;
  high: bigint | null;
  /** Which multiples of the starting point they are. */
  lowTimes: bigint;
}

/** Multiply the point with u-coordinate `u` by `k` using the Montgomery ladder: one double and one add per secret bit. */
export function ladder(k: bigint, u: bigint, C: Curve, record: (s: LadderStep) => void = () => {}): bigint {
  const { p } = C;
  const m = (x: bigint) => ((x % p) + p) % p;
  const a24 = m((C.a - 2n) * modinv(4n, p));
  const affine = (x: bigint, z: bigint) => (z === 0n ? null : m(x * modinv(z, p)));
  let [x2, z2, x3, z3, swap, times] = [1n, 0n, m(u), 1n, 0n, 0n];
  for (let t = C.bits - 1; t >= 0; t--) {
    const bit = (k >> BigInt(t)) & 1n;
    if (swap ^ bit) [x2, z2, x3, z3] = [x3, z3, x2, z2];
    swap = bit;
    const [A, B, Cc, D] = [m(x2 + z2), m(x2 - z2), m(x3 + z3), m(x3 - z3)];
    const [AA, BB, DA, CB] = [m(A * A), m(B * B), m(D * A), m(Cc * B)];
    const E = m(AA - BB);
    [x3, z3] = [m((DA + CB) ** 2n), m(u * m((DA - CB) ** 2n))];
    [x2, z2] = [m(AA * BB), m(E * (AA + a24 * E))];
    times = 2n * times + bit;
    const [lo, hi] = swap ? [affine(x3, z3), affine(x2, z2)] : [affine(x2, z2), affine(x3, z3)];
    record({ bit: Number(bit), low: lo, high: hi, lowTimes: times });
  }
  if (swap) [x2, z2] = [x3, z3];
  return m(x2 * modpow(z2, p - 2n, p));
}

const fromLE = (b: ArrayLike<number>) => Array.from(b).reduceRight((acc, v) => (acc << 8n) | BigInt(v), 0n);
const toLE = (n: bigint) => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));

/** X25519 as specified: fix three low bits and the top bits of the secret, then run the ladder. */
export function x25519(secret: ArrayLike<number>, u: ArrayLike<number>): Uint8Array {
  const k = (fromLE(secret) & ~7n & ((1n << 255n) - 1n)) | (1n << 254n);
  return toLE(ladder(k, fromLE(u) & ((1n << 255n) - 1n), CURVE25519));
}
export const X25519_BASE = toLE(9n);

/** Every point (u, v) on a small curve, for drawing. Only sensible for small p. */
export function points(C: Curve): [bigint, bigint][] {
  const out: [bigint, bigint][] = [];
  for (let u = 0n; u < C.p; u++) for (let v = 0n; v < C.p; v++) if ((v * v) % C.p === (u * u * u + C.a * u * u + u) % C.p) out.push([u, v]);
  return out;
}

/** The small curve drawn on the page. Like Curve25519, its number of points is 8 times a prime (104 = 8 × 13). */
export const TOY_CURVE: Curve = { p: 101n, a: 6n, bits: 6 };
export const TOY_BASE = 3n;

/** What a listener must do: count multiplications from g until the landing point appears. */
export function listenerTries(g: bigint, landing: bigint, p: bigint): number {
  let tries = 1;
  for (let x = g % p; x !== landing; x = (x * g) % p) tries++;
  return tries;
}
