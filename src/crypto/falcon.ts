// Falcon (the FN-DSA candidate). Falcon's lattice is the set of pairs (s1, s2) of slots with s1 + s2·h = 0 on the clock.
// With one number per slot that lattice is a flat grid of points, which the page draws. verify() is the same function at
// both sizes: one number per slot on a clock of 97 for the page, 512 numbers per slot on a clock of 12289 for Falcon-512.
// Spec: Falcon v1.2 (2020-10-01), https://falcon-sign.info/falcon.pdf. Key generation and signing at full size are the library's.
import { shake256 } from './keccak';
import { centred, mul, type Poly, type Ring } from './mlkem';

export type Vec = [number, number];
export type Basis = [Vec, Vec];

const mod = (a: number, q: number) => ((a % q) + q) % q;
/** Nearest whole number to a / b, in whole-number arithmetic (halves round up). */
const roundDiv = (a: number, b: number): number => (b < 0 ? roundDiv(-a, -b) : Math.floor((2 * a + b) / (2 * b)));
const dot = (a: Vec, b: Vec) => a[0] * b[0] + a[1] * b[1];
export const det = (B: Basis) => B[0][0] * B[1][1] - B[0][1] * B[1][0];

/** Falcon spec Algorithm 3: SHAKE-256 of nonce and message, read as 16-bit numbers, keeping those below the largest multiple of q. */
export function hashToPoint(R: Ring, nonce: Uint8Array, msg: Uint8Array): Poly {
  const str = Uint8Array.from([...nonce, ...msg]);
  const limit = Math.floor(65536 / R.q) * R.q;
  // shake256 has a fixed output length; asking for more gives a longer copy of the same stream.
  for (let len = 4 * R.n + 64; ; len *= 2) {
    const b = shake256(str, len);
    const out: Poly = [];
    for (let i = 0; i + 1 < len && out.length < R.n; i += 2) {
      const t = (b[i] << 8) | b[i + 1];
      if (t < limit) out.push(t % R.q);
    }
    if (out.length === R.n) return out;
  }
}

/** Falcon spec Algorithm 16 without the byte formats: s1 = c - s2·h, then the pair must be short. */
export function verify(R: Ring, h: Poly, c: Poly, s2: Poly, bound: number) {
  const s2h = mul(R, s2, h);
  const s1 = c.map((v, i) => centred(v - s2h[i], R.q));
  const norm = [...s1, ...s2].reduce((acc, x) => acc + x * x, 0);
  return { s1, s2, norm, ok: norm <= bound };
}

// ---------- One number per slot: the lattice is a grid in the plane ----------

/** Key from two small numbers f and g, as Falcon's NTRUGen does at degree one: h = g / f, and F, G with f·G - g·F = q. */
export function toyKeygen(q: number, f: number, g: number) {
  // Whole numbers u, w with f·u + g·w = 1 (extended Euclid).
  let [r0, r1, u0, u1, w0, w1] = [f, g, 1, 0, 0, 1];
  while (r1 !== 0) {
    const k = Math.floor(r0 / r1);
    [r0, r1, u0, u1, w0, w1] = [r1, r0 - k * r1, u1, u0 - k * u1, w1, w0 - k * w1];
  }
  if (Math.abs(r0) !== 1) throw new Error(`f and g share the factor ${Math.abs(r0)}`);
  let [F, G] = [-q * w0 * r0, q * u0 * r0];
  // Reduce (F, G) against (f, g) so the second secret vector is short too. This keeps f·G - g·F = q.
  const k = roundDiv(F * f + G * g, f * f + g * g);
  [F, G] = [F - k * f, G - k * g];
  let inv = 1;
  while ((inv * f - 1) % q !== 0 && inv < q) inv++;
  if (inv === q) throw new Error(`f = ${f} has no inverse on a clock of ${q}`);
  const h = mod(g * inv, q);
  /** Rows of the secret basis and of the public basis. Both make the same grid: every row has s1 + s2·h = 0 on the clock. */
  const secret: Basis = [
    [g, -f],
    [G, -F],
  ];
  const pub: Basis = [
    [q, 0],
    [-h, 1],
  ];
  return { q, f, g, F, G, h, secret, pub };
}

/**
 * Babai rounding: write the target in steps of the two basis rows, round each count to a whole number,
 * and step back out. The difference target - point is the signature. Counts are kept as whole numerators over det(B).
 */
export function babai(B: Basis, target: Vec) {
  const D = det(B);
  const num: Vec = [target[0] * B[1][1] - target[1] * B[1][0], target[1] * B[0][0] - target[0] * B[0][1]];
  const z: Vec = [roundDiv(num[0], D), roundDiv(num[1], D)];
  const point: Vec = [z[0] * B[0][0] + z[1] * B[1][0], z[0] * B[0][1] + z[1] * B[1][1]];
  /** counts: how many of each row reach the target exactly, before rounding (num / det, for display). */
  const counts: Vec = [num[0] / D, num[1] / D];
  return { target, det: D, num, counts, z, point, s: [target[0] - point[0], target[1] - point[1]] as Vec };
}

/** Far corner of the box the two rows span: one of each row added. */
export const corner = (B: Basis): Vec => [B[0][0] + B[1][0], B[0][1] + B[1][1]];

/** Sign a hash c with a basis at degree one: the target is (c, 0). With the public basis the nearest point found is (0, 0) or (q, 0). */
export function toySign(B: Basis, q: number, c: number) {
  return babai(B, [centred(c, q), 0]);
}

/** The toy's limit on s1² + s2²: the far corner of the box rounding can land in, a quarter of the longer diagonal squared. */
export const toyBound = (B: Basis) => Math.floor(Math.max(...[1, -1].map((sg) => (B[0][0] + sg * B[1][0]) ** 2 + (B[0][1] + sg * B[1][1]) ** 2)) / 4);

/** Every grid point (s1, s2) with both numbers within r of zero: the pairs with s1 + s2·h = 0 on the clock. */
export function gridPoints(q: number, h: number, r: number): Vec[] {
  const out: Vec[] = [];
  for (let b = -r; b <= r; b++) for (let a = -r; a <= r; a++) if (mod(a + b * h, q) === 0) out.push([a, b]);
  return out;
}

/** Lagrange-Gauss reduction: in two dimensions it finds the shortest basis of the grid from any basis, in a few steps. */
export function reduce2(B: Basis) {
  let [a, b]: Basis = [[...B[0]], [...B[1]]];
  let steps = 0;
  for (;;) {
    if (dot(a, a) > dot(b, b)) [a, b] = [b, a];
    const k = roundDiv(dot(a, b), dot(a, a));
    if (k === 0) return { basis: [a, b] as Basis, steps };
    b = [b[0] - k * a[0], b[1] - k * a[1]];
    steps++;
  }
}

// ---------- Full size: Falcon-512 byte formats (Falcon spec section 3.11) ----------

export const FALCON512 = { R: { n: 512, q: 12289 } as Ring, bound: 34034726, pkBytes: 897, nonceBytes: 40, maxSigBytes: 752 };

/** Read bits most significant first. */
function bitReader(b: Uint8Array) {
  let pos = 0;
  return {
    read(k: number) {
      let v = 0;
      for (let i = 0; i < k; i++, pos++) {
        if (pos >= 8 * b.length) throw new Error('ran out of bits');
        v = (v << 1) | ((b[pos >> 3] >> (7 - (pos & 7))) & 1);
      }
      return v;
    },
    get pos() {
      return pos;
    },
  };
}

/** Public key: one header byte 0x09, then 512 numbers of 14 bits each. */
export function decodePublicKey(pk: Uint8Array): Poly {
  if (pk.length !== FALCON512.pkBytes || pk[0] !== 0x09) throw new Error('not a Falcon-512 public key');
  const r = bitReader(pk.subarray(1));
  const h = Array.from({ length: 512 }, () => r.read(14));
  if (h.some((x) => x >= FALCON512.R.q)) throw new Error('public key number off the clock');
  return h;
}

/** Falcon spec Algorithm 18: per number a sign bit, 7 low bits, then the high part counted in zeros ended by a one. */
export function decompress(b: Uint8Array, n: number): Poly {
  const r = bitReader(b);
  const out: Poly = [];
  for (let i = 0; i < n; i++) {
    const sign = r.read(1);
    let v = r.read(7);
    while (!r.read(1)) if ((v += 128) > 2047) throw new Error('number too large');
    if (sign && v === 0) throw new Error('minus zero');
    out.push(sign ? -v : v);
  }
  // Only zero bits may pad the last byte, and no byte may follow it: one signature, one encoding.
  if (Math.ceil(r.pos / 8) !== b.length || r.read(8 * b.length - r.pos) !== 0) throw new Error('extra bits');
  return out;
}

/** Detached signature: header byte 0x39, a 40-byte nonce, then the compressed s2. */
export function decodeSignature(sig: Uint8Array) {
  if (sig.length > FALCON512.maxSigBytes || sig.length < 42 || sig[0] !== 0x39) throw new Error('not a Falcon-512 signature');
  return { nonce: sig.subarray(1, 41), s2: decompress(sig.subarray(41), 512) };
}

/** Verify a Falcon-512 signature made by any implementation. Returns null for a malformed encoding. */
export function falcon512Verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
  let h: Poly, parts: ReturnType<typeof decodeSignature>;
  try {
    [h, parts] = [decodePublicKey(pk), decodeSignature(sig)];
  } catch {
    return null;
  }
  const c = hashToPoint(FALCON512.R, parts.nonce, msg);
  return { c, ...verify(FALCON512.R, h, c, parts.s2, FALCON512.bound) };
}
