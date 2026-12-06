// Signatures. RSA run the other way (RFC 8017), ECDSA (FIPS 186-5) on any curve from trust.ts,
// EdDSA (RFC 8032) on any twisted Edwards curve, and a chain of certificates built from toy ECDSA.
// The toy sizes and the full sizes go through the same functions. Not constant time: for explanation only.
import { decrypt, encrypt, modinv, modpow, type RsaKey } from './rsa';
import { sha256, sha512 } from './sha2';
import { type Point, type Weier, TOY_P, TOY_W, addPoints, times } from './trust';
import { bitLength, bits2int, rfc6979K, toBytes, toInt } from './randomness';

const cat = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]));
const utf8 = (s: string) => new TextEncoder().encode(s);

// ---------- RSA signing: the round trip run the other way ----------

/**
 * Fingerprint for the toy RSA picture: SHA-256 of the message, keeping as many leftmost bits as fit under the clock
 * (one fewer than the clock size has), so the number is always smaller than n. Real RSA signatures use PSS below instead.
 */
export const rsaToyFingerprint = (msg: Uint8Array, n: bigint) => bits2int(sha256(msg), bitLength(n) - 1);
/** Sign: walk the fingerprint forward the private number of times. */
export const rsaSign = (z: bigint, k: Pick<RsaKey, 'n' | 'd'>) => decrypt(z, k);
/** Check: walk the signature forward the public number of times; anyone can, and it must land on the fingerprint. */
export const rsaCheck = (sig: bigint, k: Pick<RsaKey, 'n' | 'e'>) => encrypt(sig, k);

// ---------- RSASSA-PSS with SHA-256 and MGF1 (RFC 8017 sections 8.1 and 9.1) ----------

/** MGF1 (RFC 8017 B.2.1): stretch a seed by fingerprinting it with a counter 0, 1, 2 ... */
export function mgf1(seed: Uint8Array, len: number): Uint8Array {
  const out: number[] = [];
  for (let c = 0; out.length < len; c++) out.push(...sha256(cat(seed, toBytes(BigInt(c), 4))));
  return Uint8Array.from(out.slice(0, len));
}

export interface PssTrace {
  mHash: Uint8Array;
  salt: Uint8Array;
  /** Fingerprint of eight zero bytes, mHash and the salt. */
  H: Uint8Array;
  /** The encoded message: masked (zeros, 1, salt), then H, then the byte 0xbc. */
  EM: Uint8Array;
  sig: bigint;
}

const modBits = (n: bigint) => bitLength(n);

/** EMSA-PSS-ENCODE then RSASP1. The salt is passed in, so the same call can be replayed; real signers draw it fresh. */
export function pssSign(msg: Uint8Array, key: Pick<RsaKey, 'n' | 'd'>, salt: Uint8Array): PssTrace {
  const emBits = modBits(key.n) - 1;
  const emLen = Math.ceil(emBits / 8);
  const mHash = sha256(msg);
  if (emLen < 32 + salt.length + 2) throw new Error('the key is too short for this salt');
  const H = sha256(cat(new Uint8Array(8), mHash, salt));
  const DB = cat(new Uint8Array(emLen - salt.length - 32 - 2), Uint8Array.of(1), salt);
  const mask = mgf1(H, emLen - 33);
  const maskedDB = DB.map((b, i) => b ^ mask[i]);
  maskedDB[0] &= 0xff >> (8 * emLen - emBits);
  const EM = cat(maskedDB, H, Uint8Array.of(0xbc));
  return { mHash, salt, H, EM, sig: rsaSign(toInt(EM), key) };
}

/** RSASSA-PSS-VERIFY with salt length `sLen`. Returns the recovered encoding and whether every check passed. */
export function pssVerify(msg: Uint8Array, sig: bigint, key: Pick<RsaKey, 'n' | 'e'>, sLen = 32): { EM: Uint8Array; ok: boolean } {
  const emBits = modBits(key.n) - 1;
  const emLen = Math.ceil(emBits / 8);
  const bad = { EM: new Uint8Array(), ok: false };
  if (sig >= key.n) return bad;
  const m = rsaCheck(sig, key);
  if (bitLength(m) > emBits) return bad;
  const EM = toBytes(m, emLen);
  if (emLen < 32 + sLen + 2 || EM[emLen - 1] !== 0xbc) return { EM, ok: false };
  const maskedDB = EM.slice(0, emLen - 33);
  const H = EM.slice(emLen - 33, emLen - 1);
  if (maskedDB[0] & ~(0xff >> (8 * emLen - emBits)) & 0xff) return { EM, ok: false };
  const mask = mgf1(H, emLen - 33);
  const DB = maskedDB.map((b, i) => b ^ mask[i]);
  DB[0] &= 0xff >> (8 * emLen - emBits);
  const zeros = emLen - 32 - sLen - 2;
  if (DB.slice(0, zeros).some((b) => b !== 0) || DB[zeros] !== 1) return { EM, ok: false };
  const salt = DB.slice(DB.length - sLen);
  const H2 = sha256(cat(new Uint8Array(8), sha256(msg), salt));
  return { EM, ok: H2.every((b, i) => b === H[i]) };
}

// ---------- ECDSA (FIPS 186-5 section 6.4) on any curve y² = x³ + a·x + b ----------

/** P-256 (FIPS 186-5 / SP 800-186): a = -3, cofactor 1, so `order` is the number n of the signature clock. */
export const P256: Weier = {
  p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
  a: -3n,
  b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  order: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
};
export const P256_G: Point = [
  0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
];
/** The toy: the 101-point curve from trust.ts, its base point, and the same functions. */
export const TOY = { C: TOY_W, G: TOY_P };

/** A message fingerprint as ECDSA uses it: SHA-256, keeping the leftmost bits up to the bit length of n. */
export const ecdsaFingerprint = (C: Weier, msg: Uint8Array) => bits2int(sha256(msg), bitLength(C.order));

export interface EcdsaSig {
  r: bigint;
  s: bigint;
}
export interface SignTrace extends EcdsaSig {
  z: bigint;
  k: bigint;
  /** The point k·G. Its left-right position, on the clock of size n, is r. */
  R: Point;
  kInv: bigint;
}

/** Sign fingerprint z with private number d and per-signature number k. Null when r or s comes out 0 (pick another k). */
export function ecdsaSignWith(C: Weier, G: Point, d: bigint, z: bigint, k: bigint): SignTrace | null {
  const n = C.order;
  const R = times(C, k, G);
  if (!R) return null;
  const r = R[0] % n;
  const kInv = modinv(k, n);
  const s = (kInv * ((z + r * d) % n)) % n;
  return r === 0n || s === 0n ? null : { z, k, R, kInv, r, s };
}

export interface VerifyTrace {
  w: bigint;
  u1: bigint;
  u2: bigint;
  /** u1·G + u2·Q. The signature is good when its left-right position, on the clock of size n, equals r. */
  X: Point;
  ok: boolean;
}

/** Anyone holding the public point Q can run this. */
export function ecdsaVerify(C: Weier, G: Point, Q: Point, z: bigint, { r, s }: EcdsaSig): VerifyTrace {
  const n = C.order;
  if (r < 1n || r >= n || s < 1n || s >= n) return { w: 0n, u1: 0n, u2: 0n, X: null, ok: false };
  const w = modinv(s, n);
  const u1 = (z * w) % n;
  const u2 = (r * w) % n;
  const X = addPoints(C, times(C, u1, G), times(C, u2, Q));
  return { w, u1, u2, X, ok: X !== null && X[0] % n === r };
}

export interface Hop {
  /** How many steps of P this point is: the point is count·P. */
  count: bigint;
  at: [bigint, bigint];
}

/**
 * The points a walk of k steps from P passes through when it doubles: read k's binary digits from the left,
 * double the count so far for each digit, and take one more step of P when the digit is 1.
 * Recording only: the last point equals `times(C, k, P)` (asserted). Every count stays below the order, so no
 * point on the way is the point at infinity when 1 <= k < order.
 */
export function walkHops(C: Weier, k: bigint, P: Point): Hop[] {
  if (!P || k < 1n || k >= C.order) throw new Error('walk a count from 1 to one less than the number of points');
  const hops: Hop[] = [{ count: 1n, at: P }];
  for (const bit of k.toString(2).slice(1)) {
    const last = hops.at(-1)!;
    let count = last.count * 2n;
    let at = addPoints(C, last.at, last.at);
    if (bit === '1') [count, at] = [count + 1n, addPoints(C, at, P)];
    hops.push({ count, at: at! });
  }
  const end = times(C, k, P);
  const got = hops.at(-1)!;
  if (!end || got.count !== k || got.at[0] !== end[0] || got.at[1] !== end[1]) throw new Error('the walk must end where times() ends');
  return hops;
}

/** Sign a message with the per-signature number derived by RFC 6979 (deterministic), retrying if r or s is 0. */
export function ecdsaSign(C: Weier, G: Point, d: bigint, msg: Uint8Array): SignTrace {
  const z = ecdsaFingerprint(C, msg);
  let sig: SignTrace | null = null;
  rfc6979K(C.order, d, sha256(msg), (k) => (sig = ecdsaSignWith(C, G, d, z, k)) !== null);
  return sig!;
}

// ---------- EdDSA (RFC 8032 section 3) on a twisted Edwards curve a·x² + y² = 1 + d·x²·y² ----------

export interface Edwards {
  p: bigint;
  a: bigint;
  d: bigint;
  /** Prime number of points in the group the signatures use. */
  L: bigint;
  B: [bigint, bigint];
  /** Encoding length in bits (a multiple of 8). */
  b: number;
  /** log2 of the cofactor: all points number 2^c · L. */
  c: number;
  /** Secret scalars have exactly n + 1 bits. */
  n: number;
}
type EPoint = [bigint, bigint];

/** Ed25519 (RFC 8032 section 5.1). */
export const ED25519: Edwards = {
  p: 2n ** 255n - 19n,
  a: -1n,
  d: 37095705934669439343138083508754565189542113879843219016388785533085940283555n,
  L: 2n ** 252n + 27742317777372353535851937790883648493n,
  B: [
    15112221349535400772501151409588531511454012693041857206046113283949847762202n,
    46316835694926478169428394003475163141307993866256225615783033603165251855960n,
  ],
  b: 256,
  c: 3,
  n: 254,
};

/**
 * A toy with the same shape: p = 5 on division by 8 like 2^255 - 19, a = -1, d not a square, 8 times a prime points.
 * With p = 797, d = 3 is the smallest non-square giving 8 times a prime points (776 = 8 times 97).
 * B is the point with the smallest y, and even x, among those of order L. Checked in tests/signatures.test.ts.
 * Encodings are 2 bytes instead of 32, and H keeps 4 bytes of SHA-512 instead of 64.
 */
export const TOY_ED: Edwards = { p: 797n, a: -1n, d: 3n, L: 97n, B: [140n, 4n], b: 16, c: 3, n: 14 };

const md = (x: bigint, p: bigint) => ((x % p) + p) % p;
export function edAdd(E: Edwards, [x1, y1]: EPoint, [x2, y2]: EPoint): EPoint {
  const { p } = E;
  const t = md(E.d * x1 * x2 * y1 * y2, p);
  return [md((x1 * y2 + y1 * x2) * modinv(1n + t, p), p), md((y1 * y2 - E.a * x1 * x2) * modinv(md(1n - t, p), p), p)];
}
export function edTimes(E: Edwards, k: bigint, P: EPoint): EPoint {
  let out: EPoint = [0n, 1n];
  for (; k > 0n; k >>= 1n, P = edAdd(E, P, P)) if (k & 1n) out = edAdd(E, out, P);
  return out;
}

const le = (b: Uint8Array) => toInt(Uint8Array.from(b).reverse());
const toLe = (n: bigint, len: number) => toBytes(n, len).reverse();
/** H: SHA-512, keeping the first 2b bits (all 64 bytes for Ed25519). */
const edHash = (E: Edwards, m: Uint8Array) => sha512(m).slice(0, E.b / 4);

/** y in little-endian, with the lowest bit of x in the top bit. */
export const edEncode = (E: Edwards, [x, y]: EPoint) => toLe(y | ((x & 1n) << BigInt(E.b - 1)), E.b / 8);

/** Recover x from y and its lowest bit. Square root for p = 5 on division by 8 (RFC 8032 section 5.1.3). */
export function edDecode(E: Edwards, bytes: Uint8Array): EPoint | null {
  const { p } = E;
  const v = le(bytes);
  const y = v & ((1n << BigInt(E.b - 1)) - 1n);
  const sign = v >> BigInt(E.b - 1);
  if (y >= p) return null;
  const u = md(y * y - 1n, p);
  const w = md(E.d * y * y - E.a, p);
  let x = md(u * modinv(w, p), p);
  x = modpow(x, (p + 3n) / 8n, p);
  const x2 = md(u * modinv(w, p), p);
  if (md(x * x, p) !== x2) x = md(x * modpow(2n, (p - 1n) / 4n, p), p);
  if (md(x * x, p) !== x2) return null;
  if (x === 0n && sign) return null;
  if ((x & 1n) !== sign) x = p - x;
  return [x, y];
}

export interface EdKey {
  /** The secret scalar s, from the first half of H(secret key) with some bits fixed. */
  s: bigint;
  /** The second half of H(secret key), mixed into every per-signature number. */
  prefix: Uint8Array;
  A: EPoint;
  pub: Uint8Array;
}

export function edKey(E: Edwards, secret: Uint8Array): EdKey {
  const h = edHash(E, secret);
  const lower = le(h.slice(0, E.b / 8));
  let s = 1n << BigInt(E.n);
  for (let i = E.c; i < E.n; i++) s |= lower & (1n << BigInt(i));
  const A = edTimes(E, s, E.B);
  return { s, prefix: h.slice(E.b / 8), A, pub: edEncode(E, A) };
}

export interface EdSignTrace {
  /** The per-signature number: H(prefix, message) on the clock of size L. No random draw. */
  r: bigint;
  R: EPoint;
  /** H(R, A, message) on the clock of size L. */
  k: bigint;
  S: bigint;
  sig: Uint8Array;
}

export function edSign(E: Edwards, secret: Uint8Array, msg: Uint8Array): EdSignTrace {
  const key = edKey(E, secret);
  const r = le(edHash(E, cat(key.prefix, msg))) % E.L;
  const R = edTimes(E, r, E.B);
  const Rb = edEncode(E, R);
  const k = le(edHash(E, cat(Rb, key.pub, msg))) % E.L;
  const S = (r + k * key.s) % E.L;
  return { r, R, k, S, sig: cat(Rb, toLe(S, E.b / 8)) };
}

/** Cofactored check (RFC 8032 section 5.1.7): 2^c·S·B equals 2^c·R + 2^c·k·A. */
export function edVerify(E: Edwards, pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  const len = E.b / 8;
  if (sig.length !== 2 * len) return false;
  const A = edDecode(E, pub);
  const R = edDecode(E, sig.slice(0, len));
  const S = le(sig.slice(len));
  if (!A || !R || S >= E.L) return false;
  const k = le(edHash(E, cat(sig.slice(0, len), pub, msg))) % E.L;
  const h = 1n << BigInt(E.c);
  const left = edTimes(E, h * S, E.B);
  const right = edTimes(E, h, edAdd(E, R, edTimes(E, k, A)));
  return left[0] === right[0] && left[1] === right[1];
}

// ---------- Certificates: a chain of toy ECDSA signatures (structure after RFC 5280, much reduced) ----------

export interface ToyCert {
  /** Who this key belongs to. */
  name: string;
  /** Who vouches for it. */
  issuer: string;
  key: Point;
  sig: EcdsaSig;
}

/** The bytes a certificate signature covers: the name, the issuer and the key. */
export const certBytes = (c: Pick<ToyCert, 'name' | 'issuer' | 'key'>) => utf8(`${c.name}|${c.issuer}|${c.key![0]},${c.key![1]}`);

export function issueCert(name: string, key: Point, issuer: string, issuerD: bigint): ToyCert {
  const { r, s } = ecdsaSign(TOY.C, TOY.G, issuerD, certBytes({ name, issuer, key }));
  return { name, issuer, key, sig: { r, s } };
}

export interface LinkCheck {
  name: string;
  issuer: string;
  /** The fingerprint the checker computes from the certificate as received. */
  z: bigint;
  verify: VerifyTrace;
  /** The issuer named here is the subject of the next certificate up (or the trusted root). */
  namesMatch: boolean;
  ok: boolean;
}

/**
 * Check a chain from the site up. `chain[0]` is the site, the last entry was issued by the root.
 * The root name and key are what the browser already holds; nothing in the chain can replace them.
 */
export function checkChain(chain: ToyCert[], root: { name: string; key: Point }): LinkCheck[] {
  return chain.map((cert, i) => {
    const up = chain[i + 1] ?? root;
    const z = ecdsaFingerprint(TOY.C, certBytes(cert));
    const verify = ecdsaVerify(TOY.C, TOY.G, up.key, z, cert.sig);
    const namesMatch = cert.issuer === up.name;
    return { name: cert.name, issuer: cert.issuer, z, verify, namesMatch, ok: verify.ok && namesMatch };
  });
}
