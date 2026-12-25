// SHA-256 (FIPS 180-4). Its constants are computed here from their published rule, not copied from a table.

/** Whole-number k-th root, rounded down. */
export function iroot(n: bigint, k: bigint): bigint {
  let [lo, hi] = [0n, 1n << BigInt(Math.ceil(n.toString(2).length / Number(k)) + 1)];
  while (lo < hi - 1n) {
    const mid = (lo + hi) / 2n;
    if (mid ** k <= n) lo = mid;
    else hi = mid;
  }
  return lo;
}

const primes = (count: number) => {
  const out: bigint[] = [];
  for (let n = 2n; out.length < count; n++) if (out.every((p) => n % p)) out.push(n);
  return out;
};

/** The first 32 bits after the point of the k-th root of p. */
export const rootBits = (p: bigint, k: bigint) => Number(iroot(p << (32n * k), k) & 0xffffffffn);

export const PRIMES = primes(64);
/** Round constants: from the cube roots of the first 64 primes. */
export const K = PRIMES.map((p) => rootBits(p, 3n));
/** Starting values: from the square roots of the first 8 primes. */
export const H0 = PRIMES.slice(0, 8).map((p) => rootBits(p, 2n));

const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

/** The two mixes of a round: the first from words e to h, the round constant and the schedule word, the second from words a to c. */
export function mixes([a, b, c, , e, f, g, h]: number[], k: number, w: number): [number, number] {
  const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k + w) >>> 0;
  const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
  return [t1, t2];
}

/** One round of mixing. `s` is the eight working numbers a..h. */
export function round(s: number[], k: number, w: number): number[] {
  const [a, b, c, d, e, f, g] = s;
  const [t1, t2] = mixes(s, k, w);
  return [(t1 + t2) >>> 0, a, b, c, (d + t1) >>> 0, e, f, g];
}

/** Stretch one 64-byte block into 64 words. */
export function schedule(block: Uint8Array): number[] {
  const w = Array.from({ length: 16 }, (_, i) => ((block[4 * i] << 24) | (block[4 * i + 1] << 16) | (block[4 * i + 2] << 8) | block[4 * i + 3]) >>> 0);
  for (let i = 16; i < 64; i++) {
    const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
    const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
    w.push((w[i - 16] + s0 + w[i - 7] + s1) >>> 0);
  }
  return w;
}

/** Padding: one switch on (the byte 0x80), zeros, then the message length in bits as 8 bytes, filling whole 64-byte blocks.
 * `before` counts bytes already fingerprinted ahead of `msg`; the length field covers both. */
export function pad(msg: Uint8Array, before = 0): Uint8Array {
  const padded = new Uint8Array(Math.ceil((msg.length + 9) / 64) * 64);
  padded.set(msg);
  padded[msg.length] = 0x80;
  new DataView(padded.buffer).setBigUint64(padded.length - 8, BigInt(before + msg.length) * 8n);
  return padded;
}

/** What `record` sees after a round: the eight working numbers, the schedule word and round constant mixed in. */
export interface Round {
  block: number;
  round: number;
  s: number[];
  w: number;
  k: number;
}

/** Where to start: the eight chaining numbers and how many bytes they already cover (a multiple of 64). */
export interface Start {
  h: number[];
  len: number;
}

/**
 * `record` receives the eight working numbers after every round of every block.
 * `fed` receives each block's chaining numbers before and after the block is added back in.
 * Passing `start` resumes from a previous run, which is all a length extension needs.
 */
export function sha256(
  msg: Uint8Array,
  record: (block: number, round: number, s: number[], w: number, k: number) => void = () => {},
  start: Start = { h: H0, len: 0 },
  fed: (block: number, before: number[], after: number[]) => void = () => {},
): Uint8Array {
  const padded = pad(msg, start.len);
  let h = [...start.h];
  for (let off = 0; off < padded.length; off += 64) {
    const w = schedule(padded.subarray(off, off + 64));
    let s = [...h];
    for (let i = 0; i < 64; i++) record(off / 64, i, (s = round(s, K[i], w[i])), w[i], K[i]);
    const next = h.map((v, i) => (v + s[i]) >>> 0);
    fed(off / 64, h, next);
    h = next;
  }
  return Uint8Array.from(h.flatMap((v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]));
}

/** Read a fingerprint back as the eight chaining numbers it was made from. */
export const words = (d: Uint8Array) => Array.from({ length: 8 }, (_, i) => new DataView(d.buffer, d.byteOffset).getUint32(4 * i));

/** Every round of a run as a list, for drawing. */
export function sha256Rounds(msg: Uint8Array): { digest: Uint8Array; rounds: Round[]; chain: number[][] } {
  const rounds: Round[] = [];
  const chain: number[][] = [[...H0]];
  const digest = sha256(msg, (block, round, s, w, k) => rounds.push({ block, round, s: [...s], w, k }), undefined, (_, __, after) => chain.push(after));
  return { digest, rounds, chain };
}

// ---------- SHA-512 (FIPS 180-4 section 6.4), used by Ed25519 ----------
// Same rule with 64-bit words: 80 constants from cube roots of the first 80 primes.

const M64 = (1n << 64n) - 1n;
const PRIMES80 = primes(80);
/** The first 64 bits after the point of the k-th root of p. */
const rootBits64 = (p: bigint, k: bigint) => iroot(p << (64n * k), k) & M64;
export const K512 = PRIMES80.map((p) => rootBits64(p, 3n));
export const H512 = PRIMES80.slice(0, 8).map((p) => rootBits64(p, 2n));
const rotr64 = (x: bigint, n: bigint) => ((x >> n) | (x << (64n - n))) & M64;

export function sha512(msg: Uint8Array): Uint8Array {
  const padded = new Uint8Array(Math.ceil((msg.length + 17) / 128) * 128);
  padded.set(msg);
  padded[msg.length] = 0x80;
  new DataView(padded.buffer).setBigUint64(padded.length - 8, BigInt(msg.length) * 8n);
  let h = [...H512];
  for (let off = 0; off < padded.length; off += 128) {
    const view = new DataView(padded.buffer, off, 128);
    const w = Array.from({ length: 16 }, (_, i) => view.getBigUint64(8 * i));
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w.push((w[i - 16] + s0 + w[i - 7] + s1) & M64);
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 80; i++) {
      const t1 = (hh + (rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n)) + ((e & f) ^ (~e & M64 & g)) + K512[i] + w[i]) & M64;
      const t2 = ((rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n)) + ((a & b) ^ (a & c) ^ (b & c))) & M64;
      [hh, g, f, e, d, c, b, a] = [g, f, e, (d + t1) & M64, c, b, a, (t1 + t2) & M64];
    }
    h = h.map((v, i) => (v + [a, b, c, d, e, f, g, hh][i]) & M64);
  }
  const out = new Uint8Array(64);
  h.forEach((v, i) => new DataView(out.buffer).setBigUint64(8 * i, v));
  return out;
}
