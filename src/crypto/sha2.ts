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

/** One round of mixing. `s` is the eight working numbers a..h. */
export function round(s: number[], k: number, w: number): number[] {
  const [a, b, c, d, e, f, g, h] = s;
  const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k + w) | 0;
  const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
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

/** `record` receives the eight working numbers after every round of every block. */
export function sha256(msg: Uint8Array, record: (block: number, round: number, s: number[]) => void = () => {}): Uint8Array {
  const padded = new Uint8Array(Math.ceil((msg.length + 9) / 64) * 64);
  padded.set(msg);
  padded[msg.length] = 0x80;
  new DataView(padded.buffer).setBigUint64(padded.length - 8, BigInt(msg.length) * 8n);
  let h = [...H0];
  for (let off = 0; off < padded.length; off += 64) {
    const w = schedule(padded.subarray(off, off + 64));
    let s = [...h];
    for (let i = 0; i < 64; i++) record(off / 64, i, (s = round(s, K[i], w[i])));
    h = h.map((v, i) => (v + s[i]) >>> 0);
  }
  return Uint8Array.from(h.flatMap((v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]));
}
