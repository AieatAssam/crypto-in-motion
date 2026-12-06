// Ways of using a 16-byte block scrambler on longer messages (NIST SP 800-38A and 800-38D), all with real AES.
import { encryptBlock } from './aes';
import { type Bytes, sameBytes } from './chacha';

const blocks = (data: ArrayLike<number>) => Array.from({ length: Math.ceil(data.length / 16) }, (_, i) => Array.from(data).slice(16 * i, 16 * i + 16));

export interface EcbStep {
  index: number;
  input: Bytes;
  output: Bytes;
  /** Earlier block number with the same output, or -1. */
  sameAs: number;
}

/** Each block scrambled on its own with the same key. The data must be a whole number of blocks. */
export function ecb(key: ArrayLike<number>, data: ArrayLike<number>, record: (s: EcbStep) => void = () => {}): Bytes {
  if (data.length % 16) throw new Error('ECB here takes whole 16-byte blocks');
  const outs: Bytes[] = [];
  for (const [index, input] of blocks(data).entries()) {
    const output = encryptBlock(key, input);
    record({ index, input, output, sameAs: outs.findIndex((o) => sameBytes(o, output)) });
    outs.push(output);
  }
  return outs.flat();
}

/** Number of blocks equal to some earlier block. */
export const repeatedBlocks = (data: ArrayLike<number>) => blocks(data).filter((b, i, all) => all.slice(0, i).some((o) => sameBytes(o, b))).length;

/** Add one to the last four bytes of a counter block, wrapping within them (inc32 in SP 800-38D). */
export const inc32 = (c: ArrayLike<number>): Bytes => {
  const out = Array.from(c);
  for (let i = 15; i >= 12 && (out[i] = (out[i] + 1) & 255) === 0; i--);
  return out;
};

export interface CtrStep {
  index: number;
  counter: Bytes;
  /** The scrambled counter. */
  keystream: Bytes;
  input: Bytes;
  output: Bytes;
}

/** Counter mode: scramble counter, counter + 1, ... and flip the data with the results. The same call decrypts. */
export function ctr(key: ArrayLike<number>, counter: ArrayLike<number>, data: ArrayLike<number>, record: (s: CtrStep) => void = () => {}): Bytes {
  if (counter.length !== 16) throw new Error('the counter block is 16 bytes');
  let c = Array.from(counter);
  const out: Bytes = [];
  for (const [index, input] of blocks(data).entries()) {
    const keystream = encryptBlock(key, c);
    const output = input.map((b, j) => b ^ keystream[j]);
    record({ index, counter: c, keystream, input, output });
    out.push(...output);
    c = inc32(c);
  }
  return out;
}

/** Flip one byte string with another of the same length. */
export const xorBytes = (a: ArrayLike<number>, b: ArrayLike<number>): Bytes => Array.from(a, (v, i) => v ^ b[i]);

// ---------- GCM ----------

const big = (b: ArrayLike<number>) => Array.from(b).reduce((acc, v) => (acc << 8n) | BigInt(v), 0n);
const beBytes = (x: bigint, len: number) => Array.from({ length: len }, (_, i) => Number((x >> BigInt(8 * (len - 1 - i))) & 255n));
const R = 0xe1n << 120n;

/** Multiply in the 128-bit number system GCM uses (SP 800-38D, algorithm 1). Its switches are read first-to-last. */
export function gfMul(x: bigint, y: bigint): bigint {
  let z = 0n;
  let v = y;
  for (let i = 127n; i >= 0n; i--) {
    if ((x >> i) & 1n) z ^= v;
    v = v & 1n ? (v >> 1n) ^ R : v >> 1n;
  }
  return z;
}

/** GHASH: for each block, add it (flip) and multiply by H. */
export function ghash(h: ArrayLike<number>, data: ArrayLike<number>): Bytes {
  const H = big(h);
  let y = 0n;
  for (const b of blocks(data)) y = gfMul(y ^ big([...b, ...Array(16 - b.length).fill(0)]), H);
  return beBytes(y, 16);
}

const pad16 = (b: ArrayLike<number>) => Array(-b.length & 15).fill(0);

function gcmTag(key: ArrayLike<number>, j0: Bytes, aad: ArrayLike<number>, ct: ArrayLike<number>): Bytes {
  const h = encryptBlock(key, Array(16).fill(0));
  const lens = [...beBytes(BigInt(aad.length * 8), 8), ...beBytes(BigInt(ct.length * 8), 8)];
  const s = ghash(h, [...Array.from(aad), ...pad16(aad), ...Array.from(ct), ...pad16(ct), ...lens]);
  return xorBytes(encryptBlock(key, j0), s);
}

const j0 = (iv: ArrayLike<number>) => {
  if (iv.length !== 12) throw new Error('this GCM takes 12-byte nonces only');
  return [...Array.from(iv), 0, 0, 0, 1];
};

/** AES-GCM seal (SP 800-38D) with a 12-byte nonce: counter mode from J0 + 1, then a GHASH tag. */
export function gcmSeal(key: ArrayLike<number>, iv: ArrayLike<number>, plain: ArrayLike<number>, aad: ArrayLike<number> = []) {
  const J0 = j0(iv);
  const ct = ctr(key, inc32(J0), plain);
  return { ct, tag: gcmTag(key, J0, aad, ct) };
}

/** AES-GCM open: a wrong tag returns null and nothing is decrypted. */
export function gcmOpen(key: ArrayLike<number>, iv: ArrayLike<number>, ct: ArrayLike<number>, tag: ArrayLike<number>, aad: ArrayLike<number> = []): Bytes | null {
  const J0 = j0(iv);
  if (!sameBytes(gcmTag(key, J0, aad, ct), tag)) return null;
  return ctr(key, inc32(J0), ct);
}
