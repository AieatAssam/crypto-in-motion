// AES (FIPS 197). The block is 16 bytes at real size, so the page shows the real thing with nothing shrunk.
// State is 16 bytes in column order: index = row + 4 * column.

/** Double a byte in the AES number system: shift left, and fold back with 0x1b if it overflows. */
const dbl = (b: number) => ((b << 1) ^ (b & 0x80 ? 0x1b : 0)) & 0xff;
export function gmul(a: number, b: number): number {
  let r = 0;
  for (; b; b >>= 1, a = dbl(a)) if (b & 1) r ^= a;
  return r;
}
const rotl8 = (b: number, n: number) => ((b << n) | (b >> (8 - n))) & 0xff;

/** The substitution table is computed, not chosen: take the inverse of each byte, then mix its bits and add 0x63. */
export const SBOX = Array.from({ length: 256 }, (_, a) => {
  let inv = 0;
  for (let b = 1; a && b < 256; b++) if (gmul(a, b) === 1) inv = b;
  return inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63;
});
const INV_SBOX = SBOX.reduce((acc, v, i) => ((acc[v] = i), acc), Array<number>(256));

export type State = number[];
export const subBytes = (s: State) => s.map((b) => SBOX[b]);
/** Row r moves r places to the left. */
export const shiftRows = (s: State) => s.map((_, i) => s[(i + 4 * (i % 4)) % 16]);
const mix = (s: State, m: number[]) => s.map((_, i) => [0, 1, 2, 3].reduce((acc, j) => acc ^ gmul(m[(j - (i % 4) + 4) % 4], s[i - (i % 4) + j]), 0));
export const mixColumns = (s: State) => mix(s, [2, 3, 1, 1]);
export const addRoundKey = (s: State, k: State) => s.map((b, i) => b ^ k[i]);

/** Stretch a 16, 24 or 32 byte key into one 16-byte key per round. */
export function expandKey(key: ArrayLike<number>): State[] {
  const nk = key.length / 4;
  const rounds = nk + 6;
  const w: number[][] = [];
  let rcon = 1;
  for (let i = 0; i < 4 * (rounds + 1); i++) {
    if (i < nk) {
      w.push([0, 1, 2, 3].map((j) => key[4 * i + j]));
      continue;
    }
    let t = w[i - 1];
    if (i % nk === 0) {
      t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]];
      rcon = dbl(rcon);
    } else if (nk > 6 && i % nk === 4) t = t.map((b) => SBOX[b]);
    w.push(w[i - nk].map((b, j) => b ^ t[j]));
  }
  return Array.from({ length: rounds + 1 }, (_, r) => w.slice(4 * r, 4 * r + 4).flat());
}

export interface AesStep {
  round: number;
  op: 'start' | 'addRoundKey' | 'subBytes' | 'shiftRows' | 'mixColumns';
  state: State;
  /** The round key, on addRoundKey steps. */
  key?: State;
}

/** Encrypt one block. `record` receives the state after every operation, which is what the page draws. */
export function encryptBlock(key: ArrayLike<number>, block: ArrayLike<number>, record: (s: AesStep) => void = () => {}): State {
  const keys = expandKey(key);
  const last = keys.length - 1;
  let s: State = Array.from(block);
  record({ round: 0, op: 'start', state: s });
  record({ round: 0, op: 'addRoundKey', state: (s = addRoundKey(s, keys[0])), key: keys[0] });
  for (let round = 1; round <= last; round++) {
    record({ round, op: 'subBytes', state: (s = subBytes(s)) });
    record({ round, op: 'shiftRows', state: (s = shiftRows(s)) });
    if (round < last) record({ round, op: 'mixColumns', state: (s = mixColumns(s)) });
    record({ round, op: 'addRoundKey', state: (s = addRoundKey(s, keys[round])), key: keys[round] });
  }
  return s;
}

export function decryptBlock(key: ArrayLike<number>, block: ArrayLike<number>): State {
  const keys = expandKey(key);
  const last = keys.length - 1;
  const unshift = (s: State) => s.map((_, i) => s[(i + 12 * (i % 4)) % 16]);
  let s = addRoundKey(Array.from(block), keys[last]);
  for (let round = last - 1; round >= 0; round--) {
    s = addRoundKey(unshift(s).map((b) => INV_SBOX[b]), keys[round]);
    if (round > 0) s = mix(s, [14, 11, 13, 9]);
  }
  return s;
}
