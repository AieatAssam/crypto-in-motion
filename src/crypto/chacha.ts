// ChaCha20 and Poly1305 (RFC 8439). Everything runs at real size: sixteen 32-bit words, a 130-bit clock.
// Byte arrays come in as any ArrayLike<number> and go out as plain number[], so traces serialise cleanly.

export type Bytes = number[];

const rotl = (x: number, n: number) => ((x << n) | (x >>> (32 - n))) >>> 0;
const word = (b: ArrayLike<number>, i: number) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
const wordBytes = (w: number) => [w & 255, (w >>> 8) & 255, (w >>> 16) & 255, w >>> 24];

/** The four fixed words that open every state: the bytes of "expand 32-byte k". */
export const CONSTANTS = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

export interface ChaChaOp {
  /** Position in the run: 0 is the starting state, then one per operation. */
  n: number;
  /** 1 to 20 for the mixing rounds, 21 for the final adding of the starting state. 0 for the start. */
  round: number;
  /** Which of the four quarter rounds in this round, 0 to 3. */
  quarter: number;
  op: 'start' | 'add' | 'xor' | 'rotate';
  /** Word that changes. */
  to: number;
  /** Word it is combined with (add and xor). On the final adds this is the starting value, not a state word. */
  from?: number;
  /** Places rotated left (rotate). */
  by?: number;
  /** All sixteen words after this operation. */
  state: number[];
}

/** Which four words each quarter round works on: four columns, then four diagonals. */
export const QUARTERS = [
  [0, 4, 8, 12],
  [1, 5, 9, 13],
  [2, 6, 10, 14],
  [3, 7, 11, 15],
  [0, 5, 10, 15],
  [1, 6, 11, 12],
  [2, 7, 8, 13],
  [3, 4, 9, 14],
];

/** The twelve operations of one quarter round on words a, b, c, d (positions 0 to 3). Only add, flip and rotate. */
const QR_OPS: [ChaChaOp['op'], number, number][] = [
  ['add', 0, 1], ['xor', 3, 0], ['rotate', 3, 16],
  ['add', 2, 3], ['xor', 1, 2], ['rotate', 1, 12],
  ['add', 0, 1], ['xor', 3, 0], ['rotate', 3, 8],
  ['add', 2, 3], ['xor', 1, 2], ['rotate', 1, 7],
];

function apply(s: number[], op: ChaChaOp['op'], to: number, arg: number) {
  if (op === 'add') s[to] = (s[to] + s[arg]) >>> 0;
  else if (op === 'xor') s[to] = (s[to] ^ s[arg]) >>> 0;
  else s[to] = rotl(s[to], arg);
}

/** One quarter round on four words, on its own (RFC 8439 section 2.1). `record` sees the four words after each operation. */
export function quarterRound(words: [number, number, number, number], record: (op: ChaChaOp['op'], to: number, w: number[]) => void = () => {}): number[] {
  const s = words.map((w) => w >>> 0);
  for (const [op, to, arg] of QR_OPS) {
    apply(s, op, to, arg);
    record(op, to, [...s]);
  }
  return s;
}

/** The starting state: constants, key, block counter, nonce. */
export function chachaState(key: ArrayLike<number>, counter: number, nonce: ArrayLike<number>): number[] {
  if (key.length !== 32 || nonce.length !== 12) throw new Error('ChaCha20 needs a 32-byte key and a 12-byte nonce');
  return [...CONSTANTS, ...Array.from({ length: 8 }, (_, i) => word(key, 4 * i)), counter >>> 0, ...[0, 1, 2].map((i) => word(nonce, 4 * i))];
}

/** One 64-byte block of keystream. `record` receives every one of the 977 states: start, 960 round operations, 16 final adds. */
export function chachaBlock(key: ArrayLike<number>, counter: number, nonce: ArrayLike<number>, record: (o: ChaChaOp) => void = () => {}): Bytes {
  const start = chachaState(key, counter, nonce);
  const s = [...start];
  let n = 0;
  record({ n: n++, round: 0, quarter: 0, op: 'start', to: 0, state: [...s] });
  for (let round = 1; round <= 20; round++) {
    for (let quarter = 0; quarter < 4; quarter++) {
      const idx = QUARTERS[((round - 1) % 2) * 4 + quarter];
      for (const [op, to, arg] of QR_OPS) {
        const from = op === 'rotate' ? undefined : idx[arg];
        apply(s, op, idx[to], op === 'rotate' ? arg : idx[arg]);
        record({ n: n++, round, quarter, op, to: idx[to], ...(from === undefined ? { by: arg } : { from }), state: [...s] });
      }
    }
  }
  for (let i = 0; i < 16; i++) {
    s[i] = (s[i] + start[i]) >>> 0;
    record({ n: n++, round: 21, quarter: 0, op: 'add', to: i, from: i, state: [...s] });
  }
  return s.flatMap(wordBytes);
}

/** Encrypt or decrypt: flip the data with keystream blocks for counter, counter + 1, ... (RFC 8439 section 2.4). */
export function chacha20(key: ArrayLike<number>, counter: number, nonce: ArrayLike<number>, data: ArrayLike<number>): Bytes {
  const out: Bytes = [];
  for (let i = 0; i < data.length; i += 64) {
    const ks = chachaBlock(key, counter + i / 64, nonce);
    for (let j = i; j < Math.min(i + 64, data.length); j++) out.push(data[j] ^ ks[j - i]);
  }
  return out;
}

// ---------- Poly1305 ----------

/** The clock Poly1305 counts on: 2 to the power 130, minus 5. A prime. */
export const P1305 = (1n << 130n) - 5n;
const le = (b: ArrayLike<number>) => Array.from(b).reduceRight((acc, v) => (acc << 8n) | BigInt(v), 0n);
const leBytes = (x: bigint, len: number) => Array.from({ length: len }, (_, i) => Number((x >> BigInt(8 * i)) & 255n));

export interface PolyStep {
  /** Block number, from 0. */
  index: number;
  /** The block read as a number, with one extra switch on just above its last byte. */
  block: bigint;
  before: bigint;
  /** before + block, still under the clock size times two. */
  added: bigint;
  /** (before + block) times r, wrapped round the clock. */
  after: bigint;
}

/** Split a Poly1305 key into r (with the switches the standard requires turned off) and s. */
export function polyKey(key: ArrayLike<number>) {
  if (key.length !== 32) throw new Error('Poly1305 needs a 32-byte key');
  return { r: le(Array.from(key).slice(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn, s: le(Array.from(key).slice(16, 32)) };
}

/** Poly1305 tag of a message (RFC 8439 section 2.5). `record` sees every block. */
export function poly1305(key: ArrayLike<number>, msg: ArrayLike<number>, record: (p: PolyStep) => void = () => {}): Bytes {
  const { r, s } = polyKey(key);
  let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const chunk = Array.from(msg).slice(i, i + 16);
    const block = le(chunk) + (1n << BigInt(8 * chunk.length));
    const before = acc;
    const added = acc + block;
    acc = (added * r) % P1305;
    record({ index: i / 16, block, before, added, after: acc });
  }
  return leBytes((acc + s) & ((1n << 128n) - 1n), 16);
}

const pad16 = (b: ArrayLike<number>) => Array(-b.length & 15).fill(0);

/** What Poly1305 reads in the AEAD: extra data, padding, ciphertext, padding, then both lengths in 8 bytes each. */
export const macData = (aad: ArrayLike<number>, ct: ArrayLike<number>): Bytes => [...Array.from(aad), ...pad16(aad), ...Array.from(ct), ...pad16(ct), ...leBytes(BigInt(aad.length), 8), ...leBytes(BigInt(ct.length), 8)];

/** The one-time Poly1305 key: the first 32 bytes of the keystream block with counter 0. */
export const polyKeyFor = (key: ArrayLike<number>, nonce: ArrayLike<number>) => chachaBlock(key, 0, nonce).slice(0, 32);

/** ChaCha20-Poly1305 seal (RFC 8439 section 2.8): encryption starts at counter 1. */
export function chachaPolySeal(key: ArrayLike<number>, nonce: ArrayLike<number>, plain: ArrayLike<number>, aad: ArrayLike<number> = []) {
  const ct = chacha20(key, 1, nonce, plain);
  return { ct, tag: poly1305(polyKeyFor(key, nonce), macData(aad, ct)) };
}

/** Compare every byte without stopping early, so the time taken does not show where they differ. */
export const sameBytes = (a: ArrayLike<number>, b: ArrayLike<number>) => a.length === b.length && Array.from(a).reduce((d, v, i) => d | (v ^ b[i]), 0) === 0;

/** Open: check the tag first. A wrong tag returns null and nothing is decrypted. */
export function chachaPolyOpen(key: ArrayLike<number>, nonce: ArrayLike<number>, ct: ArrayLike<number>, tag: ArrayLike<number>, aad: ArrayLike<number> = []): Bytes | null {
  if (!sameBytes(poly1305(polyKeyFor(key, nonce), macData(aad, ct)), tag)) return null;
  return chacha20(key, 1, nonce, ct);
}

/** Number of switches (bits) that differ between two byte strings of equal length. */
export const switchesDiffer = (a: ArrayLike<number>, b: ArrayLike<number>) => Array.from(a).reduce((n, v, i) => n + (v ^ b[i]).toString(2).replaceAll('0', '').length, 0);

/** A copy with one switch flipped: byte index from 0, bit 0 is the lowest switch. */
export const flipSwitch = (b: ArrayLike<number>, byte: number, bit: number): Bytes => Array.from(b, (v, i) => (i === byte ? v ^ (1 << bit) : v));
