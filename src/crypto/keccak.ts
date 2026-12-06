// Keccak-f[1600] and the SHA-3 / SHAKE functions built on it (FIPS 202). Lanes are 64-bit bigints.
const M64 = (1n << 64n) - 1n;
const rol = (v: bigint, r: number) => ((v << BigInt(r)) | (v >> BigInt(64 - r))) & M64;

/** One round, split into its five named steps so a scene can record each. State is 25 lanes, index x + 5y. */
export const steps = {
  theta(a: bigint[]) {
    const c = [0, 1, 2, 3, 4].map((x) => a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    return a.map((v, i) => v ^ c[((i % 5) + 4) % 5] ^ rol(c[((i % 5) + 1) % 5], 1));
  },
  rhoPi(a: bigint[]) {
    const out = [...a];
    let [x, y, cur] = [1, 0, a[1]];
    for (let t = 0; t < 24; t++) {
      [x, y] = [y, (2 * x + 3 * y) % 5];
      [out[x + 5 * y], cur] = [rol(cur, (((t + 1) * (t + 2)) / 2) % 64), a[x + 5 * y]];
    }
    return out;
  },
  chi: (a: bigint[]) => a.map((v, i) => v ^ (~a[i - (i % 5) + ((i + 1) % 5)] & a[i - (i % 5) + ((i + 2) % 5)] & M64)),
  iota: (a: bigint[], round: number) => a.map((v, i) => (i ? v : v ^ RC[round])),
};

/** Round constants come from a small shift register, not a table: nothing to hide in them. */
export const RC: bigint[] = (() => {
  const out: bigint[] = [];
  let r = 1;
  for (let round = 0; round < 24; round++) {
    let rc = 0n;
    for (let j = 0; j < 7; j++) {
      r = ((r << 1) ^ ((r >> 7) * 0x71)) & 0xff;
      if (r & 2) rc ^= 1n << BigInt((1 << j) - 1);
    }
    out.push(rc);
  }
  return out;
})();

export function keccakF(a: bigint[]): bigint[] {
  for (let round = 0; round < 24; round++) a = steps.iota(steps.chi(steps.rhoPi(steps.theta(a))), round);
  return a;
}

export type Phase = 'absorb' | 'stir' | 'squeeze';

/**
 * Absorb the message `rate` bytes at a time, then squeeze `outLen` bytes.
 * `record` sees a copy of the state after each block is mixed in (absorb), after each Keccak-f (stir),
 * and each time output bytes are read (squeeze). `block` counts absorbed blocks, then squeezes.
 */
export function sponge(rate: number, suffix: number, msg: Uint8Array, outLen: number, record: (phase: Phase, state: bigint[], block: number) => void = () => {}): Uint8Array {
  const padded = new Uint8Array(Math.ceil((msg.length + 1) / rate) * rate);
  padded.set(msg);
  padded[msg.length] ^= suffix;
  padded[padded.length - 1] ^= 0x80;
  let state: bigint[] = Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate; i++) state[i >> 3] ^= BigInt(padded[off + i]) << BigInt(8 * (i & 7));
    record('absorb', [...state], off / rate);
    state = keccakF(state);
    record('stir', [...state], off / rate);
  }
  const out = new Uint8Array(outLen);
  for (let o = 0, n = 0; o < outLen; n++) {
    for (let i = 0; i < rate && o < outLen; i++) out[o++] = Number((state[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn);
    record('squeeze', [...state], n);
    if (o < outLen) state = keccakF(state);
  }
  return out;
}

/** The 1600 switches of the state. Switch 64 * lane + z is bit z (0 = lowest) of lane x + 5y; message byte i fills switches 8i to 8i + 7. */
export const stateBits = (a: bigint[]) => a.flatMap((v) => Array.from({ length: 64 }, (_, z) => Number((v >> BigInt(z)) & 1n)));

/** SHA3-256 mixes the message into the first 136 bytes (1088 switches); the other 512 switches, the capacity, are never read or written directly. */
export const SHA3_256_RATE = 136;

export const sha3_256 = (m: Uint8Array, record?: (phase: Phase, state: bigint[], block: number) => void) => sponge(SHA3_256_RATE, 0x06, m, 32, record);
export const sha3_512 = (m: Uint8Array) => sponge(72, 0x06, m, 64);
export const shake128 = (m: Uint8Array, n: number) => sponge(168, 0x1f, m, n);
export const shake256 = (m: Uint8Array, n: number) => sponge(136, 0x1f, m, n);
