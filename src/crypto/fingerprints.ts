// Fingerprints built on SHA-256: switch counting, birthday search, HMAC (RFC 2104), length extension and PBKDF2 (RFC 8018).
import { pad, sha256, words } from './sha2';

export const utf8 = (s: string) => new TextEncoder().encode(s);
export const hex = (b: Uint8Array) => Array.from(b, (v) => v.toString(16).padStart(2, '0')).join('');
export const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => (out.set(p, at), at + p.length), 0);
  return out;
};

/** Switch i of a byte string, counting from the first byte's highest switch. */
export const bit = (b: Uint8Array, i: number) => (b[i >> 3] >> (7 - (i & 7))) & 1;
export const bits = (b: Uint8Array) => Array.from({ length: b.length * 8 }, (_, i) => bit(b, i));

/** A copy with one switch flipped. */
export function flip(b: Uint8Array, i: number): Uint8Array {
  const out = Uint8Array.from(b);
  out[i >> 3] ^= 0x80 >> (i & 7);
  return out;
}

/** How many switches differ between two equal-length byte strings. */
export const differing = (a: Uint8Array, b: Uint8Array) => a.reduce((n, v, i) => n + (v ^ b[i]).toString(2).replaceAll('0', '').length, 0);

/** The first `n` switches of a fingerprint read as a whole number (n at most 32). */
export function prefix(d: Uint8Array, n: number): number {
  if (n < 1 || n > 32) throw new Error('prefix length must be 1 to 32 switches');
  return words(d)[0] >>> (32 - n);
}

/** The input used for try number i of a birthday search. */
export const tryInput = (label: string, i: number) => utf8(`${label} ${i}`);

/**
 * Fingerprint "label 0", "label 1", ... keeping only the first `n` switches, until two inputs share a value.
 * `record` sees every try. Ends by the time 2^n + 1 inputs are tried, since there are only 2^n values.
 */
export function firstCollision(n: number, label: string, record: (i: number, value: number, seenBefore: number | undefined) => void = () => {}) {
  const seen = new Map<number, number>();
  for (let i = 0; ; i++) {
    const value = prefix(sha256(tryInput(label, i)), n);
    const before = seen.get(value);
    record(i, value, before);
    if (before !== undefined) return { tries: i + 1, first: before, second: i, value };
    seen.set(value, i);
  }
}

export const BLOCK = 64;
export const IPAD = 0x36;
export const OPAD = 0x5c;

/**
 * HMAC-SHA-256, RFC 2104, with every part kept for drawing.
 * The key is cut or filled to one 64-byte block, mixed with two fixed patterns,
 * and the message is fingerprinted twice: once behind the inner key, then that result behind the outer key.
 * `calls` counts SHA-256 runs.
 */
export function hmacParts(key: Uint8Array, msg: Uint8Array) {
  const long = key.length > BLOCK;
  const k0 = new Uint8Array(BLOCK);
  k0.set(long ? sha256(key) : key);
  const innerKey = k0.map((v) => v ^ IPAD);
  const outerKey = k0.map((v) => v ^ OPAD);
  const inner = sha256(concat(innerKey, msg));
  const tag = sha256(concat(outerKey, inner));
  return { k0, innerKey, outerKey, inner, tag, calls: long ? 3 : 2 };
}

export const hmacSha256 = (key: Uint8Array, msg: Uint8Array) => hmacParts(key, msg).tag;

/** The broken way: one fingerprint of the key followed by the message. */
export const keyThenMessage = (key: Uint8Array, msg: Uint8Array) => sha256(concat(key, msg));

/**
 * Length extension on SHA-256. Knowing only a fingerprint and how many bytes went into it,
 * compute the fingerprint of those same bytes, then their padding (`glue`), then `suffix`.
 */
export function extend(tag: Uint8Array, knownLen: number, suffix: Uint8Array) {
  const glue = pad(new Uint8Array(knownLen)).subarray(knownLen);
  const forged = sha256(suffix, undefined, { h: words(tag), len: knownLen + glue.length });
  return { glue: Uint8Array.from(glue), forged };
}

/**
 * PBKDF2 with HMAC-SHA-256, RFC 8018 section 5.2. `c` is the iteration count.
 * `calls` counts SHA-256 runs, so it is the work for one password guess.
 */
export function pbkdf2(password: Uint8Array, salt: Uint8Array, c: number, dkLen: number) {
  if (!Number.isInteger(c) || c < 1) throw new Error('iteration count must be a whole number of at least one');
  const out = new Uint8Array(Math.ceil(dkLen / 32) * 32);
  let calls = 0;
  for (let i = 1; i <= out.length / 32; i++) {
    let u: Uint8Array = concat(salt, Uint8Array.of(i >>> 24, (i >>> 16) & 255, (i >>> 8) & 255, i & 255));
    const t = new Uint8Array(32);
    for (let j = 0; j < c; j++) {
      const h = hmacParts(password, u);
      calls += h.calls;
      u = h.tag;
      t.forEach((v, x) => (t[x] = v ^ u[x]));
    }
    out.set(t, (i - 1) * 32);
  }
  return { dk: out.subarray(0, dkLen), calls };
}
