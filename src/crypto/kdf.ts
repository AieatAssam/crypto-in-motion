// HMAC-SHA256 (RFC 2104, FIPS 198-1) and HKDF (RFC 5869). Self-contained apart from SHA-256 itself.
import { sha256 } from './sha2';

const cat = (...parts: ArrayLike<number>[]) => Uint8Array.from(parts.flatMap((p) => Array.from(p)));

/** A keyed fingerprint: hash the message with the key mixed in twice, once before and once after. */
export function hmacSha256(key: ArrayLike<number>, msg: ArrayLike<number>): Uint8Array {
  let k: Uint8Array = Uint8Array.from(key);
  if (k.length > 64) k = sha256(k);
  const block = new Uint8Array(64);
  block.set(k);
  const inner = sha256(cat(block.map((b) => b ^ 0x36), msg));
  return sha256(cat(block.map((b) => b ^ 0x5c), inner));
}

/** Step one of HKDF: squeeze input of any length into one 32-byte key. An empty salt means 32 zero bytes. */
export const hkdfExtract = (salt: ArrayLike<number>, ikm: ArrayLike<number>) => hmacSha256(salt.length ? salt : new Uint8Array(32), ikm);

/** Step two of HKDF: stretch a key into `length` bytes, each 32-byte piece chained to the one before. */
export function hkdfExpand(prk: ArrayLike<number>, info: ArrayLike<number>, length: number): Uint8Array {
  if (length > 255 * 32) throw new Error('HKDF output too long');
  const out: number[] = [];
  let t: Uint8Array = new Uint8Array(0);
  for (let i = 1; out.length < length; i++) out.push(...(t = hmacSha256(prk, cat(t, info, [i]))));
  return Uint8Array.from(out.slice(0, length));
}

export const hkdf = (salt: ArrayLike<number>, ikm: ArrayLike<number>, info: ArrayLike<number>, length: number) => hkdfExpand(hkdfExtract(salt, ikm), info, length);
