// HKDF (RFC 5869) on top of the HMAC-SHA256 in fingerprints.ts.
import { hmacParts } from './fingerprints';

const cat = (...parts: ArrayLike<number>[]) => Uint8Array.from(parts.flatMap((p) => Array.from(p)));

/** HMAC-SHA256: the one implementation, shared with the fingerprints chapter. */
export const hmacSha256 = (key: ArrayLike<number>, msg: ArrayLike<number>) => hmacParts(Uint8Array.from(key), Uint8Array.from(msg)).tag;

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
