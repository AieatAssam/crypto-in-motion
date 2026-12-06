// The Signal Double Ratchet, Revision 4 (2025-11-04), with the functions its section 7.2 recommends:
// X25519, HKDF-SHA256 for KDF_RK, HMAC-SHA256 for KDF_CK, and AES-256-CBC with HMAC-SHA256 for ENCRYPT.
// https://signal.org/docs/specifications/doubleratchet/
// The specification publishes no test vectors. The tests check the properties it states instead.
import { decryptBlock, encryptBlock } from './aes';
import { X25519_BASE, x25519 } from './dh';
import { hkdf, hmacSha256 } from './kdf';
import { sha256 } from './sha2';
import { toHex } from './tls';

const cat = (...parts: ArrayLike<number>[]) => Uint8Array.from(parts.flatMap((p) => Array.from(p)));
const ascii = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const same = (a: ArrayLike<number>, b: ArrayLike<number>) => a.length === b.length && Array.from(a).every((x, i) => x === b[i]);

/** The application-specific HKDF info strings the specification asks for. */
export const INFO_ROOT = ascii('crypto-in-motion ratchet');
export const INFO_MESSAGE = ascii('crypto-in-motion message');
/** Most message keys one chain may skip, as section 3.1 asks for. */
export const MAX_SKIP = 1000;

export interface KeyPair {
  priv: Uint8Array;
  pub: Uint8Array;
}
export const keyPair = (priv: Uint8Array): KeyPair => ({ priv, pub: x25519(priv, X25519_BASE) });
/** Key pairs drawn from SHA-256 of a label and a counter, so a recorded run is the same every time. */
export function seededKeys(label: string): () => KeyPair {
  let i = 0;
  return () => keyPair(sha256(ascii(`${label} ${i++}`)));
}

/** KDF_RK: mix a fresh key agreement result into the root key. Gives the next root key and a new chain key. */
export function kdfRk(rk: Uint8Array, dhOut: Uint8Array): [Uint8Array, Uint8Array] {
  const out = hkdf(rk, dhOut, INFO_ROOT, 64);
  return [out.slice(0, 32), out.slice(32)];
}
/** KDF_CK: one step of a chain. Gives the next chain key and this message's key. */
export const kdfCk = (ck: Uint8Array): [Uint8Array, Uint8Array] => [hmacSha256(ck, [2]), hmacSha256(ck, [1])];

/** ENCRYPT: 80 bytes from HKDF split into a scrambling key, a fingerprint key and a starting block; AES-256-CBC; HMAC over associated data and ciphertext, appended. */
export function seal(mk: Uint8Array, plaintext: Uint8Array, ad: Uint8Array): Uint8Array {
  const k = hkdf(new Uint8Array(32), mk, INFO_MESSAGE, 80);
  const [enc, auth, iv] = [k.slice(0, 32), k.slice(32, 64), k.slice(64)];
  const pad = 16 - (plaintext.length % 16);
  const p = cat(plaintext, new Array(pad).fill(pad));
  const out: number[] = [];
  let prev: ArrayLike<number> = iv;
  for (let i = 0; i < p.length; i += 16) out.push(...(prev = encryptBlock(enc, p.slice(i, i + 16).map((b, j) => b ^ prev[j]))));
  const ct = Uint8Array.from(out);
  return cat(ct, hmacSha256(auth, cat(ad, ct)));
}
/** DECRYPT: check the fingerprint first, then undo the scrambling. Throws on any mismatch. */
export function open(mk: Uint8Array, sealed: Uint8Array, ad: Uint8Array): Uint8Array {
  const k = hkdf(new Uint8Array(32), mk, INFO_MESSAGE, 80);
  const [enc, auth, iv] = [k.slice(0, 32), k.slice(32, 64), k.slice(64)];
  const [ct, tag] = [sealed.slice(0, -32), sealed.slice(-32)];
  if (ct.length === 0 || ct.length % 16 || !same(hmacSha256(auth, cat(ad, ct)), tag)) throw new Error('message failed its check');
  const out: number[] = [];
  for (let i = 0; i < ct.length; i += 16) out.push(...decryptBlock(enc, ct.slice(i, i + 16)).map((b, j) => b ^ (i ? ct[i - 16 + j] : iv[j])));
  const pad = out[out.length - 1];
  if (pad < 1 || pad > 16 || out.slice(-pad).some((b) => b !== pad)) throw new Error('message failed its check');
  return Uint8Array.from(out.slice(0, -pad));
}

export interface Header {
  /** The sender's current ratchet public key. */
  dh: Uint8Array;
  /** Length of the sender's previous sending chain. */
  pn: number;
  /** This message's number in the current sending chain. */
  n: number;
}
const u32 = (x: number) => [x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255];
export const encodeHeader = (h: Header) => cat(h.dh, u32(h.pn), u32(h.n));

export interface State {
  DHs: KeyPair;
  DHr: Uint8Array | null;
  RK: Uint8Array;
  CKs: Uint8Array | null;
  CKr: Uint8Array | null;
  Ns: number;
  Nr: number;
  PN: number;
  /** Message keys of skipped messages, by ratchet public key (hex) and message number. */
  skipped: Map<string, Uint8Array>;
}

/** What happened inside one call, for drawing. All values hex. */
export type RatchetEvent =
  | { kind: 'chain'; chain: 'send' | 'receive'; n: number; ck: string; mk: string }
  | { kind: 'root'; chain: 'send' | 'receive'; dhOut: string; rk: string; ck: string; myPub: string; theirPub: string }
  | { kind: 'skip'; n: number; mk: string }
  | { kind: 'used-skipped'; n: number; mk: string };
type Rec = (e: RatchetEvent) => void;

/** Alice sends first: she knows the shared secret and Bob's ratchet public key. */
export function initAlice(sk: Uint8Array, bobPub: Uint8Array, mine: KeyPair, record: Rec = () => {}): State {
  const dhOut = x25519(mine.priv, bobPub);
  const [RK, CKs] = kdfRk(sk, dhOut);
  record({ kind: 'root', chain: 'send', dhOut: toHex(dhOut), rk: toHex(RK), ck: toHex(CKs), myPub: toHex(mine.pub), theirPub: toHex(bobPub) });
  return { DHs: mine, DHr: bobPub, RK, CKs, CKr: null, Ns: 0, Nr: 0, PN: 0, skipped: new Map() };
}
export const initBob = (sk: Uint8Array, mine: KeyPair): State => ({ DHs: mine, DHr: null, RK: sk, CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0, skipped: new Map() });

export function ratchetEncrypt(s: State, plaintext: Uint8Array, ad: Uint8Array, record: Rec = () => {}) {
  if (!s.CKs) throw new Error('no sending chain yet');
  const [ck, mk] = kdfCk(s.CKs);
  record({ kind: 'chain', chain: 'send', n: s.Ns, ck: toHex(ck), mk: toHex(mk) });
  s.CKs = ck;
  const header: Header = { dh: s.DHs.pub, pn: s.PN, n: s.Ns++ };
  return { header, ciphertext: seal(mk, plaintext, cat(ad, encodeHeader(header))) };
}

function skipTo(s: State, until: number, record: Rec) {
  if (s.Nr + MAX_SKIP < until) throw new Error('too many skipped messages');
  if (!s.CKr) return;
  while (s.Nr < until) {
    const [ck, mk] = kdfCk(s.CKr);
    record({ kind: 'skip', n: s.Nr, mk: toHex(mk) });
    s.skipped.set(toHex(s.DHr ?? []) + `:${s.Nr++}`, mk);
    s.CKr = ck;
  }
}

function dhRatchet(s: State, h: Header, next: () => KeyPair, record: Rec) {
  [s.PN, s.Ns, s.Nr, s.DHr] = [s.Ns, 0, 0, h.dh];
  let dhOut = x25519(s.DHs.priv, s.DHr);
  [s.RK, s.CKr] = kdfRk(s.RK, dhOut);
  record({ kind: 'root', chain: 'receive', dhOut: toHex(dhOut), rk: toHex(s.RK), ck: toHex(s.CKr), myPub: toHex(s.DHs.pub), theirPub: toHex(s.DHr) });
  s.DHs = next();
  dhOut = x25519(s.DHs.priv, s.DHr);
  [s.RK, s.CKs] = kdfRk(s.RK, dhOut);
  record({ kind: 'root', chain: 'send', dhOut: toHex(dhOut), rk: toHex(s.RK), ck: toHex(s.CKs), myPub: toHex(s.DHs.pub), theirPub: toHex(s.DHr) });
}

/** Open a message. `next` makes this side's next ratchet key pair when a reply starts a new DH step. On failure the state is left as it was. */
export function ratchetDecrypt(s: State, h: Header, ciphertext: Uint8Array, ad: Uint8Array, next: () => KeyPair, record: Rec = () => {}): Uint8Array {
  const id = `${toHex(h.dh)}:${h.n}`;
  const aad = cat(ad, encodeHeader(h));
  const stored = s.skipped.get(id);
  if (stored) {
    const pt = open(stored, ciphertext, aad);
    s.skipped.delete(id);
    record({ kind: 'used-skipped', n: h.n, mk: toHex(stored) });
    return pt;
  }
  const t: State = { ...s, skipped: new Map(s.skipped) };
  const events: RatchetEvent[] = [];
  const rec: Rec = (e) => events.push(e);
  if (!t.DHr || !same(h.dh, t.DHr)) {
    skipTo(t, h.pn, rec);
    dhRatchet(t, h, next, rec);
  }
  skipTo(t, h.n, rec);
  const [ck, mk] = kdfCk(t.CKr!);
  rec({ kind: 'chain', chain: 'receive', n: t.Nr, ck: toHex(ck), mk: toHex(mk) });
  [t.CKr, t.Nr] = [ck, t.Nr + 1];
  const pt = open(mk, ciphertext, aad);
  Object.assign(s, t);
  events.forEach(record);
  return pt;
}
