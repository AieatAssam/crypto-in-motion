// TLS 1.3: the key schedule (RFC 8446 section 7.1), the Finished check (section 4.4.4), the RFC 8448 example
// connection run end to end, and the X25519MLKEM768 hybrid key agreement (RFC 10024).
import { X25519_BASE, x25519 } from './dh';
import { hkdfExpand, hkdfExtract, hmacSha256 } from './kdf';
import { mlkem768 } from './mlkem';
import * as rfc from './rfc8448';
import { sha256 } from './sha2';

export const fromHex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
export const toHex = (b: ArrayLike<number>) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const cat = (...parts: ArrayLike<number>[]) => Uint8Array.from(parts.flatMap((p) => Array.from(p)));
const ascii = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const ZERO32 = new Uint8Array(32);

/** HKDF-Expand-Label: the label (prefixed "tls13 ") and a context are written into HKDF's info field with their lengths. */
export function expandLabel(secret: ArrayLike<number>, label: string, context: ArrayLike<number>, length: number): Uint8Array {
  const full = ascii('tls13 ' + label);
  return hkdfExpand(secret, cat([length >> 8, length & 255, full.length], full, [context.length], context), length);
}
/** Derive-Secret: Expand-Label with the SHA-256 of every handshake message so far as the context. */
export const deriveSecret = (secret: ArrayLike<number>, label: string, transcript: ArrayLike<number>) => expandLabel(secret, label, sha256(Uint8Array.from(transcript)), 32);

/** The Finished check: a key made from one side's handshake secret, and the HMAC of the hash of everything said so far. */
export function finished(trafficSecret: ArrayLike<number>, transcript: ArrayLike<number>) {
  const key = expandLabel(trafficSecret, 'finished', [], 32);
  const hash = sha256(Uint8Array.from(transcript));
  return { key: toHex(key), hash: toHex(hash), mac: toHex(hmacSha256(key, hash)) };
}

/** One value in the key schedule. Values are hex, so a scene can print them and JSON keeps them intact. */
export interface KeyNode {
  /** Stable id, used as the drawing key. */
  id: string;
  /** Ids of the values this one is made from. */
  from: string[];
  /** extract: HKDF-Extract(salt = from[0], input = mixed in). expand: HKDF-Expand-Label(from[0], label, context). */
  op: 'extract' | 'expand';
  /** The label written into Expand-Label ('' for extract). */
  label: string;
  /** What else goes in, in words: 'zeros', 'shared secret', or which messages are hashed. */
  mixedIn: string;
  bytes: number;
  value: string;
  /** First four bytes of the value, for drawing. */
  short: string;
}

export interface Messages {
  clientHello: Uint8Array;
  serverHello: Uint8Array;
  encryptedExtensions: Uint8Array;
  certificate: Uint8Array;
  certificateVerify: Uint8Array;
}

const finishedMessage = (mac: string) => cat([20, 0, 0, 32], fromHex(mac));

/**
 * The whole TLS 1.3 key schedule for a full handshake without a pre-shared key, SHA-256 and a 16-byte key cipher.
 * `shared` is the key agreement output. Returns every value in the order it is made, plus both Finished messages.
 */
export function keySchedule(shared: ArrayLike<number>, m: Messages, ticketNonce: ArrayLike<number> = [], record: (n: KeyNode) => void = () => {}) {
  const v: Record<string, Uint8Array> = {};
  const nodes: KeyNode[] = [];
  const add = (id: string, from: string[], op: KeyNode['op'], label: string, mixedIn: string, value: Uint8Array) => {
    v[id] = value;
    const n: KeyNode = { id, from, op, label, mixedIn, bytes: value.length, value: toHex(value), short: toHex(value.slice(0, 4)) };
    nodes.push(n);
    record(n);
  };
  const hello = cat(m.clientHello, m.serverHello);
  const upToVerify = cat(hello, m.encryptedExtensions, m.certificate, m.certificateVerify);

  add('early', [], 'extract', '', 'zeros', hkdfExtract(ZERO32, ZERO32));
  add('derived1', ['early'], 'expand', 'derived', 'no messages', deriveSecret(v.early, 'derived', []));
  add('handshake', ['derived1'], 'extract', '', 'shared secret', hkdfExtract(v.derived1, shared));
  add('cHsTraffic', ['handshake'], 'expand', 'c hs traffic', 'ClientHello to ServerHello', deriveSecret(v.handshake, 'c hs traffic', hello));
  add('sHsTraffic', ['handshake'], 'expand', 's hs traffic', 'ClientHello to ServerHello', deriveSecret(v.handshake, 's hs traffic', hello));
  add('derived2', ['handshake'], 'expand', 'derived', 'no messages', deriveSecret(v.handshake, 'derived', []));
  add('master', ['derived2'], 'extract', '', 'zeros', hkdfExtract(v.derived2, ZERO32));
  for (const [side, id] of [['s', 'sHsTraffic'], ['c', 'cHsTraffic']] as const) {
    add(`${side}HsKey`, [id], 'expand', 'key', 'nothing', expandLabel(v[id], 'key', [], 16));
    add(`${side}HsIv`, [id], 'expand', 'iv', 'nothing', expandLabel(v[id], 'iv', [], 12));
  }
  const sf = finished(v.sHsTraffic, upToVerify);
  add('sFinishedKey', ['sHsTraffic'], 'expand', 'finished', 'nothing', fromHex(sf.key));
  const serverFinished = finishedMessage(sf.mac);
  const upToServerFinished = cat(upToVerify, serverFinished);
  add('cApTraffic', ['master'], 'expand', 'c ap traffic', 'ClientHello to server Finished', deriveSecret(v.master, 'c ap traffic', upToServerFinished));
  add('sApTraffic', ['master'], 'expand', 's ap traffic', 'ClientHello to server Finished', deriveSecret(v.master, 's ap traffic', upToServerFinished));
  add('expMaster', ['master'], 'expand', 'exp master', 'ClientHello to server Finished', deriveSecret(v.master, 'exp master', upToServerFinished));
  for (const [side, id] of [['s', 'sApTraffic'], ['c', 'cApTraffic']] as const) {
    add(`${side}ApKey`, [id], 'expand', 'key', 'nothing', expandLabel(v[id], 'key', [], 16));
    add(`${side}ApIv`, [id], 'expand', 'iv', 'nothing', expandLabel(v[id], 'iv', [], 12));
  }
  const cf = finished(v.cHsTraffic, upToServerFinished);
  add('cFinishedKey', ['cHsTraffic'], 'expand', 'finished', 'nothing', fromHex(cf.key));
  const clientFinished = finishedMessage(cf.mac);
  add('resMaster', ['master'], 'expand', 'res master', 'ClientHello to client Finished', deriveSecret(v.master, 'res master', cat(upToServerFinished, clientFinished)));
  add('resumption', ['resMaster'], 'expand', 'resumption', 'ticket number', expandLabel(v.resMaster, 'resumption', ticketNonce, 32));
  const value = Object.fromEntries(nodes.map((n) => [n.id, n.value]));
  return { nodes, value, serverFinished, clientFinished, serverVerify: sf, clientVerify: cf, transcriptToVerify: upToVerify, transcriptToServerFinished: upToServerFinished };
}

/** The key_share value inside a ClientHello or ServerHello (extension 51). Assumes one share, as in RFC 8448. */
export function keyShare(hello: Uint8Array): Uint8Array {
  let at = 4 + 2 + 32;
  at += 1 + hello[at];
  if (hello[0] === 1) {
    at += 2 + ((hello[at] << 8) | hello[at + 1]);
    at += 1 + hello[at];
  } else at += 3;
  const end = at + 2 + ((hello[at] << 8) | hello[at + 1]);
  for (at += 2; at < end; ) {
    const [type, len] = [(hello[at] << 8) | hello[at + 1], (hello[at + 2] << 8) | hello[at + 3]];
    if (type === 51) {
      const body = hello.slice(at + 4, at + 4 + len);
      const off = hello[0] === 1 ? 2 : 0;
      return body.slice(off + 4, off + 4 + ((body[off + 2] << 8) | body[off + 3]));
    }
    at += 4 + len;
  }
  throw new Error('no key_share extension');
}

/** Bytes on the wire for one scrambled record: 5-byte header, the content, one content-type byte, a 16-byte tag. */
export const recordBytes = (content: number) => 5 + content + 1 + 16;

export const HANDSHAKE_NAMES: Record<number, string> = { 1: 'ClientHello', 2: 'ServerHello', 4: 'NewSessionTicket', 8: 'EncryptedExtensions', 11: 'Certificate', 15: 'CertificateVerify', 20: 'Finished' };

/** One message of the RFC 8448 connection as it was sent. `record` is the whole record it travelled in. */
export interface Sent {
  from: 'client' | 'server';
  name: string;
  bytes: number;
  scrambled: boolean;
  /** Index into the list of records on the wire, and that record's size. Messages sharing a record share these. */
  recordIndex: number;
  recordBytes: number;
  hex: string;
}

/**
 * Run the RFC 8448 "Simple 1-RTT Handshake" from its inputs. Throws if a public key does not match its hello, if the two
 * sides reach different shared secrets, or if a record's size does not match its contents. The full check of every value
 * against the RFC is in tests/together.test.ts.
 */
export function rfc8448() {
  const m: Messages = {
    clientHello: fromHex(rfc.clientHello),
    serverHello: fromHex(rfc.serverHello),
    encryptedExtensions: fromHex(rfc.encryptedExtensions),
    certificate: fromHex(rfc.certificate),
    certificateVerify: fromHex(rfc.certificateVerify),
  };
  const [cPriv, sPriv] = [fromHex(rfc.clientPrivate), fromHex(rfc.serverPrivate)];
  const [cShare, sShare] = [keyShare(m.clientHello), keyShare(m.serverHello)];
  if (toHex(x25519(cPriv, X25519_BASE)) !== toHex(cShare) || toHex(x25519(sPriv, X25519_BASE)) !== toHex(sShare)) throw new Error('key share mismatch');
  const shared = x25519(cPriv, sShare);
  if (toHex(x25519(sPriv, cShare)) !== toHex(shared)) throw new Error('the two sides disagree');
  const ticket = fromHex(rfc.newSessionTicket);
  const nonceAt = 4 + 4 + 4;
  const ks = keySchedule(shared, m, ticket.slice(nonceAt + 1, nonceAt + 1 + ticket[nonceAt]));

  const wire = rfc.records.map((r) => r.hex.length / 2);
  const msg = (from: Sent['from'], b: Uint8Array, recordIndex: number, scrambled = true, name = HANDSHAKE_NAMES[b[0]]): Sent => ({
    from, name, bytes: b.length, scrambled, recordIndex, recordBytes: recordIndex < 0 ? 5 + b.length : wire[recordIndex], hex: toHex(b),
  });
  const sent: Sent[] = [
    msg('client', m.clientHello, -1, false),
    msg('server', m.serverHello, -1, false),
    msg('server', m.encryptedExtensions, 0),
    msg('server', m.certificate, 0),
    msg('server', m.certificateVerify, 0),
    msg('server', ks.serverFinished, 0),
    msg('client', ks.clientFinished, 1),
    msg('server', ticket, 2),
    msg('client', fromHex(rfc.applicationData), 3, true, 'application data'),
    msg('server', fromHex(rfc.applicationData), 4, true, 'application data'),
    msg('client', fromHex(rfc.closeAlert), 5, true, 'closing alert'),
    msg('server', fromHex(rfc.closeAlert), 6, true, 'closing alert'),
  ];
  // Each record's size must equal its contents plus header, type byte and tag.
  for (let i = 0; i < wire.length; i++) {
    const content = sent.filter((s) => s.recordIndex === i).reduce((a, s) => a + s.bytes, 0);
    if (recordBytes(content) !== wire[i]) throw new Error(`record ${i} size`);
  }
  return { messages: m, clientShare: toHex(cShare), serverShare: toHex(sShare), shared: toHex(shared), schedule: ks, sent };
}

// ---------- X25519MLKEM768 (RFC 10024) ----------

export const EK = 1184;
export const CT = 1088;

/** FIPS 203 section 7.2: every 12-bit number in the encapsulation key must already be below 3329. */
export function ekValid(ek: Uint8Array): boolean {
  if (ek.length !== EK) return false;
  for (let i = 0; i < 1152; i += 3) {
    const [a, b] = [ek[i] | ((ek[i + 1] & 15) << 8), (ek[i + 1] >> 4) | (ek[i + 2] << 4)];
    if (a >= 3329 || b >= 3329) return false;
  }
  return true;
}
const ecdh = (priv: ArrayLike<number>, pub: ArrayLike<number>) => {
  const out = x25519(priv, pub);
  if (out.every((b) => b === 0)) throw new Error('X25519 gave all zeros');
  return out;
};

/** Client: an ML-KEM-768 key pair and an X25519 key pair. The share sent is the ML-KEM key first, then the X25519 key. */
export function hybridClient(d: Uint8Array, z: Uint8Array, xPriv: Uint8Array) {
  const { ek, dk } = mlkem768.keygen(d, z);
  return { share: cat(ek, x25519(xPriv, X25519_BASE)), dk, xPriv };
}

/** Server: lock a fresh secret to the client's ML-KEM key, and do its half of X25519. The shared secret is ML-KEM's 32 bytes, then X25519's 32. */
export function hybridServer(clientShare: Uint8Array, m: Uint8Array, xPriv: Uint8Array) {
  if (clientShare.length !== EK + 32) throw new Error('client share must be 1216 bytes');
  const ek = clientShare.slice(0, EK);
  if (!ekValid(ek)) throw new Error('ML-KEM key fails the modulus check');
  const { key, c } = mlkem768.encaps(ek, m);
  const x = ecdh(xPriv, clientShare.slice(EK));
  return { share: cat(c, x25519(xPriv, X25519_BASE)), kem: key, ecdh: x, secret: cat(key, x) };
}

/** Client, on receiving the server share: open the ML-KEM part, do X25519, and join the two the same way. */
export function hybridClientFinish(client: { dk: Uint8Array; xPriv: Uint8Array }, serverShare: Uint8Array) {
  if (serverShare.length !== CT + 32) throw new Error('server share must be 1120 bytes');
  const kem = mlkem768.decaps(client.dk, serverShare.slice(0, CT));
  const x = ecdh(client.xPriv, serverShare.slice(CT));
  return { kem, ecdh: x, secret: cat(kem, x) };
}
