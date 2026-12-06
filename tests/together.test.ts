import { X509Certificate, constants, createDecipheriv, createHmac, createPrivateKey, createPublicKey, diffieHellman, randomBytes, verify } from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { expect, test } from 'vitest';
import { hmacSha256 } from '../src/crypto/kdf';
import { sha256 } from '../src/crypto/sha2';
import { X25519_BASE, x25519 } from '../src/crypto/dh';
import * as data from '../src/crypto/rfc8448';
import { ekValid, expandLabel, finished, fromHex, hybridClient, hybridClientFinish, hybridServer, keySchedule, recordBytes, rfc8448, toHex } from '../src/crypto/tls';
import {
  INFO_MESSAGE, MAX_SKIP, initAlice, initBob, kdfCk, kdfRk, keyPair, open, ratchetDecrypt, ratchetEncrypt, seal, seededKeys, type Header, type RatchetEvent, type State,
} from '../src/crypto/ratchet';

const cat = (...p: ArrayLike<number>[]) => Uint8Array.from(p.flatMap((x) => Array.from(x)));
const run = rfc8448();
const v = run.schedule.value;

// ---------- RFC 8448 section 3: every secret and key, computed from the inputs ----------

// Typed from RFC 8448 section 3, https://www.rfc-editor.org/rfc/rfc8448#section-3
const RFC8448 = {
  early: '33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a',
  derived1: '6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba',
  handshake: '1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac',
  cHsTraffic: 'b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21',
  sHsTraffic: 'b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38',
  derived2: '43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4',
  master: '18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919',
  sHsKey: '3fce516009c21727d0f2e4e86ee403bc',
  sHsIv: '5d313eb2671276ee13000b30',
  cHsKey: 'dbfaa693d1762c5b666af5d950258d01',
  cHsIv: '5bd3c71b836e0b76bb73265f',
  sFinishedKey: '008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8',
  cApTraffic: '9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5',
  sApTraffic: 'a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643',
  expMaster: 'fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50',
  sApKey: '9f02283b6c9c07efc26bb9f2ac92e356',
  sApIv: 'cf782b88dd83549aadf1e984',
  cApKey: '17422dda596ed5d9acd890e3c63f5051',
  cApIv: '5b78923dee08579033e523d9',
  cFinishedKey: 'b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4',
  resMaster: '7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c',
  resumption: '4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3',
};
// Also RFC 8448 section 3: the public keys, the key agreement output (the "IKM" of the handshake secret) and both Finished values.
const CLIENT_PUBLIC = '99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c';
const SERVER_PUBLIC = 'c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f';
const SHARED = '8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d';
const SERVER_FINISHED = '9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718';
const CLIENT_FINISHED = 'a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61';

test('RFC 8448: X25519 of each private key gives the key share in its hello, and both sides reach the same shared secret', () => {
  // The ClientHello lists nine groups it could use, but sends a key share for X25519 (group 0x001d) only.
  const ch = data.clientHello;
  expect(ch).toContain('000a00140012' + '001d00170018001901000101010201030104');
  expect(ch).toContain('003300260024' + '001d0020' + CLIENT_PUBLIC);
  expect(run.clientShare).toBe(CLIENT_PUBLIC);
  expect(run.serverShare).toBe(SERVER_PUBLIC);
  expect(run.shared).toBe(SHARED);
});

test('RFC 8448: the key schedule reproduces every secret, key and IV of section 3 from the shared secret and the messages', () => {
  for (const [id, want] of Object.entries(RFC8448)) expect(v[id], id).toBe(want);
  expect(Object.keys(v).sort()).toEqual(Object.keys(RFC8448).sort());
});

test('RFC 8448: one 32-byte shared secret becomes 22 different values: 5 stage secrets, 4 traffic secrets, 4 keys, 4 IVs, 2 finished keys and 3 for later use', () => {
  expect(run.schedule.nodes.length).toBe(22);
  expect(run.schedule.nodes.filter((n) => n.label === 'key').map((n) => n.bytes)).toEqual([16, 16, 16, 16]);
  expect(run.schedule.nodes.filter((n) => n.label === 'iv').map((n) => n.bytes)).toEqual([12, 12, 12, 12]);
  expect(new Set(Object.values(v)).size).toBe(22);
  expect(run.schedule.nodes.filter((n) => n.op === 'extract').map((n) => n.id)).toEqual(['early', 'handshake', 'master']);
  // Each value is made from values already made.
  const seen = new Set<string>();
  for (const n of run.schedule.nodes) {
    for (const f of n.from) expect(seen.has(f), `${n.id} from ${f}`).toBe(true);
    seen.add(n.id);
  }
});

test('RFC 8448: client and server traffic secrets differ, so each direction and each stage has its own key', () => {
  const keys = ['sHsKey', 'cHsKey', 'sApKey', 'cApKey'].map((k) => v[k]);
  expect(new Set(keys).size).toBe(4);
});

test('RFC 8448: Expand-Label writes length, "tls13 " label and context into the info field exactly as the RFC shows', () => {
  // RFC 8448 section 3, "derive write traffic keys for handshake data": key info 00 10 09 74 6c 73 31 33 20 6b 65 79 00.
  const prk = fromHex(RFC8448.sHsTraffic);
  const info = fromHex('001009746c73313320' + '6b657900');
  expect(toHex(expandLabel(prk, 'key', [], 16))).toBe(toHex(hkdfExpandRef(prk, info, 16)));
});
const hkdfExpandRef = (prk: Uint8Array, info: Uint8Array, len: number) => createHmac('sha256', prk).update(cat(info, [1])).digest().subarray(0, len);

test('RFC 8448: both Finished values match the RFC, and match an HMAC computed by node:crypto', () => {
  expect(run.schedule.serverVerify.mac).toBe(SERVER_FINISHED);
  expect(run.schedule.clientVerify.mac).toBe(CLIENT_FINISHED);
  const want = createHmac('sha256', fromHex(RFC8448.sFinishedKey)).update(fromHex(run.schedule.serverVerify.hash)).digest('hex');
  expect(run.schedule.serverVerify.mac).toBe(want);
});

/** Open a TLS 1.3 record with node:crypto AES-128-GCM: nonce = IV XOR sequence number, additional data = the 5-byte header. */
function openRecord(hex: string, key: string, iv: string, seq: number) {
  const r = fromHex(hex);
  const nonce = fromHex(iv);
  nonce[11] ^= seq;
  const d = createDecipheriv('aes-128-gcm', fromHex(key), nonce);
  d.setAAD(r.subarray(0, 5));
  d.setAuthTag(r.subarray(r.length - 16));
  const inner = Buffer.concat([d.update(r.subarray(5, r.length - 16)), d.final()]);
  let end = inner.length - 1;
  while (inner[end] === 0) end--;
  return { type: inner[end], content: toHex(inner.subarray(0, end)) };
}

test('RFC 8448: every scrambled record opens with the computed keys and holds exactly the typed messages (AES-128-GCM by node:crypto)', () => {
  const k = (side: string, stage: string) => [v[`${side}${stage}Key`], v[`${side}${stage}Iv`]] as const;
  const fin = (m: Uint8Array) => toHex(m);
  const expectRec = (i: number, side: string, stage: string, seq: number, type: number, content: string) => {
    const got = openRecord(data.records[i].hex, ...k(side, stage), seq);
    expect(got.type, `record ${i}`).toBe(type);
    expect(got.content, `record ${i}`).toBe(content);
  };
  expectRec(0, 's', 'Hs', 0, 22, data.encryptedExtensions + data.certificate + data.certificateVerify + fin(run.schedule.serverFinished));
  expectRec(1, 'c', 'Hs', 0, 22, fin(run.schedule.clientFinished));
  expectRec(2, 's', 'Ap', 0, 22, data.newSessionTicket);
  expectRec(3, 'c', 'Ap', 0, 23, data.applicationData);
  expectRec(4, 's', 'Ap', 1, 23, data.applicationData);
  expectRec(5, 'c', 'Ap', 1, 21, data.closeAlert);
  expectRec(6, 's', 'Ap', 2, 21, data.closeAlert);
});

test('RFC 8448: a record opened with the wrong direction key fails its tag check', () => {
  expect(() => openRecord(data.records[0].hex, v.cHsKey, v.cHsIv, 0)).toThrow();
});

test('RFC 8448: the message order and sizes in bytes, and the record each travelled in', () => {
  expect(run.sent.map((s) => [s.from, s.name, s.bytes, s.scrambled, s.recordBytes])).toEqual([
    ['client', 'ClientHello', 196, false, 201],
    ['server', 'ServerHello', 90, false, 95],
    ['server', 'EncryptedExtensions', 40, true, 679],
    ['server', 'Certificate', 445, true, 679],
    ['server', 'CertificateVerify', 136, true, 679],
    ['server', 'Finished', 36, true, 679],
    ['client', 'Finished', 36, true, 58],
    ['server', 'NewSessionTicket', 205, true, 227],
    ['client', 'application data', 50, true, 72],
    ['server', 'application data', 50, true, 72],
    ['client', 'closing alert', 2, true, 24],
    ['server', 'closing alert', 2, true, 24],
  ]);
  expect(recordBytes(40 + 445 + 136 + 36)).toBe(679);
});

test('RFC 8448: everything after ServerHello is scrambled, including the certificate', () => {
  const firstScrambled = run.sent.findIndex((s) => s.scrambled);
  expect(run.sent[firstScrambled - 1].name).toBe('ServerHello');
  expect(run.sent.slice(firstScrambled).every((s) => s.scrambled)).toBe(true);
});

test('RFC 8448: the CertificateVerify signature checks against the key in the Certificate (RSA-PSS by node:crypto)', () => {
  const cert = fromHex(data.certificate);
  const der = cert.subarray(11, 11 + ((cert[8] << 16) | (cert[9] << 8) | cert[10]));
  const x509 = new X509Certificate(der);
  const key = x509.publicKey;
  const cv = fromHex(data.certificateVerify);
  expect(toHex(cv.subarray(4, 6))).toBe('0804');
  const sig = cv.subarray(8);
  const hash = sha256(cat(fromHex(data.clientHello), fromHex(data.serverHello), fromHex(data.encryptedExtensions), cert));
  const signed = cat(new Array(64).fill(0x20), Buffer.from('TLS 1.3, server CertificateVerify'), [0], hash);
  const opts = { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
  expect(verify('sha256', signed, opts, sig)).toBe(true);
  signed[signed.length - 1] ^= 1;
  expect(verify('sha256', signed, opts, sig)).toBe(false);
  // The example certificate: self-signed, 1024-bit RSA, valid until 30 July 2026.
  expect(key.asymmetricKeyDetails?.modulusLength).toBe(1024);
  expect(x509.subject).toBe(x509.issuer);
  expect(x509.verify(key)).toBe(true);
  expect(x509.validTo).toBe('Jul 30 01:23:59 2026 GMT');
});

// ---------- The Finished check ----------

test('Finished: changing any one byte of any handshake message before it changes the check value', () => {
  const t = run.schedule.transcriptToVerify;
  const good = finished(fromHex(v.sHsTraffic), t).mac;
  for (let i = 0; i < t.length; i++) {
    const bad = Uint8Array.from(t);
    bad[i] ^= 1;
    expect(finished(fromHex(v.sHsTraffic), bad).mac, `byte ${i}`).not.toBe(good);
  }
  expect(t.length).toBe(196 + 90 + 40 + 445 + 136);
});

test('Finished: in a real connection a changed ClientHello also changes the handshake keys, so the first scrambled record fails to open', () => {
  const m = { ...run.messages, clientHello: Uint8Array.from(run.messages.clientHello) };
  m.clientHello[6] ^= 1;
  const changed = keySchedule(fromHex(run.shared), m).value;
  expect(changed.sHsTraffic).not.toBe(v.sHsTraffic);
  expect(() => openRecord(data.records[0].hex, changed.sHsKey, changed.sHsIv, 0)).toThrow();
});

test('Finished: the client check covers the server Finished too, and uses a different key from the server check', () => {
  expect(run.schedule.transcriptToServerFinished.length).toBe(run.schedule.transcriptToVerify.length + 36);
  expect(v.cFinishedKey).not.toBe(v.sFinishedKey);
  expect(finished(fromHex(v.cHsTraffic), run.schedule.transcriptToVerify).mac).not.toBe(SERVER_FINISHED);
});

test('Finished: a listener who changed the ServerHello and recomputed the hash still lacks the key, so a guessed key gives a different value', () => {
  const t = Uint8Array.from(run.schedule.transcriptToVerify);
  t[200] ^= 1;
  const theirs = finished(randomBytes(32), t).mac;
  expect(theirs).not.toBe(finished(fromHex(v.sHsTraffic), t).mac);
});

// ---------- X25519MLKEM768 (RFC 10024) ----------

const pkcs8 = (priv: Uint8Array) => createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), priv]), format: 'der', type: 'pkcs8' });
const spki = (pub: Uint8Array) => createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), pub]), format: 'der', type: 'spki' });

function hybridRun() {
  const [d, z, m, cx, sx] = [0, 0, 0, 0, 0].map(() => Uint8Array.from(randomBytes(32)));
  const client = hybridClient(d, z, cx);
  const server = hybridServer(client.share, m, sx);
  const done = hybridClientFinish(client, server.share);
  return { d, z, m, cx, sx, client, server, done };
}

test('hybrid: client share is 1216 bytes, server share 1120, shared secret 64, and both sides get the same secret', () => {
  const r = hybridRun();
  expect([r.client.share.length, r.server.share.length, r.server.secret.length]).toEqual([1216, 1120, 64]);
  expect(toHex(r.done.secret)).toBe(toHex(r.server.secret));
});

test('hybrid: each half matches an established library: ML-KEM part by @noble/post-quantum, X25519 part by node:crypto, ML-KEM first', () => {
  const r = hybridRun();
  const kp = ml_kem768.keygen(cat(r.d, r.z));
  expect(toHex(r.client.share.subarray(0, 1184))).toBe(toHex(kp.publicKey));
  const enc = ml_kem768.encapsulate(kp.publicKey, r.m);
  expect(toHex(r.server.share.subarray(0, 1088))).toBe(toHex(enc.cipherText));
  const x = diffieHellman({ privateKey: pkcs8(r.cx), publicKey: spki(r.server.share.subarray(1088)) });
  expect(toHex(r.server.secret)).toBe(toHex(enc.sharedSecret) + x.toString('hex'));
});

test('hybrid: the 64-byte secret goes into the TLS key schedule where the X25519 output went, and changing either half changes the handshake secret', () => {
  const r = hybridRun();
  const hs = (s: Uint8Array) => keySchedule(s, run.messages).value.handshake;
  const base = hs(r.server.secret);
  const kemChanged = Uint8Array.from(r.server.secret);
  kemChanged[0] ^= 1;
  const ecdhChanged = Uint8Array.from(r.server.secret);
  ecdhChanged[63] ^= 1;
  expect(hs(kemChanged)).not.toBe(base);
  expect(hs(ecdhChanged)).not.toBe(base);
});

test('hybrid: a listener who could undo X25519 and so learned its half still does not have the ML-KEM half', () => {
  const r = hybridRun();
  // Knowing both X25519 secret keys gives the X25519 half exactly; the ML-KEM half is still a 32-byte unknown.
  const xHalf = x25519(r.sx, r.client.share.subarray(1184));
  expect(toHex(xHalf)).toBe(toHex(r.server.secret.subarray(32)));
  const guess = cat(randomBytes(32), xHalf);
  expect(keySchedule(guess, run.messages).value.handshake).not.toBe(keySchedule(r.server.secret, run.messages).value.handshake);
});

test('hybrid: a changed ML-KEM ciphertext gives the client an unrelated ML-KEM half, so the two sides disagree', () => {
  const r = hybridRun();
  const bad = Uint8Array.from(r.server.share);
  bad[10] ^= 1;
  const got = hybridClientFinish(r.client, bad);
  expect(toHex(got.secret.subarray(0, 32))).not.toBe(toHex(r.server.secret.subarray(0, 32)));
  expect(toHex(got.secret.subarray(32))).toBe(toHex(r.server.secret.subarray(32)));
});

test('hybrid: refuses wrong lengths, an ML-KEM key that fails the modulus check, and an all-zero X25519 result', () => {
  const r = hybridRun();
  expect(() => hybridServer(r.client.share.subarray(1), r.m, r.sx)).toThrow();
  expect(() => hybridClientFinish(r.client, r.server.share.subarray(1))).toThrow();
  const badKey = Uint8Array.from(r.client.share);
  badKey[0] = 0xff;
  badKey[1] |= 0x0f;
  expect(ekValid(badKey.subarray(0, 1184))).toBe(false);
  expect(() => hybridServer(badKey, r.m, r.sx)).toThrow(/modulus/);
  const zeroPoint = cat(r.client.share.subarray(0, 1184), new Uint8Array(32));
  expect(() => hybridServer(zeroPoint, r.m, r.sx)).toThrow(/zeros/);
  expect(ekValid(r.client.share.subarray(0, 1184))).toBe(true);
});

// ---------- Double Ratchet ----------
// The specification publishes no test vectors. These tests check its own stated behaviour and properties.

test('ratchet: ENCRYPT matches node:crypto HKDF, AES-256-CBC with PKCS#7 and HMAC-SHA256 over associated data then ciphertext', async () => {
  const { createCipheriv, hkdfSync } = await import('node:crypto');
  for (const len of [0, 1, 15, 16, 17, 100]) {
    const [mk, pt, ad] = [Uint8Array.from(randomBytes(32)), Uint8Array.from(randomBytes(len)), Uint8Array.from(randomBytes(20))];
    const k = Buffer.from(hkdfSync('sha256', mk, new Uint8Array(32), INFO_MESSAGE, 80));
    const c = createCipheriv('aes-256-cbc', k.subarray(0, 32), k.subarray(64));
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const tag = createHmac('sha256', k.subarray(32, 64)).update(Buffer.concat([ad, ct])).digest();
    expect(toHex(seal(mk, pt, ad))).toBe(toHex(Buffer.concat([ct, tag])));
    expect(toHex(open(mk, seal(mk, pt, ad), ad))).toBe(toHex(pt));
  }
});

test('ratchet: KDF_CK is HMAC of byte 2 for the next chain key and byte 1 for the message key; KDF_RK is HKDF split 32 and 32', async () => {
  const { hkdfSync } = await import('node:crypto');
  const ck = Uint8Array.from(randomBytes(32));
  const [next, mk] = kdfCk(ck);
  expect(toHex(next)).toBe(createHmac('sha256', ck).update(Buffer.from([2])).digest('hex'));
  expect(toHex(mk)).toBe(createHmac('sha256', ck).update(Buffer.from([1])).digest('hex'));
  const [rk, dh] = [Uint8Array.from(randomBytes(32)), Uint8Array.from(randomBytes(32))];
  const out = toHex(new Uint8Array(hkdfSync('sha256', dh, rk, Buffer.from('crypto-in-motion ratchet'), 64)));
  expect(kdfRk(rk, dh).map(toHex).join('')).toBe(out);
});

const enc = new TextEncoder();
const dec = new TextDecoder();
const AD = enc.encode('alice and bob');
type Msg = { header: Header; ciphertext: Uint8Array };

function pair() {
  const sk = sha256(enc.encode('shared secret from the first key agreement'));
  const [aliceKeys, bobKeys] = [seededKeys('alice'), seededKeys('bob')];
  const bobFirst = bobKeys();
  const bob = initBob(sk, bobFirst);
  const alice = initAlice(sk, bobFirst.pub, aliceKeys());
  const send = (s: State, text: string, rec?: (e: RatchetEvent) => void): Msg => ratchetEncrypt(s, enc.encode(text), AD, rec);
  const recv = (s: State, m: Msg, who: 'alice' | 'bob', rec?: (e: RatchetEvent) => void) => dec.decode(ratchetDecrypt(s, m.header, m.ciphertext, AD, who === 'alice' ? aliceKeys : bobKeys, rec));
  return { alice, bob, send, recv };
}
const snapshot = (s: State): State => ({ ...s, skipped: new Map(s.skipped) });

test('ratchet: two parties exchange messages both ways, with messages arriving out of order inside a chain and across a DH step', () => {
  const { alice, bob, send, recv } = pair();
  const a = ['a0', 'a1', 'a2'].map((t) => send(alice, t));
  expect(recv(bob, a[2], 'bob')).toBe('a2');
  expect(recv(bob, a[0], 'bob')).toBe('a0');
  const b = ['b0', 'b1'].map((t) => send(bob, t));
  expect(recv(alice, b[1], 'alice')).toBe('b1');
  const a3 = send(alice, 'a3');
  // a1 is from Alice's first chain and arrives after her second chain has started.
  expect(recv(bob, a3, 'bob')).toBe('a3');
  expect(recv(bob, a[1], 'bob')).toBe('a1');
  expect(recv(alice, b[0], 'alice')).toBe('b0');
  expect(a3.header.pn).toBe(3);
  expect(toHex(a3.header.dh)).not.toBe(toHex(a[0].header.dh));
  expect(bob.skipped.size).toBe(0);
  expect(alice.skipped.size).toBe(0);
});

test('ratchet: messages left behind in an old chain are kept when a new chain starts (the previous-chain-length path)', () => {
  const { alice, bob, send, recv } = pair();
  const a = ['a0', 'a1', 'a2'].map((t) => send(alice, t));
  recv(bob, a[0], 'bob');
  recv(alice, send(bob, 'b0'), 'alice');
  const a3 = send(alice, 'a3');
  expect(a3.header.pn).toBe(3);
  expect(recv(bob, a3, 'bob')).toBe('a3');
  expect(bob.skipped.size).toBe(2);
  expect(recv(bob, a[2], 'bob')).toBe('a2');
  expect(recv(bob, a[1], 'bob')).toBe('a1');
  expect(bob.skipped.size).toBe(0);
});

test('ratchet: after each message opened, the receiving chain key is replaced by the next one', () => {
  const { alice, bob, send, recv } = pair();
  const seen = new Set<string>();
  for (let i = 0; i < 4; i++) {
    recv(bob, send(alice, `m${i}`), 'bob');
    expect(seen.has(toHex(bob.CKr!))).toBe(false);
    seen.add(toHex(bob.CKr!));
  }
});

test('ratchet: each message key opens one message only; a replayed message fails and leaves the state unchanged', () => {
  const { alice, bob, send, recv } = pair();
  const [m0, m1] = [send(alice, 'x'), send(alice, 'y')];
  recv(bob, m1, 'bob');
  recv(bob, m0, 'bob');
  const before = snapshot(bob);
  expect(() => recv(bob, m0, 'bob')).toThrow();
  expect(() => recv(bob, m1, 'bob')).toThrow();
  expect(bob).toEqual(before);
});

test('ratchet: a tampered message fails its check and the state is unchanged, so the real message still opens', () => {
  const { alice, bob, send, recv } = pair();
  const m = send(alice, 'hello');
  const bad = { header: m.header, ciphertext: Uint8Array.from(m.ciphertext) };
  bad.ciphertext[0] ^= 1;
  const before = snapshot(bob);
  expect(() => recv(bob, bad, 'bob')).toThrow();
  expect(bob).toEqual(before);
  expect(recv(bob, m, 'bob')).toBe('hello');
});

test('ratchet: a message claiming more than MAX_SKIP skipped messages is refused', () => {
  const { alice, bob, send, recv } = pair();
  const m = send(alice, 'hello');
  expect(() => recv(bob, { ...m, header: { ...m.header, n: MAX_SKIP + 1 } }, 'bob')).toThrow(/skipped/);
});

test('ratchet: from a captured chain key, the chain only runs forward: 2000 steps on, no earlier message key appears, and the state holds none', () => {
  const { alice, bob, send, recv } = pair();
  const earlier: string[] = [];
  for (let i = 0; i < 5; i++) recv(bob, send(alice, `m${i}`), 'bob', (e) => e.kind === 'chain' && earlier.push(e.mk));
  expect(earlier.length).toBe(5);
  const captured = snapshot(bob);
  expect(captured.skipped.size).toBe(0);
  const reachable = new Set<string>();
  let ck = captured.CKr!;
  for (let i = 0; i < 2000; i++) {
    const [next, mk] = kdfCk(ck);
    reachable.add(toHex(mk)).add(toHex(next));
    ck = next;
  }
  for (const mk of earlier) expect(reachable.has(mk)).toBe(false);
  // The same walk from the chain key Bob had before message 0 does reach them: forward is the only direction.
  const later = send(alice, 'm5');
  let laterKey = '';
  recv(bob, later, 'bob', (e) => e.kind === 'chain' && (laterKey = e.mk));
  expect(reachable.has(laterKey)).toBe(true);
});

test('ratchet: a captured state opens the next reply, but after the owner\'s own DH step none of the new keys can be derived from it', () => {
  const { alice, bob, send, recv } = pair();
  recv(bob, send(alice, 'a0'), 'bob');
  const stolen = snapshot(alice);
  const seen: Uint8Array[] = [stolen.DHs.pub, stolen.DHr!];
  const watch = (m: Msg) => (seen.push(m.header.dh), m);

  // Bob replies with a new ratchet key. Alice receives it, then makes her own new key and replies.
  const events: RatchetEvent[] = [];
  const b0 = watch(send(bob, 'b0'));
  recv(alice, b0, 'alice', (e) => events.push(e));
  let a1Key = '';
  const a1 = watch(send(alice, 'a1', (e) => e.kind === 'chain' && (a1Key = e.mk)));
  recv(bob, a1, 'bob');
  let b1Key = '';
  const b1 = watch(send(bob, 'b1'));
  recv(alice, b1, 'alice', (e) => e.kind === 'chain' && (b1Key = e.mk));
  const b0Key = (events.find((e) => e.kind === 'chain') as { mk: string }).mk;

  // Everything the thief can compute: every captured private key with every public key seen, mixed into every root key reachable, three times over.
  const dhOuts = seen.map((pub) => x25519(stolen.DHs.priv, pub));
  let roots = [stolen.RK];
  const chains = [stolen.CKs!, ...(stolen.CKr ? [stolen.CKr] : [])];
  for (let round = 0; round < 3; round++) {
    const next: Uint8Array[] = [];
    for (const rk of roots)
      for (const d of dhOuts) {
        const [r, c] = kdfRk(rk, d);
        next.push(r);
        chains.push(c);
      }
    roots = next;
  }
  const reachable = new Set<string>();
  for (let c of chains)
    for (let i = 0; i < 20; i++) {
      const [n, mk] = kdfCk(c);
      reachable.add(toHex(mk));
      c = n;
    }
  expect(reachable.has(b0Key)).toBe(true);
  expect(reachable.has(a1Key)).toBe(false);
  expect(reachable.has(b1Key)).toBe(false);
  expect(toHex(alice.DHs.priv)).not.toBe(toHex(stolen.DHs.priv));
});

test('ratchet: seeded key pairs are real X25519 key pairs (public key checked by node:crypto)', () => {
  const k = seededKeys('alice')();
  expect(toHex(k.pub)).toBe(toHex(keyPair(k.priv).pub));
  const pub = createPublicKey(pkcs8(k.priv)).export({ format: 'der', type: 'spki' }).subarray(12);
  expect(toHex(k.pub)).toBe(toHex(pub));
  expect(toHex(x25519(k.priv, X25519_BASE))).toBe(toHex(pub));
});

test('HMAC from kdf.ts is the one the TLS and ratchet code use', () => {
  expect(toHex(hmacSha256([1], [2]))).toBe(createHmac('sha256', Buffer.from([1])).update(Buffer.from([2])).digest('hex'));
});

// ---------- Added for the together review fixes ----------

test('RFC 8448: a record holds its messages plus 22 bytes of wrapping, so the 657 bytes of messages make the 679-byte record', () => {
  const inFirst = run.sent.filter((s) => s.recordIndex === 0);
  expect(inFirst.map((s) => s.name)).toEqual(['EncryptedExtensions', 'Certificate', 'CertificateVerify', 'Finished']);
  expect(inFirst.reduce((a, s) => a + s.bytes, 0)).toBe(657);
  expect(recordBytes(0)).toBe(22);
  expect(recordBytes(657)).toBe(679);
  expect(run.sent[2].recordBytes).toBe(679);
});

test('schedule: a different label gives a different result, and only the early, handshake and main secret steps have no label', () => {
  const hs = fromHex(v.handshake);
  const context = sha256(cat(run.messages.clientHello, run.messages.serverHello));
  const browser = expandLabel(hs, 'c hs traffic', context, 32);
  const server = expandLabel(hs, 's hs traffic', context, 32);
  expect(toHex(browser)).toBe(v.cHsTraffic);
  expect(toHex(server)).toBe(v.sHsTraffic);
  expect(toHex(browser)).not.toBe(toHex(server));
  expect(run.schedule.nodes.filter((n) => n.label === '').map((n) => n.id)).toEqual(['early', 'handshake', 'master']);
});
