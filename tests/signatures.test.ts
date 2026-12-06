import { constants, createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { expect, test } from 'vitest';
import { keygen, modpow } from '../src/crypto/rsa';
import { hmacSha256 } from '../src/crypto/fingerprints';
import { H512, K512, sha512 } from '../src/crypto/sha2';
import { addPoints, lift, times } from '../src/crypto/trust';
import { rfc6979K, toBytes } from '../src/crypto/randomness';
import {
  ED25519,
  P256,
  P256_G,
  TOY,
  TOY_ED,
  checkChain,
  ecdsaFingerprint,
  ecdsaSign,
  ecdsaSignWith,
  ecdsaVerify,
  edAdd,
  edDecode,
  edEncode,
  edKey,
  edSign,
  edTimes,
  edVerify,
  issueCert,
  pssSign,
  pssVerify,
  rsaCheck,
  rsaSign,
  rsaToyFingerprint,
  walkHops,
} from '../src/crypto/signatures';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => Uint8Array.from(Buffer.from(s.replace(/\s/g, ''), 'hex'));
const utf8 = (s: string) => new TextEncoder().encode(s);
const big = (b: Uint8Array | string) => BigInt('0x' + (typeof b === 'string' ? Buffer.from(b, 'base64url') : Buffer.from(b)).toString('hex'));

// ---------- Hashes the signatures rest on ----------

test('SHA-512 with constants computed from prime roots matches FIPS 180-4 and OpenSSL', () => {
  expect(K512[0].toString(16)).toBe('428a2f98d728ae22');
  expect(H512[0].toString(16)).toBe('6a09e667f3bcc908');
  // FIPS 180-2 Appendix C.1 example "abc".
  expect(hex(sha512(utf8('abc')))).toBe(
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
  );
  for (const len of [0, 111, 112, 128, 239, 1000]) {
    const m = randomBytes(len);
    expect(hex(sha512(m))).toBe(createHash('sha512').update(m).digest('hex'));
  }
});

test('HMAC-SHA256 matches OpenSSL for short and long keys', () => {
  for (const kl of [0, 20, 64, 65, 200]) {
    const k = randomBytes(kl);
    const m = randomBytes(77);
    expect(hex(hmacSha256(k, m))).toBe(createHmac('sha256', k).update(m).digest('hex'));
  }
});

// ---------- 1. RSA signing ----------

test('toy RSA signing on the 77-position clock: private number first, public number brings back every fingerprint', () => {
  const k = keygen(7n, 11n, 7n);
  for (let z = 0n; z < k.n; z++) expect(rsaCheck(rsaSign(z, k), k)).toBe(z);
  // The toy fingerprint keeps 6 leftmost bits of SHA-256, so it is always below 77.
  const z = rsaToyFingerprint(utf8('Pay Bob 5'), k.n);
  expect(z).toBeLessThan(64n);
  expect(z).toBe(BigInt(createHash('sha256').update('Pay Bob 5').digest()[0] >> 2));
  // Stated on the page: a real SHA-256 fingerprint has 256 switches.
  expect(createHash('sha256').update('Pay Bob 5').digest().length * 8).toBe(256);
});

test('toy RSA failure case: on the page, the changed message has another fingerprint and the old signature does not land on it', () => {
  const k = keygen(7n, 11n, 7n);
  const z = rsaToyFingerprint(utf8('Pay Bob 50'), k.n);
  const sig = rsaSign(z, k);
  expect([z, sig, rsaCheck(sig, k)]).toEqual([16n, 37n, 16n]);
  const z2 = rsaToyFingerprint(utf8('Pay Bob 500'), k.n);
  expect(z2).not.toBe(z);
  expect(rsaCheck(sig, k)).not.toBe(z2);
  // A wrong private number does not produce a signature that checks.
  expect(rsaCheck(rsaSign(10n, { n: k.n, d: k.d + 1n }), k)).not.toBe(10n);
});

test('toy RSA misleads: with only 64 fingerprints, some different messages share one; a full-size fingerprint has 2^256', () => {
  const seen = new Map<bigint, string>();
  let clash = '';
  for (let i = 0; i < 100 && !clash; i++) {
    const m = `Pay Bob ${i}`;
    const z = rsaToyFingerprint(utf8(m), 77n);
    clash = seen.has(z) ? m : '';
    seen.set(z, m);
  }
  expect(clash).not.toBe('');
});

function rsaPair() {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = privateKey.export({ format: 'jwk' });
  return { privateKey, publicKey, k: keygen(big(jwk.p!), big(jwk.q!), big(jwk.e!)) };
}

test('RSASSA-PSS full size (RFC 8017 9.1, SHA-256, MGF1, 32-byte salt): OpenSSL accepts ours and we accept OpenSSL', () => {
  const { privateKey, publicKey, k } = rsaPair();
  const pss = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
  for (const len of [0, 3, 1000]) {
    const msg = randomBytes(len);
    const ours = pssSign(msg, k, randomBytes(32));
    expect(ours.EM.at(-1)).toBe(0xbc);
    expect(verify('sha256', msg, { key: publicKey, ...pss }, Buffer.from(toBytes(ours.sig, 256)))).toBe(true);
    const theirs = sign('sha256', msg, { key: privateKey, ...pss });
    expect(pssVerify(msg, big(theirs), k).ok).toBe(true);
  }
});

test('RSASSA-PSS failure cases: a changed message, a changed signature, or another key all fail', () => {
  const { k } = rsaPair();
  const other = rsaPair().k;
  const msg = utf8('Pay Bob 5');
  const { sig } = pssSign(msg, k, randomBytes(32));
  expect(pssVerify(msg, sig, k).ok).toBe(true);
  expect(pssVerify(utf8('Pay Bob 500'), sig, k).ok).toBe(false);
  expect(pssVerify(msg, sig ^ 1n, k).ok).toBe(false);
  expect(pssVerify(msg, sig % other.n, other).ok).toBe(false);
});

test('PSS signs the same message differently each time because of the salt, and both check', () => {
  const { k } = rsaPair();
  const msg = utf8('Pay Bob 5');
  const [a, b] = [pssSign(msg, k, randomBytes(32)), pssSign(msg, k, randomBytes(32))];
  expect(a.sig).not.toBe(b.sig);
  expect(pssVerify(msg, a.sig, k).ok && pssVerify(msg, b.sig, k).ok).toBe(true);
});

// ---------- 2. ECDSA ----------

// RFC 6979 Appendix A.2.5, ECDSA 256 bits (prime field), SHA-256.
const A25 = {
  x: 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721n,
  Ux: 0x60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6n,
  Uy: 0x7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299n,
  sample: {
    k: 0xa6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60n,
    r: 0xefd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716n,
    s: 0xf7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8n,
  },
  test: {
    k: 0xd16b6ae827f17175e040871a1c7ec3500192c4c92677336ec2537acaee0008e0n,
    r: 0xf1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367n,
    s: 0x019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083n,
  },
};

test('P-256 constants: the base point is on the curve and n times it is the point at infinity', () => {
  const y = lift(P256, P256_G![0])![1];
  expect(y === P256_G![1] || y === P256.p - P256_G![1]).toBe(true);
  expect(times(P256, P256.order, P256_G)).toBeNull();
  // Stated on the page: the number of points is 78 digits long (the toy has 101).
  expect(P256.order.toString().length).toBe(78);
  expect(TOY.C.order).toBe(101n);
  expect(times(P256, P256.order - 1n, P256_G)).toEqual([P256_G![0], P256.p - P256_G![1]]);
});

test('ECDSA P-256 matches RFC 6979 A.2.5: public key, per-signature number k, r and s for "sample" and "test"', () => {
  expect(times(P256, A25.x, P256_G)).toEqual([A25.Ux, A25.Uy]);
  for (const m of ['sample', 'test'] as const) {
    const sig = ecdsaSign(P256, P256_G, A25.x, utf8(m));
    expect({ k: sig.k, r: sig.r, s: sig.s }).toEqual(A25[m]);
    expect(rfc6979K(P256.order, A25.x, createHash('sha256').update(m).digest()).k).toBe(A25[m].k);
    expect(ecdsaVerify(P256, P256_G, [A25.Ux, A25.Uy], ecdsaFingerprint(P256, utf8(m)), sig).ok).toBe(true);
  }
});

function p256Pair() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = privateKey.export({ format: 'jwk' });
  return { privateKey, publicKey, d: big(jwk.d!), Q: [big(jwk.x!), big(jwk.y!)] as [bigint, bigint] };
}

test('ECDSA P-256 against OpenSSL: we accept its signatures, it accepts ours, and our public point equals its', () => {
  const { privateKey, publicKey, d, Q } = p256Pair();
  expect(times(P256, d, P256_G)).toEqual(Q);
  for (const len of [0, 5, 300]) {
    const msg = randomBytes(len);
    const theirs = sign('sha256', msg, { key: privateKey, dsaEncoding: 'ieee-p1363' });
    const sig = { r: big(theirs.subarray(0, 32)), s: big(theirs.subarray(32)) };
    expect(ecdsaVerify(P256, P256_G, Q, ecdsaFingerprint(P256, msg), sig).ok).toBe(true);
    const ours = ecdsaSign(P256, P256_G, d, msg);
    const wire = Buffer.concat([toBytes(ours.r, 32), toBytes(ours.s, 32)]);
    expect(verify('sha256', msg, { key: publicKey, dsaEncoding: 'ieee-p1363' }, wire)).toBe(true);
  }
});

test('ECDSA failure cases at full size: a changed message, a changed s or another public point all fail', () => {
  const { d, Q } = p256Pair();
  const other = p256Pair().Q;
  const msg = utf8('Pay Bob 5');
  const sig = ecdsaSign(P256, P256_G, d, msg);
  const z = ecdsaFingerprint(P256, msg);
  expect(ecdsaVerify(P256, P256_G, Q, ecdsaFingerprint(P256, utf8('Pay Bob 500')), sig).ok).toBe(false);
  expect(ecdsaVerify(P256, P256_G, Q, z, { r: sig.r, s: sig.s + 1n }).ok).toBe(false);
  expect(ecdsaVerify(P256, P256_G, other, z, sig).ok).toBe(false);
});

test('toy ECDSA on the 101-point curve: every private number and per-signature number that gives nonzero r and s round-trips', () => {
  const { C, G } = TOY;
  let signed = 0;
  for (let d = 1n; d < C.order; d += 7n) {
    const Q = times(C, d, G);
    for (let k = 1n; k < C.order; k++) {
      const z = 42n;
      const sig = ecdsaSignWith(C, G, d, z, k);
      if (!sig) continue;
      signed++;
      expect(sig.R![0] % C.order).toBe(sig.r);
      expect((sig.s * k) % C.order).toBe((z + sig.r * d) % C.order);
      const v = ecdsaVerify(C, G, Q, z, sig);
      expect(v.ok).toBe(true);
      // The checker lands on the same point the signer made, without knowing k.
      expect(v.X).toEqual(sig.R);
    }
  }
  expect(signed).toBeGreaterThan(1000);
});

test('toy ECDSA fingerprint keeps the leftmost 7 bits of SHA-256, and RFC 6979 works at this size too', () => {
  const msg = utf8('Pay Bob 5');
  expect(ecdsaFingerprint(TOY.C, msg)).toBe(BigInt(createHash('sha256').update(msg).digest()[0] >> 1));
  const sig = ecdsaSign(TOY.C, TOY.G, 23n, msg);
  expect(ecdsaVerify(TOY.C, TOY.G, times(TOY.C, 23n, TOY.G), ecdsaFingerprint(TOY.C, msg), sig).ok).toBe(true);
  expect(ecdsaSign(TOY.C, TOY.G, 23n, msg)).toEqual(sig);
});

test('walking by doubling ends where times() ends, for every count and from any start point', () => {
  const { C, G } = TOY;
  for (const P of [G, times(C, 23n, G)]) {
    for (let k = 1n; k < C.order; k++) {
      const hops = walkHops(C, k, P);
      expect(hops[0]).toEqual({ count: 1n, at: P });
      expect(hops.at(-1)!.at).toEqual(times(C, k, P));
      // Each hop doubles the count so far, plus one when the next binary digit of k is 1.
      for (let i = 1; i < hops.length; i++) expect(hops[i].count - 2n * hops[i - 1].count).toBe(BigInt(k.toString(2)[i]));
      for (const h of hops) expect(h.at).toEqual(times(C, h.count, P));
    }
  }
});

test('toy curve on the page: 100 points have a position, and 101 steps from the start reach the empty point', () => {
  const { C, G } = TOY;
  let placed = 0;
  for (let x = 0n; x < C.p; x++) {
    const p = lift(C, x);
    if (p) placed += p[1] === 0n ? 1 : 2;
  }
  expect(placed).toBe(100);
  // times() reduces its count by the order first, so take the 101st step by hand: step 100 is G's mirror image, one more is empty.
  expect(times(C, 100n, G)).toEqual([G![0], C.p - G![1]]);
  expect(addPoints(C, times(C, 100n, G), G)).toBeNull();
});

/** RFC 6979 section 3.2 written out here with OpenSSL's HMAC, for a group order of at most 8 bits (one byte per number). */
function rfc6979Small(q: bigint, x: bigint, msg: string): bigint {
  const qlen = q.toString(2).length;
  const mac = (key: Buffer, ...parts: Buffer[]) => createHmac('sha256', key).update(Buffer.concat(parts)).digest();
  const h = BigInt('0x' + createHash('sha256').update(msg).digest('hex')) >> BigInt(256 - qlen);
  const xo = Buffer.of(Number(x));
  const ho = Buffer.of(Number(h % q));
  let V = Buffer.alloc(32, 1);
  let K = Buffer.alloc(32, 0);
  K = mac(K, V, Buffer.of(0), xo, ho);
  V = mac(K, V);
  K = mac(K, V, Buffer.of(1), xo, ho);
  V = mac(K, V);
  for (;;) {
    V = mac(K, V);
    const k = BigInt(V[0]) >> BigInt(8 - qlen);
    if (k >= 1n && k < q) return k;
    K = mac(K, V, Buffer.of(0));
    V = mac(K, V);
  }
}

test('toy ECDSA on the page: the second secret count for "Pay Bob 50" is the RFC 6979 count from the private count and message', () => {
  const { C, G } = TOY;
  const sig = ecdsaSign(C, G, 23n, utf8('Pay Bob 50'));
  expect(sig.k).toBe(rfc6979Small(C.order, 23n, 'Pay Bob 50'));
  expect(sig.k).toBe(38n);
  // The same derivation on the changed message gives another count, so the count is not a constant of the page.
  expect(ecdsaSign(C, G, 23n, utf8('Pay Bob 500')).k).toBe(rfc6979Small(C.order, 23n, 'Pay Bob 500'));
  // Worked out again, it is the same: the picture replays.
  expect(ecdsaSign(C, G, 23n, utf8('Pay Bob 50'))).toEqual(sig);
});

test('toy ECDSA failure cases: a wrong public point fails, and a message with another fingerprint fails', () => {
  const { C, G } = TOY;
  const sig = ecdsaSignWith(C, G, 23n, 42n, 37n)!;
  expect(ecdsaVerify(C, G, times(C, 24n, G), 42n, sig).ok).toBe(false);
  expect(ecdsaVerify(C, G, times(C, 23n, G), 43n, sig).ok).toBe(false);
});

// ---------- 3. EdDSA ----------

// RFC 8032 section 7.1, TEST 1, 2 and 3.
const RFC8032 = [
  {
    secret: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    pub: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    msg: '',
    sig: 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
  },
  {
    secret: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    pub: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    msg: '72',
    sig: '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
  },
  {
    secret: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
    pub: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
    msg: 'af82',
    sig: '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
  },
];

test('Ed25519 constants: d is -121665/121666, B has y = 4/5, and L times B is the neutral point', () => {
  const { p } = ED25519;
  expect((ED25519.d * 121666n + 121665n) % p).toBe(0n);
  expect((ED25519.B[1] * 5n) % p).toBe(4n);
  expect(edDecode(ED25519, edEncode(ED25519, ED25519.B))).toEqual(ED25519.B);
  expect(edTimes(ED25519, ED25519.L, ED25519.B)).toEqual([0n, 1n]);
  // Stated on the page: the per-signature number has about 2^252 possible values, a 76-digit number.
  expect(ED25519.L.toString().length).toBe(76);
});

test('Ed25519 matches RFC 8032 section 7.1 tests 1 to 3 byte for byte, and each verifies', () => {
  for (const v of RFC8032) {
    const secret = unhex(v.secret);
    expect(hex(edKey(ED25519, secret).pub)).toBe(v.pub);
    expect(hex(edSign(ED25519, secret, unhex(v.msg)).sig)).toBe(v.sig);
    expect(edVerify(ED25519, unhex(v.pub), unhex(v.msg), unhex(v.sig))).toBe(true);
  }
});

test('Ed25519 against OpenSSL: same public key, same signature bytes, and each accepts the other', () => {
  for (const len of [0, 1, 200]) {
    const secret = randomBytes(32);
    const ours = edKey(ED25519, secret);
    const priv = createPrivateKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', d: Buffer.from(secret).toString('base64url'), x: Buffer.from(ours.pub).toString('base64url') } });
    const pubJwk = createPublicKey(priv).export({ format: 'jwk' });
    expect(Buffer.from(pubJwk.x!, 'base64url').toString('hex')).toBe(hex(ours.pub));
    const msg = randomBytes(len);
    const theirs = sign(null, msg, priv);
    expect(hex(edSign(ED25519, secret, msg).sig)).toBe(theirs.toString('hex'));
    expect(edVerify(ED25519, ours.pub, msg, theirs)).toBe(true);
    expect(verify(null, msg, createPublicKey(priv), edSign(ED25519, secret, msg).sig)).toBe(true);
  }
});

test('EdDSA derives the per-signature number from key and message: same message, same number; another message, another', () => {
  const secret = unhex(RFC8032[0].secret);
  const a = edSign(ED25519, secret, utf8('Pay Bob 5'));
  expect(edSign(ED25519, secret, utf8('Pay Bob 5')).r).toBe(a.r);
  expect(edSign(ED25519, secret, utf8('Pay Bob 500')).r).not.toBe(a.r);
  // r is H(prefix, message) on the clock of size L, and nothing else.
  const key = edKey(ED25519, secret);
  const h = createHash('sha512').update(Buffer.concat([key.prefix, utf8('Pay Bob 5')])).digest();
  expect(a.r).toBe(BigInt('0x' + Buffer.from(h).reverse().toString('hex')) % ED25519.L);
});

test('Ed25519 failure cases: a changed message, a changed signature byte, or another public key all fail', () => {
  const v = RFC8032[2];
  const [pub, msg, sig] = [unhex(v.pub), unhex(v.msg), unhex(v.sig)];
  expect(edVerify(ED25519, pub, utf8('af83'), sig)).toBe(false);
  const bad = Uint8Array.from(sig);
  bad[40] ^= 1;
  expect(edVerify(ED25519, pub, msg, bad)).toBe(false);
  expect(edVerify(ED25519, unhex(RFC8032[0].pub), msg, sig)).toBe(false);
});

test('toy EdDSA curve (p = 797, d = 3): 776 points, 8 times the prime 97, a = -1 a square, d not a square, B of order 97', () => {
  const { p, d } = TOY_ED;
  const legendre = (x: bigint) => modpow(x, (p - 1n) / 2n, p);
  let count = 0;
  for (let x = 0n; x < p; x++)
    for (let y = 0n; y < p; y++) if ((((-x * x + y * y - 1n - d * x * x * y * y) % p) + p) % p === 0n) count++;
  expect(count).toBe(776);
  expect(776 / 8).toBe(97);
  expect(p % 8n).toBe(5n);
  expect(legendre(p - 1n)).toBe(1n);
  expect(legendre(d)).toBe(p - 1n);
  expect(edTimes(TOY_ED, 97n, TOY_ED.B)).toEqual([0n, 1n]);
  expect(TOY_ED.B[0] % 2n).toBe(0n);
  // No point of order 97 has a smaller y (y = 1 is the neutral point itself).
  for (let y = 0n; y < TOY_ED.B[1]; y++) {
    const P = edDecode(TOY_ED, edEncode(TOY_ED, [0n, y]));
    if (P && y !== 1n) expect(edTimes(TOY_ED, 97n, P)).not.toEqual([0n, 1n]);
  }
  // The neutral point and a full-curve addition law: adding any point to its mirror gives the neutral point.
  expect(edAdd(TOY_ED, TOY_ED.B, [p - TOY_ED.B[0], TOY_ED.B[1]])).toEqual([0n, 1n]);
});

test('toy EdDSA runs the same sign and verify code: every message round-trips, the number repeats only for the same message', () => {
  const secret = utf8('k1');
  const seen = new Map<bigint, number>();
  for (let i = 0; i < 300; i++) {
    const msg = utf8(`Pay Bob ${i}`);
    const s = edSign(TOY_ED, secret, msg);
    expect(s.sig.length).toBe(4);
    expect(edVerify(TOY_ED, edKey(TOY_ED, secret).pub, msg, s.sig)).toBe(true);
    expect(edSign(TOY_ED, secret, msg).r).toBe(s.r);
    seen.set(s.r, (seen.get(s.r) ?? 0) + 1);
  }
  // With only 97 possible numbers, different messages share one by chance; at full size there are about 2^252.
  expect([...seen.values()].some((c) => c > 1)).toBe(true);
});

test('toy EdDSA on the page: the same message gives the same count twice, the changed message another', () => {
  const secret = utf8('k1');
  const a = edSign(TOY_ED, secret, utf8('Pay Bob 50'));
  expect(edSign(TOY_ED, secret, utf8('Pay Bob 50'))).toEqual(a);
  expect(edSign(TOY_ED, secret, utf8('Pay Bob 500')).r).not.toBe(a.r);
  expect(TOY_ED.L).toBe(97n);
});

test('toy EdDSA failure case: a changed message fails', () => {
  const secret = utf8('k1');
  const s = edSign(TOY_ED, secret, utf8('Pay Bob 5'));
  expect(edVerify(TOY_ED, edKey(TOY_ED, secret).pub, utf8('Pay Bob 6'), s.sig)).toBe(false);
});

// ---------- 4. Certificates ----------

const ROOT = { name: 'Toy Root', d: 23n };
const MID = { name: 'Toy Issuer', d: 58n };
const SITE = { name: 'example.com', d: 77n };
const pub = (d: bigint) => times(TOY.C, d, TOY.G);
const chain = () => [issueCert(SITE.name, pub(SITE.d), MID.name, MID.d), issueCert(MID.name, pub(MID.d), ROOT.name, ROOT.d)];
const root = { name: ROOT.name, key: pub(ROOT.d) };

test('toy certificate chain: three keys, two signatures, every link checks up to the root the browser holds', () => {
  const links = checkChain(chain(), root);
  expect(links.map((l) => [l.name, l.issuer, l.ok])).toEqual([
    ['example.com', 'Toy Issuer', true],
    ['Toy Issuer', 'Toy Root', true],
  ]);
});

test('toy certificate failure cases: a changed name, a swapped key, or an unknown root fails at that link', () => {
  const [site, mid] = chain();
  const bad = checkChain([{ ...site, name: 'examp1e.com' }, mid], root);
  expect(bad.map((l) => l.ok)).toEqual([false, true]);
  // The page's case: one changed letter changes the fingerprint the browser computes for the site certificate.
  expect(bad[0].z).not.toBe(checkChain([site, mid], root)[0].z);
  expect(checkChain([{ ...site, key: pub(5n) }, mid], root).map((l) => l.ok)).toEqual([false, true]);
  expect(checkChain([site, mid], { name: ROOT.name, key: pub(24n) }).map((l) => l.ok)).toEqual([true, false]);
  expect(checkChain([site, mid], { name: 'Other Root', key: root.key }).map((l) => l.ok)).toEqual([true, false]);
});

test('toy certificates mislead: some changed names still pass on a 101-point curve; at full size none of these would', () => {
  const [site, mid] = chain();
  let passed = 0;
  for (let i = 0; i < 1000; i++) if (checkChain([{ ...site, name: `site${i}.com` }, mid], root)[0].ok) passed++;
  expect(passed).toBeGreaterThan(0);
  expect(passed).toBeLessThan(50);
});

test('the same signing code at full size: a certificate-style message with one changed letter fails on P-256', () => {
  const d = [11n, 22n, 33n].map((x) => x * 0x1234567890abcdefn);
  const Q = d.map((x) => times(P256, x, P256_G));
  const tbs = (name: string) => utf8(`${name}|Issuer|${Q[0]![0]},${Q[0]![1]}`);
  const sig = ecdsaSign(P256, P256_G, d[1], tbs('example.com'));
  expect(ecdsaVerify(P256, P256_G, Q[1], ecdsaFingerprint(P256, tbs('example.com')), sig).ok).toBe(true);
  expect(ecdsaVerify(P256, P256_G, Q[1], ecdsaFingerprint(P256, tbs('examp1e.com')), sig).ok).toBe(false);
});
