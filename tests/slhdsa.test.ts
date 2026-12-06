import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_128f, slh_dsa_shake_128s } from '@noble/post-quantum/slh-dsa.js';
import { expect, test } from 'vitest';
import bench from '../src/generated/bench.json';
import { shake256 } from '../src/crypto/keccak';
import { signatureSizes } from '../src/crypto/sigsizes';
import { Adrs, chain, digits, keygen, SHAKE_128F, SHAKE_128S, sign, sizes, TOY, verify, wots, wotsPkFromSig, wotsPkGen, wotsSign, xmssNode, xmssPkFromSig, xmssSign, type Ctx } from '../src/crypto/slhdsa';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex').toUpperCase();
const h = (s: string) => Uint8Array.from(Buffer.from(s, 'hex'));
const text = (s: string) => new TextEncoder().encode(s);

// Official NIST ACVP keyGen vectors:
// https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json
test('full size: SLH-DSA-SHAKE-128f public key matches the official NIST ACVP keyGen vector (tgId 4, tcId 31) and the library', () => {
  const [skSeed, skPrf, pkSeed] = ['F90D489F34B126B49FA16C118464C33A', '59BB92C38104A17EC8A779A284F1C881', '4DA13165D75C1AB54DE5EF827CD52E57'].map(h);
  const { pk } = keygen(SHAKE_128F, skSeed, skPrf, pkSeed);
  expect(hex(pk)).toBe('4DA13165D75C1AB54DE5EF827CD52E57E638B304AFE165140D9FD0934B110563');
  expect(hex(slh_dsa_shake_128f.keygen(Buffer.concat([skSeed, skPrf, pkSeed])).publicKey)).toBe(hex(pk));
});

test('full size: SLH-DSA-SHAKE-128s public key matches the official NIST ACVP keyGen vector (tgId 2, tcId 11)', () => {
  const [skSeed, skPrf, pkSeed] = ['C13B555BAD20C172B8702E3089583B24', 'BE3132E870DF144768C86F9CF7C03005', '54196874E067B61054299203378DF038'].map(h);
  expect(hex(keygen(SHAKE_128S, skSeed, skPrf, pkSeed).pk)).toBe('54196874E067B61054299203378DF038C4745D9CA27F6A09CA30B1E66F77C406');
});

test('full size: SLH-DSA-SHAKE-128f deterministic signatures are byte-identical to an established library, and fail on tamper', () => {
  const seed = Uint8Array.from({ length: 48 }, (_, i) => i);
  const [skSeed, skPrf, pkSeed] = [0, 1, 2].map((i) => seed.subarray(16 * i, 16 * i + 16));
  const { pk, sk } = keygen(SHAKE_128F, skSeed, skPrf, pkSeed);
  const theirs = slh_dsa_shake_128f.keygen(seed);
  expect(hex(sk)).toBe(hex(theirs.secretKey));
  const msg = text('pay 10 to Bob');
  const sig = sign(SHAKE_128F, sk, msg);
  expect(hex(sig)).toBe(hex(slh_dsa_shake_128f.sign(msg, theirs.secretKey, { extraEntropy: false })));
  expect(verify(SHAKE_128F, pk, msg, sig)).toBe(true);
  expect(slh_dsa_shake_128f.verify(sig, msg, pk)).toBe(true);
  expect(verify(SHAKE_128F, pk, text('pay 99 to Bob'), sig)).toBe(false);
  const bad = Uint8Array.from(sig);
  bad[5000] ^= 1;
  expect(verify(SHAKE_128F, pk, msg, bad)).toBe(false);
});

// About two minutes of fingerprinting in our plain code, so it runs only when asked: SLOW=1 npm test. Last run: passed.
test.skipIf(!process.env.SLOW)('full size, slow: our SLH-DSA-SHAKE-128s signature is byte-identical to the library\'s', () => {
  const seed = Uint8Array.from({ length: 48 }, (_, i) => i);
  const { sk } = keygen(SHAKE_128S, seed.subarray(0, 16), seed.subarray(16, 32), seed.subarray(32));
  const msg = text('pay 10 to Bob');
  expect(hex(sign(SHAKE_128S, sk, msg))).toBe(hex(slh_dsa_shake_128s.sign(msg, slh_dsa_shake_128s.keygen(seed).secretKey, { extraEntropy: false })));
}, 600000);

test('full size: SLH-DSA-SHAKE-128s signatures from the library verify with our code, and fail on tamper or a changed message', () => {
  const { publicKey, secretKey } = slh_dsa_shake_128s.keygen(new Uint8Array(48).fill(7));
  const msg = text('pay 10 to Bob');
  const sig = slh_dsa_shake_128s.sign(msg, secretKey);
  expect(verify(SHAKE_128S, publicKey, msg, sig)).toBe(true);
  expect(verify(SHAKE_128S, publicKey, text('pay 99 to Bob'), sig)).toBe(false);
  for (const at of [0, 100, 7000]) {
    const bad = Uint8Array.from(sig);
    bad[at] ^= 1;
    expect(verify(SHAKE_128S, publicKey, msg, bad)).toBe(false);
  }
});

test('the real sizes: SLH-DSA-SHAKE-128s has a 32-byte public key and a 7856-byte signature, chains of 16 and trees of 512 leaves in 7 layers', () => {
  expect(sizes(SHAKE_128S)).toEqual({ pk: 32, sk: 64, sig: 7856 });
  expect(slh_dsa_shake_128s.lengths.signature).toBe(7856);
  expect(sizes(SHAKE_128F).sig).toBe(17088);
  expect(wots(SHAKE_128S)).toEqual({ w: 16, len1: 32, len2: 3, len: 35 });
  expect([2 ** SHAKE_128S.hp, SHAKE_128S.d]).toEqual([512, 7]);
});

// ---------- Toy size ----------

const toyCtx = (s: string): Ctx => {
  const b = shake256(text(s), 3);
  return { P: TOY, skSeed: b.slice(0, 1), pkSeed: b.slice(2, 3) };
};

test('toy size: the same code signs and verifies, and fails on a changed message or a changed byte', () => {
  let changedFailed = 0;
  for (let i = 0; i < 30; i++) {
    const seed = shake256(text(`toy ${i}`), 3);
    const { pk, sk } = keygen(TOY, seed.slice(0, 1), seed.slice(1, 2), seed.slice(2, 3));
    const msg = text(`hello ${i}`);
    const sig = sign(TOY, sk, msg);
    expect(sig.length).toBe(sizes(TOY).sig);
    expect(verify(TOY, pk, msg, sig)).toBe(true);
    const bad = Uint8Array.from(sig);
    bad[sig.length - 1] ^= 1;
    expect(verify(TOY, pk, msg, bad)).toBe(false);
    // With one-byte fingerprints a different message sometimes collides, which is why the toy cannot be safe.
    if (!verify(TOY, pk, text(`bye ${i}`), sig)) changedFailed++;
  }
  expect(changedFailed).toBeGreaterThan(20);
});

test('one-time signature: the signature reveals one point per chain, and finishing each chain gives the public key', () => {
  const c = toyCtx('wots');
  const adrs = () => new Adrs().type(0).keyPair(0);
  const { pk, chains } = wotsPkGen(c, adrs());
  const msg = shake256(text('hello'), TOY.n);
  const sig = wotsSign(c, msg, adrs());
  const d = digits(TOY, msg).all;
  sig.forEach((v, i) => expect(hex(v)).toBe(hex(chains[i][d[i]])));
  expect(hex(wotsPkFromSig(c, sig, msg, adrs()).pk)).toBe(hex(pk));
  expect(chains.every((ch) => ch.length === wots(TOY).w)).toBe(true);
  expect([chains.length, wots(TOY).w, d.slice(0, 4).every((x) => x <= 3)]).toEqual([6, 4, true]);
});

test('the checksum, read as one number, goes down when a message digit goes up, so moving forward along a chain cannot forge', () => {
  const asNumber = (d: number[], w: number) => d.reduce((acc, v) => acc * w + v, 0);
  const w = wots(TOY).w;
  for (let x = 0; x < 256; x++)
    for (let y = 0; y < 256; y++) {
      const [a, b] = [digits(TOY, Uint8Array.of(x)), digits(TOY, Uint8Array.of(y))];
      if (x !== y && b.message.every((v, i) => v >= a.message[i])) expect(b.checksum.some((v, i) => v < a.checksum[i])).toBe(true);
      // Exactly one message digit goes up and the rest stay: the checksum number strictly decreases.
      const changed = b.message.map((v, i) => v - a.message[i]);
      if (changed.filter((v) => v !== 0).length === 1 && changed.some((v) => v > 0))
        expect(asNumber(b.checksum, w)).toBeLessThan(asNumber(a.checksum, w));
    }
});

test('signing twice with one one-time key reveals enough to sign a third message nobody signed', () => {
  const c = toyCtx('reuse');
  const adrs = () => new Adrs().type(0).keyPair(0);
  const { pk } = wotsPkGen(c, adrs());
  const [m1, m2] = [Uint8Array.of(0x1b), Uint8Array.of(0xe4)];
  const [s1, s2] = [wotsSign(c, m1, adrs()), wotsSign(c, m2, adrs())];
  const [d1, d2] = [digits(TOY, m1).all, digits(TOY, m2).all];
  const forged: number[] = [];
  for (let x = 0; x < 256; x++) {
    if (x === m1[0] || x === m2[0]) continue;
    const d = digits(TOY, Uint8Array.of(x)).all;
    if (!d.every((v, i) => v >= Math.min(d1[i], d2[i]))) continue;
    // Start each chain from whichever revealed point sits lower, and hash forward.
    const sig = d.map((v, i) => {
      const [from, start] = d1[i] <= d2[i] ? [s1[i], d1[i]] : [s2[i], d2[i]];
      return chain(c, from, start, v - start, adrs().height(i)).at(-1)!;
    });
    expect(hex(wotsPkFromSig(c, sig, Uint8Array.of(x), adrs()).pk)).toBe(hex(pk));
    forged.push(x);
  }
  expect(forged.length).toBeGreaterThan(0);
});

test('a tree of fingerprints: the path from any leaf rebuilds the root, and a changed path node gives a different root', () => {
  const c = toyCtx('tree');
  const root = xmssNode(c, 0, TOY.hp, new Adrs());
  const msg = Uint8Array.of(0x5a);
  for (let idx = 0; idx < 2 ** TOY.hp; idx++) {
    const sig = xmssSign(c, msg, idx, new Adrs());
    const out = xmssPkFromSig(c, idx, sig, msg, new Adrs());
    expect(hex(out.root)).toBe(hex(root));
    expect(out.path.length).toBe(TOY.hp + 1);
    const bad = { ...sig, auth: sig.auth.map((a, j) => (j === 1 ? Uint8Array.of(a[0] ^ 1) : a)) };
    expect(hex(xmssPkFromSig(c, idx, bad, msg, new Adrs()).root)).not.toBe(hex(root));
  }
});

test('at toy size a one-byte fingerprint is matched by trying a few hundred inputs', () => {
  const target = shake256(text('hello'), 1)[0];
  let tries = 0;
  while (shake256(text(`try ${++tries}`), 1)[0] !== target);
  expect(tries).toBeLessThan(2000);
});

test('signature sizes worked out from structure match generated signatures and the bench: Ed25519 64, RSA-2048 256, ML-DSA-65 3309, SLH-DSA-SHAKE-128s 7856 bytes', () => {
  const ed = generateKeyPairSync('ed25519');
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const msg = text('crypto in motion');
  const measured: Record<string, number> = {
    Ed25519: nodeSign(null, msg, ed.privateKey).length,
    'RSA-2048': nodeSign('sha256', msg, rsa.privateKey).length,
    'ML-DSA-65': ml_dsa65.sign(msg, ml_dsa65.keygen(new Uint8Array(32)).secretKey).length,
    'SLH-DSA-SHAKE-128s': slh_dsa_shake_128s.lengths.signature!,
  };
  const keys: Record<string, string> = { Ed25519: 'ed25519', 'RSA-2048': 'rsa', 'ML-DSA-65': 'mldsa', 'SLH-DSA-SHAKE-128s': 'slhdsa' };
  const b = bench as Record<string, string | number>;
  for (const s of signatureSizes()) {
    expect(s.sig).toBe(measured[s.name]);
    expect(b[`pqsign.${keys[s.name]}.sig`]).toBe(s.sig.toLocaleString('en-GB'));
    expect(b[`pqsign.${keys[s.name]}.pk`]).toBe(s.pk.toLocaleString('en-GB'));
    expect(b[`pqsign.${keys[s.name]}.name`]).toBe(s.name);
  }
  expect(b['pqsign.slhdsa.edRatio']).toBe(Math.round(7856 / 64));
});
