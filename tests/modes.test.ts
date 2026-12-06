import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { expect, test } from 'vitest';
import { encryptBlock } from '../src/crypto/aes';
import {
  type ChaChaOp,
  type PolyStep,
  P1305,
  chacha20,
  chachaBlock,
  chachaPolyOpen,
  chachaPolySeal,
  flipSwitch,
  macData,
  poly1305,
  polyKeyFor,
  quarterRound,
  switchesDiffer,
} from '../src/crypto/chacha';
import { type CtrStep, type EcbStep, ctr, ecb, gcmOpen, gcmSeal, inc32, repeatedBlocks, xorBytes } from '../src/crypto/modes';

const hex = (b: ArrayLike<number>) => Buffer.from(Array.from(b)).toString('hex');
const un = (h: string) => [...Buffer.from(h.replace(/[\s:]/g, ''), 'hex')];
const seq = (from: number, len: number) => Array.from({ length: len }, (_, i) => from + i);
const text = (s: string) => [...Buffer.from(s, 'latin1')];

// RFC 8439 sample plaintext used in sections 2.4.2 and 2.8.2.
const SUNSCREEN = text("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
// The scene inputs, copied from specs/scrambling-2.md.
const FIPS_KEY = un('2b7e151628aed2a6abf7158809cf4f3c');
const PICTURE = [
  '................',
  '....##....##....',
  '....##....##....',
  '................',
  '..##........##..',
  '...##########...',
  '................',
  '................',
].join('');
const NONCE = un('000000000000000000000000');
const M1 = 'Meet me at noon by the old mill.';
const M2 = 'Bring the money to the old mill.';
const ctrBlock = (n: number) => [...NONCE, 0, 0, 0, n];

// ---------- ChaCha20 ----------

test('chacha.quarter: RFC 8439 section 2.1.1 quarter round vector', () => {
  expect(quarterRound([0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567])).toEqual([0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb]);
});

test('chacha.block: RFC 8439 section 2.3.2 block function vector', () => {
  const out = chachaBlock(seq(0, 32), 1, un('000000090000004a00000000'));
  expect(hex(out)).toBe(
    '10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e' + 'd2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e',
  );
});

test('chacha.encrypt: RFC 8439 section 2.4.2 encryption vector', () => {
  const ct = chacha20(seq(0, 32), 1, un('000000000000004a00000000'), SUNSCREEN);
  expect(hex(ct)).toBe(
    '6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8' +
      '07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d',
  );
});

test('chacha.openssl: random keys, nonces, counters and lengths match OpenSSL chacha20', () => {
  for (const len of [1, 63, 64, 65, 300]) {
    const [key, nonce, data] = [randomBytes(32), randomBytes(12), randomBytes(len)];
    const counter = randomBytes(1)[0];
    // OpenSSL's 16-byte IV is the 4-byte little-endian counter followed by the 12-byte nonce.
    const iv = Buffer.concat([Buffer.from([counter, 0, 0, 0]), nonce]);
    expect(hex(chacha20(key, counter, nonce, data))).toBe(createCipheriv('chacha20', key, iv).update(data).toString('hex'));
  }
});

test('chacha.ops: a block is 960 round operations of add, flip and rotate, then 16 adds of the starting words', () => {
  const ops: ChaChaOp[] = [];
  const out = chachaBlock(randomBytes(32), 7, randomBytes(12), (o) => ops.push(o));
  expect(ops.length).toBe(1 + 960 + 16);
  expect(ops[0].op).toBe('start');
  const rounds = ops.filter((o) => o.round >= 1 && o.round <= 20);
  expect(rounds.length).toBe(960);
  expect(new Set(rounds.map((o) => o.op))).toEqual(new Set(['add', 'xor', 'rotate']));
  expect(rounds.filter((o) => o.op === 'add').length).toBe(320);
  expect(rounds.filter((o) => o.op === 'xor').length).toBe(320);
  expect(rounds.filter((o) => o.op === 'rotate').length).toBe(320);
  expect(new Set(rounds.filter((o) => o.op === 'rotate').map((o) => o.by))).toEqual(new Set([16, 12, 8, 7]));
  const final = ops.filter((o) => o.round === 21);
  expect(final.length).toBe(16);
  expect(final.every((o) => o.op === 'add')).toBe(true);
  expect(hex(ops.at(-1)!.state.flatMap((w) => [w & 255, (w >>> 8) & 255, (w >>> 16) & 255, w >>> 24]))).toBe(hex(out));
});

test('chacha.size: the state is sixteen 32-bit words, 512 switches, and one block gives 64 bytes of keystream', () => {
  const ops: ChaChaOp[] = [];
  const out = chachaBlock(seq(0, 32), 1, un('000000090000004a00000000'), (o) => ops.push(o));
  expect(ops[0].state.length).toBe(16);
  expect(ops.every((o) => o.state.every((w) => Number.isInteger(w) && w >= 0 && w < 2 ** 32))).toBe(true);
  expect(out.length * 8).toBe(512);
  // Words 0-3 constants, 4-11 key, 12 counter, 13-15 nonce.
  expect(ops[0].state.slice(0, 4)).toEqual([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  expect(ops[0].state[4]).toBe(0x03020100);
  expect(ops[0].state.slice(12)).toEqual([1, 0x09000000, 0x4a000000, 0]);
});

test('chacha.first-quarter: the first quarter round of the 2.3.2 block run equals the standalone quarter round on words 0, 4, 8, 12', () => {
  const ops: ChaChaOp[] = [];
  chachaBlock(seq(0, 32), 1, un('000000090000004a00000000'), (o) => ops.push(o));
  const s0 = ops[0].state;
  expect([0, 4, 8, 12].map((i) => ops[12].state[i])).toEqual(quarterRound([s0[0], s0[4], s0[8], s0[12]] as [number, number, number, number]));
});

test('chacha failure case: one flipped key switch changes about half of the 512 keystream switches', () => {
  const key = [...randomBytes(32)];
  const nonce = randomBytes(12);
  const d = switchesDiffer(chachaBlock(key, 1, nonce), chachaBlock(flipSwitch(key, 3, 5), 1, nonce));
  expect(d).toBeGreaterThan(180);
  expect(d).toBeLessThan(332);
});

// ---------- Poly1305 and ChaCha20-Poly1305 ----------

test('poly.vector: RFC 8439 section 2.5.2 Poly1305 tag', () => {
  const key = un('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b');
  expect(hex(poly1305(key, text('Cryptographic Forum Research Group')))).toBe('a8061dc1305136c6c22b8baf0c0127a9');
});

test('poly.clock: every step is add the block, multiply by r, wrap round a clock of 2 to the 130 minus 5', () => {
  const steps: PolyStep[] = [];
  const key = [...randomBytes(32)];
  poly1305(key, randomBytes(77), (p) => steps.push(p));
  expect(steps.length).toBe(5);
  expect(P1305).toBe(2n ** 130n - 5n);
  for (const p of steps) {
    expect(p.added).toBe(p.before + p.block);
    expect(p.after < P1305).toBe(true);
    expect(p.block >= 1n << BigInt(8 * (p.index < 4 ? 16 : 13))).toBe(true);
  }
});

test('aead.vector: RFC 8439 section 2.8.2 ChaCha20-Poly1305 seal and open', () => {
  const key = seq(0x80, 32);
  const nonce = un('070000004041424344454647');
  const aad = un('50515253c0c1c2c3c4c5c6c7');
  const { ct, tag } = chachaPolySeal(key, nonce, SUNSCREEN, aad);
  expect(hex(ct)).toBe(
    'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
      '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116',
  );
  expect(hex(tag)).toBe('1ae10b594f09e26a7e902ecbd0600691');
  expect(chachaPolyOpen(key, nonce, ct, tag, aad)).toEqual(SUNSCREEN);
  // The scene draws these ten Poly1305 blocks: one of extra data, eight of ciphertext, one of lengths.
  expect(macData(aad, ct).length / 16).toBe(10);
});

test('aead.openssl: random ChaCha20-Poly1305 seals match OpenSSL and OpenSSL opens ours', () => {
  for (const len of [0, 1, 16, 100, 1000]) {
    const [key, nonce, pt, aad] = [randomBytes(32), randomBytes(12), randomBytes(len), randomBytes(len % 23)];
    const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    c.setAAD(aad, { plaintextLength: len });
    const theirs = Buffer.concat([c.update(pt), c.final()]);
    const ours = chachaPolySeal(key, nonce, pt, aad);
    expect(hex(ours.ct)).toBe(theirs.toString('hex'));
    expect(hex(ours.tag)).toBe(c.getAuthTag().toString('hex'));
    const d = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    d.setAAD(aad, { plaintextLength: len });
    d.setAuthTag(Buffer.from(ours.tag));
    expect(Buffer.concat([d.update(Buffer.from(ours.ct)), d.final()]).toString('hex')).toBe(pt.toString('hex'));
  }
});

test('aead.tamper: every one of the 912 single-switch flips of the 2.8.2 ciphertext fails the tag check, and nothing is decrypted', () => {
  const key = seq(0x80, 32);
  const nonce = un('070000004041424344454647');
  const aad = un('50515253c0c1c2c3c4c5c6c7');
  const { ct, tag } = chachaPolySeal(key, nonce, SUNSCREEN, aad);
  expect(ct.length * 8).toBe(912);
  let minDiffer = 128;
  for (let byte = 0; byte < ct.length; byte++)
    for (let bit = 0; bit < 8; bit++) {
      const bad = flipSwitch(ct, byte, bit);
      expect(chachaPolyOpen(key, nonce, bad, tag, aad)).toBeNull();
      minDiffer = Math.min(minDiffer, switchesDiffer(poly1305(polyKeyFor(key, nonce), macData(aad, bad)), tag));
    }
  expect(minDiffer).toBeGreaterThan(0);
});

test('aead failure cases: a flipped switch in the extra data, in the tag, or a wrong key all fail', () => {
  const [key, nonce, pt, aad] = [[...randomBytes(32)], [...randomBytes(12)], [...randomBytes(50)], [...randomBytes(9)]];
  const { ct, tag } = chachaPolySeal(key, nonce, pt, aad);
  expect(chachaPolyOpen(key, nonce, ct, tag, flipSwitch(aad, 2, 0))).toBeNull();
  expect(chachaPolyOpen(key, nonce, ct, flipSwitch(tag, 15, 7), aad)).toBeNull();
  expect(chachaPolyOpen(flipSwitch(key, 0, 0), nonce, ct, tag, aad)).toBeNull();
  // OpenSSL agrees: the forged ciphertext is refused.
  const d = createDecipheriv('chacha20-poly1305', Buffer.from(key), Buffer.from(nonce), { authTagLength: 16 });
  d.setAAD(Buffer.from(aad), { plaintextLength: pt.length });
  d.setAuthTag(Buffer.from(tag));
  d.update(Buffer.from(flipSwitch(ct, 0, 0)));
  expect(() => d.final()).toThrow();
});

// ---------- ECB ----------

test('ecb.same: the same block in gives the same block out, and matches OpenSSL aes-128-ecb', () => {
  const key = randomBytes(16);
  const b = [...randomBytes(16)];
  const data = [...b, ...randomBytes(16), ...b];
  const ours = ecb(key, data);
  expect(hex(ours)).toBe(createCipheriv('aes-128-ecb', key, null).setAutoPadding(false).update(Buffer.from(data)).toString('hex'));
  expect(hex(ours.slice(0, 16))).toBe(hex(ours.slice(32, 48)));
});

test('ecb.picture: the 8-row picture has 4 repeated rows in and 4 repeated blocks out under AES-128', () => {
  const data = text(PICTURE);
  expect(data.length).toBe(128);
  const steps: EcbStep[] = [];
  const out = ecb(FIPS_KEY, data, (s) => steps.push(s));
  expect(repeatedBlocks(data)).toBe(4);
  expect(repeatedBlocks(out)).toBe(4);
  expect(steps.map((s) => s.sameAs)).toEqual([-1, -1, 1, 0, -1, -1, 0, 0]);
  // The same picture in counter mode repeats nothing.
  expect(repeatedBlocks(ctr(FIPS_KEY, ctrBlock(1), data))).toBe(0);
});

// ---------- CTR ----------

test('ctr.vector: NIST SP 800-38A F.5.1 CTR-AES128.Encrypt', () => {
  const pt = un('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710');
  const out = ctr(FIPS_KEY, un('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'), pt);
  expect(hex(out)).toBe('874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee');
});

test('ctr.openssl: random keys and messages match OpenSSL aes-ctr, and the same call decrypts', () => {
  for (const len of [16, 24, 32]) {
    const [key, data] = [randomBytes(len), randomBytes(100)];
    // Low four bytes kept away from wrapping: OpenSSL counts on all 16 bytes, inc32 only on the last 4.
    const iv = Buffer.concat([randomBytes(12), Buffer.from([0, 0, 0, 1])]);
    const ours = ctr(key, iv, data);
    expect(hex(ours)).toBe(createCipheriv(`aes-${len * 8}-ctr`, key, iv).update(data).toString('hex'));
    expect(hex(ctr(key, iv, ours))).toBe(data.toString('hex'));
  }
  expect(inc32(un('000000000000000000000000ffffffff'))).toEqual(Array(16).fill(0));
});

test('ctr.counter: each keystream block is the scrambled counter, and the counter goes up by one per block', () => {
  const steps: CtrStep[] = [];
  ctr(FIPS_KEY, ctrBlock(1), text(M1), (s) => steps.push(s));
  expect(steps.length).toBe(2);
  expect(steps.map((s) => s.counter[15])).toEqual([1, 2]);
  for (const s of steps) {
    expect(s.keystream).toEqual(encryptBlock(FIPS_KEY, s.counter));
    expect(s.output).toEqual(xorBytes(s.input, s.keystream));
  }
});

test('ctr.reuse: two messages under the same key and counter flip together to the two messages flipped together', () => {
  expect(M1.length).toBe(32);
  expect(M2.length).toBe(32);
  const [c1, c2] = [ctr(FIPS_KEY, ctrBlock(1), text(M1)), ctr(FIPS_KEY, ctrBlock(1), text(M2))];
  const both = xorBytes(c1, c2);
  expect(both).toEqual(xorBytes(text(M1), text(M2)));
  // Where the messages agree, the flip is all off: the space at byte 16 and " the old mill." (bytes 19 to 32), 15 bytes.
  expect(both.filter((b) => b === 0).length).toBe(15);
  expect(both[15]).toBe(0);
  expect(both.slice(18).every((b) => b === 0)).toBe(true);
  // Knowing message 2 gives message 1 without the key.
  expect(Buffer.from(xorBytes(both, text(M2))).toString('latin1')).toBe(M1);
});

test('ctr.reuse control: with different counters the flip of the two outputs does not give the flip of the messages', () => {
  const [c1, c2] = [ctr(FIPS_KEY, ctrBlock(1), text(M1)), ctr(FIPS_KEY, ctrBlock(3), text(M2))];
  const both = xorBytes(c1, c2);
  const target = xorBytes(text(M1), text(M2));
  expect(both.filter((b, i) => b === target[i]).length).toBeLessThan(4);
});

test('ctr.malleable: flipping one switch of a counter-mode message flips the same switch of what the receiver reads, and nothing else', () => {
  const c1 = ctr(FIPS_KEY, ctrBlock(1), text(M1));
  for (let byte = 0; byte < 32; byte++) {
    const read = ctr(FIPS_KEY, ctrBlock(1), flipSwitch(c1, byte, 7 - (byte % 8)));
    expect(read).toEqual(flipSwitch(text(M1), byte, 7 - (byte % 8)));
  }
});

// ---------- GCM ----------

// Test cases 1 to 4 from McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)", Appendix B (the GCM submission to NIST, revised 2005).
// Typed by hand, so OpenSSL also checks each typed value.
const GCM3_P = 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255';
const GCM3_C = '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985';
const GCM = [
  { k: '00000000000000000000000000000000', iv: '000000000000000000000000', p: '', a: '', c: '', t: '58e2fccefa7e3061367f1d57a4e7455a' },
  { k: '00000000000000000000000000000000', iv: '000000000000000000000000', p: '00000000000000000000000000000000', a: '', c: '0388dace60b6a392f328c2b971b2fe78', t: 'ab6e47d42cec13bdf53a67b21257bddf' },
  { k: 'feffe9928665731c6d6a8f9467308308', iv: 'cafebabefacedbaddecaf888', p: GCM3_P, a: '', c: GCM3_C, t: '4d5c2af327cd64a62cf35abd2ba6fab4' },
  { k: 'feffe9928665731c6d6a8f9467308308', iv: 'cafebabefacedbaddecaf888', p: GCM3_P.slice(0, 120), a: 'feedfacedeadbeeffeedfacedeadbeefabaddad2', c: GCM3_C.slice(0, 120), t: '5bc94fbc3221a5db94fae95ae7121a47' },
];

test('gcm.vector: GCM specification test cases 1 to 4 (AES-128)', () => {
  for (const v of GCM) {
    const { ct, tag } = gcmSeal(un(v.k), un(v.iv), un(v.p), un(v.a));
    expect(hex(ct)).toBe(v.c);
    expect(hex(tag)).toBe(v.t);
    expect(gcmOpen(un(v.k), un(v.iv), ct, tag, un(v.a))).toEqual(un(v.p));
    const c = createCipheriv('aes-128-gcm', Buffer.from(un(v.k)), Buffer.from(un(v.iv)));
    c.setAAD(Buffer.from(un(v.a)));
    expect(Buffer.concat([c.update(Buffer.from(un(v.p))), c.final()]).toString('hex') + c.getAuthTag().toString('hex')).toBe(v.c + v.t);
    // The ciphertext is plain AES counter mode, counting from the nonce followed by 2.
    expect(ct).toEqual(ctr(un(v.k), [...un(v.iv), 0, 0, 0, 2], un(v.p)));
  }
});

test('gcm.openssl: random AES-128 and AES-256 GCM seals match OpenSSL', () => {
  for (const len of [16, 32])
    for (const n of [0, 15, 64, 200]) {
      const [key, iv, pt, aad] = [randomBytes(len), randomBytes(12), randomBytes(n), randomBytes(n % 21)];
      const c = createCipheriv(`aes-${len * 8}-gcm` as `aes-128-gcm`, key, iv);
      c.setAAD(aad);
      const theirs = Buffer.concat([c.update(pt), c.final()]);
      const ours = gcmSeal(key, iv, pt, aad);
      expect(hex(ours.ct)).toBe(theirs.toString('hex'));
      expect(hex(ours.tag)).toBe(c.getAuthTag().toString('hex'));
    }
});

test('gcm failure cases: a flipped switch in ciphertext, extra data or tag, or a wrong key, fails the check', () => {
  const [key, iv, pt, aad] = [[...randomBytes(16)], [...randomBytes(12)], [...randomBytes(40)], [...randomBytes(5)]];
  const { ct, tag } = gcmSeal(key, iv, pt, aad);
  for (let byte = 0; byte < ct.length; byte++) expect(gcmOpen(key, iv, flipSwitch(ct, byte, byte % 8), tag, aad)).toBeNull();
  expect(gcmOpen(key, iv, ct, tag, flipSwitch(aad, 0, 1))).toBeNull();
  expect(gcmOpen(key, iv, ct, flipSwitch(tag, 0, 0), aad)).toBeNull();
  expect(gcmOpen(flipSwitch(key, 9, 4), iv, ct, tag, aad)).toBeNull();
  expect(gcmOpen(key, iv, ct, tag, aad)).toEqual(pt);
});
