import { createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { expect, test } from 'vitest';
import { hkdf, hkdfExpand, hkdfExtract, hmacSha256 } from '../src/crypto/kdf';

const hex = (b: ArrayLike<number>) => Buffer.from(Uint8Array.from(b)).toString('hex');
const h = (s: string) => Uint8Array.from(Buffer.from(s, 'hex'));
const txt = (s: string) => Uint8Array.from(Buffer.from(s, 'ascii'));

// RFC 4231 section 4, HMAC-SHA-256 results. https://www.rfc-editor.org/rfc/rfc4231#section-4
const aa = 'aa'.repeat(131);
const RFC4231: [string, Uint8Array, Uint8Array, string][] = [
  ['1', h('0b'.repeat(20)), txt('Hi There'), 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'],
  ['2', txt('Jefe'), txt('what do ya want for nothing?'), '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'],
  ['3', h('aa'.repeat(20)), h('dd'.repeat(50)), '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'],
  ['4', h('0102030405060708090a0b0c0d0e0f10111213141516171819'), h('cd'.repeat(50)), '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b'],
  ['5 (first 16 bytes)', h('0c'.repeat(20)), txt('Test With Truncation'), 'a3b6167473100ee06e0c796c2955552b'],
  ['6', h(aa), txt('Test Using Larger Than Block-Size Key - Hash Key First'), '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54'],
  [
    '7',
    h(aa),
    txt('This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.'),
    '9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2',
  ],
];

test('HMAC-SHA256: RFC 4231 test cases 1 to 7', () => {
  for (const [name, key, data, want] of RFC4231) expect(hex(hmacSha256(key, data)).slice(0, want.length), `case ${name}`).toBe(want);
});

test('HMAC-SHA256: matches node:crypto for keys shorter than, equal to and longer than one 64-byte block', () => {
  for (const kl of [0, 1, 32, 63, 64, 65, 200])
    for (const ml of [0, 1, 55, 56, 64, 300]) {
      const [k, m] = [randomBytes(kl), randomBytes(ml)];
      expect(hex(hmacSha256(k, m))).toBe(createHmac('sha256', k).update(m).digest('hex'));
    }
});

test('HMAC-SHA256: changing one bit of the key or the message changes the result', () => {
  const [k, m] = [randomBytes(32), randomBytes(40)];
  const base = hex(hmacSha256(k, m));
  const k2 = Uint8Array.from(k);
  k2[0] ^= 1;
  const m2 = Uint8Array.from(m);
  m2[39] ^= 0x80;
  expect(hex(hmacSha256(k2, m))).not.toBe(base);
  expect(hex(hmacSha256(k, m2))).not.toBe(base);
});

// RFC 5869 appendix A, test cases 1 to 3 (the SHA-256 ones). https://www.rfc-editor.org/rfc/rfc5869#appendix-A
const seq = (from: number, n: number) => Uint8Array.from({ length: n }, (_, i) => from + i);
const RFC5869: [string, Uint8Array, Uint8Array, Uint8Array, number, string, string][] = [
  [
    'A.1', h('0b'.repeat(22)), seq(0, 13), seq(0xf0, 10), 42,
    '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5',
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
  ],
  [
    'A.2', seq(0, 80), seq(0x60, 80), seq(0xb0, 80), 82,
    '06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244',
    'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87',
  ],
  [
    'A.3', h('0b'.repeat(22)), new Uint8Array(), new Uint8Array(), 42,
    '19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04',
    '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8',
  ],
];

test('HKDF: RFC 5869 test cases A.1 to A.3, both the extracted key and the output', () => {
  for (const [name, ikm, salt, info, len, prk, okm] of RFC5869) {
    expect(hex(hkdfExtract(salt, ikm)), name).toBe(prk);
    expect(hex(hkdfExpand(h(prk), info, len)), name).toBe(okm);
  }
});

test('HKDF: matches node:crypto hkdfSync for many lengths', () => {
  for (const len of [1, 31, 32, 33, 64, 80, 100, 255]) {
    const [ikm, salt, info] = [randomBytes(40), randomBytes(len % 50), randomBytes(len % 20)];
    expect(hex(hkdf(salt, ikm, info, len))).toBe(hex(new Uint8Array(hkdfSync('sha256', ikm, salt, info, len))));
  }
});

test('HKDF: refuses to stretch past 255 pieces of 32 bytes', () => {
  expect(() => hkdfExpand(new Uint8Array(32), [], 255 * 32 + 1)).toThrow();
});
