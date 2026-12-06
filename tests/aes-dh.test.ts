import { createCipheriv, createPublicKey, diffieHellman, generateKeyPairSync, getDiffieHellman, randomBytes, createPrivateKey } from 'node:crypto';
import { expect, test } from 'vitest';
import { type AesStep, SBOX, decryptBlock, encryptBlock } from '../src/crypto/aes';
import { type Curve, type LadderStep, X25519_BASE, dhPublic, dhShared, ladder, points, x25519 } from '../src/crypto/dh';

const hex = (b: ArrayLike<number>) => Buffer.from(Array.from(b)).toString('hex');
const un = (h: string) => [...Buffer.from(h, 'hex')];
const big = (b: Buffer) => BigInt('0x' + b.toString('hex'));

test('AES: official FIPS 197 example blocks for 128, 192 and 256-bit keys', () => {
  const pt = un('00112233445566778899aabbccddeeff');
  const key = '000102030405060708090a0b0c0d0e0f1011121314151617 18191a1b1c1d1e1f'.replace(' ', '');
  expect(hex(encryptBlock(un(key.slice(0, 32)), pt))).toBe('69c4e0d86a7b0430d8cdb78070b4c55a');
  expect(hex(encryptBlock(un(key.slice(0, 48)), pt))).toBe('dda97ca4864cdfe06eaf70a0ec0d7191');
  expect(hex(encryptBlock(un(key), pt))).toBe('8ea2b7ca516745bfeafc49904b496089');
});

test('AES: the substitution table computed from its rule equals the published table at known entries', () => {
  expect([SBOX[0x00], SBOX[0x01], SBOX[0x53], SBOX[0xff]]).toEqual([0x63, 0x7c, 0xed, 0x16]);
  expect(new Set(SBOX).size).toBe(256);
});

test('AES: random blocks match OpenSSL, decrypt returns the block, and the recorded trace ends at the ciphertext', () => {
  for (const len of [16, 24, 32]) {
    const [key, pt] = [randomBytes(len), randomBytes(16)];
    const c = createCipheriv(`aes-${len * 8}-ecb`, key, null).setAutoPadding(false);
    const steps: AesStep[] = [];
    const ours = encryptBlock(key, pt, (s) => steps.push(s));
    expect(hex(ours)).toBe(c.update(pt).toString('hex'));
    expect(hex(decryptBlock(key, ours))).toBe(hex(pt));
    expect(steps.at(-1)!.state).toEqual(ours);
    expect(steps.length).toBe(2 + 4 * (len / 4 + 6) - 1);
  }
});

test('AES failure case: one flipped key bit gives a different block', () => {
  const [key, pt] = [randomBytes(16), randomBytes(16)];
  const other = Uint8Array.from(key);
  other[0] ^= 1;
  expect(hex(encryptBlock(other, pt))).not.toBe(hex(encryptBlock(key, pt)));
});

test('Diffie-Hellman: toy clock and the full-size 2048-bit group agree with OpenSSL through the same function', () => {
  expect(dhShared(dhPublic(5n, 6n, 23n), 15n, 23n)).toBe(dhShared(dhPublic(5n, 15n, 23n), 6n, 23n));
  const [a, b] = [getDiffieHellman('modp14'), getDiffieHellman('modp14')];
  a.generateKeys();
  b.generateKeys();
  const [p, g] = [big(a.getPrime()), big(a.getGenerator())];
  expect(dhPublic(g, big(a.getPrivateKey()), p)).toBe(big(a.getPublicKey()));
  expect(dhShared(big(b.getPublicKey()), big(a.getPrivateKey()), p)).toBe(big(a.computeSecret(b.getPublicKey())));
});

test('X25519: official RFC 7748 vectors', () => {
  expect(hex(x25519(un('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'), un('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')))).toBe(
    'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
  );
  const alice = un('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
  const bobPublic = un('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
  expect(hex(x25519(alice, X25519_BASE))).toBe('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
  expect(hex(x25519(alice, bobPublic))).toBe('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
});

test('X25519: random keys match OpenSSL', () => {
  const [a, b] = [generateKeyPairSync('x25519'), generateKeyPairSync('x25519')];
  const raw = (k: { export(o: { format: 'jwk' }): { d?: string; x?: string } }, f: 'd' | 'x') => [...Buffer.from(k.export({ format: 'jwk' })[f]!, 'base64url')];
  expect(hex(x25519(raw(a.privateKey, 'd'), X25519_BASE))).toBe(hex(raw(a.publicKey, 'x')));
  const shared = diffieHellman({ privateKey: createPrivateKey(a.privateKey.export({ format: 'pem', type: 'pkcs8' })), publicKey: createPublicKey(b.publicKey.export({ format: 'pem', type: 'spki' })) });
  expect(hex(x25519(raw(a.privateKey, 'd'), raw(b.publicKey, 'x')))).toBe(shared.toString('hex'));
});

test('toy curve: the same ladder on a small curve gives both sides the same point, and its trace tracks neighbouring multiples', () => {
  const toy: Curve = { p: 101n, a: 6n, bits: 6 };
  const base = points(toy).find(([u]) => u > 1n)![0];
  const [ka, kb] = [37n, 22n];
  expect(ladder(ka, ladder(kb, base, toy), toy)).toBe(ladder(kb, ladder(ka, base, toy), toy));
  const steps: LadderStep[] = [];
  const out = ladder(ka, base, toy, (s) => steps.push(s));
  expect(steps.length).toBe(toy.bits);
  expect(steps.at(-1)!.lowTimes).toBe(ka);
  expect(steps.at(-1)!.low).toBe(out);
  // Each recorded "low" really is that multiple of the base point.
  for (const s of steps) if (s.lowTimes > 0n && s.low !== null) expect(s.low).toBe(ladder(s.lowTimes, base, toy));
});
