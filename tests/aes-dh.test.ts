import { createCipheriv, createPublicKey, diffieHellman, generateKeyPairSync, getDiffieHellman, randomBytes, createPrivateKey } from 'node:crypto';
import { expect, test } from 'vitest';
import { type AesStep, SBOX, addRoundKey, decryptBlock, encryptBlock, expandKey, mixColumns, shiftRows, subBytes } from '../src/crypto/aes';
import { dhClock } from '../src/scenes/exchange';
import { type Curve, type LadderStep, CURVE25519, TOY_BASE, TOY_CURVE, X25519_BASE, dhPublic, dhShared, ladder, listenerTries, points, x25519 } from '../src/crypto/dh';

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
  expect(p.toString().length).toBe(617);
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

test('toy curve ladder: the second point it carries is always one step further than the first, whatever the bit', () => {
  for (const k of [37n, 22n, 63n, 1n]) {
    const steps: LadderStep[] = [];
    ladder(k, TOY_BASE, TOY_CURVE, (s) => steps.push(s));
    for (const s of steps) {
      const want = ladder(s.lowTimes + 1n, TOY_BASE, { ...TOY_CURVE, bits: 7 });
      expect(s.high ?? 0n).toBe(want);
    }
  }
});

test('AES order of steps: one key mix before round one, ten or fourteen rounds, and no column step in the last', () => {
  for (const [len, rounds] of [[16, 10], [32, 14]]) {
    const ops: AesStep[] = [];
    encryptBlock(randomBytes(len), randomBytes(16), (s) => ops.push(s));
    expect(ops.slice(0, 2).map((s) => s.op)).toEqual(['start', 'addRoundKey']);
    expect(Math.max(...ops.map((s) => s.round))).toBe(rounds);
    for (let r = 1; r <= rounds; r++) {
      const want = r < rounds ? ['subBytes', 'shiftRows', 'mixColumns', 'addRoundKey'] : ['subBytes', 'shiftRows', 'addRoundKey'];
      expect(ops.filter((s) => s.round === r).map((s) => s.op)).toEqual(want);
    }
  }
});

const rnd = () => [...randomBytes(16)];
const xor = (a: number[], b: number[]) => a.map((v, i) => v ^ b[i]);

test('AES steps: the key flip undoes itself, rows slide by 0, 1, 2 and 3, and the first row stays', () => {
  const [s, k] = [rnd(), rnd()];
  expect(addRoundKey(addRoundKey(s, k), k)).toEqual(s);
  const shifted = shiftRows(s);
  for (let row = 0; row < 4; row++) for (let col = 0; col < 4; col++) expect(shifted[row + 4 * col]).toBe(s[row + 4 * ((col + row) % 4)]);
});

test('AES spread: one changed byte reaches a whole column after one round and all sixteen bytes after two', () => {
  const round = (s: number[]) => mixColumns(shiftRows(subBytes(s)));
  for (let i = 0; i < 50; i++) {
    const a = rnd();
    const b = [...a];
    b[i % 16] ^= 1 << (i % 8);
    const one = xor(round(a), round(b));
    expect(one.filter((x) => x).length).toBe(4);
    expect(new Set(one.map((x, j) => (x ? j >> 2 : -1)).filter((c) => c >= 0)).size).toBe(1);
    expect(xor(round(round(a)), round(round(b))).every((x) => x)).toBe(true);
  }
});

test('AES without the swap follows a simple pattern: three inputs combined give the three outputs combined', () => {
  const keys = expandKey(randomBytes(16));
  const run = (s: number[], swap: boolean) => keys.slice(1).reduce((st, k) => addRoundKey(mixColumns(shiftRows(swap ? subBytes(st) : st)), k), addRoundKey(s, keys[0]));
  const [a, b, c] = [rnd(), rnd(), rnd()];
  const combined = xor(xor(a, b), c);
  expect(run(combined, false)).toEqual(xor(xor(run(a, false), run(b, false)), run(c, false)));
  expect(run(combined, true)).not.toEqual(xor(xor(run(a, true), run(b, true)), run(c, true)));
});

test('real sizes: the Curve25519 clock is a 77-digit number and a secret is 255 on-off choices', () => {
  expect(CURVE25519.p.toString().length).toBe(77);
  expect(CURVE25519.bits).toBe(255);
});

test('toy curve: 104 points counting the one at infinity, base point of full order, one ladder round per secret bit', () => {
  expect(points(TOY_CURVE).length + 1).toBe(104);
  const wide = { ...TOY_CURVE, bits: 7 };
  expect(ladder(104n, TOY_BASE, wide)).toBe(0n);
  for (const part of [8n, 13n, 26n]) expect(ladder(part, TOY_BASE, wide)).not.toBe(0n);
  let rounds = 0;
  ladder(37n, TOY_BASE, TOY_CURVE, () => rounds++);
  expect(rounds).toBe(TOY_CURVE.bits);
});

test('a listener finds a toy secret by counting, and the count is the secret', () => {
  expect(listenerTries(5n, dhPublic(5n, 6n, 23n), 23n)).toBe(6);
  expect(listenerTries(5n, dhPublic(5n, 15n, 23n), 23n)).toBe(15);
});

test('AES block and rounds: 16 bytes of 8 switches, one round key per round plus one, all different', () => {
  for (const [len, rounds] of [[16, 10], [24, 12], [32, 14]]) {
    const keys = expandKey(randomBytes(len));
    expect(keys.length).toBe(rounds + 1);
    expect(new Set(keys.map((k) => hex(k))).size).toBe(rounds + 1);
    expect(keys.every((k) => k.length === 16 && k.every((b) => b >= 0 && b < 256))).toBe(true);
  }
});

test('AES swap table: every one of the 256 entries is exercised against OpenSSL', () => {
  // A one-round-key-zero trick is not available through OpenSSL, so cover the table by volume: 300 random blocks use every entry many times.
  const key = randomBytes(16);
  const seen = new Set<number>();
  for (let i = 0; i < 300; i++) {
    const pt = randomBytes(16);
    const ours = encryptBlock(key, pt, (s) => s.op === 'subBytes' && s.state.forEach((b) => seen.add(b)));
    expect(hex(ours)).toBe(createCipheriv('aes-128-ecb', key, null).setAutoPadding(false).update(pt).toString('hex'));
  }
  expect(seen.size).toBe(256);
});

test('AES column mixing: each column is mixed on its own, so the order of columns makes no difference', () => {
  const s = rnd();
  const whole = mixColumns(s);
  for (let c = 0; c < 4; c++) {
    const only = Array(16).fill(0);
    for (let r = 0; r < 4; r++) only[r + 4 * c] = s[r + 4 * c];
    expect(mixColumns(only).slice(4 * c, 4 * c + 4)).toEqual(whole.slice(4 * c, 4 * c + 4));
  }
});

test('walking: multiplying by the starting number count times in a row lands where the shared function says, for every count', () => {
  let at = 1n;
  for (let count = 1n; count < 23n; count++) {
    at = (at * 5n) % 23n;
    expect(at).toBe(dhPublic(5n, count, 23n));
  }
});

test('measured listener walks grow about tenfold per extra digit of clock size', () => {
  const walk = (digits: number) => {
    let p = 5n * 10n ** BigInt(digits - 1);
    const prime = (n: bigint) => { for (let d = 2n; d * d <= n; d++) if (n % d === 0n) return false; return true; };
    while (!prime(p)) p++;
    let g = 2n;
    while (listenerTries(g, 1n, p) !== Number(p - 1n)) g++;
    return listenerTries(g, dhPublic(g, ((p - 1n) * 2n) / 3n, p), p);
  };
  const [a, b, c] = [2, 3, 4].map(walk);
  for (const ratio of [b / a, c / b]) {
    expect(ratio).toBeGreaterThan(8);
    expect(ratio).toBeLessThan(12);
  }
});

test('dh.clock: each side walks from 1, only the landing points are sent, and both end on 21 fives multiplied together', () => {
  const steps = dhClock.trace();
  const walks = steps.filter((s) => s.kind === 'walk');
  expect(walks.length).toBe(2 * (7 + 3));
  for (const s of walks) {
    const me = s[s.who!];
    expect(me.from! * me.by).toBe(me.product);
    expect(me.product! - me.laps! * s.p).toBe(me.at);
    if (me.done === 1) expect(me.from).toBe(1n);
  }
  // The second walk multiplies by the number that came from the other side.
  for (const s of walks.filter((w) => w.part === 3)) expect(s[s.who!].by).toBe(s.who === 'browser' ? s.sentB : s.sentA);
  const last = steps.at(-1)!;
  expect([last.sentA, last.sentB]).toEqual([dhPublic(5n, 7n, 23n), dhPublic(5n, 3n, 23n)]);
  expect(last.shared).toBe(5n ** 21n % 23n);
  expect([last.browser.at, last.server.at]).toEqual([last.shared, last.shared]);
  expect([last.sentA, last.sentB]).not.toContain(last.shared);
});
