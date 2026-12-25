import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import { expect, test } from 'vitest';
import { H0, K, mixes, pad, round, schedule, sha256, sha256Rounds, words } from '../src/crypto/sha2';
import { fpSha2 } from '../src/scenes/fingerprints';
import { keccakF, SHA3_256_RATE, sha3_256, stateBits, steps, type Phase } from '../src/crypto/keccak';
import { bits, concat, differing, extend, firstCollision, flip, hmacParts, hmacSha256, keyThenMessage, pbkdf2, prefix, tryInput, utf8 } from '../src/crypto/fingerprints';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => Uint8Array.from(Buffer.from(s.replace(/\s/g, ''), 'hex'));
const nodeSha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

// ---------- Scene 1: what a fingerprint is ----------

test('fingerprint size: inputs of any length give 256 switches, matching OpenSSL', () => {
  for (const len of [0, 1, 55, 56, 63, 64, 65, 1000, 100000]) {
    const m = randomBytes(len);
    const d = sha256(m);
    expect(d.length * 8).toBe(256);
    expect(hex(d)).toBe(nodeSha(m));
  }
});

test('fingerprint same input: the same input always gives the same fingerprint', () => {
  const m = utf8('crypto in motion');
  expect(hex(sha256(m))).toBe(hex(sha256(Uint8Array.from(m))));
  expect(hex(sha256(m))).toBe(nodeSha(m));
});

test('fingerprint flip: changing one input switch changes many output switches, every time', () => {
  const m = utf8('crypto in motion');
  for (let i = 0; i < m.length * 8; i++) {
    const n = differing(sha256(m), sha256(flip(m, i)));
    expect(n, `switch ${i}`).toBeGreaterThan(90);
    expect(n, `switch ${i}`).toBeLessThan(166);
  }
});

test('fingerprint switch helpers read the highest switch of the first byte first', () => {
  expect(bits(Uint8Array.of(0x80, 0x01))).toEqual([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
  expect(hex(flip(Uint8Array.of(0, 0), 15))).toBe('0001');
  expect(prefix(unhex('abcdef01' + '00'.repeat(28)), 16)).toBe(0xabcd);
});

// ---------- Scene 2: inside SHA-2 ----------

test('SHA-2 padding: a 1 switch, zeros, then the length in bits, to whole 64-byte blocks', () => {
  const p = pad(utf8('abc'));
  expect(p.length).toBe(64);
  expect(hex(p)).toBe('616263' + '80' + '00'.repeat(52) + '0000000000000018');
  expect(pad(new Uint8Array(55)).length).toBe(64);
  expect(pad(new Uint8Array(56)).length).toBe(128);
});

test('SHA-2 rounds: 64 rounds per block mix eight 32-switch words; FIPS 180-4 example "abc" round values', () => {
  const { digest, rounds, chain } = sha256Rounds(utf8('abc'));
  expect(rounds.length).toBe(64);
  rounds.forEach((r) => expect(r.s.length).toBe(8));
  // NIST example SHA256.pdf (csrc.nist.gov, Cryptographic Standards and Guidelines examples) for "abc": working variables a..h after round 0 and after round 63.
  expect(rounds[0].s.map((v) => v.toString(16).padStart(8, '0')).join(' ')).toBe('5d6aebcd 6a09e667 bb67ae85 3c6ef372 fa2a4622 510e527f 9b05688c 1f83d9ab');
  expect(rounds[63].s.map((v) => v.toString(16).padStart(8, '0')).join(' ')).toBe('506e3058 d39a2165 04d24d6c b85e2ce9 5ef50f24 fb121210 948d25b6 961f4894');
  // The round constant and message word each round mixes in.
  expect(rounds.map((r) => r.k)).toEqual(K);
  expect(rounds[0].w).toBe(0x61626380);
  // After the block the starting words are added back in; that sum is the fingerprint.
  expect(chain[0]).toEqual(H0);
  expect(chain[1]).toEqual(H0.map((h, i) => (h + rounds[63].s[i]) >>> 0));
  expect(words(digest)).toEqual(chain[1]);
  expect(hex(digest)).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('SHA-2 rounds: each round six words move along one place unchanged and two are new', () => {
  const { rounds } = sha256Rounds(utf8('abc'));
  let prev = H0;
  for (const r of rounds) {
    expect([r.s[1], r.s[2], r.s[3]]).toEqual([prev[0], prev[1], prev[2]]);
    expect([r.s[5], r.s[6], r.s[7]]).toEqual([prev[4], prev[5], prev[6]]);
    prev = r.s;
  }
});

test('SHA-2 rounds: a message over 55 bytes takes two blocks and 128 rounds', () => {
  const m = utf8('a'.repeat(56));
  const { digest, rounds, chain } = sha256Rounds(m);
  expect(rounds.length).toBe(128);
  expect(chain.length).toBe(3);
  expect(hex(digest)).toBe(nodeSha(m));
});

// ---------- Scene 3: inside SHA-3 ----------

function spongeTrace(m: Uint8Array) {
  const log: { phase: Phase; state: bigint[]; block: number }[] = [];
  const d = sha3_256(m, (phase, state, block) => log.push({ phase, state, block }));
  return { d, log };
}

test('SHA-3 sponge: the state is 1600 switches, 5 by 5 lanes of 64', () => {
  const { log } = spongeTrace(utf8('abc'));
  expect(stateBits(log[0].state).length).toBe(1600);
  expect(log[0].state.length).toBe(25);
});

test('SHA-3 sponge: absorb, stir, squeeze, and the result matches FIPS 202 and OpenSSL', () => {
  const m = utf8('abc');
  const { d, log } = spongeTrace(m);
  expect(log.map((l) => l.phase)).toEqual(['absorb', 'stir', 'squeeze']);
  expect(hex(d)).toBe(createHash('sha3-256').update(m).digest('hex'));
  // NIST example SHA3-256_Msg0.pdf (csrc.nist.gov, Cryptographic Standards and Guidelines examples): the empty message.
  expect(hex(sha3_256(new Uint8Array()))).toBe('a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
  // Stirring is one Keccak-f on the whole state.
  expect(keccakF([...log[0].state])).toEqual(log[1].state);
});

test('SHA-3 stir: Keccak-f is 24 rounds of the five steps (theta, rho with pi, chi, iota)', () => {
  const start = Array.from({ length: 25 }, (_, i) => BigInt(i) * 0x0123456789abcdefn & ((1n << 64n) - 1n));
  let a = [...start];
  for (let r = 0; r < 24; r++) a = steps.iota(steps.chi(steps.rhoPi(steps.theta(a))), r);
  expect(keccakF([...start])).toEqual(a);
  expect(keccakF([...start])).not.toEqual(steps.iota(steps.chi(steps.rhoPi(steps.theta([...start]))), 0));
});

test('SHA-3 capacity: the message only touches the first 1088 switches; the last 512 are never written or read', () => {
  expect(SHA3_256_RATE * 8).toBe(1088);
  for (const len of [0, 3, 135, 136, 300]) {
    const m = randomBytes(len);
    const { d, log } = spongeTrace(m);
    const absorbs = log.filter((l) => l.phase === 'absorb');
    // Before the first stir, the capacity switches are all off: the message went into the rate only.
    expect(stateBits(absorbs[0].state).slice(1088).every((b) => b === 0)).toBe(true);
    // Every later absorb changes only rate switches compared with the stirred state before it.
    for (let i = 1; i < absorbs.length; i++) {
      const before = stateBits(log[log.indexOf(absorbs[i]) - 1].state);
      const after = stateBits(absorbs[i].state);
      expect(after.slice(1088)).toEqual(before.slice(1088));
    }
    // The output is read from the first 256 switches only.
    const last = log.at(-1)!.state;
    const outBytes = Uint8Array.from({ length: 32 }, (_, i) => Number((last[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn));
    expect(hex(outBytes)).toBe(hex(d));
    expect(absorbs.length).toBe(Math.floor(len / SHA3_256_RATE) + 1);
  }
});

test('SHA-3 capacity: after the last stir the capacity is a mix of on and off switches that the output never shows', () => {
  // The 256 output switches are read from the rate; the 512 capacity switches never leave the state.
  const { log } = spongeTrace(utf8('abc'));
  const cap = stateBits(log.at(-1)!.state).slice(1088);
  expect(cap.filter((b) => b).length).toBeGreaterThan(200);
});

test('SHA-3 capacity: an outsider cannot restart the sponge from the output, but the full state can', () => {
  const m = utf8('amount=10&to=bob');
  const suffix = utf8('&to=eve');
  // The padded first block, exactly as the sponge built it.
  const block = new Uint8Array(SHA3_256_RATE);
  block.set(m);
  block[m.length] ^= 0x06;
  block[SHA3_256_RATE - 1] ^= 0x80;
  const { d, log } = spongeTrace(m);
  const full = log.find((l) => l.phase === 'stir')!.state;
  // Absorb the padded suffix as a second block into a given starting state and read 32 bytes.
  const restart = (start: bigint[]) => {
    const b = new Uint8Array(SHA3_256_RATE);
    b.set(suffix);
    b[suffix.length] ^= 0x06;
    b[SHA3_256_RATE - 1] ^= 0x80;
    const a = [...start];
    for (let i = 0; i < SHA3_256_RATE; i++) a[i >> 3] ^= BigInt(b[i]) << BigInt(8 * (i & 7));
    const out = keccakF(a);
    return hex(Uint8Array.from({ length: 32 }, (_, i) => Number((out[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn)));
  };
  const truth = hex(sha3_256(concat(block, suffix)));
  // From the true 1600 switches, restarting works.
  expect(restart(full)).toBe(truth);
  // From what an outsider sees, the 256 output switches, with every other switch guessed off, it does not.
  const seen: bigint[] = Array(25).fill(0n);
  for (let i = 0; i < 32; i++) seen[i >> 3] |= BigInt(d[i]) << BigInt(8 * (i & 7));
  expect(restart(seen)).not.toBe(truth);
  // Even with all 1088 rate switches known, the unknown capacity still breaks it.
  const rateOnly = full.map((v, i) => (i < SHA3_256_RATE / 8 ? v : 0n));
  expect(restart(rateOnly)).not.toBe(truth);
});

// ---------- Scene 4: collisions ----------

test('collision search: the two inputs differ but share the first switches, and their full fingerprints differ', () => {
  for (const n of [8, 12, 16, 20]) {
    const r = firstCollision(n, 'fingerprints');
    const [a, b] = [sha256(tryInput('fingerprints', r.first)), sha256(tryInput('fingerprints', r.second))];
    expect(r.first).toBeLessThan(r.second);
    expect(prefix(a, n)).toBe(r.value);
    expect(prefix(b, n)).toBe(r.value);
    expect(hex(a)).not.toBe(hex(b));
    expect(r.tries).toBeLessThanOrEqual(2 ** n + 1);
  }
});

test('collision search: every try is recorded and only the last one repeats an earlier value', () => {
  const seen: (number | undefined)[] = [];
  const r = firstCollision(16, 'fingerprints', (_, __, before) => seen.push(before));
  expect(seen.length).toBe(r.tries);
  expect(seen.slice(0, -1).every((b) => b === undefined)).toBe(true);
  expect(seen.at(-1)).toBe(r.first);
});

test('collision search: tries grow with the square root of the number of values, not with the number itself', () => {
  const mean = (n: number) => Array.from({ length: 60 }, (_, s) => firstCollision(n, `run ${s}`).tries).reduce((a, b) => a + b) / 60;
  const [m12, m20] = [mean(12), mean(20)];
  // 8 more switches means 256 times as many values but only about 16 times as many tries.
  expect(m20 / m12).toBeGreaterThan(10);
  expect(m20 / m12).toBeLessThan(25);
  expect(m20).toBeLessThan(2 ** 20 / 100);
});

test('collision search refuses prefixes it cannot read', () => {
  expect(() => prefix(new Uint8Array(32), 0)).toThrow();
  expect(() => prefix(new Uint8Array(32), 33)).toThrow();
});

// ---------- Scene 5: MACs ----------

// RFC 4231 section 4, HMAC-SHA-256 values, typed from https://www.rfc-editor.org/rfc/rfc4231
const RFC4231: [string, string, string][] = [
  ['0b'.repeat(20), hex(utf8('Hi There')), 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'],
  [hex(utf8('Jefe')), hex(utf8('what do ya want for nothing?')), '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'],
  ['aa'.repeat(20), 'dd'.repeat(50), '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'],
  ['0102030405060708090a0b0c0d0e0f10111213141516171819', 'cd'.repeat(50), '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b'],
  ['0c'.repeat(20), hex(utf8('Test With Truncation')), 'a3b6167473100ee06e0c796c2955552b'],
  ['aa'.repeat(131), hex(utf8('Test Using Larger Than Block-Size Key - Hash Key First')), '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54'],
  [
    'aa'.repeat(131),
    hex(utf8('This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.')),
    '9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2',
  ],
];

test('HMAC: RFC 4231 test cases 1 to 7 (case 5 compares the first 128 switches)', () => {
  for (const [k, m, want] of RFC4231) expect(hex(hmacSha256(unhex(k), unhex(m))).slice(0, want.length)).toBe(want);
});

test('HMAC: matches OpenSSL for short, block-size and long keys and messages', () => {
  for (const kl of [0, 1, 32, 64, 65, 200])
    for (const ml of [0, 5, 64, 1000]) {
      const [k, m] = [randomBytes(kl), randomBytes(ml)];
      expect(hex(hmacSha256(k, m))).toBe(createHmac('sha256', k).update(m).digest('hex'));
    }
});

test('HMAC: two nested passes, inner fingerprint of key-and-message, outer fingerprint of key-and-inner', () => {
  const [k, m] = [utf8('key'), utf8('pay 10 to Bob')];
  const p = hmacParts(k, m);
  expect(hex(p.inner)).toBe(nodeSha(concat(p.innerKey, m)));
  expect(hex(p.tag)).toBe(nodeSha(concat(p.outerKey, p.inner)));
  expect(p.calls).toBe(2);
  expect(p.innerKey.length).toBe(64);
});

test('HMAC: a changed message or a wrong key gives a different tag', () => {
  const [k, m] = [utf8('key'), utf8('pay 10 to Bob')];
  const tag = hex(hmacSha256(k, m));
  expect(hex(hmacSha256(k, utf8('pay 90 to Bob')))).not.toBe(tag);
  expect(hex(hmacSha256(utf8('kez'), m))).not.toBe(tag);
});

test('length extension: from a key-then-message fingerprint alone, an outsider makes a valid fingerprint for a longer message', () => {
  const key = randomBytes(16);
  const msg = utf8('amount=10&to=bob');
  const tag = keyThenMessage(key, msg);
  const suffix = utf8('&to=eve');
  const { glue, forged } = extend(tag, key.length + msg.length, suffix);
  const longer = concat(msg, glue, suffix);
  // The forged value is what the key holder computes for the longer message.
  expect(hex(forged)).toBe(hex(keyThenMessage(key, longer)));
  expect(hex(forged)).toBe(nodeSha(concat(key, longer)));
  // The glue is the padding SHA-256 itself added to key and message.
  expect(hex(glue)).toBe(hex(pad(concat(key, msg)).subarray(key.length + msg.length)));
});

test('length extension: the outsider must know the key length; a wrong guess fails', () => {
  const key = randomBytes(16);
  const msg = utf8('amount=10&to=bob');
  const tag = keyThenMessage(key, msg);
  const suffix = utf8('&to=eve');
  const right: number[] = [];
  for (let guess = 0; guess <= 64; guess++) {
    const { glue, forged } = extend(tag, guess + msg.length, suffix);
    if (hex(forged) === hex(keyThenMessage(key, concat(msg, glue, suffix)))) right.push(guess);
  }
  expect(right).toEqual([16]);
});

test('length extension fails against HMAC: the same trick does not give the HMAC of the longer message', () => {
  const key = randomBytes(16);
  const msg = utf8('amount=10&to=bob');
  const p = hmacParts(key, msg);
  const tag = p.tag;
  const suffix = utf8('&to=eve');
  // The published tag is the outer fingerprint's output: the outsider starts from the outer key and the inner fingerprint.
  for (const known of [msg.length, key.length + msg.length, 64 + msg.length, p.outerKey.length + p.inner.length]) {
    const { glue, forged } = extend(tag, known, suffix);
    expect(hex(forged)).not.toBe(createHmac('sha256', key).update(concat(msg, glue, suffix)).digest('hex'));
  }
});

test('length extension: resuming SHA-256 from a fingerprint equals fingerprinting the whole padded input', () => {
  const a = randomBytes(100);
  const b = randomBytes(30);
  const padded = pad(a);
  expect(hex(sha256(b, undefined, { h: words(sha256(a)), len: padded.length }))).toBe(nodeSha(concat(padded, b)));
});

// ---------- Scene 6: password hashing ----------

// RFC 7914 section 11, PBKDF2-HMAC-SHA-256 values, typed from https://www.rfc-editor.org/rfc/rfc7914#section-11
test('PBKDF2: RFC 7914 section 11 vector, passwd / salt, 1 iteration', () => {
  expect(hex(pbkdf2(utf8('passwd'), utf8('salt'), 1, 64).dk)).toBe(
    '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
  );
});

test(
  'PBKDF2: RFC 7914 section 11 vector, Password / NaCl, 80000 iterations',
  () => {
    expect(hex(pbkdf2(utf8('Password'), utf8('NaCl'), 80000, 64).dk)).toBe(
      '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
    );
  },
  120_000,
);

test('PBKDF2: matches OpenSSL for several lengths and counts', () => {
  for (const [c, len] of [[1, 20], [2, 32], [7, 33], [100, 70]]) {
    const [p, s] = [randomBytes(9), randomBytes(16)];
    expect(hex(pbkdf2(p, s, c, len).dk)).toBe(pbkdf2Sync(p, s, c, len, 'sha256').toString('hex'));
  }
});

test('PBKDF2 cost: each guess costs two SHA-256 runs per iteration per 32-byte output block', () => {
  for (const c of [1, 10, 100, 1000]) expect(pbkdf2(utf8('guess'), utf8('salt'), c, 32).calls).toBe(2 * c);
  expect(pbkdf2(utf8('guess'), utf8('salt'), 10, 64).calls).toBe(40);
});

test('PBKDF2 salt: the same password with two salts gives unrelated stored values', () => {
  const [a, b] = [pbkdf2(utf8('hunter2'), utf8('salt-ann'), 10, 32).dk, pbkdf2(utf8('hunter2'), utf8('salt-bob'), 10, 32).dk];
  expect(hex(a)).not.toBe(hex(b));
  expect(differing(a, b)).toBeGreaterThan(90);
});

test('PBKDF2: a wrong password guess gives a different value; the right one matches', () => {
  const stored = hex(pbkdf2(utf8('hunter2'), utf8('salt-ann'), 10, 32).dk);
  expect(hex(pbkdf2(utf8('hunter3'), utf8('salt-ann'), 10, 32).dk)).not.toBe(stored);
  expect(hex(pbkdf2(utf8('hunter2'), utf8('salt-ann'), 10, 32).dk)).toBe(stored);
});

test('PBKDF2 refuses an iteration count below one', () => {
  expect(() => pbkdf2(utf8('a'), utf8('b'), 0, 32)).toThrow();
  expect(() => pbkdf2(utf8('a'), utf8('b'), 1.5, 32)).toThrow();
});

test('fp.sha2: the scene shows the real run, no starting word survives round 4, and rounds undo with the block but not the added start', () => {
  const steps = fpSha2.trace();
  const { rounds, digest } = sha256Rounds(utf8('abc'));
  for (const s of steps.filter((t) => t.kind === 'slide' || t.kind === 'jump')) expect(s.words).toEqual(rounds[s.round - 1].s);
  expect(steps.at(-1)!.words).toEqual(words(digest));
  const kept = (n: number) => steps.find((s) => s.kind === 'slide' && s.round === n)!.origin.filter((o) => o.startsWith('h')).length;
  expect([1, 2, 3, 4].map(kept)).toEqual([6, 4, 2, 0]);
  // Undo one round: the six words that moved are known, mix two comes from them, and so mix one and the two missing words.
  const undo = (s: number[], k: number, w: number) => {
    const [a, b, c, e, f, g] = [s[1], s[2], s[3], s[5], s[6], s[7]];
    const t1 = (s[0] - mixes([a, b, c, 0, e, f, g, 0], k, w)[1]) >>> 0;
    return [a, b, c, (s[4] - t1) >>> 0, e, f, g, (t1 - mixes([a, b, c, 0, e, f, g, 0], k, w)[0]) >>> 0];
  };
  const w = schedule(pad(utf8('abc')));
  let s = rounds.at(-1)!.s;
  for (let i = 63; i >= 0; i--) {
    const before = undo(s, K[i], w[i]);
    expect(round(before, K[i], w[i])).toEqual(s);
    s = before;
  }
  expect(s).toEqual(H0);
  expect(words(digest)).not.toEqual(rounds.at(-1)!.s);
  // The first 16 rounds take the words of the block in order.
  const block = pad(utf8('abc'));
  expect(w.slice(0, 16)).toEqual([...words(block.slice(0, 32)), ...words(block.slice(32))]);
});
