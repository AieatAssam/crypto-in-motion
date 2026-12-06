// Measures every scaling and cost number shown on the site and writes src/generated/bench.json.
// Counts are deterministic; times are not shown on the page for that reason.
import { writeFileSync } from 'node:fs';
import { encryptBlock } from '../src/crypto/aes.ts';
import { dhPublic, listenerTries } from '../src/crypto/dh.ts';
import { longMultiply, nextPrime, semiprime, trialDivide } from '../src/crypto/rsa.ts';

const out: Record<string, string | number> = {};
const fmt = (n: number) => n.toLocaleString('en-GB');

// RSA: widths tried by trial division as the number gains digits.
const FACTOR_DIGITS = [2, 4, 6, 8, 10, 12];
const tried = FACTOR_DIGITS.map((d) => trialDivide(semiprime(d).n, 0).tried);
FACTOR_DIGITS.forEach((d, i) => (out[`rsa.tried.${d}`] = fmt(tried[i])));
const twelve = semiprime(12);
out['rsa.products.12'] = longMultiply(twelve.p, twelve.q).products;
// Two 309-digit primes: one product per pair of digits.
out['rsa.products.real'] = fmt(309 * 309);
out['rsa.tried.growth'] = Math.round(tried.at(-1)! / tried.at(-2)!);
// Extrapolated from the measured growth rate: a 617-digit number has 2048 bits.
out['rsa.tried.realDigits'] = 617;
out['rsa.tried.realZeros'] = Math.round(Math.log10(tried.at(-1)!) + ((617 - FACTOR_DIGITS.at(-1)!) / 2) * Math.log10(out['rsa.tried.growth'] as number));

// AES: flip one input switch, count output switches that differ. Inputs come from AES in counter mode, so the run repeats exactly.
const block = (i: number) => encryptBlock(Array(16).fill(7), Array.from({ length: 16 }, (_, j) => (i >> (8 * j)) & 255));
const RUNS = 2000;
let differ = 0;
for (let i = 0; i < RUNS; i++) {
  const [key, a] = [block(2 * i), block(2 * i + 1)];
  const b = [...a];
  b[i % 16] ^= 1 << (i % 8);
  const [x, y] = [encryptBlock(key, a), encryptBlock(key, b)];
  differ += x.reduce((n, v, j) => n + (v ^ y[j]).toString(2).replaceAll('0', '').length, 0);
}
out['aes.avalanche.runs'] = fmt(RUNS);
out['aes.avalanche.bits'] = block(0).length * 8;
out['aes.avalanche.mean'] = (differ / RUNS).toFixed(1);

// Diffie-Hellman: counts a listener needs on clocks of growing size, for a secret two thirds of the way round.
// 2 is not always a full-cycle starting number, so the listener's count is capped by the cycle; we report what was measured.
for (const d of [2, 3, 4, 5, 6]) {
  const p = nextPrime(10n ** BigInt(d - 1) * 5n);
  let g = 2n;
  while (listenerTries(g, 1n, p) !== Number(p - 1n)) g++;
  out[`dh.tries.${d}`] = fmt(listenerTries(g, dhPublic(g, ((p - 1n) * 2n) / 3n, p), p));
}

writeFileSync(new URL('../src/generated/bench.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log(out);
