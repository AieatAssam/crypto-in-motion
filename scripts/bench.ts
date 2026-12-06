// Measures every scaling and cost number shown on the site and writes src/generated/bench.json.
// Counts are deterministic; times are not shown on the page for that reason.
import { writeFileSync } from 'node:fs';
import { semiprime, trialDivide } from '../src/crypto/rsa.ts';

const out: Record<string, string | number> = {};
const fmt = (n: number) => n.toLocaleString('en-GB');

// RSA: widths tried by trial division as the number gains digits.
const FACTOR_DIGITS = [2, 4, 6, 8, 10, 12];
const tried = FACTOR_DIGITS.map((d) => trialDivide(semiprime(d).n, 0).tried);
FACTOR_DIGITS.forEach((d, i) => (out[`rsa.tried.${d}`] = fmt(tried[i])));
out['rsa.tried.growth'] = Math.round(tried.at(-1)! / tried.at(-2)!);
// Extrapolated from the measured growth rate: a 617-digit number has 2048 bits.
out['rsa.tried.realDigits'] = 617;
out['rsa.tried.realZeros'] = Math.round(Math.log10(tried.at(-1)!) + ((617 - FACTOR_DIGITS.at(-1)!) / 2) * Math.log10(out['rsa.tried.growth'] as number));

writeFileSync(new URL('../src/generated/bench.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log(out);
