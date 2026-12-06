import { differing, firstCollision, flip, pbkdf2, utf8 } from '../../src/crypto/fingerprints';
import { sha256 } from '../../src/crypto/sha2';

const out: Record<string, string | number> = {};
const fmt = (n: number) => n.toLocaleString('en-GB');

// Avalanche: flip one switch of a 64-byte input, count output switches that differ. Inputs are SHA-256 of a counter, so the run repeats exactly.
const RUNS = 2000;
let differ = 0;
for (let i = 0; i < RUNS; i++) {
  const a = Uint8Array.from([...sha256(utf8(`a ${i}`)), ...sha256(utf8(`b ${i}`))]);
  differ += differing(sha256(a), sha256(flip(a, i % 512)));
}
out['fingerprints.avalanche.runs'] = fmt(RUNS);
out['fingerprints.avalanche.bits'] = 256;
out['fingerprints.avalanche.mean'] = (differ / RUNS).toFixed(1);

// Birthday counting on the first n switches of SHA-256: tries until two inputs share a value, averaged over many labelled runs.
const SEARCHES = 200;
const WIDTHS = [8, 12, 16, 20, 24];
const means = WIDTHS.map((n) => Array.from({ length: SEARCHES }, (_, s) => firstCollision(n, `run ${s}`).tries).reduce((a, b) => a + b) / SEARCHES);
out['fingerprints.birthday.searches'] = SEARCHES;
WIDTHS.forEach((n, i) => {
  out[`fingerprints.birthday.values.${n}`] = fmt(2 ** n);
  out[`fingerprints.birthday.tries.${n}`] = fmt(Math.round(means[i]));
});
// Each 4 extra switches: 16 times the values, about 4 times the tries. Reported as measured.
out['fingerprints.birthday.growth'] = (means.at(-1)! / means.at(-2)!).toFixed(1);
out['fingerprints.birthday.valueGrowth'] = 2 ** 4;
// Arithmetic, not measurement: start from the measured mean at 24 switches and double the tries for every two more switches, up to 256.
out['fingerprints.birthday.realBits'] = 256;
out['fingerprints.birthday.realDigits'] = (BigInt(Math.round(means.at(-1)!)) * 2n ** BigInt((256 - WIDTHS.at(-1)!) / 2)).toString().length;

// PBKDF2: SHA-256 runs per password guess as the iteration count grows (32-byte output).
for (const c of [1, 10, 100, 1000, 10000]) {
  out[`fingerprints.pbkdf2.count.${c}`] = fmt(c);
  out[`fingerprints.pbkdf2.calls.${c}`] = fmt(pbkdf2(utf8('guess'), utf8('salt'), c, 32).calls);
}

export default out;
