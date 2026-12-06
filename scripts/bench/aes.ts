import { encryptBlock } from '../../src/crypto/aes';

const out: Record<string, string | number> = {};
const fmt = (n: number) => n.toLocaleString('en-GB');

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

export default out;
