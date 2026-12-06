import { dhPublic, listenerTries } from '../../src/crypto/dh';
import { nextPrime } from '../../src/crypto/rsa';

const out: Record<string, string | number> = {};
const fmt = (n: number) => n.toLocaleString('en-GB');

// Diffie-Hellman: counts a listener needs on clocks of growing size, for a secret two thirds of the way round.
// 2 is not always a full-cycle starting number, so the listener's count is capped by the cycle; we report what was measured.
for (const d of [2, 3, 4, 5, 6]) {
  const p = nextPrime(10n ** BigInt(d - 1) * 5n);
  let g = 2n;
  while (listenerTries(g, 1n, p) !== Number(p - 1n)) g++;
  out[`dh.tries.${d}`] = fmt(listenerTries(g, dhPublic(g, ((p - 1n) * 2n) / 3n, p), p));
}

export default out;
