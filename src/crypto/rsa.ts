// Textbook RSA on bigint. The same functions run the toy sizes on the page and the 2048-bit tests.
// No padding: real RSA must use OAEP or PSS on top of this.

export function modpow(base: bigint, exp: bigint, mod: bigint): bigint {
  let r = 1n;
  base %= mod;
  for (; exp > 0n; exp >>= 1n) {
    if (exp & 1n) r = (r * base) % mod;
    base = (base * base) % mod;
  }
  return r;
}

export function gcd(a: bigint, b: bigint): bigint {
  while (b) [a, b] = [b, a % b];
  return a;
}

/** The number d with (a * d) % m == 1. Extended Euclid. */
export function modinv(a: bigint, m: bigint): bigint {
  let [r0, r1, s0, s1] = [m, ((a % m) + m) % m, 0n, 1n];
  while (r1) {
    const q = r0 / r1;
    [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new Error('no inverse: the numbers share a factor');
  return ((s0 % m) + m) % m;
}

export interface RsaKey {
  p: bigint;
  q: bigint;
  n: bigint;
  /** (p - 1) * (q - 1): the rectangle with one row and one column removed. */
  phi: bigint;
  e: bigint;
  d: bigint;
}

export function keygen(p: bigint, q: bigint, e: bigint): RsaKey {
  if (p === q) throw new Error('the two primes must differ');
  const phi = (p - 1n) * (q - 1n);
  return { p, q, n: p * q, phi, e, d: modinv(e, phi) };
}

export const encrypt = (m: bigint, k: Pick<RsaKey, 'n' | 'e'>) => modpow(m, k.e, k.n);
export const decrypt = (c: bigint, k: Pick<RsaKey, 'n' | 'd'>) => modpow(c, k.d, k.n);

/** Long multiplication as done on paper: one single-digit product per pair of digits. Returns the product and how many such products it took. */
export function longMultiply(a: bigint, b: bigint): { product: bigint; products: number } {
  const [da, db] = [a, b].map((n) => [...n.toString()].reverse().map(Number));
  const cells = Array(da.length + db.length).fill(0);
  let products = 0;
  for (let i = 0; i < da.length; i++)
    for (let j = 0; j < db.length; j++) {
      cells[i + j] += da[i] * db[j];
      products++;
    }
  const product = cells.reduceRight((acc, c, i) => acc + BigInt(c) * 10n ** BigInt(i), 0n);
  return { product, products };
}

export interface Attempt {
  width: bigint;
  rows: bigint;
  leftover: bigint;
}

/**
 * Factor by trial division: try each width from 2 up, stop at the first with nothing left over.
 * `attempts` is every width tried, in order (capped at `keep` entries to bound memory); `tried` is the full count.
 */
export function trialDivide(n: bigint, keep = Infinity): { attempts: Attempt[]; tried: number; width: bigint; rows: bigint } {
  const attempts: Attempt[] = [];
  let tried = 0;
  for (let w = 2n; w * w <= n; w++) {
    const leftover = n % w;
    tried++;
    if (attempts.length < keep) attempts.push({ width: w, rows: n / w, leftover });
    if (leftover === 0n) return { attempts, tried, width: w, rows: n / w };
  }
  return { attempts, tried, width: n, rows: 1n };
}

export const isPrime = (n: bigint) => n > 1n && trialDivide(n).width === n;

export function nextPrime(n: bigint): bigint {
  while (!isPrime(n)) n++;
  return n;
}

/** A number with `digits` digits (even) that is the product of two primes of digits/2 digits each. */
export function semiprime(digits: number): { p: bigint; q: bigint; n: bigint } {
  const unit = 10n ** BigInt(digits / 2 - 1);
  const p = nextPrime(4n * unit);
  const q = nextPrime(7n * unit);
  return { p, q, n: p * q };
}

/** How many times you multiply by `a` on the clock of size `n` before returning to 1. Shor's algorithm finds this number. */
export function loopLength(a: bigint, n: bigint): bigint {
  if (gcd(a, n) !== 1n) throw new Error('a shares a factor with n, so it never returns to 1');
  let r = 1n;
  for (let x = a % n; x !== 1n; x = (x * a) % n) r++;
  return r;
}

/** Shor's classical last step: from the loop length r of a, recover the factors of n. Null when this a does not work. */
export function factorsFromLoop(a: bigint, r: bigint, n: bigint): [bigint, bigint] | null {
  if (r % 2n) return null;
  const half = modpow(a, r / 2n, n);
  const p = gcd(half - 1n, n);
  return p === 1n || p === n ? null : [p, n / p];
}
