// The school arithmetic the rest of the site relies on, as recorded steps.
import { sha256 } from './sha2';

export interface Split {
  big: bigint;
  small: bigint;
  lots: bigint;
  over: bigint;
}

/** Euclid's method: split the larger into lots of the smaller, carry on with the smaller and the leftover. The last `small` is the answer. */
export function euclid(a: bigint, b: bigint): Split[] {
  const steps: Split[] = [];
  for (let [big, small] = a > b ? [a, b] : [b, a]; small; [big, small] = [small, big % small]) steps.push({ big, small, lots: big / small, over: big % small });
  return steps;
}

export interface UndoTry {
  loops: bigint;
  total: bigint;
  over: bigint;
}

/** Try 1, 2, 3 ... whole loops plus one step until the total splits into lots of `e` with nothing over. Needs e and loop to share no factor. */
export function undoSearch(e: bigint, loop: bigint): UndoTry[] {
  const tries: UndoTry[] = [];
  for (let loops = 1n; loops <= e; loops++) {
    const total = loops * loop + 1n;
    tries.push({ loops, total, over: total % e });
    if (total % e === 0n) return tries;
  }
  throw new Error('no partner: the two numbers share a factor');
}

/** The eight switches of a byte, first the one worth 128. */
export const bitsOf = (byte: number) => Array.from({ length: 8 }, (_, i) => (byte >> (7 - i)) & 1);

/** Where a switch is put on a ring of q numbers: off at 0, on half way round. */
export const place = (bit: number, q: number) => bit * Math.round(q / 2);
/** Read a mark back: 1 if it is nearer half way round than 0. The rounding ML-KEM uses to decode (FIPS 203, Compress with d = 1). */
export const read = (at: number, q: number) => Math.round((2 * (((at % q) + q) % q)) / q) % 2;

/** `count` nudges, each smaller than a quarter of the ring, from the bytes of a fingerprint so that nobody picked them. */
export const nudges = (count: number, q: number, seed = 'nudges') =>
  Array.from(sha256(new TextEncoder().encode(seed)).slice(0, count), (byte) => Math.trunc(((byte - 128) / 128) * (q / 4 - 1)));
