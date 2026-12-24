// The school arithmetic the rest of the site relies on, as recorded steps.
import { modinv } from './rsa';
import { sha256 } from './sha2';
import { addPoints, type Point, type Weier } from './trust';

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

/** The curve of the point-adding lesson: y² = x³ + 2x + 2 on a clock of 17, with 19 points counting the empty one. */
export const LESSON_CURVE: Weier = { p: 17n, a: 2n, b: 2n, order: 19n };
export const LESSON_START: [bigint, bigint] = [5n, 1n];

/** Every point of a small curve that has a place on the picture. */
export function curvePoints(C: Weier): [bigint, bigint][] {
  const out: [bigint, bigint][] = [];
  for (let x = 0n; x < C.p; x++) for (let y = 0n; y < C.p; y++) if ((y * y - (x * x * x + C.a * x + C.b)) % C.p === 0n) out.push([x, y]);
  return out;
}

export interface LineAdd {
  /** How far the line climbs for each place to the right. */
  slope: bigint;
  /** The places the line passes, one step to the right each time, from the first point to the third curve point. */
  line: [bigint, bigint][];
  third: [bigint, bigint];
  sum: [bigint, bigint];
}

/** Add two points the way it is drawn: follow the line to the third curve point, then mirror. Null when the line goes straight up. */
export function lineAdd(C: Weier, P: [bigint, bigint], Q: [bigint, bigint]): LineAdd | null {
  const m = (v: bigint) => ((v % C.p) + C.p) % C.p;
  const [[x1, y1], [x2, y2]] = [P, Q];
  const same = x1 === x2 && y1 === y2;
  if (x1 === x2 && m(y1 + y2) === 0n) return null;
  const slope = same ? m((3n * x1 * x1 + C.a) * modinv(m(2n * y1), C.p)) : m((y2 - y1) * modinv(m(x2 - x1), C.p));
  // The three left-right positions where a line meets the curve add up to the slope times itself.
  const x3 = m(slope * slope - x1 - x2);
  const line: [bigint, bigint][] = [[x1, y1]];
  while (line.at(-1)![0] !== x3 || line.length === 1) line.push([m(line.at(-1)![0] + 1n), m(line.at(-1)![1] + slope)]);
  const third = line.at(-1)!;
  const sum: [bigint, bigint] = [third[0], m(-third[1])];
  if (String(addPoints(C, P, Q)) !== String(sum)) throw new Error('the drawn rule must agree with the formula');
  return { slope, line, third, sum };
}

/** The point added to itself 1, 2, 3 ... times. */
export function multiples(C: Weier, P: Point, count: number): Point[] {
  const out: Point[] = [P];
  while (out.length < count) out.push(addPoints(C, out.at(-1)!, P));
  return out;
}

/** Turn the eight switches of a byte to the right; what falls off one end comes back at the other. */
export const turn = (byte: number, by: number) => ((byte >> by) | (byte << (8 - by))) & 255;
