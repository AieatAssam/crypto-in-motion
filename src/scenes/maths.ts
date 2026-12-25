import { flip as flipSwitch, utf8 } from '../crypto/fingerprints';
import { bitsOf, curvePoints, euclid, LESSON_CURVE, LESSON_START, lineAdd, multiples, nudges, place, read, turn, undoSearch } from '../crypto/maths';
import { gcd, keygen, modpow } from '../crypto/rsa';
import { sha256Rounds } from '../crypto/sha2';
import { trail, type El, type Role, type Scene } from '../engine/scene';
import { clockFace, clockPoint, CX, CY, RIM, txt } from './exchange';

/** A value and the words that say what it is, on one line. */
function row(key: string, y: number, value: string | number | bigint, label: string, role: Role = 'plain', k?: string): El[] {
  return [{ key, tag: 'text', role, x: 110, y, text: value, k, a: { 'font-size': 14, 'text-anchor': 'end', 'font-weight': 700 } }, txt(`${key}-label`, 120, y, label)];
}
const count = (n: number | bigint, one: string, many = `${one}s`) => `${n} ${BigInt(n) === 1n ? one : many}`;
const whole = (v: string, max: bigint) => {
  const n = BigInt(v);
  if (n < 0n || n > max) throw new Error(`use a whole number from 0 to ${max}`);
  return n;
};

interface CountStep {
  hours: bigint;
  counted: bigint;
  laps: bigint;
  at: bigint;
}

export const mathsRemainder: Scene<CountStep> = {
  id: 'maths-remainder',
  title: 'Remainders: counting round a clock',
  intro: ['maths.remainder.idea', 'maths.remainder.clock'],
  notes: ['maths.remainder.used'],
  view: [480, 370],
  trace() {
    const hours = 7n;
    // One full lap at a walking pace, then on to 17.
    return [0, 1, 2, 3, 4, 5, 6, 7, 8, 14, 17].map((n) => ({ hours, counted: BigInt(n), laps: BigInt(n) / hours, at: BigInt(n) % hours }));
  },
  draw(s) {
    const laps = Array.from({ length: Number(s.laps) }, (_, i): El => ({ key: `lap${i}`, tag: 'circle', role: 'public', x: CX - 8 + i * 16, y: CY, a: { r: 5 }, n: 'laps' }));
    return [
      ...clockFace(s.hours, 'hours'),
      ...laps,
      { key: 'hand', tag: 'circle', role: 'public', ...clockPoint(s.at, s.hours, RIM), a: { r: 7 } },
      ...row('counted', 300, s.counted, 'counted so far', 'plain', 'counted'),
      ...row('laps', 324, s.laps, `full laps of ${s.hours}, one dot each`, 'public', 'laps'),
      ...row('at', 348, s.at, 'left over, where the hand is', 'public', 'at'),
      { ...txt('formula', 300, 300, `${s.counted} mod ${s.hours} = ${s.at}`), real: true },
    ];
  },
  caption(s) {
    return `Counted ${s.counted}. That is ${count(s.laps, 'full lap')} of ${s.hours} and ${s.at} left over.`;
  },
  check: {
    label: 'Divide',
    fields: [
      { name: 'n', label: 'Number', value: '100' },
      { name: 'hours', label: 'Hours on the clock', value: '7' },
    ],
    run(v) {
      const [n, hours] = [whole(v.n, 10n ** 30n), whole(v.hours, 10n ** 30n)];
      if (hours < 2n) return 'The clock needs at least 2 hours.';
      return `${n} is ${n / hours} full laps of ${hours} with ${n % hours} left over.`;
    },
  },
};

interface PowerStep {
  hours: bigint;
  base: bigint;
  times: number;
  before: bigint;
  product: bigint;
  laps: bigint;
  at: bigint;
  walk: bigint[];
}

/** Keep multiplying by `base` on a clock of `hours`, from 1, until the hand is back at 1. */
function powerWalk(base: bigint, hours: bigint): PowerStep[] {
  const steps: PowerStep[] = [];
  let at = 1n;
  do {
    const [before, product] = [at, at * base];
    at = product % hours;
    steps.push({ hours, base, times: steps.length + 1, before, product, laps: product / hours, at, walk: [...(steps.at(-1)?.walk ?? []), at] });
  } while (at !== 1n);
  return steps;
}

export const mathsPowers: Scene<PowerStep> = {
  id: 'maths-powers',
  title: 'Powers: multiplying again and again',
  intro: ['maths.powers.idea', 'maths.powers.loop'],
  notes: ['maths.powers.used'],
  view: [480, 370],
  trace: () => powerWalk(3n, 7n),
  draw(s) {
    return [
      ...clockFace(s.hours, 'hours'),
      ...trail([1n, ...s.walk].map((v) => clockPoint(v, s.hours, RIM)), 'public', 'times'),
      ...row('product', 300, s.product, `is ${s.before} times ${s.base}`, 'plain', 'product'),
      ...row('at', 324, s.at, `left after taking off ${s.laps} laps of ${s.hours}`, 'public', 'at'),
      ...row('times', 348, s.times, 'multiplications so far', 'plain', 'times'),
      { ...txt('formula', 340, 348, `${s.base}^${s.times} mod ${s.hours} = ${s.at}`), real: true },
    ];
  },
  caption(s) {
    const back = s.at === 1n ? ` Back at 1 after ${s.times} multiplications.` : '';
    return `${s.before} times ${s.base} is ${s.product}. On a clock of ${s.hours} that is ${s.at}.` + back;
  },
  check: {
    label: 'Walk',
    fields: [
      { name: 'base', label: 'Multiply by', value: '3' },
      { name: 'hours', label: 'Hours on the clock', value: '7' },
    ],
    run(v) {
      const [base, hours] = [whole(v.base, 500n), whole(v.hours, 500n)];
      if (hours < 2n) return 'The clock needs at least 2 hours.';
      if (gcd(base, hours) !== 1n) return `${base} and ${hours} share a factor, so the hand never comes back to 1.`;
      const walk = powerWalk(base, hours).at(-1)!.walk;
      return `Landing spots: ${walk.join(', ')}. Back at 1 after ${walk.length} multiplications.`;
    },
  },
};

interface SwapStep {
  p: bigint;
  g: bigint;
  a: number;
  b: number;
  who: 'browser' | 'server';
  lines: number;
  tiles: number;
  sent: bigint;
  value: bigint;
  browser: bigint | null;
  server: bigint | null;
}

export const mathsSwap: Scene<SwapStep> = {
  id: 'maths-swap',
  title: 'Why both sides reach the same number',
  intro: ['maths.swap.idea', 'maths.swap.sides'],
  notes: ['maths.swap.used'],
  view: [480, 300],
  trace() {
    const [p, g, a, b] = [11n, 2n, 3, 4];
    const [rowSent, columnSent] = [modpow(g, BigInt(b), p), modpow(g, BigInt(a), p)];
    const steps: SwapStep[] = [];
    let value = 1n;
    for (let i = 1; i <= a; i++) {
      value = (value * rowSent) % p;
      steps.push({ p, g, a, b, who: 'browser', lines: i, tiles: i * b, sent: rowSent, value, browser: i === a ? value : null, server: null });
    }
    const browser = value;
    value = 1n;
    for (let j = 1; j <= b; j++) {
      value = (value * columnSent) % p;
      steps.push({ p, g, a, b, who: 'server', lines: j, tiles: j * a, sent: columnSent, value, browser, server: j === b ? value : null });
    }
    if (value !== browser || value !== modpow(g, BigInt(a * b), p)) throw new Error('rows first and columns first must agree');
    return steps;
  },
  draw(s) {
    const rows = s.who === 'browser';
    const tiles = Array.from({ length: s.a * s.b }, (_, i): El[] => {
      const [r, c] = [Math.floor(i / s.b), i % s.b];
      const inside = (rows ? r : c) < s.lines;
      return [
        { key: `tile${i}`, tag: 'rect', role: inside ? 'public' : 'plain', x: 150 + c * 48, y: 24 + r * 48, a: { width: 40, height: 40, 'fill-opacity': 0.25 }, n: inside ? 'tiles' : undefined },
        { key: `g${i}`, tag: 'text', role: 'plain', x: 170 + c * 48, y: 49 + r * 48, text: s.g, a: { 'font-size': 14, 'text-anchor': 'middle' } },
      ];
    }).flat();
    const cursor: El = rows
      ? { key: 'cursor', tag: 'rect', x: 146, y: 20 + (s.lines - 1) * 48, a: { width: s.b * 48, height: 48 } }
      : { key: 'cursor', tag: 'rect', x: 146 + (s.lines - 1) * 48, y: 20, a: { width: 48, height: s.a * 48 } };
    return [
      ...tiles,
      cursor,
      ...row('sent', 200, s.sent, rows ? 'one row, sent by the server' : 'one column, sent by the browser', 'public', 'sent'),
      ...row('value', 224, s.value, `the ${s.who} has after ${s.lines} of ${rows ? s.a : s.b}`, 'secret', 'value'),
      ...row('browser', 256, s.browser ?? 'not yet', 'browser ends with, rows first', 'secret', s.browser === null ? undefined : 'browser'),
      ...row('server', 280, s.server ?? 'not yet', 'server ends with, columns first', 'secret', s.server === null ? undefined : 'server'),
    ];
  },
  caption(s) {
    const line = s.who === 'browser' ? `Row ${s.lines} of ${s.a}` : `Column ${s.lines} of ${s.b}`;
    const same = s.server === null ? '' : ` Both hold ${s.value}.`;
    const tiles = s.who === 'browser' ? s.b : s.a;
    return `${line}: its ${tiles} tiles of ${s.g} multiply to ${s.sent}` + ` on a clock of ${s.p}.` + ` Multiplying by ${s.sent}, the ${s.who} now has ${s.value}.` + same;
  },
  check: {
    label: 'Multiply both ways',
    fields: [
      { name: 'g', label: 'Number on each tile', value: '2' },
      { name: 'a', label: 'Rows', value: '3' },
      { name: 'b', label: 'Columns', value: '4' },
      { name: 'p', label: 'Hours on the clock', value: '11' },
    ],
    run(v) {
      const [g, a, b, p] = [whole(v.g, 10n ** 30n), whole(v.a, 10n ** 30n), whole(v.b, 10n ** 30n), whole(v.p, 10n ** 30n)];
      if (p < 2n) return 'The clock needs at least 2 hours.';
      const [rowsFirst, columnsFirst] = [modpow(modpow(g, b, p), a, p), modpow(modpow(g, a, p), b, p)];
      return `Rows first: ${rowsFirst}. Columns first: ${columnsFirst}.` + ` All ${a * b} tiles in one go: ${modpow(g, a * b, p)}.`;
    },
  },
};

interface EuclidStep {
  big: bigint;
  small: bigint;
  lots: bigint;
  over: bigint;
}

const lotsOf = (s: EuclidStep) => `${count(s.lots, 'lot')} of ${s.small}`;

// The numbers the RSA scenes use: primes 7 and 11, public number 7.
const RSA = keygen(7n, 11n, 7n);

export const mathsEuclid: Scene<EuclidStep> = {
  id: 'maths-euclid',
  title: 'The largest number that divides two others',
  intro: ['maths.euclid.idea', 'maths.euclid.one'],
  notes: ['maths.euclid.used'],
  view: [480, 250],
  trace: () => euclid(RSA.phi, RSA.e),
  draw(s, i, all) {
    const unit = 400 / Number(s.big);
    const lot = Number(s.small) * unit;
    const chunks = Array.from({ length: Number(s.lots) }, (_, j): El => ({ key: `chunk${j}`, tag: 'rect', role: 'public', x: 40 + j * lot, y: 84, a: { width: lot - 2, height: 26 }, n: 'lots' }));
    const lines = all.slice(0, i + 1).map((t, j) => txt(`line${j}`, 40, 150 + j * 24, `${t.big} is ${lotsOf(t)} and ${t.over} over`, 'plain', undefined, j === i ? 700 : 400));
    return [
      ...row('big', 30, s.big, 'to split up', 'plain', 'big'),
      ...row('small', 52, s.small, 'in each lot', 'public', 'small'),
      ...row('over', 74, s.over, 'left over, the open box', 'plain', 'over'),
      ...chunks,
      { key: 'rest', tag: 'rect', role: 'plain', x: 40 + Number(s.lots) * lot, y: 84, a: { width: Number(s.over) * unit, height: 26 } },
      ...lines,
    ];
  },
  caption(s) {
    const next = s.over ? ` Next, split ${s.small} into lots of ${s.over}.` : ` Nothing over, so the answer is ${s.small}.`;
    return `${s.big} is ${lotsOf(s)}, with ${s.over} left over.` + next;
  },
  check: {
    label: 'Find it',
    fields: [
      { name: 'a', label: 'First number', value: '60' },
      { name: 'b', label: 'Second number', value: '7' },
    ],
    run(v) {
      const [a, b] = [whole(v.a, 10n ** 30n), whole(v.b, 10n ** 30n)];
      if (!a || !b) return 'Use two numbers above 0.';
      const steps = euclid(a, b);
      const answer = steps.at(-1)!.small;
      return `${steps.length} divisions. The largest number dividing both is ${answer}.` + (answer === 1n ? ' They share no factor other than 1.' : '');
    },
  },
};

interface UndoStep {
  e: bigint;
  loop: bigint;
  loops: bigint;
  total: bigint;
  over: bigint;
  d: bigint | null;
}

export const mathsUndo: Scene<UndoStep> = {
  id: 'maths-undo',
  title: 'The number that undoes another',
  intro: ['maths.undo.loop', 'maths.undo.find'],
  notes: ['maths.undo.fast'],
  view: [480, 230],
  trace() {
    const steps = undoSearch(RSA.e, RSA.phi).map((t): UndoStep => ({ e: RSA.e, loop: RSA.phi, ...t, d: t.over ? null : t.total / RSA.e }));
    if (steps.at(-1)!.d !== RSA.d) throw new Error('the search must find the private number of the RSA scenes');
    return steps;
  },
  draw(s, i, all) {
    const cols = [40, 180, 310];
    const table = all.slice(0, i + 1).flatMap((t, j) => {
      const here = j === i;
      const y = 58 + j * 24;
      return [
        txt(`loops${j}`, cols[0], y, t.loops, 'plain', here ? 'loops' : undefined),
        txt(`total${j}`, cols[1], y, t.total, 'plain', here ? 'total' : undefined),
        txt(`over${j}`, cols[2], y, t.over, t.over ? 'plain' : 'secret', here ? 'over' : undefined, t.over ? 400 : 700),
      ];
    });
    return [
      txt('h-loops', cols[0], 30, `lots of ${s.loop}`, 'plain', undefined, 700),
      txt('h-total', cols[1], 30, 'plus 1 makes', 'plain', undefined, 700),
      txt('h-over', cols[2], 30, `over, in lots of ${s.e}`, 'plain', undefined, 700),
      ...table,
      ...(s.d === null ? [] : row('d', 206, s.d, `private number, since ${s.e} times ${s.d} is ${s.total}`, 'secret', 'd')),
    ];
  },
  caption(s) {
    const tail = s.d === null ? ` Split into lots of ${s.e}, ${s.over} are left over.` : ` That is ${s.e} times ${s.d}, nothing over.`;
    return `${count(s.loops, 'lot')} of ${s.loop} and 1 more makes ${s.total}.` + tail;
  },
  check: {
    label: 'Find the partner',
    fields: [
      { name: 'e', label: 'Public number', value: '7' },
      { name: 'loop', label: 'Remaining count', value: '60' },
    ],
    run(v) {
      const [e, loop] = [whole(v.e, 100000n), whole(v.loop, 10n ** 30n)];
      if (e < 2n || loop < 2n) return 'Use two numbers above 1.';
      if (gcd(e, loop) !== 1n) return `${e} and ${loop} share a factor, so ${e} has no partner.`;
      const last = undoSearch(e, loop).at(-1)!;
      return `Partner ${last.total / e}. ${e} times ${last.total / e} is ${last.total},` + ` which is ${last.loops} lots of ${loop} and 1 more.`;
    },
  },
};

interface XorStep {
  phase: 'lock' | 'open';
  done: number;
  message: number[];
  key: number[];
  locked: number[];
  opened: number[];
  lockedCount: number;
  openedCount: number;
}

const letter = (v: string) => {
  const code = v.charCodeAt(0);
  if (v.length !== 1 || code > 255) throw new Error('use one plain letter');
  return code;
};
const flip = (a: number[], b: number[]) => a.map((bit, i) => bit ^ b[i]);

export const mathsXor: Scene<XorStep> = {
  id: 'maths-xor',
  title: 'Flipping switches, and flipping them back',
  intro: ['maths.xor.goal'],
  notes: ['maths.xor.fair', 'maths.xor.used'],
  view: [480, 200],
  parts: [
    { title: 'Lock', say: 'maths.xor.idea' },
    { title: 'Open', say: 'maths.xor.twice' },
  ],
  partOf: (s) => (s.phase === 'lock' ? 0 : 1),
  trace() {
    const [message, key] = [bitsOf(letter('A')), bitsOf(letter('k'))];
    const locked = flip(message, key);
    const opened = flip(locked, key);
    if (opened.join('') !== message.join('')) throw new Error('flipping twice must give the message back');
    const step = (phase: XorStep['phase'], done: number): XorStep => {
      const [l, o] = phase === 'lock' ? [locked.slice(0, done), []] : [locked, opened.slice(0, done)];
      return { phase, done, message, key, locked: l, opened: o, lockedCount: l.length, openedCount: o.length };
    };
    // Going back along the row works the same way, so it takes fewer steps.
    return [...message.map((_, i) => step('lock', i + 1)), ...[1, 2, 3, 8].map((done) => step('open', done))];
  },
  draw(s) {
    const line = (name: string, y: number, bits: number[], role: Role, n?: string): El[] => [
      txt(`${name}-label`, 20, y + 20, name),
      ...Array.from({ length: 8 }, (_, i): El => ({ key: `${name}-box${i}`, tag: 'rect', role: 'plain', x: 150 + i * 36, y, a: { width: 28, height: 28 } })),
      ...bits.map((bit, i): El => ({ key: `${name}${i}`, tag: 'text', role, x: 164 + i * 36, y: y + 20, text: bit, n, a: { 'font-size': 14, 'text-anchor': 'middle', 'font-weight': 700 } })),
    ];
    return [
      ...line('message', 30, s.message, 'message'),
      ...line('key', 70, s.key, 'secret'),
      ...line('locked', 110, s.locked, 'public', 'lockedCount'),
      ...line('opened', 150, s.opened, 'message', 'openedCount'),
      { key: 'cursor', tag: 'rect', x: 146 + (s.done - 1) * 36, y: s.phase === 'lock' ? 26 : 66, a: { width: 36, height: 116 } },
    ];
  },
  caption(s) {
    if (s.phase === 'open' && s.done === 8) return 'The other five go the same way. The message is back.';
    const i = s.done - 1;
    const [from, to] = s.phase === 'lock' ? [s.message[i], s.locked[i]] : [s.locked[i], s.opened[i]];
    const rule = s.key[i] ? `Key is 1, so flip it to ${to}.` : `Key is 0, so leave it at ${to}.`;
    return `Switch ${s.done}: the ${s.phase === 'lock' ? 'message' : 'locked'} switch is ${from}. ` + rule;
  },
  check: {
    label: 'Flip',
    fields: [
      { name: 'message', label: 'Message letter', value: 'A' },
      { name: 'key', label: 'Key letter', value: 'k' },
    ],
    run(v) {
      const [message, key] = [bitsOf(letter(v.message)), bitsOf(letter(v.key))];
      const locked = flip(message, key);
      const opened = String.fromCharCode(parseInt(flip(locked, key).join(''), 2));
      return `Message ${message.join('')}, key ${key.join('')}. Locked ${locked.join('')}. Flipped again with the key: ${opened}.`;
    },
  },
};

interface DoubleStep {
  switches: number;
  settings: bigint;
  digits: number;
}

const DRAWN = 128n;

export const mathsDoubling: Scene<DoubleStep> = {
  id: 'maths-doubling',
  title: 'Each extra switch doubles the guesses',
  intro: ['maths.double.goal'],
  notes: ['maths.double.used'],
  view: [480, 290],
  parts: [
    { title: 'One more switch at a time', say: 'maths.double.idea' },
    { title: 'Real key sizes', say: 'maths.double.real' },
  ],
  partOf: (s) => (s.settings > DRAWN ? 1 : 0),
  trace: () => [1, 2, 3, 4, 5, 6, 7, 128, 256].map((switches) => ({ switches, settings: 2n ** BigInt(switches), digits: (2n ** BigInt(switches)).toString().length })),
  draw(s) {
    const small = s.settings <= DRAWN;
    const dots = Array.from({ length: small ? Number(s.settings) : 0 }, (_, i): El => ({
      key: `d${i}`,
      tag: 'circle',
      role: 'attacker',
      x: 64 + (i % 16) * 22,
      y: 30 + Math.floor(i / 16) * 22,
      a: { r: 7, opacity: i < Number(s.settings) / 2 ? 1 : 0.5 },
      n: 'settings',
    }));
    return [
      ...dots,
      ...(small ? [] : [txt('many', 150, 110, 'too many dots to draw')]),
      ...row('switches', 230, s.switches, 'switches in the key', 'secret', 'switches'),
      ...(small ? row('settings', 254, s.settings, 'settings to try, one dot each', 'attacker', 'settings') : row('digits', 254, s.digits, 'digits in the number of settings', 'attacker', 'digits')),
      { ...txt('formula', 120, 278, `2^${s.switches}`), real: true },
    ];
  },
  caption(s) {
    const switches = count(s.switches, 'switch', 'switches');
    if (s.settings > DRAWN) return `${switches}: the number of settings is ${s.digits} digits long.`;
    return `${switches}: ${s.settings} settings. The fainter half is new, with the last switch on.`;
  },
  check: {
    label: 'Count the settings',
    fields: [{ name: 'switches', label: 'Switches', value: '128' }],
    run(v) {
      const n = whole(v.switches, 512n);
      return `${n} switches have ${2n ** n} settings.`;
    },
  },
};

interface NoiseStep {
  q: number;
  index: number;
  /** Switches sent in all. */
  total: number;
  phase: 'placed' | 'nudged' | 'read';
  bit: number;
  start: number;
  nudge: number;
  at: number;
  read: number | null;
  sentText: string;
  readText: string;
}

// The ring ML-KEM works on (FIPS 203).
const Q = 3329;
const onRing = (at: number, q: number) => ((at % q) + q) % q;

export const mathsNoise: Scene<NoiseStep> = {
  id: 'maths-noise',
  title: 'Rounding away small errors',
  intro: ['maths.noise.goal'],
  notes: ['maths.noise.picture', 'maths.noise.real'],
  view: [480, 390],
  parts: [
    { title: 'Two places far apart', say: 'maths.noise.idea' },
    { title: 'Read each one back', say: 'maths.noise.round' },
    { title: 'A nudge too far', say: 'maths.noise.far' },
  ],
  partOf: (s) => (s.index === s.total ? 2 : s.phase === 'placed' ? 0 : 1),
  trace() {
    const sent = [1, 0, 1, 1, 0];
    const small = nudges(sent.length - 1, Q);
    // The last nudge is past a quarter of the ring, to show a wrong reading.
    const pushes = [...small, Math.round(Q / 4) + Math.abs(small[0]) + 1];
    const reads: number[] = [];
    return sent.flatMap((bit, i) => {
      const start = place(bit, Q);
      const at = onRing(start + pushes[i], Q);
      const base = { q: Q, index: i + 1, total: sent.length, bit, start, sentText: sent.slice(0, i + 1).join(' ') };
      const before = reads.join(' ');
      reads.push(read(at, Q));
      const steps = [
        { ...base, phase: 'placed' as const, nudge: 0, at: start, read: null, readText: before },
        { ...base, phase: 'nudged' as const, nudge: pushes[i], at, read: null, readText: before },
        { ...base, phase: 'read' as const, nudge: pushes[i], at, read: reads[i], readText: reads.join(' ') },
      ];
      // The first switch and the last take three steps each. Those between go the same way in one.
      return i === 0 || i === sent.length - 1 ? steps : steps.slice(-1);
    });
  },
  draw(s) {
    const spot = (v: number) => clockPoint(BigInt(v), BigInt(s.q), RIM);
    const [start, mark] = [spot(s.start), spot(s.at)];
    const role: Role = s.phase === 'placed' ? 'message' : s.read === null ? 'noise' : s.read === s.bit ? 'ok' : 'fail';
    const label = (key: string, x: number, y: number, text: string, anchor = 'middle'): El => ({ key, tag: 'text', role: 'plain', x, y, text, a: { 'font-size': 14, 'text-anchor': anchor } });
    return [
      { key: 'rim', tag: 'circle', role: 'plain', x: CX, y: CY, a: { r: RIM } },
      { key: 'border', tag: 'line', role: 'plain', a: { x1: CX - RIM - 16, y1: CY, x2: CX + RIM + 16, y2: CY } },
      label('top', CX, CY - RIM - 12, '0 sits here'),
      label('bottom', CX, CY + RIM + 24, '1 sits here, half way round'),
      label('near0', CX + RIM + 22, CY - 8, 'nearer 0', 'start'),
      label('near1', CX + RIM + 22, CY + 18, 'nearer 1', 'start'),
      { key: 'push', tag: 'line', role: 'noise', a: { x1: start.x, y1: start.y, x2: mark.x, y2: mark.y } },
      { key: 'start', tag: 'circle', role: 'message', ...start, a: { r: 4 } },
      { key: 'mark', tag: 'circle', role, ...mark, a: { r: 7 } },
      ...row('at', 300, s.at, `where the mark is, on a ring of ${s.q}`, 'plain', 'at'),
      ...row('nudge', 322, s.nudge, 'nudge added', 'noise', 'nudge'),
      ...row('sentText', 344, s.sentText, 'switches sent', 'message', 'sentText'),
      ...row('readText', 366, s.readText, 'switches read back', 'plain', 'readText'),
    ];
  },
  caption(s) {
    if (s.phase === 'placed') return `Switch ${s.index} is ${s.bit}. Its mark starts at ${s.at}.`;
    if (s.phase === 'nudged') return `A nudge of ${s.nudge} moves the mark to ${s.at}.`;
    const verdict = s.read === s.bit ? 'Right.' : 'Wrong, because the nudge was more than a quarter of the ring.';
    if (s.index > 1 && s.index < s.total) return `Switch ${s.index} is ${s.bit}. Nudged by ${s.nudge} to ${s.at}, it is read as ${s.read}.` + ' ' + verdict;
    return `${s.at} is nearer where ${s.read} sits, so it is read as ${s.read}. ` + verdict;
  },
  check: {
    label: 'Nudge and read',
    fields: [
      { name: 'bit', label: 'Switch, 0 or 1', value: '1' },
      { name: 'nudge', label: 'Nudge', value: '-700' },
    ],
    run(v) {
      const [bit, nudge] = [Number(v.bit), Number(v.nudge)];
      if ((bit !== 0 && bit !== 1) || !Number.isInteger(nudge) || Math.abs(nudge) > Q) return `Use switch 0 or 1 and a whole nudge up to ${Q} either way.`;
      const at = onRing(place(bit, Q) + nudge, Q);
      return `The mark lands on ${at} and is read as ${read(at, Q)}. ` + (read(at, Q) === bit ? 'Right.' : 'Wrong.');
    },
  },
};

type Spot = [bigint, bigint];
interface CurveStep {
  part: number;
  kind: 'points' | 'pick' | 'line' | 'third' | 'mirror' | 'straight' | 'empty' | 'again';
  p: bigint;
  points: Spot[];
  count: number;
  a: Spot | null;
  b: Spot | null;
  /** How the line moves for each place to the right: up when positive, down when negative. */
  climb: bigint;
  line: Spot[];
  third: Spot | null;
  sum: Spot | null;
  /** The start point added to itself 1, 2, 3 ... times. */
  walk: Spot[];
}

const CELL = 20;
const gx = (x: bigint) => 60 + Number(x) * CELL;
const gy = (y: bigint) => 350 - Number(y) * CELL;
const spot = ([x, y]: Spot) => ({ x: gx(x), y: gy(y) });
const said = (q: Spot | null) => (q ? `${q[0]} across, ${q[1]} up` : 'the empty point');

export const mathsCurve: Scene<CurveStep> = {
  id: 'maths-curve',
  title: 'Adding two points on a curve',
  intro: ['maths.curve.goal'],
  notes: ['maths.curve.picture', 'maths.curve.used'],
  view: [480, 440],
  parts: [
    { title: 'The points', say: 'maths.curve.points' },
    { title: 'Add two points', say: 'maths.curve.line' },
    { title: 'Add a point to itself', say: 'maths.curve.double' },
    { title: 'The empty point', say: 'maths.curve.empty' },
    { title: 'Add again and again', say: 'maths.curve.again' },
  ],
  partOf: (s) => s.part,
  trace() {
    const C = LESSON_CURVE;
    const points = curvePoints(C);
    const blank: CurveStep = { part: 0, kind: 'points', p: C.p, points, count: points.length, a: null, b: null, climb: 0n, line: [], third: null, sum: null, walk: [] };
    const steps = [blank];
    const [one, two] = multiples(C, LESSON_START, 2) as Spot[];
    for (const [part, a, b] of [[1, one, two], [2, one, one]] as const) {
      const r = lineAdd(C, a, b)!;
      const base = { ...blank, part, a, b, climb: r.slope > C.p / 2n ? r.slope - C.p : r.slope };
      steps.push({ ...base, kind: 'pick' });
      // The last place on the line is the third curve point.
      for (let n = 2; n < r.line.length; n++) steps.push({ ...base, kind: 'line', line: r.line.slice(0, n) });
      steps.push({ ...base, kind: 'third', line: r.line, third: r.third });
      steps.push({ ...base, kind: 'mirror', line: r.line, third: r.third, sum: r.sum });
    }
    const mirrored: Spot = [one[0], C.p - one[1]];
    if (lineAdd(C, one, mirrored) !== null) throw new Error('a point and its mirror image have no third point');
    steps.push({ ...blank, part: 3, kind: 'straight', a: one, b: mirrored }, { ...blank, part: 3, kind: 'empty', a: one, b: mirrored });
    const walk = multiples(C, LESSON_START, 7) as Spot[];
    for (let n = 1; n <= walk.length; n++) steps.push({ ...blank, part: 4, kind: 'again', walk: walk.slice(0, n) });
    return steps;
  },
  draw(s) {
    const size = Number(s.p);
    const text = (key: string, x: number, y: number, t: string | number, role: Role = 'plain', weight = 400): El => ({ key, tag: 'text', role, x, y, text: t, a: { 'font-size': 14, 'font-weight': weight } });
    const out: El[] = [
      { key: 'frame', tag: 'rect', role: 'plain', x: gx(0n) - 12, y: gy(s.p - 1n) - 12, a: { width: (size - 1) * CELL + 24, height: (size - 1) * CELL + 24 } },
      // The mirror line: half way up, so every point has a partner as far on the other side.
      { key: 'fold', tag: 'line', role: 'plain', a: { x1: gx(0n) - 12, x2: gx(s.p - 1n) + 12, y1: gy(s.p) + (size / 2) * CELL, y2: gy(s.p) + (size / 2) * CELL, 'stroke-dasharray': '2 6' } },
      text('fold-label', 398, gy(s.p) + (size / 2) * CELL + 5, 'mirror'),
    ];
    for (const v of [0n, 5n, 10n, 15n]) {
      out.push({ key: `across${v}`, tag: 'text', role: 'plain', x: gx(v), y: 380, text: String(v), a: { 'font-size': 12, 'text-anchor': 'middle' } });
      out.push({ key: `up${v}`, tag: 'text', role: 'plain', x: 40, y: gy(v) + 4, text: String(v), a: { 'font-size': 12, 'text-anchor': 'end' } });
    }
    out.push(...s.points.map((q): El => ({ key: `pt${q}`, tag: 'circle', role: 'plain', ...spot(q), a: { r: 6 }, n: 'count' })));
    // The line: a dash for each move one place to the right. A move off the bottom or top is drawn leaving and coming back.
    s.line.slice(1).forEach((to, i) => {
      const from = s.line[i];
      const wraps = to[1] - from[1] !== s.climb;
      const [f, t] = [spot(from), spot(to)];
      const rise = Number(s.climb) * CELL;
      out.push({ key: `line${i}`, tag: 'line', role: 'plain', a: wraps ? { x1: f.x, y1: f.y, x2: f.x + ((gy(0n) + 12 - f.y) / -rise) * CELL, y2: gy(0n) + 12 } : { x1: f.x, y1: f.y, x2: t.x, y2: t.y } });
      if (wraps) out.push({ key: `line${i}-in`, tag: 'line', role: 'plain', a: { x1: t.x - ((t.y - gy(s.p - 1n) + 12) / -rise) * CELL, y1: gy(s.p - 1n) - 12, x2: t.x, y2: t.y } });
      out.push({ key: `on-line${i}`, tag: 'circle', role: 'working', ...t, a: { r: 3 } });
    });
    if (s.kind === 'straight' || s.kind === 'empty') out.push({ key: 'up', tag: 'line', role: 'plain', a: { x1: gx(s.a![0]), x2: gx(s.a![0]), y1: gy(0n) + 12, y2: gy(s.p - 1n) - 12 } });
    if (s.sum && s.third) out.push({ key: 'flip', tag: 'line', role: 'public', a: { x1: gx(s.third[0]), x2: gx(s.sum[0]), y1: gy(s.third[1]), y2: gy(s.sum[1]), 'stroke-dasharray': '4 4' } });
    const same = String(s.a) === String(s.b);
    if (s.a) out.push({ key: 'a', tag: 'circle', role: 'public', ...spot(s.a), a: { r: 7 } }, text('a-label', gx(s.a[0]) - 52, gy(s.a[1]) + 22, 'first', 'public'));
    if (s.b && !same) out.push({ key: 'b', tag: 'circle', role: 'public', ...spot(s.b), a: { r: 7 } }, text('b-label', gx(s.b[0]) + 14, gy(s.b[1]) + 5, 'second', 'public'));
    if (s.third) out.push({ key: 'third', tag: 'circle', role: 'working', ...spot(s.third), a: { r: 7 } }, text('third-label', gx(s.third[0]) + 14, gy(s.third[1]) + 5, 'third'));
    if (s.sum) out.push({ key: 'cursor-sum', tag: 'circle', role: 'plain', ...spot(s.sum), a: { r: 12 } }, { key: 'sum', tag: 'circle', role: 'public', ...spot(s.sum), a: { r: 7 } }, text('sum-label', gx(s.sum[0]) + 18, gy(s.sum[1]) + 5, 'the sum', 'public', 700));
    s.walk.forEach((q, i) => {
      const newest = i === s.walk.length - 1;
      out.push({ key: `walk${i}`, tag: 'circle', role: 'public', ...spot(q), a: { r: 7, opacity: newest ? 1 : 0.4 } }, text(`walk${i}-count`, gx(q[0]) + 11, gy(q[1]) - 6, i + 1, 'public', newest ? 700 : 400));
    });
    out.push(text('across-label', 330, 402, 'across'), text('up-label', 16, 24, 'up'));
    return out;
  },
  caption(s) {
    const way = s.climb < 0n ? 'down' : 'up';
    const far = s.climb < 0n ? -s.climb : s.climb;
    const same = String(s.a) === String(s.b);
    switch (s.kind) {
      case 'points':
        return `${s.count} points. Each has a partner straight above or below it, across the mirror line.`;
      case 'pick':
        return same ? `Start from one point. Its own line goes 1 right, ${far} ${way}.` : `Pick two points. From the first to the second is 1 right, ${far} ${way}.`;
      case 'line':
        return `Keep going: 1 right, ${far} ${way}. No new point of the curve here yet.`;
      case 'third':
        return `The line meets the curve again at ${said(s.third)}.`;
      case 'mirror':
        return `Cross the mirror line to the partner, ${said(s.sum)}. That is the sum.`;
      case 'straight':
        return 'These two are partners. The line through them goes straight up.';
      case 'empty':
        return 'It meets no third point, so the sum is the empty point.';
      case 'again':
        return s.walk.length === 1 ? `The start point, counted once: ${said(s.walk[0])}.` : `Add the start point again: ${s.walk.length} times is ${said(s.walk[s.walk.length - 1])}.`;
    }
  },
  check: {
    label: 'Add the start point',
    fields: [{ name: 'times', label: 'Times, 1 to 40', value: '18' }],
    run(v) {
      if (!/^\d+$/.test(v.times) || +v.times < 1 || +v.times > 40) return 'Use a whole number from 1 to 40.';
      const end = multiples(LESSON_CURVE, LESSON_START, +v.times).at(-1)!;
      return end ? `${v.times} times the start point is ${said(end)}.` : `${v.times} times the start point is the empty point.`;
    },
  },
};

/** Two inputs side by side, as rows of eight switches worked on in the same way. */
interface MixRow {
  label: string;
  one: number[];
  two: number[];
  differ: number;
}
interface MixStep {
  part: number;
  rows: MixRow[];
  /** Switches that differ in the newest row, or among all 256 in the full run. */
  differ: number;
  /** The full run: rounds done and where the two runs differ, eight words of 32 switches. */
  round: number | null;
  grid: number[];
}

const mixRow = (label: string, one: number, two: number): MixRow => ({ label, one: bitsOf(one), two: bitsOf(two), differ: bitsOf(one ^ two).filter(Boolean).length });
const MIX_TEXT = 'crypto in motion';
const MIX_ROUNDS = [1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64];
const wordBits = (ws: number[]) => ws.flatMap((w) => Array.from({ length: 32 }, (_, i) => (w >>> (31 - i)) & 1));

/** Where the words of two SHA-256 runs differ after each round, for a text and the same text with one switch flipped. */
export function mixRun(text: Uint8Array, at: number): number[][] {
  const [a, b] = [text, flipSwitch(text, at)].map((t) => sha256Rounds(t).rounds);
  return a.map((r, i) => wordBits(r.s.map((w, j) => (w ^ b[i].s[j]) >>> 0)));
}

export const mathsMixing: Scene<MixStep> = {
  id: 'maths-mixing',
  title: 'How a hash mixes',
  intro: ['maths.mixing.goal'],
  notes: ['maths.mixing.used'],
  view: [480, 330],
  parts: [
    { title: 'Add', say: 'maths.mixing.add' },
    { title: 'Turn and flip', say: 'maths.mixing.turn' },
    { title: 'Repeat', say: 'maths.mixing.repeat' },
  ],
  partOf: (s) => s.part,
  trace() {
    const steps: MixStep[] = [];
    const build = (part: number, rows: MixRow[]) => rows.forEach((_, i) => steps.push({ part, rows: rows.slice(0, i + 1), differ: rows[i].differ, round: null, grid: [] }));
    const [a, b] = [62, 63];
    build(0, [mixRow('start', a, b), mixRow('add 1', a + 1, b + 1)]);
    const [c, d] = [0b01100100, 0b01101100];
    const stir = (x: number) => x ^ turn(x, 2) ^ turn(x, 5);
    build(1, [mixRow('start', c, d), mixRow('turned by 2', turn(c, 2), turn(d, 2)), mixRow('turned by 5', turn(c, 5), turn(d, 5)), mixRow('flip together', stir(c), stir(d))]);
    const run = mixRun(utf8(MIX_TEXT), 7);
    for (const round of MIX_ROUNDS) steps.push({ part: 2, rows: [], round, grid: run[round - 1], differ: run[round - 1].filter(Boolean).length });
    return steps;
  },
  draw(s) {
    const text = (key: string, x: number, y: number, t: string | number, a: Record<string, string | number> = {}, k?: string): El => ({ key, tag: 'text', role: 'plain', x, y, text: t, k, a: { 'font-size': 14, ...a } });
    const out: El[] = [];
    if (s.round !== null) {
      const [x0, y0, cell] = [48, 48, 12];
      out.push(text('grid-label', x0, 34, 'filled where the two runs differ'), { key: 'grid-box', tag: 'rect', role: 'plain', x: x0, y: y0, a: { width: 32 * cell, height: 8 * 2 * cell } });
      s.grid.forEach((v, i) => {
        const [x, y] = [x0 + (i % 32) * cell, y0 + Math.floor(i / 32) * 2 * cell];
        if (i % 32 === 0) out.push(text(`word${i / 32}`, 28, y + 17, i / 32 + 1));
        if (v) out.push({ key: `d${i}`, tag: 'rect', role: 'working', x: x + 1, y: y + 1, a: { width: cell - 2, height: 2 * cell - 2 }, n: 'differ' });
      });
      out.push(text('round-label', x0, 270, 'rounds done'), text('round', x0 + 250, 270, s.round, { 'font-weight': 700 }, 'round'));
      out.push(text('differ-label', x0, 296, 'switches that differ, of 256'), text('differ', x0 + 250, 296, s.differ, { 'font-weight': 700 }, 'differ'));
      return out;
    }
    const cell = 20;
    const [left, right] = [126, 304];
    out.push(text('one', left, 30, 'input one', { 'font-weight': 700 }), text('two', right, 30, 'input two', { 'font-weight': 700 }));
    s.rows.forEach((r, i) => {
      const y = 48 + i * 48;
      out.push(text(`label${i}`, 8, y + 15, r.label));
      for (const [side, x0, row] of [['one', left, r.one], ['two', right, r.two]] as const)
        row.forEach((v, b) => {
          const changed = r.one[b] !== r.two[b];
          out.push({ key: `${side}${i}-${b}`, tag: 'rect', role: v ? 'working' : 'plain', x: x0 + b * cell, y, a: { width: cell - 3, height: cell - 3 } });
          if (changed) out.push({ key: `cursor-${side}${i}-${b}`, tag: 'rect', role: 'plain', x: x0 + b * cell - 3, y: y - 3, a: { width: cell + 3, height: cell + 3 } });
        });
    });
    const y = 48 + s.rows.length * 48 + 18;
    out.push(text('differ', left, y, s.differ, { 'font-weight': 700 }, 'differ'), text('differ-label', left + 20, y, s.differ === 1 ? 'switch differs, outlined' : 'switches differ, outlined'));
    return out;
  },
  caption(s) {
    if (s.round !== null) return `After ${count(s.round, 'round')} of SHA-256, ${s.differ} of 256 switches differ.`;
    const last = s.rows.at(-1)!;
    if (s.rows.length === 1) return `Two inputs, the same but for ${count(s.differ, 'switch', 'switches')}.`;
    if (s.part === 0) return `Add 1 to both. The carry runs along input two, and ${last.differ} switches differ.`;
    if (s.rows.length < 4) return `A copy, ${last.label} places to the right. The odd switch moved with it.`;
    return `Flip the three rows together. One odd switch has become ${last.differ}.`;
  },
  check: {
    label: 'Mix your own text',
    fields: [
      { name: 'text', label: 'Your text', value: MIX_TEXT },
      { name: 'round', label: 'Rounds', value: '10' },
    ],
    run(v) {
      const text = utf8(v.text);
      if (!text.length || text.length > 50) return 'Use from 1 to 50 characters.';
      if (!/^\d+$/.test(v.round) || +v.round < 1 || +v.round > 64) return 'Use from 1 to 64 rounds.';
      const differ = mixRun(text, 7)[+v.round - 1].filter(Boolean).length;
      return `One switch flipped: ${differ} of 256 differ after ${count(+v.round, 'round')}.`;
    },
  },
};
