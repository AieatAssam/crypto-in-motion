import { add, centred, half, leftoverNoise, mul, pkeDecrypt, pkeEncrypt, pkeKeygen, sampleToy, sub, type Ring } from '../crypto/mlkem';
import { quiet, type El, type Role, type Scene } from '../engine/scene';

// Shared setup: one number per slot on a clock of 97 positions.
// This seed gives small numbers that are all nonzero and a leftover of 5, so every nudge shows.
const R: Ring = { n: 1, q: 97 };
const D = sampleToy(R, 2, 2, 'page 287');
const T = pkeKeygen(R, D.A, D.s, D.e);
const BIT = 1;
const C = pkeEncrypt(R, D.A, T, D.r, D.e1, D.e2, [BIT]);
const OPEN = pkeDecrypt(R, D.s, C.u, C.v);
const Q4 = Math.floor(R.q / 4);
const small = (p: number[]) => centred(p[0], R.q);

// ---------- Shared drawing ----------

const W = 440;
const LABEL = 15;
const VALUE = 18;
const BIG = 20;
const MONO = 0.6; // width of one monospace character, in font sizes
const THICK = { style: 'stroke-width: 6px' };

interface Clock {
  cx: number;
  cy: number;
  r: number;
}
const round = (x: number) => Math.round(x * 10) / 10;
/** A point at clock position v (0 at the top, clockwise), `out` units outside the rim. */
function rim(c: Clock, v: number, out = 0): [number, number] {
  const a = (2 * Math.PI * v) / R.q;
  return [round(c.cx + (c.r + out) * Math.sin(a)), round(c.cy - (c.r + out) * Math.cos(a))];
}
/** Path along the rim from position `from`, `by` positions (positive is clockwise), `out` units outside. */
function arc(c: Clock, from: number, by: number, out: number): string {
  const [x1, y1] = rim(c, from, out);
  const [x2, y2] = rim(c, from + by, out);
  const big = Math.abs(by) > R.q / 2 ? 1 : 0;
  const radius = c.r + out;
  return ['M', x1, y1, 'A', radius, radius, 0, big, by > 0 ? 1 : 0, x2, y2].join(' ');
}
/** The dial: rim, one tick per position (counted by `q`), and 0 at the top. */
function dial(c: Clock): El[] {
  const ticks = Array.from({ length: R.q }, (_, i): El => {
    const [x1, y1] = rim(c, i);
    const [x2, y2] = rim(c, i, i === 0 ? -18 : -8);
    return { key: `tick${i}`, tag: 'line', role: 'plain', n: 'q', a: { x1, y1, x2, y2 } };
  });
  const [zx, zy] = rim(c, 0, -32);
  return [{ key: 'face', tag: 'circle', role: 'plain', x: c.cx, y: c.cy, a: { r: c.r } }, ...ticks, txt('zero', zx, zy + 6, 0, 'plain', 'top', LABEL, 'middle')];
}
/** The hand: a spoke from the centre and a marker on the rim that slides to the new total, optionally with its value outside. */
function hand(c: Clock, v: number, role: Role, label = true): El[] {
  const [x, y] = rim(c, v);
  const [tx, ty] = rim(c, v, 34);
  return [
    { key: 'spoke', tag: 'line', role: 'plain', a: { x1: c.cx, y1: c.cy, x2: x, y2: y } },
    { key: 'tip', tag: 'circle', role, x, y, a: { r: 9 } },
    ...(label ? [txt('tip-value', tx, ty + 6, v, 'plain', 'total', VALUE, 'middle')] : []),
  ];
}
/** The move made by this step, drawn along the rim from the previous total. */
function move(c: Clock, from: number, by: number, role: Role, out = 10): El[] {
  return by === 0 ? [] : [{ key: 'move', tag: 'path', role, a: { d: arc(c, from, by, out), ...THICK } }];
}
/** Earlier moves towards the same total, drawn thin, so the whole sum stays in view. */
function trail<S extends { from: number; by: number }>(c: Clock, earlier: S[], role: (t: S) => Role): El[] {
  return earlier.filter((t) => t.by !== 0).map((t, j): El => ({ key: `trail${j}`, tag: 'path', role: role(t), a: { d: arc(c, t.from, t.by, 10) } }));
}
/** A text element. `k` ties the text to a trace field. */
function txt(key: string, x: number, y: number, text: string | number, role: Role = 'plain', k?: string, size = LABEL, anchor?: 'middle' | 'end'): El {
  return { key, tag: 'text', role, x, y, text, k, a: { 'font-size': size, ...(anchor ? { 'text-anchor': anchor } : {}) } };
}
type Piece = [text: string | number, role?: Role, k?: string];
/** Words and numbers in a row, left to right, spaced by monospace width. */
function line(key: string, x: number, y: number, size: number, parts: Piece[]): El[] {
  let at = x;
  return parts.map(([t, role = 'plain', k], i) => {
    const el = txt(`${key}-${i}`, at, y, t, role, k, size);
    at += (String(t).length + 1) * size * MONO;
    return el;
  });
}
/** A box that slides to the number in use at this step. */
function focus(key: string, x: number, y: number, chars: number): El {
  return { key, tag: 'rect', role: 'plain', x: x - 5, y: y - VALUE, a: { width: chars * VALUE * MONO + 10, height: VALUE + 8 } };
}
/** "clock of 97 positions", with the number tied to the trace. */
const clockSize = (y: number, s: { q: number; top: number }) => line('size', 12, y, LABEL, [['clock of'], [s.q, 'plain', 'q'], ['positions,'], [s.top, 'plain', 'top'], ['at the top']]);
/** How a move reads in words: "7 back", "9 forward". */
const way = (by: number) => (by < 0 ? 'back' : 'forward');
/** The bottom lines: what this step adds, and where the hand goes. */
function moveLine(y: number, by: number, total: number): El[] {
  if (by === 0) return line('went', 12, y, BIG, [['hand stays at'], [total, 'plain', 'total']]);
  return line('went', 12, y, BIG, [['hand moves'], [Math.abs(by), 'plain', 'size'], [way(by) + ', to'], [total, 'plain', 'total']]);
}

/** The hand going from one total to the next, the short way round: `by` positions, `size` without the sign. */
function moved(from: number, total: number) {
  const by = centred(total - from, R.q);
  return { from, by, size: Math.abs(by), total };
}

// ---------- Scene 1: a public key with errors mixed in ----------

interface KeyStep {
  kind: 'start' | 'multiply' | 'error';
  q: number;
  /** The position at the top of the clock. */
  top: number;
  row: number;
  term: number;
  a00: number;
  a01: number;
  a10: number;
  a11: number;
  s0: number;
  s1: number;
  err0: number;
  err1: number;
  /** The public number and the secret (or error) used at this step. */
  grid: number | null;
  mine: number | null;
  /** Their plain product, before wrapping round the clock. */
  product: number | null;
  from: number;
  by: number;
  size: number;
  total: number;
  key0: number | null;
  key1: number | null;
}

export const mlkemKey: Scene<KeyStep> = {
  id: 'mlkem-key',
  title: 'A public key with errors mixed in',
  intro: ['mlkem.key.goal'],
  notes: ['quantum.mlkem', 'mlkem.key.hard', 'mlkem.size'],
  view: [W, 698],
  parts: [
    { title: 'What the receiver has', say: 'mlkem.key.has' },
    { title: 'First row', say: 'mlkem.key.mix' },
    { title: 'Second row', say: 'mlkem.key.row' },
  ],
  partOf: (s) => (s.kind === 'start' ? 0 : s.row + 1),
  trace() {
    const fixed = {
      q: R.q, top: 0,
      a00: D.A[0][0][0],
      a01: D.A[0][1][0],
      a10: D.A[1][0][0],
      a11: D.A[1][1][0],
      s0: small(D.s[0]),
      s1: small(D.s[1]),
      err0: small(D.e[0]),
      err1: small(D.e[1]),
    };
    const steps: KeyStep[] = [{ ...fixed, kind: 'start', row: 0, term: 0, grid: null, mine: null, product: null, from: 0, by: 0, size: 0, total: 0, key0: null, key1: null }];
    const done: (number | null)[] = [null, null];
    for (let row = 0; row < 2; row++) {
      let total = 0;
      for (let j = 0; j < 2; j++) {
        const grid = D.A[row][j][0];
        const mine = small(D.s[j]);
        const m = moved(total, add(R, [total], mul(R, D.A[row][j], D.s[j]))[0]);
        total = m.total;
        steps.push({ ...fixed, ...m, kind: 'multiply', row, term: j, grid, mine, product: grid * mine, key0: done[0], key1: done[1] });
      }
      const m = moved(total, add(R, [total], D.e[row])[0]);
      total = m.total;
      if (total !== T[row][0]) throw new Error(`row ${row}: total ${total} is not the public key number ${T[row][0]}`);
      done[row] = total;
      steps.push({ ...fixed, ...m, kind: 'error', row, term: 2, grid: null, mine: small(D.e[row]), product: null, key0: done[0], key1: done[1] });
    }
    return steps;
  },
  draw(s, i, all) {
    const c: Clock = { cx: W / 2, cy: 406, r: 170 };
    const col = [300, 360];
    const rowY = [30, 56];
    const els: El[] = [
      txt('lab-grid', 12, rowY[0], 'public key: grid,'),
      txt('lab-grid2', 12, rowY[1], 'anyone can see it'),
      // A row of the grid that is not being multiplied steps back.
      ...quiet([txt('a00', col[0], rowY[0], s.a00, 'public', 'a00', VALUE), txt('a01', col[1], rowY[0], s.a01, 'public', 'a01', VALUE)], s.kind === 'start' || s.row === 0),
      ...quiet([txt('a10', col[0], rowY[1], s.a10, 'public', 'a10', VALUE), txt('a11', col[1], rowY[1], s.a11, 'public', 'a11', VALUE)], s.kind === 'start' || s.row === 1),
      txt('lab-secret', 12, 90, 'secret numbers, kept'),
      txt('s0', col[0], 90, s.s0, 'secret', 's0', VALUE),
      txt('s1', col[1], 90, s.s1, 'secret', 's1', VALUE),
      txt('lab-err', 12, 116, 'secret small errors'),
      txt('err0', col[0], 116, s.err0, 'noise', 'err0', VALUE),
      txt('err1', col[1], 116, s.err1, 'noise', 'err1', VALUE),
      ...clockSize(186, s),
      ...dial(c),
    ];
    if (s.kind !== 'start') els.push(txt('lab-key', 12, 150, 'public key: totals'));
    if (s.key0 !== null) els.push(txt('key0', col[0], 150, s.key0, 'public', 'key0', VALUE));
    if (s.key1 !== null) els.push(txt('key1', col[1], 150, s.key1, 'public', 'key1', VALUE));
    if (s.kind === 'multiply') {
      els.push(focus('focus-a', col[s.term], rowY[s.row], String(s.grid).length), focus('focus-b', col[s.term], 90, String(s.mine).length));
      els.push(...line('did', 12, 652, BIG, [['row ' + (s.row + 1) + ':'], [s.grid!, 'public', 'grid'], ['times'], [s.mine!, 'secret', 'mine'], ['is'], [s.product!, 'plain', 'product']]));
    } else if (s.kind === 'error') {
      els.push(focus('focus-b', col[s.row], 116, String(s.mine).length));
      els.push(...line('did', 12, 652, BIG, [['row ' + (s.row + 1) + ': add error'], [s.mine!, 'noise', 'mine']]));
    } else els.push(...line('did', 12, 652, BIG, [['each row starts at'], [s.total, 'plain', 'total']]));
    if (s.kind !== 'start') els.push(...moveLine(684, s.by, s.total));
    const roleOf = (t: KeyStep): Role => (t.kind === 'error' ? 'noise' : 'public');
    els.push(...trail(c, all.slice(0, i).filter((t) => t.row === s.row && t.kind !== 'start'), roleOf));
    els.push(...move(c, s.from, s.by, roleOf(s)));
    els.push(...hand(c, s.total, roleOf(s), s.kind !== 'start'));
    return els;
  },
  caption(s) {
    if (s.kind === 'start') return 'Each row of the grid, times the secret, plus an error, gives one public number.';
    if (s.kind === 'multiply') return `Row ${s.row + 1}: ${s.grid} times secret ${s.mine} is ${s.product}.` + ` On a clock of ${s.q} that is ${s.size} ${way(s.by)}.`;
    return `Row ${s.row + 1}: the error nudges the hand to ${s.total}. That number is published.`;
  },
  check: {
    label: 'Draw fresh numbers',
    fields: [{ name: 'seed', label: 'Any word', value: 'hello' }],
    run(v) {
      const seed = String(v.seed ?? '').trim().slice(0, 40);
      if (!seed) return 'Type a word first.';
      const d = sampleToy(R, 2, 2, seed);
      const t = pkeKeygen(R, d.A, d.s, d.e);
      const grid = `Public grid ${d.A[0][0][0]} ${d.A[0][1][0]}, ${d.A[1][0][0]} ${d.A[1][1][0]}. `;
      const secret = `Secret ${small(d.s[0])} ${small(d.s[1])}, errors ${small(d.e[0])} ${small(d.e[1])}. `;
      return grid + secret + `Public key ${t[0][0]} ${t[1][0]}.`;
    },
  },
};

// ---------- Scene 2: sending one choice as half a turn ----------

interface SendStep {
  part: 'first' | 'second';
  kind: 'multiply' | 'error' | 'message';
  q: number;
  /** The position at the top of the clock. */
  top: number;
  col: number;
  term: number;
  a00: number;
  a01: number;
  a10: number;
  a11: number;
  key0: number;
  key1: number;
  mine0: number;
  mine1: number;
  firstErr0: number;
  firstErr1: number;
  secondErr: number;
  word: string;
  halfTurn: number;
  /** The public number and the sender's number (or error) used at this step. */
  grid: number | null;
  mine: number | null;
  product: number | null;
  from: number;
  by: number;
  size: number;
  total: number;
  first0: number | null;
  first1: number | null;
  second: number | null;
}

export const mlkemSend: Scene<SendStep> = {
  id: 'mlkem-send',
  title: 'Sending one choice as half a turn',
  intro: ['mlkem.send.half'],
  view: [W, 796],
  parts: [
    { title: 'The first part', say: 'mlkem.send.first' },
    { title: 'The second part', say: 'mlkem.send.second' },
    { title: 'Add the choice', say: 'mlkem.send.choice' },
  ],
  partOf: (s) => (s.part === 'first' ? 0 : s.kind === 'message' ? 2 : 1),
  trace() {
    const fixed = {
      q: R.q, top: 0,
      a00: D.A[0][0][0],
      a01: D.A[0][1][0],
      a10: D.A[1][0][0],
      a11: D.A[1][1][0],
      key0: T[0][0],
      key1: T[1][0],
      mine0: small(D.r[0]),
      mine1: small(D.r[1]),
      firstErr0: small(D.e1[0]),
      firstErr1: small(D.e1[1]),
      secondErr: small(D.e2),
      word: BIT === 1 ? 'on' : 'off',
      halfTurn: half(R),
    };
    const steps: SendStep[] = [];
    const first: (number | null)[] = [null, null];
    const plus = (total: number, p: number[]) => moved(total, add(R, [total], p)[0]);
    for (let i = 0; i < 2; i++) {
      let total = 0;
      for (let j = 0; j < 2; j++) {
        // The sender uses the grid by columns: column i, row j.
        const grid = D.A[j][i][0];
        const mine = small(D.r[j]);
        const m = plus(total, mul(R, D.A[j][i], D.r[j]));
        total = m.total;
        steps.push({ ...fixed, ...m, part: 'first', kind: 'multiply', col: i, term: j, grid, mine, product: grid * mine, first0: first[0], first1: first[1], second: null });
      }
      const m = plus(total, D.e1[i]);
      total = m.total;
      if (total !== C.u[i][0]) throw new Error(`first part ${i}: total ${total} is not ${C.u[i][0]}`);
      first[i] = total;
      steps.push({ ...fixed, ...m, part: 'first', kind: 'error', col: i, term: 2, grid: null, mine: small(D.e1[i]), product: null, first0: first[0], first1: first[1], second: null });
    }
    let total = 0;
    for (let j = 0; j < 2; j++) {
      const grid = T[j][0];
      const mine = small(D.r[j]);
      const m = plus(total, mul(R, T[j], D.r[j]));
      total = m.total;
      steps.push({ ...fixed, ...m, part: 'second', kind: 'multiply', col: 0, term: j, grid, mine, product: grid * mine, first0: first[0], first1: first[1], second: null });
    }
    const e = plus(total, D.e2);
    total = e.total;
    steps.push({ ...fixed, ...e, part: 'second', kind: 'error', col: 0, term: 2, grid: null, mine: small(D.e2), product: null, first0: first[0], first1: first[1], second: null });
    // The message: half a turn, always clockwise.
    const from = total;
    total = add(R, [total], [half(R) * BIT])[0];
    if (total !== C.v[0]) throw new Error(`second part: total ${total} is not ${C.v[0]}`);
    const by = half(R) * BIT;
    steps.push({ ...fixed, from, by, size: by, total, part: 'second', kind: 'message', col: 0, term: 3, grid: null, mine: null, product: null, first0: first[0], first1: first[1], second: total });
    return steps;
  },
  draw(s, i, all) {
    const c: Clock = { cx: W / 2, cy: 480, r: 170 };
    const col = [320, 380];
    const [first, second, choice] = [s.part === 'first', s.part === 'second' && s.kind !== 'message', s.kind === 'message'];
    const els: El[] = [
      ...quiet(
        [
          txt('lab-grid', 12, 28, 'public key: grid'),
          txt('a00', col[0], 28, s.a00, 'public', 'a00', VALUE),
          txt('a01', col[1], 28, s.a01, 'public', 'a01', VALUE),
          txt('a10', col[0], 52, s.a10, 'public', 'a10', VALUE),
          txt('a11', col[1], 52, s.a11, 'public', 'a11', VALUE),
          txt('lab-err1', 12, 130, 'secret errors, first part'),
          txt('firstErr0', col[0], 130, s.firstErr0, 'noise', 'firstErr0', VALUE),
          txt('firstErr1', col[1], 130, s.firstErr1, 'noise', 'firstErr1', VALUE),
        ],
        first,
      ),
      ...quiet(
        [
          txt('lab-key', 12, 78, 'public key: totals'),
          txt('key0', col[0], 78, s.key0, 'public', 'key0', VALUE),
          txt('key1', col[1], 78, s.key1, 'public', 'key1', VALUE),
          txt('lab-err2', 12, 154, 'secret error, second part'),
          txt('secondErr', col[0], 154, s.secondErr, 'noise', 'secondErr', VALUE),
        ],
        second,
      ),
      ...quiet(
        [
          txt('lab-mine', 12, 106, "sender's secret numbers"),
          txt('mine0', col[0], 106, s.mine0, 'secret', 'mine0', VALUE),
          txt('mine1', col[1], 106, s.mine1, 'secret', 'mine1', VALUE),
        ],
        !choice,
      ),
      ...quiet([txt('lab-word', 12, 178, 'secret choice to send'), txt('word', col[0], 178, s.word, 'message', 'word', VALUE)], choice),
      txt('lab-first', 12, 206, 'sent in public: first part'),
      ...quiet([txt('lab-second', 12, 230, 'sent in public: second part')], !first),
      ...clockSize(260, s),
      ...dial(c),
    ];
    if (s.first0 !== null) els.push(txt('first0', col[0], 206, s.first0, 'public', 'first0', VALUE));
    if (s.first1 !== null) els.push(txt('first1', col[1], 206, s.first1, 'public', 'first1', VALUE));
    if (s.second !== null) els.push(txt('second', col[0], 230, s.second, 'public', 'second', VALUE));
    const which = s.part === 'first' ? `first part, number ${s.col + 1}` : 'second part';
    if (s.kind === 'multiply') {
      // First part: a column of the grid. Second part: the public key.
      const [gx, gy] = s.part === 'first' ? [col[s.col], [28, 52][s.term]] : [col[s.term], 78];
      els.push(focus('focus-a', gx, gy, String(s.grid).length), focus('focus-b', col[s.term], 106, String(s.mine).length));
      els.push(txt('which', 12, 720, which));
      els.push(...line('did', 12, 750, BIG, [[s.grid!, 'public', 'grid'], ['times'], [s.mine!, 'secret', 'mine'], ['is'], [s.product!, 'plain', 'product']]));
    } else if (s.kind === 'error') {
      const [ex, ey] = s.part === 'first' ? [col[s.col], 130] : [col[0], 154];
      els.push(focus('focus-b', ex, ey, String(s.mine).length));
      els.push(txt('which', 12, 720, which));
      els.push(...line('did', 12, 750, BIG, [['add error'], [s.mine!, 'noise', 'mine']]));
    } else {
      els.push(focus('focus-b', col[0], 178, s.word.length));
      els.push(txt('which', 12, 720, `second part, the choice is ${s.word}`));
      els.push(...line('did', 12, 750, BIG, [['add'], [s.halfTurn, 'message', 'halfTurn']]));
      els.push(txt('did-note', 12 + 7 * BIG * MONO, 750, 'positions in half a turn, rounded'));
    }
    els.push(...moveLine(782, s.by, s.total));
    const roleOf = (t: SendStep): Role => (t.kind === 'message' ? 'message' : t.kind === 'error' ? 'noise' : 'public');
    els.push(...trail(c, all.slice(0, i).filter((t) => t.part === s.part && t.col === s.col), roleOf));
    els.push(...move(c, s.from, s.by, roleOf(s), s.kind === 'message' ? 20 : 10), ...hand(c, s.total, roleOf(s)));
    return els;
  },
  caption(s) {
    if (s.kind === 'multiply') return `${s.grid} times the sender's ${s.mine} is ${s.product}.` + ` On a clock of ${s.q} that is ${s.size} ${way(s.by)}.`;
    if (s.kind === 'error' && s.part === 'first') return `Number ${s.col + 1} of the first part is ${s.total}. It is sent in public.`;
    if (s.kind === 'error') return `The error nudges the second part to ${s.total}. The choice is not in yet.`;
    return `The choice is ${s.word}, so add half a turn. The second part is ${s.total}.`;
  },
  check: {
    label: 'Send a choice',
    fields: [{ name: 'choice', label: 'Choice, 0 for off or 1 for on', value: '1' }],
    run(v) {
      const bit = String(v.choice ?? '').trim();
      if (bit !== '0' && bit !== '1') return 'Choice must be 0 or 1.';
      const c = pkeEncrypt(R, D.A, T, D.r, D.e1, D.e2, [Number(bit)]);
      return `Sent in public: first part ${c.u[0][0]} ${c.u[1][0]}, second part ${c.v[0]}.`;
    },
  },
};

// ---------- Scene 3: taking away the secret's share ----------

interface OpenStep {
  kind: 'start' | 'subtract' | 'leftover' | 'read';
  q: number;
  /** The position at the top of the clock. */
  top: number;
  term: number;
  first0: number;
  first1: number;
  second: number;
  s0: number;
  s1: number;
  grid: number | null;
  mine: number | null;
  product: number | null;
  from: number;
  by: number;
  size: number;
  total: number;
  /** Where the hand would be with no errors at all: the top for off, half a turn for on. */
  bottom: number | null;
  leftover: number | null;
  quarter: number;
  answer: string | null;
  sent: string | null;
}

const onOff = (bit: number) => (bit === 1 ? 'on' : 'off');

export const mlkemOpen: Scene<OpenStep> = {
  id: 'mlkem-open',
  title: "Taking away the secret's share",
  intro: ['mlkem.open.half'],
  notes: ['mlkem.open.fail', 'mlkem.open.rate', 'mlkem.open.compress', 'mlkem.open.key'],
  view: [W, 650],
  parts: [
    { title: 'Take away the share', say: 'mlkem.open.take' },
    { title: 'Read what is left', say: 'mlkem.open.read' },
  ],
  partOf: (s) => (s.kind === 'start' || s.kind === 'subtract' ? 0 : 1),
  trace() {
    const fixed = { q: R.q, top: 0, first0: C.u[0][0], first1: C.u[1][0], second: C.v[0], s0: small(D.s[0]), s1: small(D.s[1]), quarter: Q4 };
    const none = { grid: null, mine: null, product: null, bottom: null, leftover: null, answer: null, sent: null };
    let total = C.v[0];
    const steps: OpenStep[] = [{ ...fixed, ...none, kind: 'start', term: 0, ...moved(total, total) }];
    for (let j = 0; j < 2; j++) {
      const grid = C.u[j][0];
      const mine = small(D.s[j]);
      const m = moved(total, sub(R, [total], mul(R, C.u[j], D.s[j]))[0]);
      total = m.total;
      steps.push({ ...fixed, ...none, ...m, kind: 'subtract', term: j, grid, mine, product: grid * mine });
    }
    if (total !== OPEN.w[0]) throw new Error(`after taking away: ${total} is not ${OPEN.w[0]}`);
    if (OPEN.m[0] !== BIT) throw new Error(`read ${OPEN.m[0]}, sent ${BIT}`);
    const bottom = half(R) * BIT;
    const leftover = leftoverNoise(R, D.s, D.e, D.r, D.e1, D.e2)[0];
    if (centred(total - bottom, R.q) !== leftover) throw new Error(`the hand is not ${leftover} from ${bottom}`);
    const end = { ...fixed, ...none, term: 2, bottom, leftover, ...moved(bottom, total) };
    steps.push({ ...end, kind: 'leftover' }, { ...end, kind: 'read', answer: onOff(OPEN.m[0]), sent: onOff(BIT) });
    return steps;
  },
  draw(s) {
    const c: Clock = { cx: W / 2, cy: 350, r: 170 };
    const col = [320, 380];
    const edges = [R.q / 4, (3 * R.q) / 4];
    const els: El[] = [
      txt('lab-first', 12, 30, 'received first part, public'),
      txt('first0', col[0], 30, s.first0, 'public', 'first0', VALUE),
      txt('first1', col[1], 30, s.first1, 'public', 'first1', VALUE),
      txt('lab-second', 12, 56, 'received second part, public'),
      txt('second', col[0], 56, s.second, 'public', 'second', VALUE),
      txt('lab-secret', 12, 86, 'secret numbers, kept'),
      txt('s0', col[0], 86, s.s0, 'secret', 's0', VALUE),
      txt('s1', col[1], 86, s.s1, 'secret', 's1', VALUE),
      ...clockSize(122, s),
      ...dial(c),
      // The two zones, just outside the rim, split a quarter turn either side of the top.
      { key: 'zone-off', tag: 'path', role: 'plain', a: { d: arc(c, edges[1], R.q / 2, 16), ...THICK } },
      { key: 'zone-on', tag: 'path', role: 'message', a: { d: arc(c, edges[0], R.q / 2, 16), ...THICK } },
      txt('lab-off', c.cx, c.cy - c.r - 32, 'off zone: near the top', 'plain', undefined, LABEL, 'middle'),
      txt('lab-on', c.cx, c.cy + c.r + 46, 'on zone: near the bottom', 'message', undefined, LABEL, 'middle'),
      ...edges.map((v, i): El => {
        const [x1, y1] = rim(c, v, -14);
        const [x2, y2] = rim(c, v, 30);
        return { key: `edge${i}`, tag: 'line', role: 'plain', a: { x1, y1, x2, y2 } };
      }),
      txt('lab-edge', c.cx + c.r - 12, c.cy - 30, 'quarter turn', 'plain', undefined, LABEL, 'end'),
    ];
    if (s.kind === 'start') {
      els.push(focus('focus-a', col[0], 56, String(s.second).length));
      els.push(...line('did', 12, 604, BIG, [['start from'], [s.total, 'public', 'total']]));
    }
    if (s.kind === 'subtract') {
      els.push(focus('focus-a', col[s.term], 30, String(s.grid).length), focus('focus-b', col[s.term], 86, String(s.mine).length));
      els.push(...line('did', 12, 604, BIG, [['take away'], [s.grid!, 'public', 'grid'], ['times'], [s.mine!, 'secret', 'mine']]));
      els.push(...moveLine(636, s.by, s.total));
    }
    if (s.kind === 'leftover' || s.kind === 'read') {
      // A long tick at the exact half turn (or the top), where the hand would be with no errors.
      const [bx1, by1] = rim(c, s.bottom!, -26);
      const [bx2, by2] = rim(c, s.bottom!);
      els.push({ key: 'bottom-mark', tag: 'line', role: 'plain', a: { x1: bx1, y1: by1, x2: bx2, y2: by2 } });
      els.push({ key: 'move', tag: 'path', role: 'noise', a: { d: arc(c, s.bottom!, s.leftover!, -14), ...THICK } });
      const [lx, ly] = rim(c, s.bottom! - 4, -40);
      els.push(txt('leftover-word', lx + 16, ly - 20, 'leftover', 'plain', undefined, LABEL, 'middle'), txt('leftover-mark', lx + 16, ly, s.leftover!, 'noise', 'leftover', VALUE, 'middle'));
    }
    if (s.kind === 'leftover') {
      els.push(...line('did', 12, 604, BIG, [['leftover error'], [s.leftover!, 'noise', 'leftover'], ['positions']]));
      els.push(...line('went', 12, 636, BIG, [['a quarter turn is'], [s.quarter, 'plain', 'quarter']]));
    }
    if (s.kind === 'read') {
      els.push(...line('did', 12, 604, BIG, [['in the'], [s.answer!, 'ok', 'answer'], ['zone, so read'], [s.answer!, 'ok', 'answer']]));
      els.push(...line('went', 12, 636, BIG, [['the sender chose'], [s.sent!, 'message', 'sent']]));
    }
    const role: Role = s.kind === 'read' ? 'ok' : s.kind === 'leftover' ? 'noise' : 'public';
    if (s.kind === 'subtract') els.push(...move(c, s.from, s.by, 'public', -14));
    els.push(...hand(c, s.total, role, false));
    return els;
  },
  caption(s) {
    if (s.kind === 'start') return `Start from the second part, ${s.total}. It holds the choice, hidden.`;
    if (s.kind === 'subtract' && s.by === 0) return `${s.grid} times anything is 0, so this share does not move the hand.`;
    if (s.kind === 'subtract') return `Take away ${s.grid} times secret ${s.mine}.` + ` On a clock of ${s.q} that is ${s.size} ${way(s.by)}.`;
    if (s.kind === 'leftover') return `The hand is ${s.size} positions from the bottom, inside a quarter turn.`;
    return `Read as ${s.answer}. The sender chose ${s.sent}, so the read is right.`;
  },
  check: {
    label: 'Add more error',
    fields: [
      { name: 'choice', label: 'Choice, 0 for off or 1 for on', value: '1' },
      { name: 'extra', label: 'Extra error added by the sender', value: '0' },
    ],
    run(v) {
      const bit = String(v.choice ?? '').trim();
      if (bit !== '0' && bit !== '1') return 'Choice must be 0 or 1.';
      const extra = String(v.extra ?? '').trim();
      if (!/^-?\d+$/.test(extra) || Math.abs(Number(extra)) > 48) return 'Extra error must be a whole number from -48 to 48.';
      const e2 = add(R, D.e2, [Number(extra)]);
      const { u, v: cv } = pkeEncrypt(R, D.A, T, D.r, D.e1, e2, [Number(bit)]);
      const read = pkeDecrypt(R, D.s, u, cv).m[0];
      const L = leftoverNoise(R, D.s, D.e, D.r, D.e1, e2)[0];
      const verdict = read === Number(bit) ? 'right' : 'wrong';
      const size = Math.abs(L);
      const against = size < Q4 ? 'under' : size > Q4 ? 'over' : 'exactly';
      return `Leftover error ${size} positions, ${against} a quarter turn of ${Q4}. ` + `Read ${onOff(read)}, sent ${onOff(Number(bit))}: ${verdict}.`;
    },
  },
};
