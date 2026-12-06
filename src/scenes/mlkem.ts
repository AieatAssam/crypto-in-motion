import { add, centred, half, leftoverNoise, mul, pkeDecrypt, pkeEncrypt, pkeKeygen, sampleToy, sub, type Ring } from '../crypto/mlkem';
import type { El, Role, Scene } from '../engine/scene';

// Shared setup: one number per slot on a clock of 97 positions.
const R: Ring = { n: 1, q: 97 };
const D = sampleToy(R, 2, 2, 'crypto in motion');
const T = pkeKeygen(R, D.A, D.s, D.e);
const BIT = 1;
const C = pkeEncrypt(R, D.A, T, D.r, D.e1, D.e2, [BIT]);
const OPEN = pkeDecrypt(R, D.s, C.u, C.v);
const Q4 = Math.floor(R.q / 4);

// The shared clock: q ticks, 0 at the top, clockwise. A value maps to a point on the rim.
interface Clock {
  cx: number;
  cy: number;
  r: number;
}
const round = (x: number) => Math.round(x * 10) / 10;
function rim(c: Clock, v: number, out = 0): [number, number] {
  const a = (2 * Math.PI * v) / R.q;
  return [round(c.cx + (c.r + out) * Math.sin(a)), round(c.cy - (c.r + out) * Math.cos(a))];
}
const face = (c: Clock): El => ({ key: 'face', tag: 'circle', role: 'plain', x: c.cx, y: c.cy, a: { r: c.r } });
/** A spoke from the centre to the value, with a tip that moves between steps. */
function hand(c: Clock, v: number, role: Role): El[] {
  const [x, y] = rim(c, v);
  return [
    { key: 'hand', tag: 'line', role, a: { x1: c.cx, y1: c.cy, x2: x, y2: y } },
    { key: 'tip', tag: 'circle', role, x, y, a: { r: 4 } },
  ];
}
/** A finished public total: a dot on the rim, its value just outside, and a label in the list. */
function marker(c: Clock, key: string, v: number, label: string, y: number): El[] {
  const [x, py] = rim(c, v);
  const [tx, ty] = rim(c, v, 14);
  return [
    { key: `${key}-dot`, tag: 'circle', role: 'public', x, y: py, a: { r: 4 } },
    { key, tag: 'text', role: 'public', x: tx, y: ty, text: v, k: key, a: { 'text-anchor': 'middle', 'font-size': 14 } },
    { key: `${key}-label`, tag: 'text', role: 'plain', x: 260, y, text: label, a: { 'font-size': 13 } },
  ];
}
/** Arc on the rim, clockwise from one value to another. */
function arc(c: Clock, from: number, to: number): string {
  const [x1, y1] = rim(c, from);
  const [x2, y2] = rim(c, to);
  const big = (((to - from + R.q) % R.q) > R.q / 2 ? 1 : 0) as 0 | 1;
  return `M${x1} ${y1} A${c.r} ${c.r} 0 ${big} 1 ${x2} ${y2}`;
}
/** A text element. Size in view units; `k` ties the text to a trace field. */
function txt(key: string, x: number, y: number, text: string | number, role: Role = 'plain', k?: string, size = 13, anchor?: 'end'): El {
  return { key, tag: 'text', role, x, y, text, k, a: { 'font-size': size, ...(anchor ? { 'text-anchor': anchor } : {}) } };
}

// ---------- Scene 1: a public key with errors mixed in ----------

interface KeyStep {
  kind: 'start' | 'multiply' | 'error';
  row: number;
  term: number;
  a00: number;
  a01: number;
  a10: number;
  a11: number;
  s0: number;
  s1: number;
  e0: number;
  e1: number;
  grid: number | null;
  small: number | null;
  product: number | null;
  total: number;
  done0: number | null;
  done1: number | null;
}

export const mlkemKey: Scene<KeyStep> = {
  id: 'mlkem-key',
  title: 'A public key with errors mixed in',
  intro: ['quantum.mlkem', 'mlkem.key.mix'],
  notes: ['mlkem.key.hard', 'mlkem.size'],
  view: [460, 340],
  trace() {
    const fixed = {
      a00: D.A[0][0][0],
      a01: D.A[0][1][0],
      a10: D.A[1][0][0],
      a11: D.A[1][1][0],
      s0: centred(D.s[0][0], R.q),
      s1: centred(D.s[1][0], R.q),
      e0: centred(D.e[0][0], R.q),
      e1: centred(D.e[1][0], R.q),
    };
    const steps: KeyStep[] = [{ ...fixed, kind: 'start', row: 0, term: 0, grid: null, small: null, product: null, total: 0, done0: null, done1: null }];
    const done: (number | null)[] = [null, null];
    for (let row = 0; row < 2; row++) {
      let total = 0;
      for (let j = 0; j < 2; j++) {
        const product = mul(R, D.A[row][j], D.s[j])[0];
        total = add(R, [total], [product])[0];
        steps.push({ ...fixed, kind: 'multiply', row, term: j, grid: D.A[row][j][0], small: centred(D.s[j][0], R.q), product, total, done0: done[0], done1: done[1] });
      }
      total = add(R, [total], D.e[row])[0];
      if (total !== T[row][0]) throw new Error(`row ${row}: total ${total} is not the public total ${T[row][0]}`);
      done[row] = total;
      steps.push({ ...fixed, kind: 'error', row, term: 2, grid: null, small: centred(D.e[row][0], R.q), product: null, total, done0: done[0], done1: done[1] });
    }
    return steps;
  },
  draw(s) {
    const c: Clock = { cx: 340, cy: 150, r: 80 };
    const els: El[] = [
      face(c),
      txt('lab-grid', 20, 24, 'public grid'),
      txt('row0', 20, 50, 'row 1'),
      txt('a00', 100, 50, s.a00, 'public', 'a00'),
      txt('a01', 150, 50, s.a01, 'public', 'a01'),
      txt('row1', 20, 76, 'row 2'),
      txt('a10', 100, 76, s.a10, 'public', 'a10'),
      txt('a11', 150, 76, s.a11, 'public', 'a11'),
      txt('lab-secret', 20, 110, 'secret'),
      txt('s0', 100, 110, s.s0, 'secret', 's0'),
      txt('s1', 150, 110, s.s1, 'secret', 's1'),
      txt('lab-noise', 20, 136, 'errors'),
      txt('e0', 100, 136, s.e0, 'noise', 'e0'),
      txt('e1', 150, 136, s.e1, 'noise', 'e1'),
      txt('lab-step', 20, 176, 'this step'),
    ];
    if (s.grid !== null) els.push(txt('grid', 30, 222, s.grid, 'public', 'grid', 26), txt('grid-label', 30, 246, 'grid'));
    if (s.small !== null) els.push(txt('small', 110, 222, s.small, s.kind === 'error' ? 'noise' : 'secret', 'small', 26), txt('small-label', 110, 246, s.kind === 'error' ? 'error' : 'secret'));
    if (s.product !== null) els.push(txt('product', 190, 222, s.product, 'plain', 'product', 26), txt('product-label', 190, 246, 'product'));
    els.push(txt('total-label', 20, 290, 'running total'), txt('total', 240, 290, s.total, 'plain', 'total', 14, 'end'));
    els.push(...hand(c, s.total, s.kind === 'error' ? 'noise' : 'plain'));
    if (s.done0 !== null) els.push(...marker(c, 'done0', s.done0, 'public total 1', 268));
    if (s.done1 !== null) els.push(...marker(c, 'done1', s.done1, 'public total 2', 292));
    return els;
  },
  caption(s) {
    if (s.kind === 'start') return 'Setup: a public grid, a secret list and small errors. No totals yet.';
    if (s.kind === 'multiply') return `Row ${s.row + 1}: ${s.product} from the grid times the secret ${s.small}. ` + `The total moves to ${s.total}.`;
    return `Row ${s.row + 1}: nudge by the error ${s.small}. The public total is ${s.total}.`;
  },
  check: {
    label: 'Draw fresh numbers',
    fields: [{ name: 'seed', label: 'Any word', value: 'hello' }],
    run(v) {
      const seed = String(v.seed ?? '').trim().slice(0, 40);
      if (!seed) return 'Type a word first.';
      const d = sampleToy(R, 2, 2, seed);
      const t = pkeKeygen(R, d.A, d.s, d.e);
      const grid = `Grid ${d.A[0][0][0]} ${d.A[0][1][0]} ${d.A[1][0][0]} ${d.A[1][1][0]}. `;
      const secret = `Secret ${centred(d.s[0][0], R.q)} ${centred(d.s[1][0], R.q)}. `;
      const errors = `Errors ${centred(d.e[0][0], R.q)} ${centred(d.e[1][0], R.q)}. `;
      return grid + secret + errors + `Public totals ${t[0][0]} ${t[1][0]}.`;
    },
  },
};

// ---------- Scene 2: sending one choice as half a turn ----------

interface SendStep {
  part: 'first' | 'second';
  kind: 'multiply' | 'error' | 'message';
  col: number;
  term: number;
  grid: number | null;
  small: number | null;
  total: number;
  before: number;
  u0: number | null;
  u1: number | null;
  v: number | null;
  bit: number;
  word: string;
  halfTurn: number;
  r0: number;
  r1: number;
  e10: number;
  e11: number;
  e20: number;
}

export const mlkemSend: Scene<SendStep> = {
  id: 'mlkem-send',
  title: 'Sending one choice as half a turn',
  intro: ['mlkem.send.half'],
  view: [460, 340],
  trace() {
    const fixed = {
      r0: centred(D.r[0][0], R.q),
      r1: centred(D.r[1][0], R.q),
      e10: centred(D.e1[0][0], R.q),
      e11: centred(D.e1[1][0], R.q),
      e20: centred(D.e2[0], R.q),
      bit: BIT,
      word: BIT === 1 ? 'on' : 'off',
      halfTurn: half(R),
    };
    const steps: SendStep[] = [];
    const u: (number | null)[] = [null, null];
    for (let i = 0; i < 2; i++) {
      let total = 0;
      for (let j = 0; j < 2; j++) {
        const product = mul(R, D.A[j][i], D.r[j])[0];
        total = add(R, [total], [product])[0];
        steps.push({ ...fixed, part: 'first', kind: 'multiply', col: i, term: j, grid: D.A[j][i][0], small: centred(D.r[j][0], R.q), total, before: total, u0: u[0], u1: u[1], v: null });
      }
      total = add(R, [total], D.e1[i])[0];
      if (total !== C.u[i][0]) throw new Error(`first part ${i}: total ${total} is not ${C.u[i][0]}`);
      u[i] = total;
      steps.push({ ...fixed, part: 'first', kind: 'error', col: i, term: 2, grid: null, small: centred(D.e1[i][0], R.q), total, before: total, u0: u[0], u1: u[1], v: null });
    }
    let v = 0;
    for (let j = 0; j < 2; j++) {
      const product = mul(R, T[j], D.r[j])[0];
      v = add(R, [v], [product])[0];
      steps.push({ ...fixed, part: 'second', kind: 'multiply', col: 0, term: j, grid: T[j][0], small: centred(D.r[j][0], R.q), total: v, before: v, u0: u[0], u1: u[1], v: null });
    }
    v = add(R, [v], D.e2)[0];
    steps.push({ ...fixed, part: 'second', kind: 'error', col: 0, term: 2, grid: null, small: centred(D.e2[0], R.q), total: v, before: v, u0: u[0], u1: u[1], v: null });
    const before = v;
    v = add(R, [v], [half(R) * BIT])[0];
    if (v !== C.v[0]) throw new Error(`second part: total ${v} is not ${C.v[0]}`);
    steps.push({ ...fixed, part: 'second', kind: 'message', col: 0, term: 3, grid: null, small: null, total: v, before, u0: u[0], u1: u[1], v });
    return steps;
  },
  draw(s) {
    const c: Clock = { cx: 340, cy: 150, r: 80 };
    const els: El[] = [
      face(c),
      txt('lab-r', 20, 26, 'secret r'),
      txt('r0', 130, 26, s.r0, 'secret', 'r0'),
      txt('r1', 175, 26, s.r1, 'secret', 'r1'),
      txt('lab-e1', 20, 52, 'errors e1'),
      txt('e10', 130, 52, s.e10, 'noise', 'e10'),
      txt('e11', 175, 52, s.e11, 'noise', 'e11'),
      txt('lab-e2', 20, 78, 'error e2'),
      txt('e20', 130, 78, s.e20, 'noise', 'e20'),
      txt('lab-msg', 20, 108, 'message'),
      txt('word', 130, 108, s.word, 'message', 'word', 16),
      txt('lab-step', 20, 148, 'this step'),
    ];
    if (s.grid !== null) els.push(txt('grid', 30, 190, s.grid, 'public', 'grid', 26), txt('grid-label', 30, 214, 'grid'));
    if (s.small !== null) els.push(txt('small', 110, 190, s.small, s.kind === 'error' ? 'noise' : 'secret', 'small', 26), txt('small-label', 110, 214, s.kind === 'error' ? 'error' : 'secret'));
    els.push(txt('half-label', 20, 262, 'positions in half a turn'), txt('halfTurn', 245, 262, s.halfTurn, 'plain', 'halfTurn', 13, 'end'));
    if (s.kind === 'message') {
      // The message moves the hand half way round, through the centre.
      const [x1, y1] = rim(c, s.before);
      const [x2, y2] = rim(c, s.total);
      els.push({ key: 'half-turn', tag: 'line', role: 'message', a: { x1, y1, x2, y2 } });
    }
    const role: Role = s.kind === 'message' ? 'message' : s.kind === 'error' ? 'noise' : 'plain';
    els.push(...hand(c, s.total, role));
    if (s.u0 !== null) els.push(...marker(c, 'u0', s.u0, 'first, part 1', 268));
    if (s.u1 !== null) els.push(...marker(c, 'u1', s.u1, 'first, part 2', 292));
    if (s.v !== null) els.push(...marker(c, 'v', s.v, 'second', 316));
    return els;
  },
  caption(s) {
    const who = s.part === 'first' ? `First, number ${s.col + 1}` : 'Second';
    if (s.kind === 'multiply') return `${who}: grid ${s.grid} times random ${s.small}. The total moves to ${s.total}.`;
    if (s.kind === 'error') return s.part === 'first' ? `${who}: nudge by the error ${s.small}. The public total is ${s.total}.` : `${who}: nudge by the error ${s.small}. The total is ${s.total}.`;
    const act = s.bit ? 'add half a turn for on' : 'add nothing for off';
    return `Second: ${act}. The public total is ${s.total}.`;
  },
  check: {
    label: 'Send a choice',
    fields: [{ name: 'choice', label: 'Choice, 0 for off or 1 for on', value: '1' }],
    run(v) {
      const bit = String(v.choice ?? '').trim();
      if (bit !== '0' && bit !== '1') return 'Choice must be 0 or 1.';
      const c = pkeEncrypt(R, D.A, T, D.r, D.e1, D.e2, [Number(bit)]);
      return `First: ${c.u[0][0]} ${c.u[1][0]}. Second: ${c.v[0]}.`;
    },
  },
};

// ---------- Scene 3: taking away the secret's share ----------

interface OpenStep {
  kind: 'start' | 'subtract' | 'read';
  term: number;
  grid: number | null;
  small: number | null;
  total: number;
  leftover: number | null;
  quarter: number | null;
  answer: number | null;
  sent: number | null;
  anchor: number | null;
}

export const mlkemOpen: Scene<OpenStep> = {
  id: 'mlkem-open',
  title: "Taking away the secret's share",
  intro: ['mlkem.open.half'],
  notes: ['mlkem.open.fail', 'mlkem.open.rate', 'mlkem.open.key'],
  view: [460, 340],
  trace() {
    const none = { grid: null, small: null, leftover: null, quarter: null, answer: null, sent: null, anchor: null };
    let total = C.v[0];
    const steps: OpenStep[] = [{ kind: 'start', term: 0, ...none, total }];
    for (let j = 0; j < 2; j++) {
      total = sub(R, [total], mul(R, C.u[j], D.s[j]))[0];
      steps.push({ kind: 'subtract', term: j, ...none, grid: C.u[j][0], small: centred(D.s[j][0], R.q), total });
    }
    if (total !== OPEN.w[0]) throw new Error(`after subtracting: ${total} is not ${OPEN.w[0]}`);
    const answer = OPEN.m[0];
    if (answer !== BIT) throw new Error(`read ${answer}, sent ${BIT}`);
    const leftover = leftoverNoise(R, D.s, D.e, D.r, D.e1, D.e2)[0];
    steps.push({ kind: 'read', term: 2, ...none, total, leftover, quarter: Q4, answer, sent: BIT, anchor: half(R) * BIT });
    return steps;
  },
  draw(s) {
    const c: Clock = { cx: 375, cy: 160, r: 65 };
    const role: Role = s.kind === 'start' ? 'public' : s.kind === 'read' ? 'ok' : 'plain';
    const els: El[] = [
      face(c),
      { key: 'arc-on', tag: 'path', role: 'plain', a: { d: arc(c, half(R) - Q4, half(R) + Q4) } },
      { key: 'arc-off', tag: 'path', role: 'plain', a: { d: arc(c, half(R) + Q4, half(R) - Q4) } },
      { key: 'off', tag: 'text', role: 'plain', x: c.cx, y: c.cy - c.r - 10, text: 'off', a: { 'font-size': 13, 'text-anchor': 'middle' } },
      { key: 'on', tag: 'text', role: 'plain', x: c.cx, y: c.cy + c.r + 20, text: 'on', a: { 'font-size': 13, 'text-anchor': 'middle' } },
      txt('running-label', 20, 40, 'running total'),
      txt('total', 240, 40, s.total, 'plain', 'total', 14, 'end'),
    ];
    if (s.grid !== null) els.push(txt('lab-u', 20, 80, 'received u'), txt('grid', 240, 80, s.grid, 'public', 'grid', 14, 'end'));
    if (s.small !== null) els.push(txt('lab-s', 20, 110, 'secret'), txt('small', 240, 110, s.small, 'secret', 'small', 14, 'end'));
    if (s.kind === 'read') {
      els.push(
        txt('lab-leftover', 20, 150, 'leftover error, in positions', 'plain', undefined, 12),
        txt('leftover', 290, 150, s.leftover!, 'noise', 'leftover', 14, 'end'),
        txt('lab-quarter', 20, 180, 'positions in a quarter turn', 'plain', undefined, 12),
        txt('quarter', 290, 180, s.quarter!, 'plain', 'quarter', 14, 'end'),
        txt('lab-answer', 20, 220, 'choice read: 1 is on, 0 is off', 'plain', undefined, 12),
        txt('answer', 290, 220, s.answer!, 'ok', 'answer', 14, 'end'),
      );
    }
    els.push(...hand(c, s.total, role));
    if (s.kind === 'read') {
      const [x1, y1] = rim(c, s.anchor!);
      const [x2, y2] = rim(c, s.total);
      els.push({ key: 'leftover-line', tag: 'line', role: 'noise', a: { x1, y1, x2, y2 } });
    }
    return els;
  },
  caption(s) {
    if (s.kind === 'start') return `Start from v, the second part received: ${s.total}.`;
    if (s.kind === 'subtract') return `Take away grid ${s.grid} times secret ${s.small}. The total moves to ${s.total}.`;
    return `Leftover error ${s.leftover}, quarter turn ${s.quarter}. Read as ${s.answer === 1 ? 'on' : 'off'}.`;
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
      return `Leftover error ${L} of a quarter turn ${Q4}. ` + `Read ${read}: ${verdict}.`;
    },
  },
};
