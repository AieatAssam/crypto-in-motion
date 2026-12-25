import { SBOX, addRoundKey, encryptBlock, mixColumns, shiftRows, subBytes, type AesStep, type State } from '../crypto/aes';
import type { El, Role, Scene } from '../engine/scene';

// The official example from FIPS 197 Appendix B.
const KEY_HEX = '2b7e151628aed2a6abf7158809cf4f3c';
const BLOCK_HEX = '3243f6a8885a308d313198a2e0370734';
const unhex = (h: string): State => Array.from({ length: h.length / 2 }, (_, i) => parseInt(h.slice(2 * i, 2 * i + 2), 16));
const KEY = unhex(KEY_HEX);
const BLOCK = unhex(BLOCK_HEX);

// One recording of the full run. Every scene below is a slice of it or a call to the step functions.
const steps: AesStep[] = [];
const CIPHER = encryptBlock(KEY, BLOCK, (s) => steps.push(s));
// The same run with the lowest switch of byte 0 flipped.
const NEAR_BLOCK = [...BLOCK];
NEAR_BLOCK[0] ^= 1;
const nearSteps: AesStep[] = [];
encryptBlock(KEY, NEAR_BLOCK, (s) => nearSteps.push(s));

const find = (op: AesStep['op'], round: number): AesStep => {
  const s = steps.find((x) => x.op === op && x.round === round);
  if (!s) throw new Error(`no ${op} step in round ${round}`);
  return s;
};
const same = (a: State, b: State) => a.length === b.length && a.every((v, i) => v === b[i]);
const bitAt = (b: number, bit: number) => (b >> (7 - bit)) & 1;
const onesIn = (s: State) => s.reduce((n, b) => n + b.toString(2).replaceAll('0', '').length, 0);
const diffIn = (a: State, b: State) => a.reduce((n, v, i) => n + (v ^ b[i]).toString(2).replaceAll('0', '').length, 0);
const hex2 = (b: number) => b.toString(16).padStart(2, '0');
/** A whole number from 0 to max typed in the check, or null. */
const intIn = (x: string, max: number) => (/^\d{1,3}$/.test(x.trim()) && +x.trim() <= max ? +x.trim() : null);

// Layout of one 4 by 4 grid of bytes: each byte is 4 by 2 switches, most significant first.
const SQ = 9;
const STEP = 10;
const COL = 48;
const ROW = 40;
// A byte block is 39 wide and 34 tall, counting its hex label. An outline adds 3 on each side.
const outline = (key: string, x: number, y: number, w: number, h: number): El => ({ key, tag: 'rect', role: 'plain', x: x - 3, y: y - 3, a: { width: w + 6, height: h + 6 } });
const byteOutline = (key: string, x0: number, y0: number, pos: number, gap = COL): El => outline(key, x0 + Math.floor(pos / 4) * gap, y0 + (pos % 4) * ROW, 39, 34);

type Paint = Role | ((pos: number) => Role);
interface GridOpts {
  /** Byte identity at each position, so the same squares follow a byte as it moves. Default: the position. */
  ids?: number[];
  /** Tag each ON switch with this count name. */
  count?: string;
  /** When given, these switches are drawn ON and the rest OFF, whatever the byte values are. */
  marked?: (pos: number, bit: number) => boolean;
  /** Horizontal distance between columns of bytes. Default: COL. */
  colGap?: number;
}

function grid(prefix: string, bytes: State, x0: number, y0: number, paint: Paint, opts: GridOpts = {}): El[] {
  const gap = opts.colGap ?? COL;
  return bytes.flatMap((b, pos): El[] => {
    const id = opts.ids?.[pos] ?? pos;
    const x = x0 + Math.floor(pos / 4) * gap;
    const y = y0 + (pos % 4) * ROW;
    const role = typeof paint === 'function' ? paint(pos) : paint;
    const switches = Array.from({ length: 8 }, (_, bit): El => {
      const on = opts.marked ? opts.marked(pos, bit) : bitAt(b, bit) === 1;
      return {
        key: `${prefix}-${id}-${bit}`,
        tag: 'rect',
        role: on ? role : 'plain',
        x: x + (bit % 4) * STEP,
        y: y + Math.floor(bit / 4) * STEP,
        a: { width: SQ, height: SQ },
        n: on ? opts.count : undefined,
      };
    });
    const label: El = { key: `${prefix}-${id}-hex`, tag: 'text', role: 'plain', x, y: y + 31, text: hex2(b), real: true, a: { 'font-size': 12 } };
    return [...switches, label];
  });
}

const txt = (key: string, x: number, y: number, text: string | number, k?: string): El => ({ key, tag: 'text', role: 'plain', x, y, text, k });
const VALUE_X = 380;

/** The first column goes byte by byte. The other three move the same way, a column at a time. */
const PACE = [0, 1, 2, 3, 4, 8, 12, 16];
/** The byte or the whole column that the step to `done` worked on. */
const worked = (key: string, x0: number, y0: number, done: number): El => (done <= 4 ? byteOutline(key, x0, y0, done - 1) : outline(key, x0 + (done / 4 - 1) * COL, y0, 39, 3 * ROW + 34));

interface KeyStep {
  done: number;
  /** True once the same key has been flipped in a second time. */
  undone: boolean;
  state: State;
  key: State;
  ones: number;
}

const K0 = find('addRoundKey', 0).key!;
const MIXED = find('addRoundKey', 0).state;
const FLIPPED = addRoundKey(BLOCK, K0);

export const aesKey: Scene<KeyStep> = {
  id: 'aes-key',
  title: 'Mixing in the key',
  intro: ['aes.key.goal'],
  view: [440, 320],
  parts: [
    { title: 'A block of switches', say: 'aes.block.bits' },
    { title: 'Flip by the key', say: 'aes.key.flip' },
    { title: 'Flip again', say: 'aes.key.again' },
  ],
  partOf: (s) => (s.undone ? 2 : s.done ? 1 : 0),
  trace() {
    const out = PACE.map((done): KeyStep => {
      const state = BLOCK.map((b, i) => (i < done ? FLIPPED[i] : b));
      return { done, undone: false, state, key: K0, ones: onesIn(state) };
    });
    if (!same(out.at(-1)!.state, MIXED)) throw new Error('the last state must equal the round 0 key mixing');
    const back = addRoundKey(MIXED, K0);
    if (!same(back, BLOCK)) throw new Error('a second flip must bring the block back');
    return [...out, { done: 16, undone: true, state: back, key: K0, ones: onesIn(back) }];
  },
  draw(s) {
    const cursor: El[] = s.done && !s.undone ? [worked('cursor', 20, 50, s.done), worked('cursor-key', 240, 50, s.done)] : [];
    return [
      ...grid('state', s.state, 20, 50, 'message', { count: 'ones' }),
      ...grid('key', s.key, 240, 50, 'secret'),
      ...cursor,
      txt('block-label', 20, 36, 'Block'),
      txt('key-label', 240, 36, 'Round key 0'),
      txt('done-label', 20, 240, 'bytes flipped'),
      txt('done', 160, 240, s.done, 'done'),
      txt('ones-label', 20, 270, 'switches on'),
      txt('ones', 160, 270, s.ones, 'ones'),
    ];
  },
  caption(s) {
    if (s.done === 0) return 'The block before any switch is flipped.';
    if (s.undone) return 'Flip by the same key once more, and the first block is back.';
    if (s.done === 16) return 'All 16 bytes flipped. The block now has the key mixed in.';
    if (s.done > 4) return `Column ${s.done / 4}: four more bytes, flipped the same way.`;
    return `Byte ${s.done} of 16: flip the switches where the key is on.`;
  },
  check: {
    label: 'Flip twice',
    fields: [
      { name: 'block', label: 'Block byte, 0 to 255', value: '50' },
      { name: 'key', label: 'Key byte, 0 to 255', value: '43' },
    ],
    run(v) {
      const b = intIn(v.block, 255);
      const k = intIn(v.key, 255);
      if (b === null || k === null) return 'Use whole numbers from 0 to 255.';
      const once = addRoundKey([b], [k]);
      const twice = addRoundKey(once, [k]);
      return `${b} flipped by ${k} is ${once[0]}. Flipped by ${k} again is ${twice[0]}.`;
    },
  },
};

interface SwapStep {
  done: number;
  state: State;
  ones: number;
  from: number | null;
  to: number | null;
}

const AFTER0 = find('addRoundKey', 0).state;
const SUB1 = find('subBytes', 1).state;

export const aesSwap: Scene<SwapStep> = {
  id: 'aes-swap',
  title: 'Swapping every byte',
  intro: ['aes.swap.goal'],
  view: [440, 300],
  parts: [
    { title: 'One byte, one lookup', say: 'aes.swap.table' },
    { title: 'The whole block', say: 'aes.swap.why' },
  ],
  partOf: (s) => (s.done <= 4 ? 0 : 1),
  trace() {
    const out = PACE.map((done): SwapStep => {
      const state = AFTER0.map((b, i) => (i < done ? SBOX[b] : b));
      return {
        done,
        state,
        ones: onesIn(state),
        // A single byte is named only while the block goes byte by byte.
        from: done && done <= 4 ? AFTER0[done - 1] : null,
        to: done && done <= 4 ? state[done - 1] : null,
      };
    });
    if (!same(out.at(-1)!.state, SUB1)) throw new Error('the last state must equal the round 1 substitution');
    return out;
  },
  draw(s) {
    const swapped: El[] =
      s.from === null || s.to === null
        ? []
        : [txt('from-label', 230, 110, 'this byte'), txt('from', VALUE_X, 110, s.from, 'from'), txt('to-label', 230, 140, 'becomes'), txt('to', VALUE_X, 140, s.to, 'to')];
    const cursor: El[] = s.done ? [worked('cursor', 20, 40, s.done)] : [];
    return [
      ...grid('state', s.state, 20, 40, 'message', { count: 'ones' }),
      ...cursor,
      txt('ones-label', 230, 60, 'switches on'),
      txt('ones', VALUE_X, 60, s.ones, 'ones'),
      ...swapped,
    ];
  },
  caption(s) {
    if (s.done === 0) return 'Each byte will be looked up in the table.';
    if (s.done === 16) return 'All 16 bytes swapped. Each one was looked up in the table.';
    if (s.done > 4) return `Column ${s.done / 4}: four more bytes, each looked up on its own.`;
    return `Byte ${s.done} of 16: ${s.from} becomes ${s.to}.`;
  },
  check: {
    label: 'Look it up',
    fields: [{ name: 'byte', label: 'Byte value', value: '83' }],
    run(v) {
      const b = intIn(v.byte, 255);
      if (b === null) return 'Use a whole number from 0 to 255.';
      return `${b} becomes ${SBOX[b]} in the table.`;
    },
  },
};

interface MoveStep {
  phase: string;
  state: State;
  ones: number;
  columnsMixed: number;
}

const START = find('subBytes', 1).state;
const SHIFTED = shiftRows(START);
const MIXED_ALL = mixColumns(SHIFTED);
const ORIGIN = shiftRows(Array.from({ length: 16 }, (_, i) => i));
const withColumns = (n: number) => SHIFTED.map((b, i) => (Math.floor(i / 4) < n ? MIXED_ALL[i] : b));
// Where the block sits in the view, and how far apart its columns are. Room is left for the labels.
const MOVE_X = 80;
const MOVE_Y = 56;
const MOVE_GAP = 64;
const small = { 'font-size': 12 };
const moveLabels: El[] = [0, 1, 2, 3].flatMap((i): El[] => [
  { key: `row-${i + 1}`, tag: 'text', role: 'plain', x: 20, y: MOVE_Y + i * ROW + 14, text: `row ${i + 1}`, a: small },
  { key: `column-${i + 1}`, tag: 'text', role: 'plain', x: MOVE_X + i * MOVE_GAP, y: MOVE_Y - 12, text: `column ${i + 1}`, a: small },
]);

export const aesMove: Scene<MoveStep> = {
  id: 'aes-move',
  title: 'Moving bytes across the block',
  intro: ['aes.move.goal'],
  notes: ['aes.move.parallel'],
  view: [440, 300],
  parts: [
    { title: 'Slide the rows', say: 'aes.move.rows' },
    { title: 'Mix the columns', say: 'aes.move.columns' },
  ],
  partOf: (s) => (s.columnsMixed ? 1 : 0),
  trace() {
    const plan: [string, number, State][] = [
      ['before', 0, START],
      ['rows', 0, SHIFTED],
      ...[1, 2, 3, 4].map((n): [string, number, State] => [`col${n}`, n, withColumns(n)]),
    ];
    const out = plan.map(([phase, columnsMixed, state]) => ({ phase, state, ones: onesIn(state), columnsMixed }));
    if (!same(out.at(-1)!.state, find('mixColumns', 1).state)) throw new Error('the last state must equal the round 1 column mixing');
    return out;
  },
  draw(s) {
    // Before the rows move, each square has its own position. From then on it keeps the byte it started as.
    const ids = s.phase === 'before' ? undefined : ORIGIN;
    // The column just mixed is column number columnsMixed, counting from 1.
    const cursor: El[] = s.columnsMixed ? [outline('cursor', MOVE_X + (s.columnsMixed - 1) * MOVE_GAP, MOVE_Y, 39, 3 * ROW + 34)] : [];
    return [
      ...grid('move', s.state, MOVE_X, MOVE_Y, 'message', { count: 'ones', ids, colGap: MOVE_GAP }),
      ...cursor,
      ...moveLabels,
      txt('ones-label', 20, 240, 'switches on'),
      txt('ones', 150, 240, s.ones, 'ones'),
      txt('mixed-label', 20, 270, 'columns mixed'),
      txt('columnsMixed', 150, 270, s.columnsMixed, 'columnsMixed'),
    ];
  },
  caption(s) {
    if (s.phase === 'before') return 'Round 1 after the table swap. Nothing has moved yet.';
    if (s.phase === 'rows') return 'Row 1 stays. Row 2 slides one place, row 3 two, row 4 three.';
    if (s.columnsMixed === 4) return 'All four columns mixed. Each new byte depends on its whole column.';
    return `${s.columnsMixed} of 4 columns mixed. Each new byte depends on all four in its column.`;
  },
  check: {
    label: 'Spread one change',
    fields: [{ name: 'position', label: 'Byte position', value: '0' }],
    run(v) {
      const p = intIn(v.position, 15);
      if (p === null) return 'Use a whole number from 0 to 15.';
      const changed = [...BLOCK];
      changed[p] ^= 1;
      const round1 = (s: State) => mixColumns(shiftRows(subBytes(s)));
      const [oneA, oneB] = [round1(BLOCK), round1(changed)];
      const [twoA, twoB] = [round1(oneA), round1(oneB)];
      const count = (x: State, y: State) => x.filter((b, i) => b !== y[i]).length;
      return `After one round ${count(oneA, oneB)} bytes differ. After two rounds ${count(twoA, twoB)} bytes differ.`;
    },
  },
};

interface RoundStep {
  round: number;
  op: AesStep['op'];
  state: State;
  other: State;
  ones: number;
  differ: number;
}

const OP_NAME: Record<AesStep['op'], string> = {
  start: 'start',
  addRoundKey: 'key mixed in',
  subBytes: 'bytes swapped',
  shiftRows: 'rows slid',
  mixColumns: 'columns mixed',
};

export const aesRounds: Scene<RoundStep> = {
  id: 'aes-rounds',
  title: 'Ten rounds',
  intro: ['aes.rounds.count'],
  notes: ['aes.rounds.attack'],
  view: [440, 320],
  parts: [
    { title: 'One switch apart', say: 'aes.rounds.goal' },
    { title: 'Two rounds, step by step', say: 'aes.rounds.spread' },
    { title: 'The other eight', say: 'aes.rounds.avalanche' },
  ],
  partOf: (s) => (s.round === 0 ? 0 : s.round <= 2 ? 1 : 2),
  trace() {
    if (nearSteps.length !== steps.length) throw new Error('the two runs must have the same number of steps');
    const out = steps.map((s, i): RoundStep => {
      const other = nearSteps[i].state;
      return { round: s.round, op: s.op, state: s.state, other, ones: onesIn(s.state), differ: diffIn(s.state, other) };
    });
    if (!same(out.at(-1)!.state, CIPHER)) throw new Error('the last state must equal the cipher block');
    // The first two rounds show every step. After that the end of each round is enough.
    return out.filter((s) => s.round <= 2 || s.op === 'addRoundKey');
  },
  draw(s, i, all) {
    const bit = (state: State, pos: number, b: number) => bitAt(state[pos], b);
    // Only the finished ciphertext is public. Every step before it is the message being scrambled.
    const finished = i === all.length - 1;
    return [
      ...grid('main', s.state, 20, 50, finished ? 'public' : 'message', { count: 'ones' }),
      ...grid('other', s.other, 240, 50, 'noise', {
        count: 'differ',
        marked: (pos, b) => bit(s.state, pos, b) !== bit(s.other, pos, b),
      }),
      txt('main-label', 20, 36, 'The block'),
      txt('other-label', 240, 36, 'Switches that differ'),
      txt('round-label', 20, 240, 'round'),
      txt('round', 80, 240, s.round, 'round'),
      txt('differ-label', 20, 265, 'switches differ of 128'),
      txt('differ', 245, 265, s.differ, 'differ'),
      txt('ones-label', 20, 290, 'switches on'),
      txt('ones', 140, 290, s.ones, 'ones'),
    ];
  },
  caption(s) {
    if (s.op === 'start') return `Start: the two blocks differ in ${s.differ} of 128 switches.`;
    if (s.round > 2) return `End of round ${s.round}: ${s.differ} of 128 switches differ.`;
    return `Round ${s.round}, after ${OP_NAME[s.op]}: ${s.differ} of 128 switches differ.`;
  },
  check: {
    label: 'Flip one switch',
    fields: [{ name: 'switch', label: 'Switch to flip, 0 to 127, counted left to right, top to bottom', value: '0' }],
    run(v) {
      const n = intIn(v.switch, 127);
      if (n === null) return 'Use a whole number from 0 to 127.';
      // Reading order of the drawn block: switch rows top to bottom, each across all four byte columns.
      // Switch row = 2 * byte row + half (0 top, 1 bottom), so n = 32 * row + 16 * half + 4 * column + across.
      const row = Math.floor(n / 32);
      const half = Math.floor(n / 16) % 2;
      const column = Math.floor(n / 4) % 4;
      const across = n % 4;
      const pos = 4 * column + row; // the byte's index in the state
      const bit = 4 * half + across; // 0 is the most significant switch of the byte
      const flipped = [...BLOCK];
      flipped[pos] ^= 1 << (7 - bit);
      const out = encryptBlock(KEY, flipped);
      return `${diffIn(CIPHER, out)} of 128 output switches differ.`;
    },
  },
};
