// Part 2 of the scrambling chapter: ChaCha20, block modes, and the tags that check them. Every drawn value comes from trace().
import { chachaBlock, chachaPolyOpen, chachaPolySeal, flipSwitch, macData, poly1305, polyKeyFor, quarterRound, sameBytes, switchesDiffer, type ChaChaOp, type PolyStep } from '../crypto/chacha';
import { ctr, ecb, repeatedBlocks, xorBytes, type CtrStep, type EcbStep } from '../crypto/modes';
import type { El, Role, Scene } from '../engine/scene';

const unhex = (h: string) => Array.from({ length: h.length / 2 }, (_, i) => parseInt(h.slice(2 * i, 2 * i + 2), 16));
const text = (s: string) => Array.from(s, (c) => c.charCodeAt(0));
// RFC 8439 section 2.3.2
const CHACHA_KEY = Array.from({ length: 32 }, (_, i) => i);
const CHACHA_NONCE = unhex('000000090000004a00000000');
// FIPS 197 Appendix B key, the one the AES scenes use
const AES_KEY = unhex('2b7e151628aed2a6abf7158809cf4f3c');
const PICTURE_ROWS = ['................', '....##....##....', '....##....##....', '................', '..##........##..', '...##########...', '................', '................'];
const NONCE12 = Array(12).fill(0);
const counterBlock = (n: number) => [...NONCE12, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const M1 = 'Meet me at noon by the old mill.';
const M2 = 'Bring the money to the old mill.';
// RFC 8439 section 2.8.2
const AEAD_KEY = Array.from({ length: 32 }, (_, i) => 0x80 + i);
const AEAD_NONCE = unhex('070000004041424344454647');
const AEAD_AAD = unhex('50515253c0c1c2c3c4c5c6c7');
const AEAD_PLAIN = unhex('4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e');

/** A whole number from lo to hi typed in a check, or null. */
const whole = (x: string, lo: number, hi: number) => {
  const t = x.trim();
  return /^\d{1,10}$/.test(t) && +t >= lo && +t <= hi ? +t : null;
};
const ones = (w: number | bigint) => w.toString(2).replaceAll('0', '').length;
const onesIn = (b: number[]) => b.reduce((n, v) => n + ones(v), 0);
const le32 = (w: number) => [w & 255, (w >>> 8) & 255, (w >>> 16) & 255, (w >>> 24) & 255];
const bytesOf = (words: number[]) => words.flatMap(le32);
const pad = (b: number[]) => [...b, ...Array<number>(32 - b.length).fill(0)];

// ---------- Scene 1: ChaCha20 ----------

type ChaKind = 'start' | 'add' | 'flip' | 'rotate' | 'round' | 'final';

interface ChaStep {
  n: number;
  total: number;
  kind: ChaKind;
  round: number;
  to?: number;
  from?: number;
  by?: number;
  rows: number[];
  state: number[];
  spin: number[];
  changed: number;
  sinceStart: number;
  stateBits: number;
  touched: number[];
  onRow0: number;
  onRow1: number;
  onRow2: number;
  onRow3: number;
}

/** The recorded operations kept for the slice: the start, the twelve of the first quarter round, the end of rounds 1 and 20, and the final adds. */
const CHA_PICKS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 48, 960, 976];
const WORD_ROW = [0, 4, 8, 12];
const WORD_NAME = (w: number) => (w < 4 ? 'fixed' : w < 12 ? 'key' : w === 12 ? 'count' : 'nonce');
const OP_NAME: Record<ChaKind, string> = { start: 'start', add: 'add', flip: 'flip', rotate: 'rotate', round: 'after round', final: 'add back' };
const wordX = (w: number) => 20 + 108 * (w % 4);
const wordY = (w: number) => 30 + 26 * Math.floor(w / 4);

const chachaTrace = (): ChaStep[] => {
  const ops: ChaChaOp[] = [];
  const ks = chachaBlock(CHACHA_KEY, 1, CHACHA_NONCE, (o) => ops.push(o));
  if (ops.length !== 977) throw new Error('the block must record 977 states');
  if (!sameBytes(bytesOf(ops[976].state), ks)) throw new Error('the last state must equal the keystream block');
  const total = ops.filter((o) => o.round >= 1 && o.round <= 20).length;
  return CHA_PICKS.map((p): ChaStep => {
    const o = ops[p];
    const kind: ChaKind = p === 0 ? 'start' : p === 48 || p === 960 ? 'round' : p === 976 ? 'final' : o.op === 'xor' ? 'flip' : o.op;
    const word = kind === 'add' || kind === 'flip' || kind === 'rotate';
    // Cumulative left rotation of each drawn word over the first quarter round only, so the drawn switches slide with it.
    const spin = [0, 0, 0, 0];
    for (const q of ops.slice(1, Math.min(p, 12) + 1)) if (q.op === 'rotate' && q.to % 4 === 0) spin[q.to / 4] = (spin[q.to / 4] + q.by!) % 32;
    const rows = WORD_ROW.map((w) => o.state[w]);
    const on = rows.map(ones);
    return {
      n: o.n,
      total,
      kind,
      round: o.round,
      to: word ? o.to : undefined,
      from: kind === 'add' || kind === 'flip' ? o.from : undefined,
      by: kind === 'rotate' ? o.by : undefined,
      rows,
      state: o.state,
      spin,
      changed: word ? switchesDiffer(le32(ops[p - 1].state[o.to]), le32(o.state[o.to])) : 0,
      sinceStart: switchesDiffer(bytesOf(o.state), bytesOf(ops[0].state)),
      stateBits: o.state.length * 32,
      touched: [...new Set(ops.slice(1, p + 1).map((q) => q.to))].sort((a, b) => a - b),
      onRow0: on[0],
      onRow1: on[1],
      onRow2: on[2],
      onRow3: on[3],
    };
  });
};

export const modesChacha: Scene<ChaStep> = {
  id: 'modes-chacha',
  title: 'The other scrambler: ChaCha20',
  intro: ['chacha.goal'],
  notes: ['chacha.picture', 'chacha.aes-timing', 'chacha.no-table'],
  view: [470, 420],
  parts: [
    { title: 'Sixteen numbers', say: 'chacha.state' },
    { title: 'One quarter round', say: 'chacha.quarter' },
    { title: 'All twenty rounds', say: 'chacha.rounds' },
  ],
  partOf: (s) => (s.kind === 'start' ? 0 : s.kind === 'round' || s.kind === 'final' ? 2 : 1),
  trace: chachaTrace,
  draw(s) {
    // Words 4 to 11 are the key. Any word the run has changed depends on the key, so it is secret too.
    const role = (w: number): Role => (s.touched.includes(w) || (w >= 4 && w < 12) ? 'secret' : 'public');
    const frames: El[] = WORD_ROW.map((w, j): El => ({ key: `frame-${j}`, tag: 'rect', role: 'plain', x: wordX(w) - 2, y: wordY(w) - 2, a: { width: 104, height: 26 } }));
    const words: El[] = Array.from({ length: 16 }, (_, w): El[] => [
      { key: `word-${w}`, tag: 'rect', role: role(w), x: wordX(w), y: wordY(w), a: { width: 100, height: 22 } },
      { key: `on-fill-${w}-hex`, tag: 'text', role: 'plain', x: wordX(w) + 8, y: wordY(w) + 16, text: s.state[w].toString(16).padStart(8, '0'), real: true, a: { 'font-size': 12 } },
      { key: `on-fill-${w}-name`, tag: 'text', role: 'plain', x: wordX(w) + 66, y: wordY(w) + 15, text: WORD_NAME(w), a: { 'font-size': 10 } },
    ]).flat();
    const switches: El[] = WORD_ROW.flatMap((w, r): El[] =>
      Array.from({ length: 32 }, (_, p): El => {
        const on = ((s.rows[r] >>> (31 - p)) & 1) === 1;
        return {
          key: `sw-${r}-${(p + s.spin[r]) % 32}`,
          tag: 'rect',
          role: on ? role(w) : 'plain',
          x: 78 + 12 * p,
          y: 170 + 40 * r,
          a: { width: 10, height: 10 },
          n: on ? `onRow${r}` : undefined,
        };
      }),
    );
    const cursor: El[] = s.to === undefined ? [] : [{ key: 'cursor', tag: 'rect', role: 'plain', x: wordX(s.to) - 5, y: wordY(s.to) - 5, a: { width: 110, height: 32 } }];
    return [
      ...frames,
      ...words,
      ...switches,
      ...cursor,
      ...WORD_ROW.map((w, r): El => ({ key: `row-${r}-label`, tag: 'text', role: 'plain', x: 20, y: 179 + 40 * r, text: `Word ${w}`, a: { 'font-size': 12 } })),
      { key: 'opname', tag: 'text', role: 'plain', x: 20, y: 340, text: OP_NAME[s.kind], a: { 'font-size': 13 } },
      { key: 'done', tag: 'text', role: 'plain', x: 20, y: 370, text: s.n, k: 'n', a: { 'font-size': 13 } },
      { key: 'done-label', tag: 'text', role: 'plain', x: 70, y: 370, text: 'operations done', a: { 'font-size': 13 } },
      { key: 'since', tag: 'text', role: 'plain', x: 20, y: 400, text: s.sinceStart, k: 'sinceStart', a: { 'font-size': 13 } },
      { key: 'since-label', tag: 'text', role: 'plain', x: 70, y: 400, text: `of ${s.stateBits} switches differ from the start`, a: { 'font-size': 13 } },
    ];
  },
  caption(s) {
    if (s.kind === 'start') return `Starting state: four fixed numbers, eight from the key, counter ${s.state[12]}, three from the nonce.`;
    if (s.kind === 'add') return `Operation ${s.n} of ${s.total}: add word ${s.from} to word ${s.to}. ${s.changed} switches changed.`;
    if (s.kind === 'flip') return `Operation ${s.n} of ${s.total}: flip word ${s.to} where word ${s.from} is on. ${s.changed} changed.`;
    if (s.kind === 'rotate') return `Operation ${s.n} of ${s.total}: rotate word ${s.to} left by ${s.by} places.`;
    if (s.kind === 'round') return `After round ${s.round}, ${s.n} operations: ${s.sinceStart} of ${s.stateBits} switches differ from the start.`;
    return `Starting words added back. ${s.sinceStart} of ${s.stateBits} switches differ from the start.`;
  },
  check: {
    label: 'Run a quarter round',
    fields: [
      { name: 'a', label: 'First number', value: '286331153' },
      { name: 'b', label: 'Second number', value: '16909060' },
      { name: 'c', label: 'Third number', value: '2609737539' },
      { name: 'd', label: 'Fourth number', value: '19088743' },
    ],
    run(v) {
      const w = [v.a, v.b, v.c, v.d].map((x) => whole(x, 0, 4294967295));
      if (w.some((x) => x === null)) return 'Use four whole numbers from 0 to 4294967295.';
      const [a, b, c, d] = w as number[];
      const out = quarterRound([a, b, c, d]);
      return `The quarter round turns ${a}, ${b}, ${c}, ${d} into ${out.join(', ')}.`;
    },
  },
};

// ---------- Scene 2: the same block in, the same block out ----------

interface RepeatStep {
  done: number;
  line: number;
  sameAs: number;
  /** For each scrambled line, the earlier line it repeats (1-based), or 0. */
  sames: number[];
  outputs: number[][];
  repeatsIn: number;
  repeatsOut: number;
  groups: string[];
  input: number[];
}

const repeatTrace = (): RepeatStep[] => {
  const data = text(PICTURE_ROWS.join(''));
  const rec: EcbStep[] = [];
  const out = ecb(AES_KEY, data, (s) => rec.push(s));
  if (repeatedBlocks(out) !== 4) throw new Error('the picture must repeat 4 blocks after scrambling');
  const repeatsIn = repeatedBlocks(data);
  const letters: string[] = [];
  let next = 0;
  for (const s of rec) letters.push(s.sameAs >= 0 ? letters[s.sameAs] : String.fromCharCode(65 + next++));
  return Array.from({ length: 9 }, (_, done): RepeatStep => {
    const scrambled = rec.slice(0, done);
    const outputs = scrambled.map((s) => s.output);
    return {
      done,
      line: done,
      sameAs: done ? scrambled[done - 1].sameAs + 1 : 0,
      sames: scrambled.map((s) => s.sameAs + 1),
      outputs,
      repeatsIn,
      repeatsOut: repeatedBlocks(outputs.flat()),
      groups: letters.slice(0, done),
      input: data,
    };
  });
};

const lineIn = (x: string) => whole(x, 1, 8);

export const modesRepeat: Scene<RepeatStep> = {
  id: 'modes-repeat',
  title: 'Same block in, same block out',
  intro: ['modes.ecb.same'],
  notes: ['modes.ecb.drawn'],
  view: [470, 310],
  parts: [
    { title: 'Cut into blocks', say: 'modes.ecb.blocks' },
    { title: 'Scramble each one alone', say: 'modes.ecb.picture' },
  ],
  partOf: (s) => (s.done ? 1 : 0),
  trace: repeatTrace,
  draw(s) {
    const input: El[] = Array.from({ length: 128 }, (_, i): El => {
      const r = Math.floor(i / 16);
      const c = i % 16;
      return { key: `in-${r}-${c}`, tag: 'rect', role: String.fromCharCode(s.input[i]) === '#' ? 'message' : 'plain', x: 20 + 11 * c, y: 40 + 22 * r, a: { width: 9, height: 18 } };
    });
    const sent: El[] = s.outputs.flatMap((out, r): El[] => [
      ...out.map((byte, c): El => ({ key: `out-${r}-${c}`, tag: 'rect', role: ((byte >> 7) & 1) === 1 ? 'public' : 'plain', x: 240 + 11 * c, y: 40 + 22 * r, a: { width: 9, height: 18 } })),
      { key: `group-${r}`, tag: 'text', role: 'attacker', x: 446, y: 54 + 22 * r, text: s.groups[r], a: { 'font-size': 14 } },
      ...(s.sames[r] > 0 ? [{ key: `rep-${r}`, tag: 'rect' as const, role: 'attacker' as const, x: 418, y: 40 + 22 * r, n: 'repeatsOut', a: { width: 22, height: 18 } }] : []),
    ]);
    return [
      ...input,
      { key: 'in-label', tag: 'text', role: 'plain', x: 20, y: 28, text: 'Message, one line per block', a: { 'font-size': 12 } },
      ...sent,
      { key: 'out-label', tag: 'text', role: 'plain', x: 240, y: 28, text: 'Sent, first switch of each byte', a: { 'font-size': 12 } },
      { key: 'repeats', tag: 'text', role: 'plain', x: 20, y: 230, text: s.repeatsOut, k: 'repeatsOut', a: { 'font-size': 13 } },
      { key: 'repeats-label', tag: 'text', role: 'plain', x: 50, y: 230, text: 'sent blocks repeat an earlier one', a: { 'font-size': 13 } },
      { key: 'repeats-in', tag: 'text', role: 'plain', x: 20, y: 260, text: s.repeatsIn, k: 'repeatsIn', a: { 'font-size': 13 } },
      { key: 'repeats-in-label', tag: 'text', role: 'plain', x: 50, y: 260, text: 'message lines repeat an earlier one', a: { 'font-size': 13 } },
      { key: 'group-note', tag: 'text', role: 'plain', x: 20, y: 286, text: 'Same letter, same sent block. A grey box marks a repeat.', a: { 'font-size': 12 } },
    ];
  },
  caption(s) {
    if (s.done === 0) return `Eight lines of sixteen characters, eight blocks. ${s.repeatsIn} lines repeat an earlier line.`;
    const base =
      s.sameAs > 0 ? `Line ${s.line} scrambles to the same block as line ${s.sameAs}.` : `Line ${s.line} scrambles to a block not seen before.`;
    return s.done === 8 ? `${base} ${s.repeatsOut} sent blocks repeat.` : base;
  },
  check: {
    label: 'Compare two lines',
    fields: [
      { name: 'a', label: 'First line', value: '1' },
      { name: 'b', label: 'Second line', value: '4' },
    ],
    run(v) {
      const a = lineIn(v.a);
      const b = lineIn(v.b);
      if (a === null || b === null) return 'Use line numbers from 1 to 8.';
      const data = text(PICTURE_ROWS.join(''));
      const out = ecb(AES_KEY, data);
      const lineA = (x: number[]) => x.slice(16 * (a - 1), 16 * a);
      const lineB = (x: number[]) => x.slice(16 * (b - 1), 16 * b);
      if (sameBytes(lineA(data), lineB(data))) return 'Lines ' + `${a} and ${b} are the same, ` + 'and so are their scrambled blocks, all 128 switches.';
      const d = switchesDiffer(lineA(out), lineB(out));
      return `Lines ${a} and ${b} differ, and their scrambled blocks differ in ${d} of 128 switches.`;
    },
  },
};

// ---------- Scene 3: counter mode ----------

type Content = 'keystream' | 'message' | 'sent1' | 'sent2' | 'both' | 'guess' | 'recovered' | 'none';

interface CounterStep {
  phase: string;
  counter: number;
  len: number;
  rowA: number[];
  rowB: number[];
  rowC: number[];
  rowD: number[];
  knownA: number;
  knownB: number;
  knownC: number;
  knownD: number;
  ksOn: number;
  zeros: number;
  cancelBytes: number;
  blockBytes: number;
  counters: [number, number];
  recovered: string;
}

const counterTrace = (): CounterStep[] => {
  const rec: CtrStep[] = [];
  const c1 = ctr(AES_KEY, counterBlock(1), text(M1), (s) => rec.push(s));
  const c2 = ctr(AES_KEY, counterBlock(1), text(M2));
  const both = xorBytes(c1, c2);
  const guess = xorBytes(both, text(M2));
  if (!sameBytes(both, xorBytes(text(M1), text(M2))) || !sameBytes(guess, text(M1))) throw new Error('the cancelled messages must match the messages flipped together');
  const [k1, k2] = [rec[0].keystream, rec[1].keystream];
  const m1 = text(M1);
  const none: number[] = [];
  const plan: [string, number[][]][] = [
    ['setup', [none, m1, none, none]],
    ['scramble', [k1, m1, none, none]],
    ['flip', [k1, m1, rec[0].output, none]],
    ['scramble', [[...k1, ...k2], m1, rec[0].output, none]],
    ['flip', [[...k1, ...k2], m1, c1, none]],
    ['second', [[...k1, ...k2], m1, c1, c2]],
    ['cancel', [both, none, c1, c2]],
    ['guess', [both, text(M2), guess, c2]],
  ];
  return plan.map(([phase, rows], i): CounterStep => {
    const blk = i < 3 ? 0 : 1;
    const cancelled = phase === 'cancel' || phase === 'guess';
    return {
      phase,
      counter: rec[blk].counter[15],
      len: m1.length,
      rowA: pad(rows[0]),
      rowB: pad(rows[1]),
      rowC: pad(rows[2]),
      rowD: pad(rows[3]),
      knownA: rows[0].length,
      knownB: rows[1].length,
      knownC: rows[2].length,
      knownD: rows[3].length,
      ksOn: onesIn(rec[blk].keystream),
      zeros: cancelled ? both.filter((b) => b === 0).length : 0,
      cancelBytes: both.length,
      blockBytes: rec[0].keystream.length,
      counters: [rec[0].counter[15], rec[1].counter[15]],
      recovered: phase === 'guess' ? String.fromCharCode(...guess) : '',
    };
  });
};

// What each row holds at each step: keystream, message, sent, or an attacker's working.
const CONTENT: [Content, Content, Content, Content][] = [
  ['keystream', 'message', 'none', 'none'],
  ['keystream', 'message', 'none', 'none'],
  ['keystream', 'message', 'sent1', 'none'],
  ['keystream', 'message', 'sent1', 'none'],
  ['keystream', 'message', 'sent1', 'none'],
  ['keystream', 'message', 'sent1', 'sent2'],
  ['both', 'none', 'sent1', 'sent2'],
  ['both', 'guess', 'recovered', 'sent2'],
];
const ROW_LETTER = ['A', 'B', 'C', 'D'];
const ROW_Y = [40, 150, 260, 370];
const ROW_NAME: Record<Exclude<Content, 'none' | 'keystream'>, [string, Role]> = {
  message: ['Message 1', 'message'],
  sent1: ['Sent 1', 'public'],
  sent2: ['Sent 2, same counters', 'public'],
  both: ['Sent 1 flipped by sent 2', 'attacker'],
  guess: ['A guess at message 2', 'attacker'],
  recovered: ['Message 1, no key used', 'attacker'],
};
const CHAR_ROW = (c: Content) => c === 'message' || c === 'guess' || c === 'recovered';

export const modesCounter: Scene<CounterStep> = {
  id: 'modes-counter',
  title: 'Scrambling a counter instead',
  intro: ['modes.ctr.goal'],
  notes: ['modes.ctr.chacha', 'modes.ctr.picture', 'modes.ctr.tls'],
  view: [470, 480],
  parts: [
    { title: 'Scramble a counter, flip the message', say: 'modes.ctr.how' },
    { title: 'The same counter twice', say: 'modes.ctr.reuse' },
    { title: 'What a listener learns', say: 'modes.ctr.reveal' },
  ],
  partOf: (s) => (s.phase === 'guess' ? 2 : s.phase === 'second' || s.phase === 'cancel' ? 1 : 0),
  trace: counterTrace,
  draw(s, i) {
    const rows = [s.rowA, s.rowB, s.rowC, s.rowD];
    const known = [s.knownA, s.knownB, s.knownC, s.knownD];
    const els: El[] = [];
    ROW_LETTER.forEach((L, r) => {
      const content = CONTENT[i][r];
      const rowY = ROW_Y[r];
      const role: Role = content === 'keystream' ? 'secret' : content === 'none' ? 'plain' : ROW_NAME[content][1];
      for (let b = 0; b < known[r]; b++) {
        for (let sw = 1; sw <= 8; sw++) {
          const on = ((rows[r][b] >> (8 - sw)) & 1) === 1;
          els.push({ key: `${L}-${b}-${sw}`, tag: 'rect', role: on ? role : 'plain', x: 60 + 11 * b, y: rowY + 9 * (sw - 1), a: { width: 8, height: 8 } });
        }
      }
      if (known[r] > 0 && content !== 'none') {
        const label =
          content === 'keystream'
            ? known[r] === 2 * s.blockBytes
              ? `Counters ${s.counters[0]} and ${s.counters[1]} scrambled`
              : `Counter ${s.counter} scrambled`
            : ROW_NAME[content][0];
        els.push({ key: `${L}-label`, tag: 'text', role, x: 20, y: rowY - 8, text: label, a: { 'font-size': 12 } });
      }
      if (CHAR_ROW(content)) {
        for (let b = 0; b < known[r]; b++) {
          els.push({ key: `${L}-char-${b}`, tag: 'text', role, x: 60 + 11 * b, y: rowY + 86, text: rows[r][b] === 32 ? '' : String.fromCharCode(rows[r][b]), a: { 'font-size': 10 } });
        }
      }
      if (known[r] === 2 * s.blockBytes) {
        // Byte positions are 1-based: block b starts at byte b * blockBytes + 1.
        const pos = (b: number) => b * s.blockBytes + 1;
        els.push({ key: `${L}-start`, tag: 'text', role: 'plain', x: 20, y: rowY + 40, text: pos(0), a: { 'font-size': 10 } });
        els.push({ key: `${L}-mid`, tag: 'text', role: 'plain', x: 236, y: rowY - 8, text: pos(1), a: { 'font-size': 10 } });
      }
    });
    // On the cancel and guess steps the all-off byte columns of the flipped row are marked.
    if (s.zeros > 0) {
      s.rowA.forEach((b, j) => {
        if (b === 0) els.push({ key: `zero-${j}`, tag: 'rect', role: 'attacker', x: 60 + 11 * j, y: 112, n: 'zeros', a: { width: 8, height: 4 } });
      });
      els.push({ key: 'zeros', tag: 'text', role: 'plain', x: 270, y: 470, text: s.zeros, k: 'zeros', a: { 'font-size': 12 } });
      els.push({ key: 'zeros-label', tag: 'text', role: 'plain', x: 296, y: 470, text: 'bytes all off, marked', a: { 'font-size': 12 } });
    }
    return els;
  },
  caption(s) {
    if (s.phase === 'setup') return `Message 1, ${s.len} bytes. The counter starts at ${s.counter}.`;
    if (s.phase === 'scramble') return `Counter ${s.counter} scrambled with AES. ${s.ksOn} of its 128 switches are on.`;
    if (s.phase === 'flip') return `Message bytes flipped wherever scrambled counter ${s.counter} is on.`;
    if (s.phase === 'second') return 'Message 2 sent with the same key and the same counters.';
    if (s.phase === 'cancel') return `The listener flips the two sent messages together. ${s.zeros} of ${s.cancelBytes} bytes are all off.`;
    return `A guess at message 2 reveals message 1: ${s.recovered}`;
  },
  check: {
    label: 'Send both messages',
    fields: [
      { name: 'a', label: 'Counter for message 1', value: '1' },
      { name: 'b', label: 'Counter for message 2', value: '1' },
    ],
    run(v) {
      const a = whole(v.a, 0, 4294967294);
      const b = whole(v.b, 0, 4294967294);
      if (a === null || b === null) return 'Use whole numbers from 0 to 4294967294.';
      const c1 = ctr(AES_KEY, counterBlock(a), text(M1));
      const c2 = ctr(AES_KEY, counterBlock(b), text(M2));
      const target = xorBytes(text(M1), text(M2));
      const flipped = xorBytes(c1, c2);
      const m = target.filter((x, i) => x === flipped[i]).length;
      if (a === b) return 'Same counters: the sent messages flipped together ' + `equal the messages flipped together in ${m} of ${target.length} bytes.`;
      if (Math.abs(a - b) === 1) return `Counter ${Math.max(a, b)} is used by both messages, one block apart. That block is exposed.`;
      return 'Different counters: the sent messages flipped together ' + `match the messages flipped together in ${m} of ${target.length} bytes.`;
    },
  },
};

// ---------- Scene 4: the tag ----------

interface TamperStep {
  phase: string;
  blockNo: number;
  blockKind: string;
  acc: bigint;
  accOn: number;
  tampered: boolean;
  tagNow: number[];
  sent: number[];
  differ: number;
  verdict: string;
  flipByte: number;
  flipSwitchNo: number;
  blocks: number;
  aadBlocks: number;
  messageBlocks: number;
  firstBlock: number;
  flipCell: number;
  padFrom: number[];
}

const BYTE = 39;
const SWITCH = 1;
/** Poly1305 works on 16-byte blocks; the grid draws one row per block, one cell per byte. */
const POLY_BLOCK = 16;
/** Block kinds by 0-based index: the extra data blocks first, the lengths block last. */
const KIND = (b: number, aadBlocks: number, blocks: number) => (b < aadBlocks ? 'extra data' : b === blocks - 1 ? 'lengths' : 'message');
const blockName = (b: number, aadBlocks: number, blocks: number) => (b < aadBlocks ? 'extra data' : b === blocks - 1 ? 'lengths' : `message ${b}`);
const onesBig = (x: bigint) => ones(x);

const tamperTrace = (): TamperStep[] => {
  const { ct, tag } = chachaPolySeal(AEAD_KEY, AEAD_NONCE, AEAD_PLAIN, AEAD_AAD);
  const pk = polyKeyFor(AEAD_KEY, AEAD_NONCE);
  const good: PolyStep[] = [];
  const computed = poly1305(pk, macData(AEAD_AAD, ct), (p) => good.push(p));
  const bad = flipSwitch(ct, BYTE, 8 - SWITCH);
  const forged: PolyStep[] = [];
  const badTag = poly1305(pk, macData(AEAD_AAD, bad), (p) => forged.push(p));
  if (!sameBytes(computed, tag)) throw new Error('the computed tag must equal the sent tag');
  const opened = chachaPolyOpen(AEAD_KEY, AEAD_NONCE, ct, tag, AEAD_AAD);
  if (!opened || !sameBytes(opened, AEAD_PLAIN)) throw new Error('the honest message must open');
  if (chachaPolyOpen(AEAD_KEY, AEAD_NONCE, bad, tag, AEAD_AAD) !== null) throw new Error('the changed message must be refused');
  // Blocks are the extra data, the ciphertext, then the lengths. Each part ends in a block that is padded after its real bytes.
  const blocks = good.length;
  const aadBlocks = Math.ceil(AEAD_AAD.length / POLY_BLOCK);
  const ctBlocks = Math.ceil(ct.length / POLY_BLOCK);
  if (blocks !== aadBlocks + ctBlocks + 1) throw new Error('the blocks must be extra data, ciphertext, then lengths');
  const lastAad = aadBlocks - 1;
  const lastCt = aadBlocks + ctBlocks - 1;
  const padFrom = Array.from({ length: blocks }, (_, b) => (b === lastAad ? AEAD_AAD.length % POLY_BLOCK || POLY_BLOCK : b === lastCt ? ct.length % POLY_BLOCK || POLY_BLOCK : POLY_BLOCK));
  const firstBlock = good.findIndex((p, i) => p.after !== forged[i].after) + 1;
  if (firstBlock < 1) throw new Error('the changed message must change a block');
  const base = {
    sent: tag,
    flipByte: BYTE + 1,
    flipSwitchNo: SWITCH,
    tampered: false,
    tagNow: [] as number[],
    differ: 0,
    verdict: '',
    blocks,
    aadBlocks,
    messageBlocks: ctBlocks,
    firstBlock,
    flipCell: aadBlocks * POLY_BLOCK + BYTE,
    padFrom,
  };
  const out: TamperStep[] = [{ ...base, phase: 'start', blockNo: 0, blockKind: '', acc: 0n, accOn: 0 }];
  // Every block goes the same way: the first three show it, and the last ends the sum.
  const shown = (blockNo: number) => blockNo <= 3 || blockNo === blocks;
  good.forEach((p, i) => shown(i + 1) && out.push({ ...base, phase: 'block', blockNo: i + 1, blockKind: KIND(i, aadBlocks, blocks), acc: p.after, accOn: onesBig(p.after) }));
  out.push({
    ...base,
    phase: 'tag',
    blockNo: blocks,
    blockKind: '',
    acc: good[blocks - 1].after,
    accOn: onesBig(good[blocks - 1].after),
    tagNow: computed,
    differ: switchesDiffer(computed, tag),
    verdict: 'opens',
  });
  // Blocks before the first differing one agree with the honest run, so the replay starts there.
  forged.slice(firstBlock - 1).forEach((p, j) => (j < 2 || firstBlock + j === blocks) && out.push({ ...base, phase: 'tamper-block', blockNo: firstBlock + j, blockKind: KIND(firstBlock - 1 + j, aadBlocks, blocks), acc: p.after, accOn: onesBig(p.after), tampered: true }));
  out.push({
    ...base,
    phase: 'tamper-tag',
    blockNo: blocks,
    blockKind: '',
    acc: forged[blocks - 1].after,
    accOn: onesBig(forged[blocks - 1].after),
    tampered: true,
    tagNow: badTag,
    differ: switchesDiffer(badTag, tag),
    verdict: 'refused',
  });
  return out;
};


export const modesTamper: Scene<TamperStep> = {
  id: 'modes-tamper',
  title: 'A tag that catches changes',
  intro: ['modes.tag.change'],
  notes: ['modes.tag.key', 'modes.tag.tls', 'modes.tag.both', 'modes.tag.ghash', 'modes.tag.drop'],
  view: [470, 560],
  parts: [
    { title: 'What the tag covers', say: 'modes.tag.sent' },
    { title: 'Compute the tag', say: 'modes.tag.poly' },
    { title: 'Compare', say: 'modes.tag.compare' },
    { title: 'Change one switch', say: 'modes.tag.tamper' },
  ],
  partOf: (s) => ({ start: 0, block: 1, tag: 2 })[s.phase] ?? 3,
  trace: tamperTrace,
  draw(s) {
    const els: El[] = [];
    for (let b = 0; b < s.blocks; b++) {
      for (let j = 0; j < POLY_BLOCK; j++) {
        const padding = j >= s.padFrom[b];
        const attacked = s.tampered && POLY_BLOCK * b + j === s.flipCell;
        const role: Role = attacked ? 'attacker' : b === s.blocks - 1 || padding ? 'plain' : 'public';
        els.push({ key: `blk-${b}-${j}`, tag: 'rect', role, x: 20 + 11 * j, y: 40 + 18 * b, a: { width: 9, height: 14 } });
      }
      els.push({ key: `blk-label-${b}`, tag: 'text', role: 'plain', x: 214, y: 52 + 18 * b, text: blockName(b, s.aadBlocks, s.blocks), a: { 'font-size': 11 } });
    }
    for (let b = 0; b < s.blockNo; b++) els.push({ key: `read-${b}`, tag: 'rect', role: 'plain', x: 200, y: 40 + 18 * b, n: 'blockNo', a: { width: 8, height: 14 } });
    // The block being read has a frame round it.
    if (s.phase.endsWith('block')) els.push({ key: 'cursor', tag: 'rect', role: 'plain', x: 17, y: 37 + 18 * (s.blockNo - 1), a: { width: 180, height: 20 } });
    els.push({ key: 'acc-label', tag: 'text', role: 'plain', x: 20, y: 236, text: 'Running total, 130 switches', a: { 'font-size': 12 } });
    for (let p = 0; p < 130; p++) {
      const on = ((s.acc >> BigInt(129 - p)) & 1n) === 1n;
      els.push({ key: `acc-${p}`, tag: 'rect', role: on ? 'secret' : 'plain', x: 20 + 11 * (p % 26), y: 246 + 11 * Math.floor(p / 26), n: on ? 'accOn' : undefined, a: { width: 9, height: 9 } });
    }
    els.push({ key: 'acc-hex', tag: 'text', role: 'plain', x: 20, y: 316, text: s.acc.toString(16), real: true, a: { 'font-size': 10 } });
    els.push({ key: 'tag-label', tag: 'text', role: 'plain', x: 20, y: 346, text: 'Tag computed by the receiver', a: { 'font-size': 12 } });
    els.push({ key: 'sent-label', tag: 'text', role: 'plain', x: 20, y: 436, text: 'Tag sent', a: { 'font-size': 12 } });
    const bitOf = (bytes: number[], p: number) => (bytes[Math.floor(p / 8)] >> (7 - (p % 8))) & 1;
    for (let p = 0; p < 128; p++) {
      const at = { x: 20 + 11 * (p % 32), width: 9, height: 9 };
      els.push({ key: `sent-${p}`, tag: 'rect', role: bitOf(s.sent, p) === 1 ? 'public' : 'plain', x: at.x, y: 446 + 11 * Math.floor(p / 32), a: { width: 9, height: 9 } });
      if (s.tagNow.length === 16) {
        const mine = bitOf(s.tagNow, p);
        const same = mine === bitOf(s.sent, p);
        els.push({
          key: `tag-${p}`,
          tag: 'rect',
          role: same ? (mine === 1 ? 'public' : 'plain') : 'fail',
          x: at.x,
          y: 356 + 11 * Math.floor(p / 32),
          n: same ? undefined : 'differ',
          a: { width: 9, height: 9 },
        });
      }
    }
    if (s.verdict) {
      els.push({ key: 'verdict', tag: 'text', role: s.verdict === 'opens' ? 'ok' : 'fail', x: 20, y: 520, text: s.verdict, k: 'verdict', a: { 'font-size': 14 } });
      els.push({ key: 'verdict-label', tag: 'text', role: 'plain', x: 90, y: 520, text: 'the message', a: { 'font-size': 14 } });
    }
    if (s.tagNow.length === 16) {
      els.push({ key: 'differ', tag: 'text', role: 'plain', x: 20, y: 545, text: s.differ, k: 'differ', a: { 'font-size': 13 } });
      els.push({ key: 'differ-label', tag: 'text', role: 'plain', x: 60, y: 545, text: 'of 128 tag switches differ, drawn dashed', a: { 'font-size': 13 } });
      if (s.tampered) els.push({ key: 'attacked-label', tag: 'text', role: 'attacker', x: 300, y: 106, text: 'one switch changed', a: { 'font-size': 11 } });
    }
    return els;
  },
  caption(s, i, all) {
    const skipped = s.blockNo - (all[i - 1]?.blockNo ?? 0) - 1;
    if (s.phase === 'start') return `${s.blocks} blocks to read: extra data, ${s.messageBlocks} of message, the two lengths.`;
    if (s.phase === 'block' && skipped > 0) return `${skipped} more blocks go the same way, then the last one, the lengths.`;
    if (s.phase === 'block') return `Block ${s.blockNo}, ${s.blockKind}: added to the total, multiplied by r, wrapped round the clock.`;
    if (s.phase === 'tag') return 'The tag matches the one sent in all 128 switches. The message opens.';
    if (s.phase === 'tamper-block') {
      return s.blockNo === s.firstBlock
        ? `Switch ${s.flipSwitchNo} of byte ${s.flipByte} flipped. Blocks before ${s.firstBlock} agree, block ${s.firstBlock} differs.`
        : `Block ${s.blockNo}: the change carries on, and the total still differs from the honest run.`;
    }
    return `The tag differs from the one sent in ${s.differ} of 128 switches. Refused, nothing unscrambled.`;
  },
  check: {
    label: 'Change one switch',
    fields: [
      { name: 'byte', label: 'Byte (1 to 114, 0 for none)', value: '40' },
      { name: 'sw', label: 'Switch (1 to 8)', value: '1' },
    ],
    run(v) {
      const byte = whole(v.byte, 0, 114);
      const sw = whole(v.sw, 1, 8);
      if (byte === null || sw === null) return 'Use a byte from 0 to 114 and a switch from 1 to 8.';
      if (byte === 0) return 'No switch flipped. The tag matches and the message opens.';
      const { ct, tag } = chachaPolySeal(AEAD_KEY, AEAD_NONCE, AEAD_PLAIN, AEAD_AAD);
      const pk = polyKeyFor(AEAD_KEY, AEAD_NONCE);
      const bad = flipSwitch(ct, byte - 1, 8 - sw);
      const t = poly1305(pk, macData(AEAD_AAD, bad));
      const opened = chachaPolyOpen(AEAD_KEY, AEAD_NONCE, bad, tag, AEAD_AAD);
      const d = switchesDiffer(t, tag);
      const outcome = opened ? 'The message opens.' : 'Refused, nothing unscrambled.';
      return `Switch ${sw} of byte ${byte} flipped: ${d} of 128 tag switches differ. ${outcome}`;
    },
  },
};
