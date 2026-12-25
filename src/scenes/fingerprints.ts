import { bits, BLOCK, concat, differing, extend, firstCollision, flip, hex, hmacParts, hmacSha256, IPAD, keyThenMessage, OPAD, pbkdf2, prefix, tryInput, utf8 } from '../crypto/fingerprints';
import { H0, mixes, pad, sha256, sha256Rounds, words } from '../crypto/sha2';
import { SHA3_256_RATE, sha3_256, stateBits } from '../crypto/keccak';
import type { El, Role, Scene } from '../engine/scene';

// Layout helpers. Each El carries a stable key, a role for colour, and k or n where the trace supplies the value.
const ones = (b: number[]) => b.reduce((n, v) => n + v, 0);
const frame = (key: string, x: number, y: number, w: number, h: number): El => ({ key, tag: 'rect', role: 'plain', x, y, a: { width: w, height: h } });
const sw = (key: string, x: number, y: number, size: number, role: Role, n?: string): El => ({ key, tag: 'rect', role, x, y, a: { width: size, height: size }, n });
const txt = (key: string, x: number, y: number, text: string | number, role: Role = 'plain', k?: string, size = 13): El => ({ key, tag: 'text', role, x, y, text, k, a: { 'font-size': size } });
const realTxt = (e: El): El => ({ ...e, real: true });

/** A grid of switches: an outline box, then one filled square for each switch that is on. */
function grid(name: string, on: number[], x: number, y: number, cols: number, cell: number, role: Role, n: string): El[] {
  const rows = Math.ceil(on.length / cols);
  const out: El[] = [frame(`${name}-box`, x, y, cols * cell, rows * cell)];
  on.forEach((v, i) => {
    if (v) out.push(sw(`${name}-${i}`, x + (i % cols) * cell, y + Math.floor(i / cols) * cell, cell - 1, role, n));
  });
  return out;
}

// ---------------------------------------------------------------- fp-what

/** The input grid: where its cells sit, and the one switch the second input changes. */
const IN_X = 16;
const IN_Y = 40;
const IN_COLS = 16;
const IN_CELL = 8;
const FLIP_AT = 7;

interface WhatStep {
  kind: 'input' | 'print' | 'flip' | 'printB' | 'differ' | 'again';
  textA: string;
  textB: string;
  flipAt: number;
  inBytes: number;
  inBits: number;
  inA: number[];
  inB: number[];
  inOnA: number;
  inOnB: number;
  outBits: number;
  outA: number[];
  outB: number[];
  outOnA: number;
  outOnB: number;
  againBits: number[];
  againOn: number;
  againDiffer: number;
  againHex1: string;
  againHex2: string;
  diff: number[];
  differ: number;
  hexA: string;
  hexB: string;
  hexA1: string;
  hexA2: string;
  hexB1: string;
  hexB2: string;
}

export const fpWhat: Scene<WhatStep> = {
  id: 'fp-what',
  title: 'A fingerprint of any input',
  intro: ['fp.what.goal'],
  notes: ['fp.what.avalanche', 'fp.what.goals'],
  view: [480, 400],
  parts: [
    { title: 'Always 256 switches', say: 'fp.what.size' },
    { title: 'Flip one switch', say: 'fp.what.flip' },
    { title: 'The same input again', say: 'fp.what.same' },
  ],
  partOf: (s) => ({ input: 0, print: 0, flip: 1, printB: 1, differ: 1, again: 2 })[s.kind],
  trace() {
    const textA = 'crypto in motion';
    const a = utf8(textA);
    const b = flip(a, FLIP_AT);
    const fa = sha256(a);
    const fb = sha256(b);
    // The second run of the same input, for the "again" step.
    const fa2 = sha256(utf8(textA));
    const outBits = fa.length * 8;
    if (outBits !== 256) throw new Error('SHA-256 must give 256 switches');
    const hexA = hex(fa);
    const hexB = hex(fb);
    if (hexA !== hex(fa2)) throw new Error('the same input must give the same fingerprint');
    const outA = bits(fa);
    const outB = bits(fb);
    const againBits = bits(fa2);
    const diff = outA.map((v, i) => v ^ outB[i]);
    const differ = differing(fa, fb);
    if (ones(diff) !== differ) throw new Error('the differing switches must count the same');
    const inA = bits(a);
    const inB = bits(b);
    const base = {
      textA,
      textB: new TextDecoder().decode(b),
      flipAt: FLIP_AT,
      inBytes: a.length,
      inBits: inA.length,
      inA,
      inB,
      inOnA: ones(inA),
      inOnB: ones(inB),
      outBits,
      outA,
      outB,
      outOnA: ones(outA),
      outOnB: ones(outB),
      againBits,
      againOn: ones(againBits),
      againDiffer: differing(fa, fa2),
      againHex1: hex(fa2).slice(0, 32),
      againHex2: hex(fa2).slice(32),
      diff,
      differ,
      hexA,
      hexB,
      hexA1: hexA.slice(0, 32),
      hexA2: hexA.slice(32),
      hexB1: hexB.slice(0, 32),
      hexB2: hexB.slice(32),
    };
    return (['input', 'print', 'flip', 'printB', 'differ', 'again'] as const).map((kind) => ({ kind, ...base }));
  },
  draw(s) {
    // The input is changed only from the "flip" step on. The "again" step shows the unchanged input.
    const flipped = s.kind === 'flip' || s.kind === 'printB' || s.kind === 'differ';
    const out: El[] = [
      ...grid('in', flipped ? s.inB : s.inA, IN_X, IN_Y, IN_COLS, IN_CELL, 'message', flipped ? 'inOnB' : 'inOnA'),
      txt('text-in', 16, 32, flipped ? s.textB : s.textA, 'message', flipped ? 'textB' : 'textA'),
      txt('in-label', 160, 72, `input, ${s.inBytes} bytes`),
    ];
    if (flipped) {
      // The changed switch's cell, as grid() places it; the 13-wide ring is centred on the 7-wide switch.
      const cellX = IN_X + (s.flipAt % IN_COLS) * IN_CELL;
      const cellY = IN_Y + Math.floor(s.flipAt / IN_COLS) * IN_CELL;
      out.push({ key: 'flip-ring', tag: 'rect', role: 'plain', x: cellX - 3, y: cellY - 3, a: { width: 13, height: 13 } });
      out.push(txt('flip-label', 160, 92, 'one switch changed'));
    }
    if (s.kind !== 'input') {
      out.push(...grid('fa', s.outA, 16, 150, 16, 9, 'public', 'outOnA'), txt('fa-label', 16, 142, 'fingerprint A'));
      out.push(realTxt(txt('hexA1', 16, 340, s.hexA1, 'public', 'hexA1', 11)), realTxt(txt('hexA2', 16, 354, s.hexA2, 'public', 'hexA2', 11)));
    }
    if (s.kind === 'printB' || s.kind === 'differ') {
      out.push(...grid('fb', s.outB, 172, 150, 16, 9, 'public', 'outOnB'), txt('fb-label', 172, 142, 'fingerprint B'));
      out.push(realTxt(txt('hexB1', 16, 372, s.hexB1, 'public', 'hexB1', 11)), realTxt(txt('hexB2', 16, 386, s.hexB2, 'public', 'hexB2', 11)));
    }
    if (s.kind === 'differ') {
      out.push(...grid('df', s.diff, 328, 150, 16, 9, 'working', 'differ'), txt('df-label', 328, 142, 'switches that differ', 'plain', undefined, 11));
      out.push(txt('differ', 328, 314, s.differ, 'plain', 'differ'), txt('differ-label', 360, 314, 'switches differ', 'plain', undefined, 12));
    }
    if (s.kind === 'again') {
      out.push(...grid('fb', s.againBits, 172, 150, 16, 9, 'public', 'againOn'), txt('fb-label', 172, 142, 'fingerprint A, run again'));
      out.push(realTxt(txt('againHex1', 16, 372, s.againHex1, 'public', 'againHex1', 11)), realTxt(txt('againHex2', 16, 386, s.againHex2, 'public', 'againHex2', 11)));
      out.push(
        txt('again-label', 16, 316, 'same input, same fingerprint', 'plain', undefined, 12),
        txt('againDiffer', 328, 316, s.againDiffer, 'plain', 'againDiffer'),
        txt('againDiffer-label', 360, 316, 'switches differ', 'plain', undefined, 12),
      );
    }
    return out;
  },
  caption(s) {
    switch (s.kind) {
      case 'input':
        return `Input: ${s.textA}, ${s.inBits} switches, ${s.inOnA} of them on.`;
      case 'print':
        return `Fingerprint A: ${s.outBits} switches, ${s.outOnA} of them on.`;
      case 'flip':
        return 'Flip one switch in the input. The changed switch is ringed.';
      case 'printB':
        return `One switch changed the input to ${s.textB}. New fingerprint below.`;
      case 'differ':
        return `The two fingerprints differ in ${s.differ} of ${s.outBits} switches.`;
      case 'again':
        return `Same input, run again: the two fingerprints differ in ${s.againDiffer} of ${s.outBits} switches.`;
    }
  },
  check: {
    label: 'Compare fingerprints',
    fields: [
      { name: 'text', label: 'Your text', value: 'crypto in motion' },
      { name: 'switch', label: 'Switch to flip', value: '7' },
    ],
    run(v) {
      const bytes = utf8(v.text);
      if (bytes.length > 200) return 'Use at most 200 characters.';
      if (bytes.length === 0) return 'Type some text first.';
      const i = /^\d+$/.test(v.switch.trim()) ? Number(v.switch) : -1;
      if (i < 0 || i >= bytes.length * 8) return `Pick a switch from 0 to ${bytes.length * 8 - 1}.`;
      const fa = sha256(bytes);
      const d = differing(fa, sha256(flip(bytes, i)));
      return `Your text with switch ${i} flipped differs in ${d} of ${fa.length * 8} fingerprint switches.`;
    },
  },
};

// ---------------------------------------------------------------- fp-sha2

const hex8 = (v: number) => v.toString(16).padStart(8, '0');
const onRows = (rows: number[][]) => rows.reduce((n, row) => n + ones(row), 0);
/** A 32-bit word as 32 switches, highest first. */
const rowsOf = (ws: number[]) => ws.map((w) => bits(Uint8Array.of(w >>> 24, (w >>> 16) & 255, (w >>> 8) & 255, w & 255)));
interface ShaStep {
  kind: 'input' | 'pad' | 'start' | 'mix1' | 'mix2' | 'slide' | 'jump' | 'last' | 'add';
  msg: string;
  msgBitCount: number;
  msgOn: number;
  padExtraOn: number;
  blockBits: number[];
  lengthBits: number;
  rounds: number;
  /** Rounds finished so far. */
  round: number;
  /** The eight words. `origin` names where each came from, so a word that moves keeps its drawing. */
  words: number[];
  origin: string[];
  on: number;
  /** Which word of the block the round in progress takes in, counted from 0, while the block still has words to give. */
  taking: number | null;
  mix1: number[];
  mix2: number[];
  digestHex: string;
}

/** Rounds shown one at a time after the first, and the rounds shown after that, eight apart. */
const SINGLE_ROUNDS = 8;
const JUMP = 8;
const WORD_X = 50;
const WORD_CELL = 9;
const wordTop = (j: number) => 146 + 28 * j;
const oneRow = (w: number) => rowsOf([w])[0];

/** 32 switches in a row, in a frame. `name` is the word's own key, so the row moves when the word does. */
function wordRow(place: string, name: string, on: number[], y: number, role: Role, n?: string): El[] {
  return [
    frame(`${place}-box`, WORD_X - 2, y - 2, 32 * WORD_CELL + 3, 13),
    ...on.flatMap((v, b) => (v ? [sw(`${name}-${b}`, WORD_X + b * WORD_CELL, y, WORD_CELL - 1, role, n)] : [])),
  ];
}

export const fpSha2: Scene<ShaStep> = {
  id: 'fp-sha2',
  title: 'Inside SHA-256: padding and rounds',
  intro: ['fp.sha2.goal'],
  notes: ['fp.sha2.real'],
  view: [480, 470],
  parts: [
    { title: 'Fill a block', say: 'fp.sha2.pad' },
    { title: 'Eight words', say: 'fp.sha2.start' },
    { title: 'One round, slowly', say: 'fp.sha2.rounds' },
    { title: 'All 64 rounds', say: 'fp.sha2.repeat' },
    { title: 'Add the start back', say: 'fp.sha2.add' },
  ],
  partOf: (s) => (s.kind === 'input' || s.kind === 'pad' ? 0 : s.kind === 'start' ? 1 : s.kind === 'last' || s.kind === 'add' ? 4 : s.round <= 1 && s.taking === 0 ? 2 : 3),
  trace() {
    const msg = utf8('abc');
    const r = sha256Rounds(msg);
    if (hex(r.digest) !== hex(sha256(msg))) throw new Error('the rounds must give the digest');
    if (r.chain.at(-1)!.join() !== words(r.digest).join()) throw new Error('the last chain must equal the digest words');
    const padded = pad(msg);
    const blockBits = bits(padded);
    const msgBits = bits(msg);
    const rounds = r.rounds.length;
    if (padded.length !== BLOCK) throw new Error('the message must fill one block');
    let now: ShaStep = {
      kind: 'input',
      msg: 'abc',
      msgBitCount: msgBits.length,
      msgOn: ones(msgBits),
      padExtraOn: ones(blockBits) - ones(msgBits),
      blockBits: msgBits,
      lengthBits: msg.length * 8,
      rounds,
      round: 0,
      words: [],
      origin: [],
      on: 0,
      taking: null,
      mix1: [],
      mix2: [],
      digestHex: '',
    };
    const steps = [now];
    const push = (change: Partial<ShaStep>) => steps.push((now = { ...now, mix1: [], mix2: [], ...change }));
    const state = (ws: number[], origin: string[]) => ({ words: ws, origin, on: onRows(rowsOf(ws)) });
    /** The round puts new words at places 1 and 5; the other six move down one place. */
    const moved = (n: number) => now.origin.map((_, j) => (j === 0 ? `r${n}a` : j === 4 ? `r${n}e` : now.origin[j - 1]));
    push({ kind: 'pad', blockBits });
    push({ kind: 'start', ...state([...H0], H0.map((_, j) => `h${j}`)) });
    const first = r.rounds[0];
    const [t1, t2] = mixes(H0, first.k, first.w);
    if ((t1 + t2) >>> 0 !== first.s[0] || (H0[3] + t1) >>> 0 !== first.s[4]) throw new Error('the two mixes must give the two new words');
    push({ kind: 'mix1', taking: 0, mix1: oneRow(t1) });
    push({ kind: 'mix2', taking: 0, mix1: oneRow(t1), mix2: oneRow(t2) });
    for (let n = 1; n <= SINGLE_ROUNDS; n++) push({ kind: 'slide', taking: n - 1, round: n, ...state(r.rounds[n - 1].s, moved(n)) });
    for (let n = SINGLE_ROUNDS + JUMP; n <= rounds; n += JUMP) push({ kind: 'jump', taking: n <= 16 ? n - 1 : null, round: n, ...state(r.rounds[n - 1].s, H0.map((_, j) => `after${n}-${j}`)) });
    push({ kind: 'last', taking: null });
    push({ kind: 'add', ...state(r.chain.at(-1)!, H0.map((_, j) => `out${j}`)), digestHex: hex(r.digest) });
    return steps;
  },
  draw(s) {
    const out: El[] = [];
    // The block, one row for each of its 16 words.
    // Large while it is being filled, then out of the way of the eight words.
    const filling = s.kind === 'input' || s.kind === 'pad';
    const cell = filling ? 12 : 5;
    const [bx, by] = [50, 34];
    out.push(txt('block-label', bx, 24, s.kind === 'input' ? 'the message, abc' : 'the padded block, 16 words, one per row', 'plain', undefined, 14), frame('block-box', bx, by, 32 * cell, 16 * cell));
    s.blockBits.forEach((v, i) => {
      if (!v) return;
      const isMsg = i < s.msgBitCount;
      out.push(sw(`blk-${i}`, bx + (i % 32) * cell, by + Math.floor(i / 32) * cell, cell - 1, isMsg ? 'message' : 'working', isMsg ? 'msgOn' : 'padExtraOn'));
    });
    if (s.kind === 'pad') out.push(txt('one-label', bx, 252, 'top row: abc, then one switch on'), txt('zero-label', bx, 274, 'middle: zeros'), txt('len-label', bx, 296, `bottom row: the length, ${s.lengthBits}`));
    if (s.taking !== null) out.push(frame('cursor-take', bx - 3, by + s.taking * cell - 2, 32 * cell + 6, cell + 3), txt('take-label', 224, by + s.taking * cell + 8, `round ${s.taking + 1} takes this word`));
    else if (s.kind === 'jump') out.push(txt('take-label', 224, 78, 'later rounds take words'), txt('take-label2', 224, 96, 'stirred from these 16'));
    if (!s.words.length) return out;

    const fresh = s.kind === 'slide';
    const role: Role = s.kind === 'add' ? 'public' : 'working';
    s.words.forEach((w, j) => {
      const y = wordTop(j);
      out.push(txt(`name${j}`, 24, y + 10, j + 1, 'plain', undefined, 14), ...wordRow(`word${j}`, s.origin[j], oneRow(w), y, role, 'on'));
      if (fresh) out.push(txt(`tag${j}`, 346, y + 10, j === 0 || j === 4 ? 'new' : `was word ${j}`, 'plain', undefined, 13));
      out.push(realTxt(txt(`hex${j}`, 412, y + 10, hex8(w), 'plain', undefined, 11)));
    });
    // The words the current mix reads are outlined.
    const reads = (from: number, to: number) => frame('cursor-reads', WORD_X - 6, wordTop(from) - 7, 32 * WORD_CELL + 11, 28 * (to - from) + 23);
    if (s.kind === 'mix1') out.push(reads(4, 7));
    if (s.kind === 'mix2') out.push(reads(0, 2));
    if (s.mix1.length) out.push(txt('mix1-label', WORD_X, 384, 'mix one: words 5 to 8, the block word, a constant', 'plain', undefined, 13), ...wordRow('mix1', 'mix1', s.mix1, 392, 'working'));
    if (s.mix2.length) out.push(txt('mix2-label', WORD_X, 426, 'mix two: words 1 to 3', 'plain', undefined, 13), ...wordRow('mix2', 'mix2', s.mix2, 434, 'working'));
    if (!s.mix1.length && s.kind !== 'start') {
      // How far the 64 rounds have come.
      const w = 32 * WORD_CELL + 3;
      out.push(frame('bar-box', WORD_X - 2, 400, w, 12), sw('bar', WORD_X - 2, 400, 12, 'working'));
      out.at(-1)!.a = { width: (w * s.round) / s.rounds, height: 12 };
      out.push(txt('round', WORD_X, 436, s.round, 'plain', 'round', 14), txt('round-label', WORD_X + 26, 436, `of ${s.rounds} rounds done`, 'plain', undefined, 14));
    }
    if (s.kind === 'add') out.push(txt('print-label', 346, wordTop(0) + 10, 'the fingerprint'), realTxt(txt('digest', 20, 460, s.digestHex, 'public', 'digestHex', 11)));
    return out;
  },
  caption(s) {
    switch (s.kind) {
      case 'input':
        return `The message ${s.msg} is ${s.msgBitCount} switches. A block needs ${BLOCK * 8}.`;
      case 'pad':
        return `Padding fills the block: one switch on, zeros, and the length ${s.lengthBits} at the end.`;
      case 'start':
        return 'Eight starting words, the same for every message.';
      case 'mix1':
        return 'Mix one stirs words 5 to 8 together with the first word of the block.';
      case 'mix2':
        return 'Mix two stirs words 1 to 3.';
      case 'slide':
        if (s.round === 1) return 'All words move down. Both mixes make word 1. Mix one goes into word 5.';
        if (s.round === 4) return 'Round 4 done. No starting word is left as it was.';
        return `Round ${s.round}: two new words, and six move down one place.`;
      case 'jump':
        return s.round === s.rounds ? `All ${s.rounds} rounds are done.` : `${JUMP} rounds later: ${s.round} of ${s.rounds} done.`;
      case 'last':
        return 'These eight words are not the fingerprint yet.';
      case 'add':
        return 'Each starting word is added to the word in its place. This is the fingerprint.';
    }
  },
  check: {
    label: 'Count the blocks',
    fields: [{ name: 'text', label: 'Your text', value: 'abc' }],
    run(v) {
      if (v.text.length > 200) return 'Use at most 200 characters.';
      const bytes = utf8(v.text);
      const blocks = pad(bytes).length / BLOCK;
      const plural = blocks === 1 ? 'block' : 'blocks';
      const rounds = sha256Rounds(bytes).rounds.length;
      return `Your ${bytes.length} bytes pad to ${blocks} ${plural} of ${BLOCK} bytes, so ${rounds} rounds run.`;
    },
  },
};

// ---------------------------------------------------------------- fp-sha3

interface SpongeStep {
  kind: 'empty' | 'absorb' | 'stir' | 'squeeze';
  switches: number[];
  outBits: number;
  rateBits: number;
  capBits: number;
  stateBits: number;
  rateRows: number;
  capRows: number;
  outOn: number;
  restOn: number;
  capOn: number;
  onAll: number;
  digestHex: string;
  digestHex1: string;
  digestHex2: string;
}

const countIn = (b: number[], from: number, to: number) => ones(b.slice(from, to));
/** Bits per lane of the state, and the state length, read from the library rather than typed here. */
const LANE_BITS = 64;
const STATE_BITS = stateBits(Array(25).fill(0n)).length;
const RATE_BITS = SHA3_256_RATE * 8;
const CAP_BITS = STATE_BITS - RATE_BITS;

export const fpSha3: Scene<SpongeStep> = {
  id: 'fp-sha3',
  title: 'Inside SHA-3: the sponge',
  intro: ['fp.sha3.goal'],
  notes: ['fp.sha3.capacity', 'fp.sha3.layout'],
  view: [480, 330],
  parts: [
    { title: 'A large state', say: 'fp.sha3.state' },
    { title: 'Take the message in', say: 'fp.sha3.absorb' },
    { title: 'Stir, then read out', say: 'fp.sha3.stir' },
  ],
  partOf: (s) => ({ empty: 0, absorb: 1, stir: 2, squeeze: 2 })[s.kind],
  trace() {
    const phases: string[] = [];
    const states: bigint[][] = [];
    const digest = sha3_256(utf8('abc'), (phase, state) => {
      phases.push(phase);
      states.push(state);
    });
    if (phases.join() !== 'absorb,stir,squeeze') throw new Error('one block, one stir, one squeeze');
    // The message goes into the rate only: the capacity part must be all off until the stir.
    if (countIn(stateBits(states[0]), RATE_BITS, STATE_BITS) !== 0) throw new Error('the absorbed input must stay inside the rate');
    // The first bytes read from the squeezed state, least significant switch first in each byte, must be the fingerprint.
    const read = stateBits(states[states.length - 1]).slice(0, digest.length * 8);
    const got = Uint8Array.from({ length: digest.length }, (_, j) => read.slice(8 * j, 8 * j + 8).reduce((n, b, z) => n | (b << z), 0));
    if (hex(got) !== hex(digest)) throw new Error('the first bytes of the squeezed state must equal the fingerprint');
    const hx = hex(digest);
    const base = { rateBits: RATE_BITS, capBits: CAP_BITS, stateBits: STATE_BITS, rateRows: RATE_BITS / LANE_BITS, capRows: CAP_BITS / LANE_BITS, outBits: digest.length * 8 };
    const make = (kind: SpongeStep['kind'], switches: number[]): SpongeStep => {
      const squeeze = kind === 'squeeze';
      return {
        ...base,
        kind,
        switches,
        outOn: countIn(switches, 0, base.outBits),
        restOn: countIn(switches, base.outBits, RATE_BITS),
        capOn: countIn(switches, RATE_BITS, STATE_BITS),
        onAll: ones(switches),
        digestHex: squeeze ? hx : '',
        digestHex1: squeeze ? hx.slice(0, 32) : '',
        digestHex2: squeeze ? hx.slice(32) : '',
      };
    };
    const steps = [make('empty', stateBits(Array(25).fill(0n)))];
    phases.forEach((phase, i) => steps.push(make(phase as SpongeStep['kind'], stateBits(states[i]))));
    return steps;
  },
  draw(s) {
    const outRole: Role = s.kind === 'absorb' ? 'message' : s.kind === 'squeeze' ? 'public' : 'working';
    const out: El[] = [frame('state-box', 16, 30, 384, 150)];
    s.switches.forEach((v, i) => {
      if (!v) return;
      const role: Role = i < s.outBits ? outRole : 'working';
      const n = i < s.outBits ? 'outOn' : i < s.rateBits ? 'restOn' : 'capOn';
      // Switch i is bit i % 64 of lane floor(i / 64): one row per lane, lowest bit first.
      out.push(sw(`s-${i}`, 16 + (i % LANE_BITS) * 6, 30 + Math.floor(i / LANE_BITS) * 6, 5, role, n));
    });
    out.push(
      { key: 'rate-bracket', tag: 'line', role: 'plain', x: 408, y: 30, a: { x1: 0, y1: 0, x2: 0, y2: s.rateRows * 6 } },
      { key: 'capacity-bracket', tag: 'line', role: 'plain', x: 408, y: 30 + s.rateRows * 6, a: { x1: 0, y1: 0, x2: 0, y2: s.capRows * 6 } },
      txt('rate-label', 414, 84, 'rate', 'plain', undefined, 12),
      txt('cap-label', 414, 160, 'capacity', 'plain', undefined, 11),
      txt('rate-long', 16, 204, `rate: first ${s.rateRows} rows, ${s.rateBits} switches`),
      txt('cap-long', 16, 224, `capacity: last ${s.capRows} rows, ${s.capBits} switches, never sent`, 'plain', undefined, 12),
      txt('out-label', 16, 244, 'output switches on'),
      txt('outOn', 270, 244, s.outOn, 'public', 'outOn'),
      txt('rest-label', 16, 262, 'rest of the rate switches on'),
      txt('restOn', 270, 262, s.restOn, 'plain', 'restOn'),
      txt('cap-count-label', 16, 280, 'capacity switches on'),
      txt('capOn', 270, 280, s.capOn, 'plain', 'capOn'),
    );
    if (s.kind === 'squeeze') {
      out.push(txt('squeeze-label', 16, 300, `output: first ${s.outBits} switches`, 'public', undefined, 12));
      out.push(realTxt(txt('digestHex1', 16, 312, s.digestHex1, 'public', 'digestHex1', 11)), realTxt(txt('digestHex2', 16, 326, s.digestHex2, 'public', 'digestHex2', 11)));
    }
    return out;
  },
  caption(s) {
    switch (s.kind) {
      case 'empty':
        return `The state starts with all ${s.stateBits} switches off.`;
      case 'absorb':
        return `Absorb: the padded input turns on ${s.onAll} switches, all inside the rate.`;
      case 'stir':
        return `Stir: one stirring run mixes all ${s.stateBits}. Now ${s.capOn} capacity switches are on.`;
      case 'squeeze':
        return `Squeeze: the first ${s.outBits} switches are read out as the fingerprint.`;
    }
  },
  check: {
    label: 'Run the sponge',
    fields: [{ name: 'text', label: 'Your text', value: 'abc' }],
    run(v) {
      if (v.text.length > 1000) return 'Use at most 1000 characters.';
      const bytes = utf8(v.text);
      let blocks = 0;
      sha3_256(bytes, (phase) => {
        if (phase === 'absorb') blocks++;
      });
      const plural = blocks === 1 ? 'block' : 'blocks';
      return `Your ${bytes.length} bytes were absorbed in ${blocks} ${plural} of ${SHA3_256_RATE} bytes, then stirred and squeezed.`;
    },
  },
};

// ---------------------------------------------------------------- fp-collide

interface CollideStep {
  tries: number;
  pairs: number;
  pairsText: string;
  values: number;
  kept: number;
  latest: string;
  latestValue: number;
  dots: { i: number; value: number }[];
  match: { first: number; second: number; value: number; inputA: string; inputB: string; hexA: string; hexB: string; differ: number } | null;
  outBits: number;
}

const COLLIDE_LABEL = 'fingerprints';
const COLLIDE_KEPT = 16;

export const fpCollide: Scene<CollideStep> = {
  id: 'fp-collide',
  title: 'Two inputs, the same first switches',
  intro: ['fp.collide.goal'],
  notes: ['fp.collide.real', 'fp.collide.note', 'fp.collide.sha1'],
  view: [480, 480],
  parts: [
    { title: 'Try one input after another', say: 'fp.collide.pairs' },
    { title: 'Pairs pile up', say: 'fp.collide.why' },
    { title: 'A match', say: 'fp.collide.growth' },
  ],
  partOf: (s) => (s.match ? 2 : s.tries > 4 ? 1 : 0),
  trace() {
    const all: { i: number; value: number }[] = [];
    const c = firstCollision(COLLIDE_KEPT, COLLIDE_LABEL, (i, value) => all.push({ i, value }));
    if (all.length !== c.tries) throw new Error('every try must be recorded');
    const firstFp = sha256(tryInput(COLLIDE_LABEL, c.first));
    const secondFp = sha256(tryInput(COLLIDE_LABEL, c.second));
    if (prefix(firstFp, COLLIDE_KEPT) !== c.value) throw new Error('the first input must have the shared value');
    const tries = [1, 2, 3, 4, 8, 16, 32, 64, 128, c.tries - 1, c.tries];
    return tries.map((t): CollideStep => {
      const pairs = (t * (t - 1)) / 2;
      const latestValue = all[t - 1].value;
      const match =
        t === c.tries
          ? {
              first: c.first,
              second: c.second,
              value: c.value,
              inputA: `${COLLIDE_LABEL} ${c.first}`,
              inputB: `${COLLIDE_LABEL} ${c.second}`,
              hexA: hex(firstFp),
              hexB: hex(secondFp),
              differ: differing(firstFp, secondFp),
            }
          : null;
      return {
        tries: t,
        pairs,
        pairsText: pairs.toLocaleString('en-GB'),
        values: 2 ** COLLIDE_KEPT,
        kept: COLLIDE_KEPT,
        latest: `${COLLIDE_LABEL} ${t - 1}`,
        latestValue,
        dots: all.slice(0, t),
        match,
        outBits: firstFp.length * 8,
      };
    });
  },
  draw(s) {
    const out: El[] = [frame('field-box', 16, 40, 320, 320)];
    s.dots.forEach((d) => {
      out.push({
        key: `try-${d.i}`,
        tag: 'circle',
        role: 'attacker',
        x: 16 + (d.value % 256) * 1.25,
        y: 40 + Math.floor(d.value / 256) * 1.25,
        a: { r: 2 },
        n: 'tries',
      });
    });
    out.push(
      txt('values', 16, 30, s.values, 'plain', 'values'),
      txt('values-label', 70, 30, 'possible values'),
      txt('tries-label', 350, 60, 'tries', 'plain', undefined, 12),
      txt('tries', 350, 80, s.tries, 'attacker', 'tries'),
      txt('pairs-label', 350, 110, 'pairs', 'plain', undefined, 12),
      txt('pairs', 350, 130, s.pairs, 'plain', 'pairs'),
      txt('latest-label', 350, 160, 'latest input', 'plain', undefined, 12),
      txt('latest', 350, 180, s.latest, 'attacker', 'latest', 12),
    );
    const m = s.match;
    if (m) {
      out.push(
        { key: 'match-ring', tag: 'circle', role: 'attacker', x: 16 + (m.value % 256) * 1.25, y: 40 + Math.floor(m.value / 256) * 1.25, a: { r: 7 } },
        txt('same-a', 350, 230, 'same first', 'attacker', undefined, 12),
        txt('same-b', 350, 246, `${s.kept} switches`, 'attacker', undefined, 12),
        txt('a-note', 16, 376, "a dot's position only encodes its value", 'plain', undefined, 12),
        txt('input-a', 16, 396, m.inputA, 'attacker', 'match.inputA', 12),
        txt('input-a-label', 150, 396, 'first input', 'plain', undefined, 12),
        txt('input-b', 16, 414, m.inputB, 'attacker', 'match.inputB', 12),
        txt('input-b-label', 150, 414, 'second input', 'plain', undefined, 12),
        realTxt(txt('hexA', 16, 434, m.hexA, 'attacker', 'match.hexA', 11)),
        realTxt(txt('hexB', 16, 450, m.hexB, 'attacker', 'match.hexB', 11)),
        txt('differ', 16, 468, m.differ, 'plain', 'match.differ', 12),
        txt('differ-label', 48, 468, `of ${s.outBits} full fingerprint switches differ`, 'plain', undefined, 12),
      );
    }
    return out;
  },
  caption(s) {
    if (s.match) return `Input ${s.match.inputB} matches input ${s.match.inputA} after ${s.tries} tries.`;
    const verb = s.tries === 1 ? 'try makes' : 'tries make';
    const noun = s.pairs === 1 ? 'pair' : 'pairs';
    return `${s.tries} ${verb} ${s.pairsText} ${noun}, and still no match.`;
  },
  check: {
    label: 'Search for a match',
    fields: [
      { name: 'bits', label: 'Switches kept', value: '16' },
      { name: 'label', label: 'Input label', value: 'fingerprints' },
    ],
    run(v) {
      const n = /^\d+$/.test(v.bits.trim()) ? Number(v.bits) : -1;
      if (n < 1 || n > 24) return 'Pick a whole number of switches from 1 to 24.';
      if (v.label.length > 40) return 'Use at most 40 characters for the label.';
      const c = firstCollision(n, v.label);
      return `Keeping ${n} switches, ${v.label} ${c.first} and ${v.label} ${c.second} matched after ${c.tries} tries.`;
    },
  },
};

// ---------------------------------------------------------------- fp-extend

const EXT_KEY = utf8('sixteen byte key');
const EXT_MSG = utf8('amount=10&to=bob');
const EXT_SUFFIX = utf8('&to=eve');

interface ExtendStep {
  kind: 'sign' | 'publish' | 'resume' | 'extend' | 'check';
  keyBytes: number;
  msgBytes: number;
  glueBytes: number;
  suffixBytes: number;
  pad2Bytes: number;
  blockBytes: number;
  msgText: string;
  suffixText: string;
  startWords: string[];
  tagBits: number[];
  tagOn: number;
  forgedBits: number[];
  forgedOn: number;
  forgedHex: string;
  serverBits: number[];
  serverOn: number;
  serverHex: string;
  outBits: number;
  equal: number;
}

export const fpExtend: Scene<ExtendStep> = {
  id: 'fp-extend',
  title: 'Why key then message is not enough',
  intro: ['fp.extend.goal'],
  notes: ['fp.extend.len'],
  view: [480, 350],
  parts: [
    { title: 'Key first, then message', say: 'fp.extend.naive' },
    { title: 'Carry on without the key', say: 'fp.extend.how' },
    { title: 'The key holder checks', say: 'fp.extend.check' },
  ],
  partOf: (s) => ({ sign: 0, publish: 0, resume: 1, extend: 1, check: 2 })[s.kind],
  trace() {
    const tag = keyThenMessage(EXT_KEY, EXT_MSG);
    const { glue, forged } = extend(tag, EXT_KEY.length + EXT_MSG.length, EXT_SUFFIX);
    const server = keyThenMessage(EXT_KEY, concat(EXT_MSG, glue, EXT_SUFFIX));
    if (hex(forged) !== hex(server)) throw new Error('the outsider must reach the key holder value');
    const tagBits = bits(tag);
    const forgedBits = bits(forged);
    const serverBits = bits(server);
    const outBits = forged.length * 8;
    const shared = {
      keyBytes: EXT_KEY.length,
      msgBytes: EXT_MSG.length,
      glueBytes: glue.length,
      suffixBytes: EXT_SUFFIX.length,
      pad2Bytes: BLOCK - EXT_SUFFIX.length,
      blockBytes: BLOCK,
      msgText: new TextDecoder().decode(EXT_MSG),
      suffixText: new TextDecoder().decode(EXT_SUFFIX),
      startWords: words(tag).map(hex8),
      tagBits,
      tagOn: ones(tagBits),
      forgedBits,
      forgedOn: ones(forgedBits),
      forgedHex: hex(forged),
      serverBits,
      serverOn: ones(serverBits),
      serverHex: hex(server),
      outBits,
      equal: outBits - differing(forged, server),
    };
    return (['sign', 'publish', 'resume', 'extend', 'check'] as const).map((kind) => ({ kind, ...shared }));
  },
  draw(s) {
    const out: El[] = [];
    // The outsider's two steps show the key as they see it: a gap of known length.
    const outside = s.kind === 'resume' || s.kind === 'extend';
    const keyEnd = s.keyBytes;
    const msgEnd = s.keyBytes + s.msgBytes;
    for (let i = 0; i < s.blockBytes; i++) {
      const role: Role = i < keyEnd ? (outside ? 'plain' : 'secret') : i < msgEnd ? 'message' : 'plain';
      const n = i < keyEnd ? 'keyBytes' : i < msgEnd ? 'msgBytes' : 'glueBytes';
      out.push({ key: `b1-${i}`, tag: 'rect', role, x: 16 + i * 6, y: 60, a: { width: 5, height: 16 }, n });
    }
    out.push(
      txt('key-label', 16, 92, outside ? 'key not known' : 'key', outside ? 'plain' : 'secret', undefined, 12),
      txt('msg-text', 132, 92, s.msgText, s.kind === 'publish' ? 'public' : 'message', 'msgText', 12),
      txt('pad-label', 268, 92, 'padding SHA-256 adds', 'plain', undefined, 12),
    );
    if (s.kind === 'publish' || s.kind === 'resume') {
      const role: Role = s.kind === 'publish' ? 'public' : 'attacker';
      out.push(txt('words-label', 16, 166, s.kind === 'publish' ? 'published fingerprint, 8 words' : 'outsider starts from these words', 'plain', undefined, 12));
      out.push(...grid('tag', s.tagBits, 16, 184, 32, 5, role, 'tagOn'));
      s.startWords.forEach((w, j) => {
        out.push(realTxt(txt(`word-${j}`, 200 + (j % 2) * 140, 190 + Math.floor(j / 2) * 16, w, role, `startWords.${j}`, 11)));
      });
      if (s.kind === 'publish') out.push(txt('sent-label', 16, 262, 'sent: message and fingerprint', 'public', undefined, 12));
    }
    if (s.kind === 'extend' || s.kind === 'check') {
      for (let i = 0; i < s.blockBytes; i++) {
        const suffix = i < s.suffixBytes;
        out.push({
          key: `b2-${i}`,
          tag: 'rect',
          role: suffix ? 'attacker' : 'plain',
          x: 16 + i * 6,
          y: 110,
          a: { width: 5, height: 16 },
          n: suffix ? 'suffixBytes' : 'pad2Bytes',
        });
      }
      out.push(
        txt('suffix-text', 16, 142, s.suffixText, 'attacker', 'suffixText', 12),
        txt('pad2-label', 120, 142, `padding, ${s.pad2Bytes} bytes`, 'plain', undefined, 12),
        txt('forged-label', 16, 168, "outsider's value", 'attacker', undefined, 12),
        ...grid('forged', s.forgedBits, 16, 186, 32, 5, 'attacker', 'forgedOn'),
        realTxt(txt('forged', 16, 240, s.forgedHex, 'attacker', 'forgedHex', 11)),
      );
    }
    if (s.kind === 'check') {
      out.push(
        txt('server-label', 200, 168, "key holder's value", 'plain', undefined, 12),
        ...grid('server', s.serverBits, 200, 186, 32, 5, 'working', 'serverOn'),
        realTxt(txt('server', 16, 256, s.serverHex, 'plain', 'serverHex', 11)),
        txt('equal', 16, 280, s.equal, 'plain', 'equal'),
        txt('equal-label', 44, 280, `of ${s.outBits} switches are equal`, 'plain', undefined, 12),
        txt('outsider-ok', 16, 304, "outsider's value matches the key holder's", 'attacker', undefined, 12),
        { key: 'accept-mark', tag: 'circle', role: 'attacker', x: 22, y: 330, a: { r: 5 } },
        txt('accept-label', 34, 334, 'server accepted a message nobody with the key wrote', 'attacker', undefined, 12),
      );
    }
    return out;
  },
  caption(s) {
    switch (s.kind) {
      case 'sign':
        return `Key and message fill ${s.keyBytes + s.msgBytes} bytes. SHA-256 pads them with ${s.glueBytes} more.`;
      case 'publish':
        return 'The fingerprint is sent with the message. The key stays secret.';
      case 'resume':
        return 'The outsider starts from the published words. The key is not known to them.';
      case 'extend':
        return `Starting from the published words, the outsider adds ${s.suffixBytes} bytes: ${s.suffixText}.`;
      case 'check':
        return `The key holder gets the same ${s.equal} of ${s.outBits} switches.`;
    }
  },
  check: {
    label: 'Try the extension',
    fields: [
      { name: 'guess', label: 'Guessed key length', value: '16' },
      { name: 'suffix', label: 'Text to add', value: '&to=eve' },
    ],
    run(v) {
      const g = /^\d+$/.test(v.guess.trim()) ? Number(v.guess) : -1;
      if (g < 0 || g > 64) return 'Pick a key length from 0 to 64.';
      if (v.suffix.length > 40) return 'Use at most 40 characters.';
      const suffix = utf8(v.suffix);
      const tag = keyThenMessage(EXT_KEY, EXT_MSG);
      const { glue } = extend(tag, EXT_KEY.length + EXT_MSG.length, suffix);
      const guessed = extend(tag, g + EXT_MSG.length, suffix).forged;
      const server = keyThenMessage(EXT_KEY, concat(EXT_MSG, glue, suffix));
      return hex(guessed) === hex(server)
        ? `Key length ${g}: the key holder computes the same value, so it is accepted.`
        : `Key length ${g}: the values differ, so it is rejected.`;
    },
  },
};

// ---------------------------------------------------------------- fp-hmac

const HM_KEY = utf8('sixteen byte key');
const HM_MSG = utf8('amount=10&to=bob');
const HM_SUFFIX = utf8('&to=eve');

interface HmacStep {
  kind: 'key' | 'inner' | 'innerPrint' | 'outer' | 'tag' | 'try';
  keyBytes: number;
  zeroBytes: number;
  blockBytes: number;
  msgBytes: number;
  rowBytes: number[];
  rowLabel: string;
  prefix: string;
  innerBits: number[];
  innerOn: number;
  tagBits: number[];
  tagOn: number;
  extBits: number[];
  extOn: number;
  realBits: number[];
  realOn: number;
  outBits: number;
  differ: number;
  calls: number;
  innerPattern: string;
  outerPattern: string;
  rowHex: string;
  extendedHex: string;
  realHex: string;
  rejected: boolean;
}

export const fpHmac: Scene<HmacStep> = {
  id: 'fp-hmac',
  title: 'HMAC: two nested fingerprints',
  intro: ['fp.hmac.nest'],
  notes: ['fp.hmac.vectors', 'fp.hmac.std'],
  view: [480, 400],
  parts: [
    { title: 'The first fingerprint', say: 'fp.hmac.inner' },
    { title: 'The second fingerprint', say: 'fp.hmac.outer' },
    { title: 'Try to carry on', say: 'fp.hmac.stops' },
  ],
  partOf: (s) => ({ key: 0, inner: 0, innerPrint: 0, outer: 1, tag: 1, try: 2 })[s.kind],
  trace() {
    const p = hmacParts(HM_KEY, HM_MSG);
    if (hex(p.tag) !== hex(hmacSha256(HM_KEY, HM_MSG))) throw new Error('the parts must give the HMAC tag');
    // The published tag is the outer fingerprint's output, so the outsider starts from the outer key and the inner fingerprint.
    const ext = extend(p.tag, p.outerKey.length + p.inner.length, HM_SUFFIX);
    const real = hmacSha256(HM_KEY, concat(HM_MSG, ext.glue, HM_SUFFIX));
    const realHex = hex(real);
    const extendedHex = hex(ext.forged);
    const innerBits = bits(p.inner);
    const tagBits = bits(p.tag);
    const extBits = bits(ext.forged);
    const realBits = bits(real);
    const base = {
      keyBytes: HM_KEY.length,
      zeroBytes: p.k0.length - HM_KEY.length,
      blockBytes: p.k0.length,
      msgBytes: HM_MSG.length,
      innerBits,
      innerOn: ones(innerBits),
      tagBits,
      tagOn: ones(tagBits),
      extBits,
      extOn: ones(extBits),
      realBits,
      realOn: ones(realBits),
      outBits: p.tag.length * 8,
      differ: differing(ext.forged, real),
      calls: p.calls,
      innerPattern: IPAD.toString(16),
      outerPattern: OPAD.toString(16),
      extendedHex,
      realHex,
      rejected: extendedHex !== realHex,
    };
    const zeros = Array.from(p.k0);
    const inner = Array.from(p.innerKey);
    const outer = Array.from(p.outerKey);
    const innerPrefix = `${hex(p.innerKey).slice(0, 8)}...`;
    const outerPrefix = `${hex(p.outerKey).slice(0, 8)}...`;
    return [
      { ...base, kind: 'key', rowBytes: zeros, rowLabel: `key, then zeros to ${p.k0.length} bytes`, rowHex: '', prefix: '' },
      { ...base, kind: 'inner', rowBytes: inner, rowLabel: 'key mixed with a fixed pattern', rowHex: base.innerPattern, prefix: innerPrefix },
      { ...base, kind: 'innerPrint', rowBytes: inner, rowLabel: 'key mixed with a fixed pattern', rowHex: base.innerPattern, prefix: innerPrefix },
      { ...base, kind: 'outer', rowBytes: outer, rowLabel: 'key mixed with a second pattern', rowHex: base.outerPattern, prefix: outerPrefix },
      { ...base, kind: 'tag', rowBytes: outer, rowLabel: 'key mixed with a second pattern', rowHex: base.outerPattern, prefix: outerPrefix },
      { ...base, kind: 'try', rowBytes: outer, rowLabel: 'key mixed with a second pattern', rowHex: base.outerPattern, prefix: outerPrefix },
    ];
  },
  draw(s) {
    const out: El[] = [];
    s.rowBytes.forEach((_, i) => {
      const secret = i < s.keyBytes;
      out.push({ key: `row-${i}`, tag: 'rect', role: secret ? 'secret' : 'plain', x: 16 + i * 6, y: 56, a: { width: 5, height: 16 }, n: secret ? 'keyBytes' : 'zeroBytes' });
    });
    out.push(txt('row-label', 16, 48, s.rowLabel));
    if (s.rowHex) out.push(realTxt(txt('row-hex', 300, 48, `hex ${s.rowHex}`, 'plain', undefined, 11)));
    if (s.prefix) out.push(realTxt(txt('prefix', 16, 92, s.prefix, 'secret', undefined, 12)));
    if (s.kind === 'inner' || s.kind === 'innerPrint') {
      for (let i = 0; i < s.msgBytes; i++) {
        out.push({ key: `msg-${i}`, tag: 'rect', role: 'message', x: 16 + i * 6, y: 104, a: { width: 5, height: 16 }, n: 'msgBytes' });
      }
      out.push(txt('msg-label', 120, 116, `message, ${s.msgBytes} bytes`));
    }
    if (s.kind === 'innerPrint') out.push(...grid('inner', s.innerBits, 16, 140, 16, 9, 'working', 'innerOn'), txt('inner-label', 176, 150, 'inner fingerprint'));
    if (s.kind === 'outer') out.push(...grid('inner', s.innerBits, 16, 104, 16, 9, 'working', 'innerOn'), txt('inner-label', 176, 114, 'fed into pass two'));
    if (s.kind === 'tag') {
      out.push(...grid('tag', s.tagBits, 16, 104, 16, 9, 'public', 'tagOn'), txt('tag-label', 176, 114, 'HMAC tag of the message'));
      out.push(txt('calls', 176, 150, s.calls, 'plain', 'calls'), txt('calls-label', 196, 150, 'SHA-256 runs'));
    }
    if (s.kind === 'try') {
      out.push(
        txt('try-label', 16, 120, "outsider's extension", 'attacker', undefined, 12),
        ...grid('ext', s.extBits, 16, 130, 16, 9, 'attacker', 'extOn'),
        txt('real-label', 276, 120, 'real HMAC, longer message', 'public', undefined, 12),
        ...grid('real', s.realBits, 276, 130, 16, 9, 'public', 'realOn'),
        txt('differ', 16, 300, s.differ, 'plain', 'differ'),
        txt('differ-label', 46, 300, `of ${s.outBits} switches differ`, 'plain', undefined, 12),
        realTxt(txt('extended', 16, 324, s.extendedHex, 'attacker', 'extendedHex', 11)),
        realTxt(txt('real', 16, 340, s.realHex, 'public', 'realHex', 11)),
        { key: 'ok-mark', tag: 'circle', role: s.rejected ? 'ok' : 'fail', x: 22, y: 366, a: { r: 5 } },
        txt('ok-label', 34, 370, s.rejected ? "server's check: rejected, values differ" : "server's check: accepted, values match", s.rejected ? 'ok' : 'fail', undefined, 12),
      );
    }
    return out;
  },
  caption(s) {
    switch (s.kind) {
      case 'key':
        return `The ${s.keyBytes}-byte key, padded with ${s.zeroBytes} zeros to ${s.blockBytes} bytes.`;
      case 'inner':
        return `Pass one: the key mixed with a fixed pattern, then the ${s.msgBytes}-byte message.`;
      case 'innerPrint':
        return `Pass one gives a fingerprint with ${s.innerOn} switches on.`;
      case 'outer':
        return 'Pass two: the key mixed with a second pattern, then the first fingerprint.';
      case 'tag':
        return `The tag takes ${s.calls} SHA-256 runs in all.`;
      case 'try':
        return `The extension differs from the real HMAC in ${s.differ} of ${s.outBits} switches.`;
    }
  },
  check: {
    label: 'Compute both',
    fields: [
      { name: 'key', label: 'Key', value: 'sixteen byte key' },
      { name: 'message', label: 'Message', value: 'amount=10&to=bob' },
    ],
    run(v) {
      if (v.key.length > 200 || v.message.length > 200) return 'Use at most 200 characters for each.';
      const k = utf8(v.key);
      const m = utf8(v.message);
      const h = hex(hmacSha256(k, m)).slice(0, 8);
      const km = hex(keyThenMessage(k, m)).slice(0, 8);
      return `HMAC starts ${h}. Key then message starts ${km}.`;
    },
  },
};

// ---------------------------------------------------------------- fp-password

const PW = utf8('hunter2');
const PW_GUESSES = ['123456', 'password', 'letmein', 'hunter2'];
const PW_COUNT = 3;
const verdict = (match: boolean) => (match ? 'matches' : 'does not match');

interface PwStep {
  kind: 'setup' | 'repeat' | 'stored' | 'guess' | 'otherSalt';
  passwordText: string;
  saltHex: string;
  saltBytes: number;
  saltOn: number;
  saltBits: number[];
  count: number;
  j: number;
  calls: number;
  runOn: number;
  runHex: string;
  shownBits: number[];
  storedHex: string;
  storedOn: number;
  guessText: string;
  guessHex: string;
  guessShort: string;
  guessDiffer: number;
  guessesMade: number;
  match: boolean;
  totalCalls: number;
  bobBits: number[];
  bobHex: string;
  bobOn: number;
  differ: number;
}

export const fpPassword: Scene<PwStep> = {
  id: 'fp-password',
  title: 'Storing passwords: salt and slowness',
  intro: ['fp.pw.goal'],
  notes: ['fp.pw.minimum', 'fp.pw.vectors', 'fp.pw.scrypt', 'fp.pw.argon', 'fp.pw.notshown'],
  view: [480, 420],
  parts: [
    { title: 'Slow on purpose', say: 'fp.pw.slow' },
    { title: 'What the site keeps', say: 'fp.pw.stored' },
    { title: 'Guessing', say: 'fp.pw.cost' },
    { title: 'Another salt', say: 'fp.pw.salt' },
  ],
  partOf: (s) => ({ setup: 0, repeat: 0, stored: 1, guess: 2, otherSalt: 3 })[s.kind],
  trace() {
    const salt = sha256(utf8('salt for ann')).slice(0, 16);
    const bobSalt = sha256(utf8('salt for bob')).slice(0, 16);
    const stored = pbkdf2(PW, salt, PW_COUNT, 32).dk;
    const bobDk = pbkdf2(PW, bobSalt, PW_COUNT, 32).dk;
    const storedBits = bits(stored);
    const saltBits = bits(salt);
    const base = {
      passwordText: 'hunter2',
      saltHex: hex(salt),
      saltBytes: salt.length,
      saltOn: ones(saltBits),
      saltBits,
      count: PW_COUNT,
      j: 0,
      calls: 0,
      runOn: 0,
      runHex: '',
      shownBits: [] as number[],
      storedHex: hex(stored),
      storedOn: ones(storedBits),
      guessText: '',
      guessHex: '',
      guessShort: '',
      guessDiffer: 0,
      guessesMade: 0,
      match: false,
      totalCalls: 0,
      bobBits: [] as number[],
      bobHex: hex(bobDk),
      bobOn: ones(bits(bobDk)),
      differ: differing(stored, bobDk),
    };
    const steps: PwStep[] = [{ ...base, kind: 'setup' }];
    for (let j = 1; j <= PW_COUNT; j++) {
      const r = pbkdf2(PW, salt, j, 32);
      const b = bits(r.dk);
      steps.push({ ...base, kind: 'repeat', j, calls: r.calls, runOn: ones(b), runHex: hex(r.dk), shownBits: b });
    }
    if (steps[PW_COUNT].runHex !== base.storedHex) throw new Error('the last repeat must equal the stored value');
    steps.push({ ...base, kind: 'stored', shownBits: storedBits });
    let total = 0;
    PW_GUESSES.forEach((g, i) => {
      const r = pbkdf2(utf8(g), salt, PW_COUNT, 32);
      total += r.calls;
      const gh = hex(r.dk);
      steps.push({
        ...base,
        kind: 'guess',
        shownBits: storedBits,
        guessText: g,
        guessHex: gh,
        guessShort: gh.slice(0, 16),
        guessDiffer: differing(r.dk, stored),
        guessesMade: i + 1,
        match: gh === base.storedHex,
        totalCalls: total,
      });
    });
    steps.push({ ...base, kind: 'otherSalt', shownBits: storedBits, bobBits: bits(bobDk) });
    return steps;
  },
  draw(s) {
    const out: El[] = [
      txt('password-label', 16, 24, 'password', 'plain', undefined, 12),
      txt('password', 100, 24, s.passwordText, 'secret', 'passwordText'),
      txt('salt-label', 16, 52, `salt, ${s.saltBytes} bytes`, 'plain', undefined, 12),
      ...grid('salt', s.saltBits, 16, 60, 32, 9, 'public', 'saltOn'),
    ];
    if (s.kind === 'repeat') {
      out.push(...grid('val', s.shownBits, 16, 130, 16, 9, 'working', 'runOn'));
      out.push(txt('val-label', 16, 122, 'running value', 'plain', undefined, 12));
      out.push(txt('repeat-label', 176, 150, `repeat ${s.j} of ${s.count}`));
      out.push(txt('calls-label', 176, 172, 'SHA-256 runs:'), txt('calls', 290, 172, s.calls, 'plain', 'calls'));
    }
    if (s.kind === 'stored' || s.kind === 'guess' || s.kind === 'otherSalt') {
      out.push(...grid('val', s.shownBits, 16, 130, 16, 9, 'working', 'storedOn'));
      out.push(txt('val-label', 16, 122, 'stored on the server', 'public', undefined, 12));
    }
    if (s.kind === 'guess') {
      out.push(
        txt('guess-label', 176, 180, 'guess'),
        txt('guessText', 240, 180, s.guessText, 'attacker', 'guessText'),
        txt('total-label', 176, 204, 'total SHA-256 runs'),
        txt('totalCalls', 340, 204, s.totalCalls, 'plain', 'totalCalls'),
        txt('guess-diff-label', 176, 228, 'switches differing from stored', 'plain', undefined, 12),
        txt('guessDiffer', 176, 248, s.guessDiffer, 'plain', 'guessDiffer'),
        txt('guess-diff-unit', 204, 248, 'switches differ'),
        realTxt(txt('guessShort', 176, 268, s.guessShort, 'attacker', 'guessShort', 11)),
      );
      if (s.match) {
        out.push(
          { key: 'verdict-mark', tag: 'rect', role: 'attacker', x: 176, y: 290, a: { width: 12, height: 12 } },
          txt('verdict', 196, 301, 'match: password found', 'attacker'),
        );
      } else {
        out.push(txt('verdict', 176, 301, 'no match'));
      }
    }
    if (s.kind === 'otherSalt') {
      out.push(...grid('bob', s.bobBits, 176, 130, 16, 9, 'public', 'bobOn'));
      out.push(
        txt('bob-label', 176, 122, 'same password, different salt', 'public', undefined, 12),
        txt('differ', 176, 298, s.differ, 'plain', 'differ'),
        txt('differ-label', 216, 298, 'switches differ'),
      );
    }
    return out;
  },
  caption(s) {
    switch (s.kind) {
      case 'setup':
        return `Start: the password and a ${s.saltBytes}-byte salt go into PBKDF2.`;
      case 'repeat':
        return `Repeat ${s.j} of ${s.count}: ${s.calls} SHA-256 runs so far.`;
      case 'stored':
        return 'Stored: the site keeps this value, not the password.';
      case 'guess':
        return `Guess ${s.guessesMade}, ${s.guessText}, ${verdict(s.match)} the stored value after ${s.totalCalls} SHA-256 runs in total.`;
      case 'otherSalt':
        return `Same password, another salt: the stored values differ in ${s.differ} switches.`;
    }
  },
  check: {
    label: 'Compute the stored value',
    fields: [
      { name: 'password', label: 'Password', value: 'hunter2' },
      { name: 'salt', label: 'Salt (made from this text)', value: 'salt for ann' },
      { name: 'count', label: 'Iteration count', value: '3' },
    ],
    run(v) {
      if (v.password.length > 64 || v.salt.length > 64) return 'Use at most 64 characters.';
      const c = /^\d+$/.test(v.count.trim()) ? Number(v.count) : -1;
      if (c < 1 || c > 10000) return 'Pick an iteration count from 1 to 10,000.';
      const salt = sha256(utf8(v.salt)).slice(0, 16);
      const r = pbkdf2(utf8(v.password), salt, c, 32);
      return `Stored value starts ${hex(r.dk).slice(0, 8)}. One guess costs ${r.calls} SHA-256 runs.`;
    },
  },
};
