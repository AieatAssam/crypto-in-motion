import { bits, concat, differing, extend, firstCollision, flip, hex, hmacParts, hmacSha256, IPAD, keyThenMessage, OPAD, pbkdf2, prefix, tryInput, utf8 } from '../crypto/fingerprints';
import { H0, pad, sha256, sha256Rounds, words } from '../crypto/sha2';
import { sha3_256, stateBits } from '../crypto/keccak';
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

interface WhatStep {
  kind: 'input' | 'print' | 'flip' | 'printB' | 'differ' | 'again';
  textA: string;
  textB: string;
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
  diff: number[];
  differ: number;
  hexA: string;
  hexB: string;
  hexA1: string;
  hexA2: string;
  hexB1: string;
  hexB2: string;
  again: boolean;
}

export const fpWhat: Scene<WhatStep> = {
  id: 'fp-what',
  title: 'A fingerprint of any input',
  intro: ['fp.what.size', 'fp.what.same', 'fp.what.flip'],
  notes: ['fp.what.avalanche', 'fp.what.goals'],
  view: [480, 400],
  trace() {
    const a = utf8('crypto in motion');
    const b = flip(a, 7);
    const fa = sha256(a);
    const fb = sha256(b);
    const outBits = fa.length * 8;
    if (outBits !== 256) throw new Error('SHA-256 must give 256 switches');
    const hexA = hex(fa);
    const hexB = hex(fb);
    if (hexA !== hex(sha256(a))) throw new Error('the same input must give the same fingerprint');
    const outA = bits(fa);
    const outB = bits(fb);
    const diff = outA.map((v, i) => v ^ outB[i]);
    const differ = differing(fa, fb);
    if (ones(diff) !== differ) throw new Error('the differing switches must count the same');
    const inA = bits(a);
    const inB = bits(b);
    const textA = 'crypto in motion';
    const base = {
      textA,
      textB: new TextDecoder().decode(b),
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
      diff,
      differ,
      hexA,
      hexB,
      hexA1: hexA.slice(0, 32),
      hexA2: hexA.slice(32),
      hexB1: hexB.slice(0, 32),
      hexB2: hexB.slice(32),
      again: hex(sha256(a)) === hex(sha256(utf8(textA))),
    };
    return (['input', 'print', 'flip', 'printB', 'differ', 'again'] as const).map((kind) => ({ kind, ...base }));
  },
  draw(s) {
    const flipped = s.kind !== 'input' && s.kind !== 'print';
    const out: El[] = [
      ...grid('in', flipped ? s.inB : s.inA, 16, 40, 16, 8, 'message', flipped ? 'inOnB' : 'inOnA'),
      txt('text-in', 16, 32, flipped ? s.textB : s.textA, 'message', flipped ? 'textB' : 'textA'),
      txt('in-label', 160, 72, `input, ${s.inBytes} bytes`),
    ];
    if (flipped) {
      // Switch 7 is column 7 of row 0 in the input grid (cell 8).
      out.push({ key: 'flip-ring', tag: 'rect', role: 'plain', x: 69, y: 37, a: { width: 13, height: 13 } });
      out.push(txt('flip-label', 160, 92, 'one switch changed'));
    }
    if (s.kind !== 'input') {
      out.push(...grid('fa', s.outA, 16, 150, 16, 9, 'public', 'outOnA'), txt('fa-label', 16, 142, 'fingerprint A'));
      out.push(realTxt(txt('hexA1', 16, 340, s.hexA1, 'public', 'hexA1', 11)), realTxt(txt('hexA2', 16, 354, s.hexA2, 'public', 'hexA2', 11)));
    }
    if (s.kind === 'printB' || s.kind === 'differ' || s.kind === 'again') {
      out.push(...grid('fb', s.outB, 172, 150, 16, 9, 'public', 'outOnB'), txt('fb-label', 172, 142, 'fingerprint B'));
      out.push(realTxt(txt('hexB1', 16, 372, s.hexB1, 'public', 'hexB1', 11)), realTxt(txt('hexB2', 16, 386, s.hexB2, 'public', 'hexB2', 11)));
    }
    if (s.kind === 'differ' || s.kind === 'again') {
      out.push(...grid('df', s.diff, 328, 150, 16, 9, 'plain', 'differ'), txt('df-label', 328, 142, 'switches that differ', 'plain', undefined, 11));
      out.push(txt('differ', 328, 314, s.differ, 'plain', 'differ'), txt('differ-label', 360, 314, 'switches differ', 'plain', undefined, 12));
    }
    if (s.kind === 'again') {
      out.push(
        { key: 'again-mark', tag: 'circle', role: 'ok', x: 22, y: 312, a: { r: 4 } },
        txt('again-label', 34, 316, 'same input, same fingerprint'),
        txt('again', 268, 316, String(s.again), 'ok', 'again'),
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
        return 'Fingerprinting the first input again gives the same result.';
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
  kind: 'input' | 'pad' | 'start' | 'round' | 'add';
  msg: string;
  msgBytes: number;
  msgBits: number[];
  msgBitCount: number;
  msgOn: number;
  blockBits: number[];
  padOn: number;
  padExtraOn: number;
  lengthBits: number;
  blocks: number;
  rounds: number;
  round: number;
  on: number;
  words: number[];
  origin: string[];
  rows: number[][];
  hexWords: string[];
  w: string;
  k: string;
  moved: number;
  fresh: number;
  digestHex: string;
}

function blockCells(s: ShaStep): El[] {
  const onBits = s.kind === 'pad' ? s.blockBits : s.msgBits;
  const out: El[] = [frame('blk-box', 40, 60, 256, 128)];
  onBits.forEach((v, i) => {
    if (!v) return;
    const isMsg = i < s.msgBitCount;
    out.push(sw(`blk-${i}`, 40 + (i % 32) * 8, 60 + Math.floor(i / 32) * 8, 7, isMsg ? 'message' : 'plain', isMsg ? 'msgOn' : 'padExtraOn'));
  });
  out.push(txt('msg-label', 40, 214, s.kind === 'pad' ? `padded block: ${s.blockBits.length} switches` : `message: ${s.msgBitCount} switches`));
  if (s.kind === 'pad') out.push(txt('len-label', 304, 184, `length: ${s.lengthBits} switches`, 'plain', undefined, 12));
  out.push(txt('on-label', 20, 250, 'switches on'), txt('on', 150, 250, s.on, 'plain', 'on'));
  out.push(txt('blocks-label', 20, 272, 'blocks'), txt('blocks', 150, 272, s.blocks, 'plain', 'blocks'));
  return out;
}

export const fpSha2: Scene<ShaStep> = {
  id: 'fp-sha2',
  title: 'Inside SHA-256: padding and rounds',
  intro: ['fp.sha2.pad', 'fp.sha2.rounds', 'fp.sha2.add'],
  notes: ['fp.sha2.real'],
  view: [480, 420],
  trace() {
    const msg = utf8('abc');
    const r = sha256Rounds(msg);
    if (hex(r.digest) !== hex(sha256(msg))) throw new Error('the rounds must give the digest');
    if (r.chain.at(-1)!.join() !== words(r.digest).join()) throw new Error('the last chain must equal the digest words');
    const padded = pad(msg);
    const blockBits = bits(padded);
    const msgBits = bits(msg);
    const msgOn = ones(msgBits);
    const padOn = ones(blockBits);
    const meta = {
      msg: 'abc',
      msgBytes: msg.length,
      msgBits,
      msgBitCount: msgBits.length,
      msgOn,
      padOn,
      padExtraOn: padOn - msgOn,
      lengthBits: msg.length * 8,
      blocks: padded.length / 64,
      rounds: 64,
      blockBits: [] as number[],
      round: 0,
      on: 0,
      words: [] as number[],
      origin: [] as string[],
      rows: [] as number[][],
      hexWords: [] as string[],
      w: '',
      k: '',
      moved: 0,
      fresh: 0,
      digestHex: '',
    };
    const steps: ShaStep[] = [];
    steps.push({ ...meta, kind: 'input', on: msgOn });
    steps.push({ ...meta, kind: 'pad', blockBits, on: padOn });
    const names = H0.map((_, j) => `h${j}`);
    const startRows = rowsOf(H0);
    steps.push({ ...meta, kind: 'start', words: [...H0], hexWords: H0.map(hex8), origin: names, rows: startRows, on: onRows(startRows) });
    let origin = names;
    r.rounds.forEach((rd, i) => {
      // The round puts two new words at places 0 and 4; the other six move along one place.
      origin = origin.map((_, j) => (j === 0 ? `r${i}a` : j === 4 ? `r${i}e` : origin[j - 1]));
      const rows = rowsOf(rd.s);
      steps.push({
        ...meta,
        kind: 'round',
        round: i + 1,
        words: rd.s,
        hexWords: rd.s.map(hex8),
        origin,
        rows,
        on: onRows(rows),
        w: hex8(rd.w),
        k: hex8(rd.k),
        moved: 6,
        fresh: 2,
      });
    });
    const last = r.chain[1];
    const lastRows = rowsOf(last);
    steps.push({
      ...meta,
      kind: 'add',
      round: 64,
      words: last,
      hexWords: last.map(hex8),
      origin: last.map((_, j) => `out${j}`),
      rows: lastRows,
      on: onRows(lastRows),
      digestHex: hex(r.digest),
    });
    if (steps.length !== 68) throw new Error('the trace must have 68 steps');
    return steps;
  },
  draw(s) {
    if (s.kind === 'input' || s.kind === 'pad') return blockCells(s);
    const out: El[] = [];
    s.rows.forEach((row, j) => {
      const y = 60 + 36 * j;
      const fresh = s.kind === 'round' && (j === 0 || j === 4);
      out.push(frame(`box${j}`, 38, y - 2, 290, 13), txt(`lbl-${j}`, 20, y + 9, 'abcdefgh'[j]));
      row.forEach((v, b) => {
        if (v) out.push(sw(`${s.origin[j]}-${b}`, 40 + b * 9, y, 8, fresh ? 'public' : 'plain', 'on'));
      });
      if (fresh) out.push(txt(`new-${j}`, 334, y + 8, 'new', 'plain', undefined, 11));
      out.push(realTxt(txt(`hex-${j}`, 380, y + 8, s.hexWords[j], 'plain', `hexWords.${j}`, 11)));
    });
    out.push(txt('round-label', 20, 340, 'Round'), txt('round', 74, 340, s.round, 'plain', 'round'), txt('rounds-label', 98, 340, `of ${s.rounds}`));
    out.push(txt('on-label', 20, 362, 'switches on'), txt('on', 150, 362, s.on, 'plain', 'on'));
    if (s.kind === 'round') {
      out.push(
        txt('moved', 200, 340, `${s.fresh} new words, ${s.moved} moved along`),
        txt('w-label', 20, 384, 'schedule word'),
        txt('w', 150, 384, s.w, 'plain', 'w'),
        txt('k-label', 20, 406, 'round constant'),
        txt('k', 150, 406, s.k, 'plain', 'k'),
      );
    }
    if (s.kind === 'start') out.push(txt('start-label', 200, 340, 'starting words'));
    if (s.kind === 'add') out.push(txt('add-label', 20, 384, 'add the starting words back'), realTxt(txt('digest', 20, 406, s.digestHex, 'public', 'digestHex', 11)));
    return out;
  },
  caption(s) {
    switch (s.kind) {
      case 'input':
        return `Input: ${s.msg}, ${s.msgBitCount} switches, ${s.msgOn} of them on.`;
      case 'pad':
        return `Padded to ${s.blocks} block. The length, ${s.lengthBits} switches, sits in the last 8 bytes.`;
      case 'start':
        return 'Start: eight fixed words, one per letter a to h.';
      case 'round':
        return `Round ${s.round} of ${s.rounds}: two new words, six move along one place.`;
      case 'add':
        return `After ${s.rounds} rounds the starting words are added back. That is the fingerprint.`;
    }
  },
  check: {
    label: 'Count the blocks',
    fields: [{ name: 'text', label: 'Your text', value: 'abc' }],
    run(v) {
      if (v.text.length > 200) return 'Use at most 200 characters.';
      const bytes = utf8(v.text);
      const blocks = pad(bytes).length / 64;
      const plural = blocks === 1 ? 'block' : 'blocks';
      const rounds = 64 * blocks;
      return `Your ${bytes.length} bytes pad to ${blocks} ${plural} of 64 bytes, so ${rounds} rounds run.`;
    },
  },
};

// ---------------------------------------------------------------- fp-sha3

interface SpongeStep {
  kind: 'empty' | 'absorb' | 'stir' | 'squeeze';
  switches: number[];
  outOn: number;
  restOn: number;
  capOn: number;
  onAll: number;
  rateBits: number;
  capBits: number;
  stateBits: number;
  rateRows: number;
  capRows: number;
  digestHex: string;
  digestHex1: string;
  digestHex2: string;
}

const countIn = (b: number[], from: number, to: number) => ones(b.slice(from, to));

export const fpSha3: Scene<SpongeStep> = {
  id: 'fp-sha3',
  title: 'Inside SHA-3: the sponge',
  intro: ['fp.sha3.state', 'fp.sha3.absorb', 'fp.sha3.stir'],
  notes: ['fp.sha3.capacity', 'fp.sha3.layout'],
  view: [480, 330],
  trace() {
    const phases: string[] = [];
    const states: bigint[][] = [];
    const digest = sha3_256(utf8('abc'), (phase, state) => {
      phases.push(phase);
      states.push(state);
    });
    if (phases.join() !== 'absorb,stir,squeeze') throw new Error('one block, one stir, one squeeze');
    const hx = hex(digest);
    const base = { rateBits: 1088, capBits: 512, stateBits: 1600, rateRows: 17, capRows: 8 };
    const make = (kind: SpongeStep['kind'], switches: number[]): SpongeStep => {
      const squeeze = kind === 'squeeze';
      return {
        ...base,
        kind,
        switches,
        outOn: countIn(switches, 0, 256),
        restOn: countIn(switches, 256, 1088),
        capOn: countIn(switches, 1088, 1600),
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
    const outRole: Role = s.kind === 'absorb' ? 'message' : s.kind === 'squeeze' ? 'public' : 'plain';
    const out: El[] = [frame('state-box', 16, 30, 384, 150)];
    s.switches.forEach((v, i) => {
      if (!v) return;
      const role: Role = i < 256 ? outRole : i < 1088 ? 'plain' : 'secret';
      const n = i < 256 ? 'outOn' : i < 1088 ? 'restOn' : 'capOn';
      // Switch i is bit i % 64 of lane floor(i / 64): one row per lane, lowest bit first.
      out.push(sw(`s-${i}`, 16 + (i % 64) * 6, 30 + Math.floor(i / 64) * 6, 5, role, n));
    });
    out.push(
      { key: 'rate-bracket', tag: 'line', role: 'plain', x: 408, y: 30, a: { x1: 0, y1: 0, x2: 0, y2: 102 } },
      { key: 'capacity-bracket', tag: 'line', role: 'secret', x: 408, y: 132, a: { x1: 0, y1: 0, x2: 0, y2: 48 } },
      txt('rate-label', 414, 84, 'rate', 'plain', undefined, 12),
      txt('cap-label', 414, 160, 'capacity', 'secret', undefined, 11),
      txt('rate-long', 16, 204, `rate: first ${s.rateRows} rows, ${s.rateBits} switches`),
      txt('cap-long', 16, 224, `capacity: last ${s.capRows} rows, ${s.capBits} switches, never shown`, 'secret', undefined, 12),
      txt('out-label', 16, 244, 'output switches on'),
      txt('outOn', 270, 244, s.outOn, 'public', 'outOn'),
      txt('rest-label', 16, 262, 'rest of the rate switches on'),
      txt('restOn', 270, 262, s.restOn, 'plain', 'restOn'),
      txt('cap-count-label', 16, 280, 'capacity switches on', 'secret'),
      txt('capOn', 270, 280, s.capOn, 'secret', 'capOn'),
    );
    if (s.kind === 'squeeze') {
      out.push(txt('squeeze-label', 16, 300, 'output: first 256 switches', 'public', undefined, 12));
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
        return `Stir: one Keccak run mixes all ${s.stateBits}. Now ${s.capOn} capacity switches are on.`;
      case 'squeeze':
        return 'Squeeze: the first 256 switches are read out as the fingerprint.';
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
      return `Your ${bytes.length} bytes were absorbed in ${blocks} ${plural} of 136 bytes, then stirred and squeezed.`;
    },
  },
};

// ---------------------------------------------------------------- fp-collide

interface CollideStep {
  tries: number;
  pairs: number;
  pairsText: string;
  values: number;
  latest: string;
  latestValue: number;
  dots: { i: number; value: number }[];
  match: { first: number; second: number; value: number; inputA: string; inputB: string; hexA: string; hexB: string } | null;
}

const COLLIDE_LABEL = 'fingerprints';

export const fpCollide: Scene<CollideStep> = {
  id: 'fp-collide',
  title: 'Two inputs, the same first switches',
  intro: ['fp.collide.pairs', 'fp.collide.why', 'fp.collide.growth'],
  notes: ['fp.collide.real', 'fp.collide.note', 'fp.collide.sha1'],
  view: [480, 470],
  trace() {
    const all: { i: number; value: number }[] = [];
    const c = firstCollision(16, COLLIDE_LABEL, (i, value) => all.push({ i, value }));
    if (all.length !== c.tries) throw new Error('every try must be recorded');
    if (prefix(sha256(tryInput(COLLIDE_LABEL, c.first)), 16) !== c.value) throw new Error('the first input must have the shared value');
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
              hexA: hex(sha256(tryInput(COLLIDE_LABEL, c.first))),
              hexB: hex(sha256(tryInput(COLLIDE_LABEL, c.second))),
            }
          : null;
      return {
        tries: t,
        pairs,
        pairsText: pairs.toLocaleString('en-GB'),
        values: 2 ** 16,
        latest: `${COLLIDE_LABEL} ${t - 1}`,
        latestValue,
        dots: all.slice(0, t),
        match,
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
        { key: 'match-ring', tag: 'circle', role: 'fail', x: 16 + (m.value % 256) * 1.25, y: 40 + Math.floor(m.value / 256) * 1.25, a: { r: 7 } },
        txt('same-a', 350, 230, 'same first', 'fail', undefined, 12),
        txt('same-b', 350, 246, '16 switches', 'fail', undefined, 12),
        txt('input-a', 16, 384, m.inputA, 'attacker', 'match.inputA', 12),
        txt('input-a-label', 150, 384, 'first input', 'plain', undefined, 12),
        txt('input-b', 16, 402, m.inputB, 'attacker', 'match.inputB', 12),
        txt('input-b-label', 150, 402, 'second input', 'plain', undefined, 12),
        realTxt(txt('hexA', 16, 426, m.hexA, 'attacker', 'match.hexA', 11)),
        realTxt(txt('hexB', 16, 444, m.hexB, 'attacker', 'match.hexB', 11)),
      );
    }
    return out;
  },
  caption(s) {
    if (s.match) return `Input ${s.match.inputB} matches input ${s.match.inputA} after ${s.tries} tries.`;
    return `${s.tries} tries make ${s.pairsText} pairs, and still no match.`;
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
  msgText: string;
  suffixText: string;
  tagHex: string;
  startWords: string[];
  forgedHex: string;
  serverHex: string;
  accepted: boolean;
}

export const fpExtend: Scene<ExtendStep> = {
  id: 'fp-extend',
  title: 'Why key then message is not enough',
  intro: ['fp.extend.naive', 'fp.extend.how', 'fp.extend.len'],
  view: [480, 380],
  trace() {
    const tag = keyThenMessage(EXT_KEY, EXT_MSG);
    const { glue, forged } = extend(tag, EXT_KEY.length + EXT_MSG.length, EXT_SUFFIX);
    const server = keyThenMessage(EXT_KEY, concat(EXT_MSG, glue, EXT_SUFFIX));
    if (hex(forged) !== hex(server)) throw new Error('the outsider must reach the key holder value');
    const shared = {
      keyBytes: EXT_KEY.length,
      msgBytes: EXT_MSG.length,
      glueBytes: glue.length,
      suffixBytes: EXT_SUFFIX.length,
      pad2Bytes: 64 - EXT_SUFFIX.length,
      msgText: new TextDecoder().decode(EXT_MSG),
      suffixText: new TextDecoder().decode(EXT_SUFFIX),
      tagHex: hex(tag),
      startWords: words(tag).map(hex8),
      forgedHex: hex(forged),
      serverHex: hex(server),
      accepted: hex(forged) === hex(server),
    };
    return (['sign', 'publish', 'resume', 'extend', 'check'] as const).map((kind) => ({ kind, ...shared }));
  },
  draw(s) {
    const out: El[] = [];
    const resume = s.kind === 'resume';
    for (let i = 0; i < 64; i++) {
      const role: Role = i < 16 ? (resume ? 'plain' : 'secret') : i < 32 ? 'message' : 'plain';
      const n = i < 16 ? 'keyBytes' : i < 32 ? 'msgBytes' : 'glueBytes';
      out.push({ key: `b1-${i}`, tag: 'rect', role, x: 16 + i * 6, y: 60, a: { width: 5, height: 16 }, n });
    }
    out.push(
      txt('key-label', 16, 92, resume ? 'key not known' : 'key', resume ? 'plain' : 'secret', undefined, 12),
      txt('msg-text', 132, 92, s.msgText, s.kind === 'publish' ? 'public' : 'message', 'msgText', 12),
      txt('pad-label', 268, 92, 'padding SHA-256 adds', 'plain', undefined, 12),
    );
    if (s.kind === 'publish') {
      out.push(txt('sent-label', 16, 246, 'sent: message and fingerprint', 'public', undefined, 12));
      out.push(realTxt(txt('tag-hex', 16, 226, s.tagHex, 'public', 'tagHex', 11)));
    }
    if (s.kind === 'publish' || s.kind === 'resume') {
      const role: Role = s.kind === 'publish' ? 'public' : 'attacker';
      out.push(txt('words-label', 16, 166, s.kind === 'publish' ? 'published fingerprint, 8 words' : 'outsider starts from these words', 'plain', undefined, 12));
      s.startWords.forEach((_, j) => {
        out.push(realTxt(txt(`word-${j}`, 16 + (j % 4) * 80, 184 + Math.floor(j / 4) * 18, s.startWords[j], role, `startWords.${j}`, 11)));
      });
    }
    if (s.kind === 'extend' || s.kind === 'check') {
      for (let i = 0; i < 64; i++) {
        const suffix = i < 7;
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
        txt('forged-label', 16, 268, "outsider's value", 'plain', undefined, 12),
        txt('forged', 16, 286, s.forgedHex, 'attacker', 'forgedHex', 11),
      );
    }
    if (s.kind === 'check') {
      out.push(
        txt('server-label', 16, 306, "key holder's value", 'plain', undefined, 12),
        txt('server', 16, 324, s.serverHex, 'ok', 'serverHex', 11),
        { key: 'accept-mark', tag: 'circle', role: 'fail', x: 22, y: 346, a: { r: 5 } },
        txt('accept-label', 34, 350, "accepted: outsider's value matches", 'fail', undefined, 12),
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
        return 'The key holder gets the same value. The longer message is accepted.';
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
      const guessed = extend(tag, g + 16, suffix).forged;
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
  calls: number;
  innerPattern: string;
  outerPattern: string;
  extendedHex: string;
  realHex: string;
  rejected: boolean;
}

export const fpHmac: Scene<HmacStep> = {
  id: 'fp-hmac',
  title: 'HMAC: two nested fingerprints',
  intro: ['fp.hmac.nest', 'fp.hmac.stops', 'fp.hmac.vectors'],
  notes: ['fp.hmac.std'],
  view: [480, 400],
  trace() {
    const p = hmacParts(HM_KEY, HM_MSG);
    if (hex(p.tag) !== hex(hmacSha256(HM_KEY, HM_MSG))) throw new Error('the parts must give the HMAC tag');
    const ext = extend(p.tag, HM_KEY.length + HM_MSG.length, HM_SUFFIX);
    const realHex = hex(hmacSha256(HM_KEY, concat(HM_MSG, ext.glue, HM_SUFFIX)));
    const extendedHex = hex(ext.forged);
    const innerBits = bits(p.inner);
    const tagBits = bits(p.tag);
    const base = {
      keyBytes: HM_KEY.length,
      zeroBytes: p.k0.length - HM_KEY.length,
      blockBytes: p.k0.length,
      msgBytes: HM_MSG.length,
      innerBits,
      innerOn: ones(innerBits),
      tagBits,
      tagOn: ones(tagBits),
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
      { ...base, kind: 'key', rowBytes: zeros, rowLabel: 'key, then zeros to 64 bytes', prefix: '' },
      { ...base, kind: 'inner', rowBytes: inner, rowLabel: `key mixed with pattern ${base.innerPattern}`, prefix: innerPrefix },
      { ...base, kind: 'innerPrint', rowBytes: inner, rowLabel: `key mixed with pattern ${base.innerPattern}`, prefix: innerPrefix },
      { ...base, kind: 'outer', rowBytes: outer, rowLabel: `key mixed with pattern ${base.outerPattern}`, prefix: outerPrefix },
      { ...base, kind: 'tag', rowBytes: outer, rowLabel: `key mixed with pattern ${base.outerPattern}`, prefix: outerPrefix },
      { ...base, kind: 'try', rowBytes: outer, rowLabel: `key mixed with pattern ${base.outerPattern}`, prefix: outerPrefix },
    ];
  },
  draw(s) {
    const out: El[] = [];
    s.rowBytes.forEach((_, i) => {
      const secret = i < s.keyBytes;
      out.push({ key: `row-${i}`, tag: 'rect', role: secret ? 'secret' : 'plain', x: 16 + i * 6, y: 56, a: { width: 5, height: 16 }, n: secret ? 'keyBytes' : 'zeroBytes' });
    });
    out.push(txt('row-label', 16, 48, s.rowLabel));
    if (s.prefix) out.push(realTxt(txt('prefix', 16, 92, s.prefix, 'plain', undefined, 12)));
    if (s.kind === 'inner' || s.kind === 'innerPrint') {
      for (let i = 0; i < s.msgBytes; i++) {
        out.push({ key: `msg-${i}`, tag: 'rect', role: 'message', x: 16 + i * 6, y: 104, a: { width: 5, height: 16 }, n: 'msgBytes' });
      }
      out.push(txt('msg-label', 120, 116, `message, ${s.msgBytes} bytes`));
    }
    if (s.kind === 'innerPrint') out.push(...grid('inner', s.innerBits, 16, 140, 16, 9, 'plain', 'innerOn'), txt('inner-label', 176, 150, 'inner fingerprint'));
    if (s.kind === 'outer') out.push(...grid('inner', s.innerBits, 16, 104, 16, 9, 'plain', 'innerOn'), txt('inner-label', 176, 114, 'fed into pass two'));
    if (s.kind === 'tag' || s.kind === 'try') {
      out.push(...grid('tag', s.tagBits, 16, 104, 16, 9, 'public', 'tagOn'), txt('tag-label', 176, 114, 'HMAC tag'));
    }
    if (s.kind === 'tag') out.push(txt('calls', 176, 150, s.calls, 'plain', 'calls'), txt('calls-label', 196, 150, 'SHA-256 runs'));
    if (s.kind === 'try') {
      out.push(
        txt('try-label', 16, 270, "outsider's extension of the tag", 'plain', undefined, 12),
        realTxt(txt('extended', 16, 286, s.extendedHex, 'attacker', 'extendedHex', 11)),
        txt('real-label', 16, 318, 'real HMAC of the longer message', 'plain', undefined, 12),
        realTxt(txt('real', 16, 334, s.realHex, 'public', 'realHex', 11)),
        { key: 'ok-mark', tag: 'circle', role: 'ok', x: 22, y: 362, a: { r: 5 } },
        txt('ok-label', 34, 366, 'rejected: values differ', 'ok'),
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
        return 'Extending the published value gives a different answer. The longer message is rejected.';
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
  intro: ['fp.pw.salt', 'fp.pw.slow', 'fp.pw.cost'],
  notes: ['fp.pw.minimum', 'fp.pw.vectors', 'fp.pw.scrypt', 'fp.pw.argon', 'fp.pw.notshown'],
  view: [480, 420],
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
      out.push(...grid('val', s.shownBits, 16, 130, 16, 9, 'plain', 'runOn'));
      out.push(txt('val-label', 16, 122, 'running value', 'plain', undefined, 12));
      out.push(txt('repeat-label', 176, 150, `repeat ${s.j} of ${s.count}`));
      out.push(txt('calls-label', 176, 172, 'SHA-256 runs:'), txt('calls', 290, 172, s.calls, 'plain', 'calls'));
    }
    if (s.kind === 'stored' || s.kind === 'guess' || s.kind === 'otherSalt') {
      out.push(...grid('val', s.shownBits, 16, 130, 16, 9, 'public', 'storedOn'));
      out.push(txt('val-label', 16, 122, 'stored on the server', 'public', undefined, 12));
    }
    if (s.kind === 'guess') {
      out.push(
        txt('guess-label', 176, 180, 'guess'),
        txt('guessText', 240, 180, s.guessText, 'attacker', 'guessText'),
        txt('total-label', 176, 204, 'total SHA-256 runs'),
        txt('totalCalls', 340, 204, s.totalCalls, 'plain', 'totalCalls'),
        txt('guess-hex-label', 176, 228, 'first 16 hex digits', 'plain', undefined, 12),
        realTxt(txt('guessShort', 176, 248, s.guessShort, 'attacker', 'guessShort')),
      );
      if (s.match) {
        out.push(
          { key: 'verdict-mark', tag: 'rect', role: 'fail', x: 176, y: 266, a: { width: 12, height: 12 } },
          txt('verdict', 196, 277, 'match: password found', 'fail'),
        );
      } else {
        out.push(txt('verdict', 176, 277, 'no match'));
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
      { name: 'salt', label: 'Salt', value: 'salt for ann' },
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
