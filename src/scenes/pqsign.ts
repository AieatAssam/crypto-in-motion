import { shake256 } from '../crypto/keccak';
import { add, centred, mul, sub } from '../crypto/mlkem';
import { highBits, limits, keygen as mlKeygen, sampleInBall, sign as mlSign, TOY as ML, verifyDetail, type Attempt } from '../crypto/mldsa';
import { Adrs, digits as slhDigits, keygen as slhKeygen, TOY as SLH, wots, wotsPkFromSig, wotsPkGen, wotsSign, xmssNode, xmssPkFromSig, xmssSign, type Ctx } from '../crypto/slhdsa';
import { signatureSizes } from '../crypto/sigsizes';
import { quiet, type El, type Role, type Scene } from '../engine/scene';

const enc = (s: string) => new TextEncoder().encode(s);
const cc = (x: number) => centred(x, ML.q);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const LABEL = 15;
const HEAD = 14;
const VALUE = 18;
const BIG = 18;
const REAL = 13;
const MONO = 0.6;
const MSG = 'hello';
const MSG_CHANGED = 'hellp';

// ---------- Shared drawing for the two ML-DSA clock scenes, in the visual language of mlkem.ts ----------

interface Dial {
  cx: number;
  cy: number;
  r: number;
}
const W = 440;
const CLOCK: Dial = { cx: 220, cy: 530, r: 140 };
/** Value columns of the table at the top. */
const COL = [280, 330, 380];
/** The two lines under the clock that say what this step did, and two for the real numbers. */
const DID = [752, 780];
const REAL_Y = [792, 810];
const THICK = { style: 'stroke-width: 6px' };
const round1 = (x: number) => Math.round(x * 10) / 10;
/** A point at clock position v (0 at the top, clockwise), `out` units outside the rim. */
function at(c: Dial, v: number, out = 0): [number, number] {
  const a = (2 * Math.PI * v) / ML.q;
  return [round1(c.cx + (c.r + out) * Math.sin(a)), round1(c.cy - (c.r + out) * Math.cos(a))];
}
/** Path along the rim from position `from`, `by` positions (positive is clockwise), `out` units outside. */
function arc(c: Dial, from: number, by: number, out: number): string {
  const [x1, y1] = at(c, from, out);
  const [x2, y2] = at(c, from + by, out);
  const radius = c.r + out;
  return ['M', x1, y1, 'A', radius, radius, 0, Math.abs(by) > ML.q / 2 ? 1 : 0, by > 0 ? 1 : 0, x2, y2].join(' ');
}
const txt = (key: string, x: number, y: number, text: string | number, role: Role = 'plain', k?: string, size = LABEL, anchor?: 'middle' | 'end'): El => ({
  key,
  tag: 'text',
  role,
  x,
  y,
  text,
  k,
  a: { 'font-size': size, ...(anchor ? { 'text-anchor': anchor } : {}) },
});
type Piece = [text: string | number, role?: Role, k?: string];
/** Words and numbers in a row, left to right, spaced by monospace width. */
function line(key: string, x: number, y: number, size: number, parts: Piece[]): El[] {
  let left = x;
  return parts.map(([t, role = 'plain', k], i) => {
    const el = txt(`${key}-${i}`, left, y, t, role, k, size);
    left += (String(t).length + 1) * size * MONO;
    return el;
  });
}
/** A line of notation, shown only with "show the real numbers" on. */
const realLine = (key: string, row: number, text: string): El => ({ ...txt(key, 12, REAL_Y[row], text, 'plain', undefined, REAL), real: true });
/** A box round the number in use at this step. */
const focus = (key: string, x: number, y: number, chars: number): El => ({ key, tag: 'rect', role: 'plain', x: x - 5, y: y - VALUE, a: { width: chars * VALUE * MONO + 10, height: VALUE + 8 } });
const width = (v: unknown) => String(v).length;

/** The parts of the clock: runs of positions that share one high part, found by the real rounding. */
interface Sector {
  part: number;
  from: number;
  to: number;
  len: number;
  mid: number;
}
const SECTORS: Sector[] = (() => {
  const out: Sector[] = [];
  for (let v = 0; v < ML.q; v++) {
    if (highBits(ML, v) === highBits(ML, (v + ML.q - 1) % ML.q)) continue;
    let len = 0;
    while (len < ML.q && highBits(ML, (v + len) % ML.q) === highBits(ML, v)) len++;
    out.push({ part: highBits(ML, v), from: v, to: (v + len - 1) % ML.q, len, mid: (v + Math.floor((len - 1) / 2)) % ML.q });
  }
  return out.sort((a, b) => a.part - b.part);
})();
const sectorOf = (v: number) => SECTORS.find((p) => p.part === highBits(ML, v))!;
/** What every step of both scenes carries about the clock itself. */
interface ClockFields {
  q: number;
  /** The position at the top of the clock. */
  top: number;
  nParts: number;
  sectors: Sector[];
}
const CLOCK_FIELDS: ClockFields = { q: ML.q, top: 0, nParts: SECTORS.length, sectors: SECTORS };

/** The dial: rim, one tick per position, a thick mark between parts, and each part's number outside. */
function dial(c: Dial, s: ClockFields): El[] {
  const ticks = Array.from({ length: s.q }, (_, v): El => {
    const [x1, y1] = at(c, v);
    const [x2, y2] = at(c, v, v === 0 ? -14 : -6);
    return { key: `tick-${v}`, tag: 'line', role: 'plain', n: 'q', a: { x1, y1, x2, y2 } };
  });
  const edges = s.sectors.map((p): El => {
    const [x1, y1] = at(c, p.from - 0.5, 6);
    const [x2, y2] = at(c, p.from - 0.5, -10);
    return { key: `edge-${p.part}`, tag: 'line', role: 'plain', n: 'nParts', a: { x1, y1, x2, y2, style: 'stroke-width: 3px' } };
  });
  // Labels sit further out at the sides, where the words run across the rim.
  const labels = s.sectors.flatMap((p, i): El[] => {
    const a = (2 * Math.PI * p.mid) / s.q;
    const d = c.r + 40 + 28 * Math.abs(Math.sin(a));
    const x = round1(c.cx + d * Math.sin(a));
    const y = round1(c.cy - d * Math.cos(a) + 5);
    return [txt(`part-word-${p.part}`, x + 3, y, 'part', 'plain', undefined, LABEL, 'end'), txt(`part-num-${p.part}`, x + 9, y, p.part, 'plain', `sectors.${i}.part`, LABEL)];
  });
  const [zx, zy] = at(c, 0, -26);
  return [{ key: 'face', tag: 'circle', role: 'plain', x: c.cx, y: c.cy, a: { r: c.r } }, ...ticks, ...edges, ...labels, txt('zero', zx - 6, zy + 5, s.top, 'plain', 'top', REAL, 'end')];
}
/** A part of the clock marked by a thick band just inside the rim. */
const zone = (c: Dial, key: string, p: Sector): El => ({ key, tag: 'path', role: 'plain', a: { d: arc(c, p.from - 0.5, p.len, -18), ...THICK } });
/** The hand: a spoke from the centre and a marker on the rim, with a word inside the clock beside it. */
function hand(c: Dial, v: number, key: string, role: Role, words: Piece[]): El[] {
  const [x, y] = at(c, v);
  const [lx, ly] = at(c, v - 18, -76);
  return [
    { key: 'spoke', tag: 'line', role: 'plain', a: { x1: c.cx, y1: c.cy, x2: x, y2: y } },
    { key, tag: 'circle', role, x, y, a: { r: 8 } },
    ...words.map(([t, r = 'plain', k], j) => txt(`hand-word-${j}`, lx, ly + 5 + (j - (words.length - 1) / 2) * 18, t, r, k, LABEL, 'middle')),
  ];
}
/** The move made by this step along the rim, and earlier moves of the same total drawn thin. */
/** Each term of a sum runs one lane further out, so a later move never hides an earlier one. */
const lane = (term: number | null) => 10 + 8 * (term ?? 0);
const move = (c: Dial, s: { from: number; by: number; term?: number | null }, role: Role): El[] => (s.by === 0 ? [] : [{ key: 'move', tag: 'path', role, a: { d: arc(c, s.from, s.by, lane(s.term ?? 0)), ...THICK } }]);
const trail = (c: Dial, earlier: { from: number; by: number; term: number | null }[]): El[] =>
  earlier.filter((t) => t.by !== 0).map((t, j): El => ({ key: `trail-${j}`, tag: 'path', role: 'plain', a: { d: arc(c, t.from, t.by, lane(t.term)) } }));
/** The hand going from one place to the next, the short way round: `by` positions, `size` without the sign. */
function moved(from: number, total: number) {
  const by = cc(total - from);
  return { from, by, size: Math.abs(by), total };
}
const way = (by: number) => (by < 0 ? 'back' : 'forward');
/** "hand moves 20 forward, to 75", or "hand stays at 75". */
function moveLine(y: number, s: { by: number; size: number; total: number }, to: Piece = [s.total, 'plain', 'total']): El[] {
  if (s.by === 0) return line('went', 12, y, BIG, [['hand stays at'], to]);
  return line('went', 12, y, BIG, [['hand moves'], [s.size, 'plain', 'size'], [way(s.by) + ', to'], to]);
}

// ---------- Scene 1: commit, challenge, answer (ML-DSA) ----------

const KEY = mlKeygen(ML, shake256(enc('crypto in motion'), 32));
const LOG: Attempt[] = [];
const SIG = mlSign(ML, KEY.sk, enc(MSG), { record: (a) => LOG.push(a) });
const LAST = LOG.at(-1)!;

interface SignStep extends ClockFields {
  kind: 'start' | 'mask' | 'multiply' | 'part' | 'challenge' | 'answerStart' | 'answer' | 'sent';
  msg: string;
  a00: number;
  a01: number;
  a10: number;
  a11: number;
  s0: number;
  s1: number;
  y0: number | null;
  y1: number | null;
  w0: number | null;
  w1: number | null;
  part0: number | null;
  part1: number | null;
  c: number | null;
  /** The first three bytes of the challenge fingerprint, and all of it in hexadecimal. */
  fp: number[] | null;
  fpHex: string | null;
  z0: number | null;
  z1: number | null;
  /** The row being added up, the term in it, and that term's grid number, mask number and plain product. */
  rowNo: number | null;
  term: number | null;
  grid: number | null;
  mine: number | null;
  product: number | null;
  /** The hand: where it was, how far it moved, where it is. */
  from: number;
  by: number;
  size: number;
  total: number;
  /** The part the commitment falls in, and the clock positions of that part. */
  part: number | null;
  partFrom: number | null;
  partTo: number | null;
  /** Answer number, its mask number, its secret number, challenge times secret, and the answer. */
  ansNo: number | null;
  ansY: number | null;
  ansS: number | null;
  cs: number | null;
  ansZ: number | null;
}

export const mldsaSign: Scene<SignStep> = {
  id: 'mldsa-sign',
  title: 'Commit, challenge, answer',
  intro: ['quantum.signatures', 'mldsa.standard', 'mldsa.sign.idea'],
  notes: ['mldsa.sign.size', 'mldsa.note.round'],
  view: [W, 822],
  parts: [
    { title: 'What the signer has', say: 'mldsa.sign.has' },
    { title: 'Draw a mask', say: 'mldsa.sign.mask' },
    { title: 'Commit to it', say: 'mldsa.sign.commit' },
    { title: 'Get the challenge', say: 'mldsa.sign.challenge' },
    { title: 'Answer', say: 'mldsa.sign.answer' },
  ],
  partOf: (s) => ({ start: 0, mask: 1, multiply: 2, part: 2, challenge: 3, answerStart: 4, answer: 4, sent: 4 })[s.kind],
  trace() {
    const state: SignStep = {
      ...CLOCK_FIELDS,
      kind: 'start',
      msg: MSG,
      a00: KEY.A[0][0][0],
      a01: KEY.A[0][1][0],
      a10: KEY.A[1][0][0],
      a11: KEY.A[1][1][0],
      s0: cc(KEY.s1[0][0]),
      s1: cc(KEY.s1[1][0]),
      y0: null,
      y1: null,
      w0: null,
      w1: null,
      part0: null,
      part1: null,
      c: null,
      fp: null,
      fpHex: null,
      z0: null,
      z1: null,
      rowNo: null,
      term: null,
      grid: null,
      mine: null,
      product: null,
      ...moved(0, 0),
      part: null,
      partFrom: null,
      partTo: null,
      ansNo: null,
      ansY: null,
      ansS: null,
      cs: null,
      ansZ: null,
    };
    const steps: SignStep[] = [];
    const snap = (patch: Partial<SignStep>) => {
      Object.assign(state, patch);
      steps.push({ ...state });
    };
    const none = { grid: null, mine: null, product: null, term: null, part: null, partFrom: null, partTo: null };
    snap({});
    snap({ kind: 'mask', y0: cc(LAST.y[0][0]), y1: cc(LAST.y[1][0]) });
    // The commitment, one row at a time: each grid number times its mask number, added round the clock.
    for (let r = 0; r < 2; r++) {
      let total = 0;
      for (let j = 0; j < 2; j++) {
        const m = moved(total, add(ML, [total], mul(ML, KEY.A[r][j], LAST.y[j]))[0]);
        total = m.total;
        const done = j === 1 ? { [r ? 'w1' : 'w0']: total } : {};
        snap({ ...none, ...m, ...done, kind: 'multiply', rowNo: r + 1, term: j, grid: KEY.A[r][j][0], mine: cc(LAST.y[j][0]), product: KEY.A[r][j][0] * cc(LAST.y[j][0]) });
      }
      if (total !== LAST.w[r][0]) throw new Error(`row ${r + 1}: commitment ${total} is not the signer's ${LAST.w[r][0]}`);
      const part = highBits(ML, total);
      if (part !== LAST.w1[r][0]) throw new Error(`row ${r + 1}: part ${part} is not the signer's ${LAST.w1[r][0]}`);
      const p = sectorOf(total);
      snap({ ...none, ...moved(total, total), kind: 'part', part, partFrom: p.from, partTo: p.to, [r ? 'part1' : 'part0']: part });
    }
    // The challenge: drawn from the fingerprint, which is the first thing in the signature.
    const c = sampleInBall(ML, LAST.ctilde);
    if (c.some((x, i) => x !== LAST.c[i])) throw new Error('the challenge is not the one the fingerprint gives');
    if (LAST.ctilde.some((b, i) => b !== SIG.sig[i])) throw new Error('the signature does not start with the fingerprint');
    if (SIG.h.flat().some((x) => x !== 0)) throw new Error('a toy hint is set, so the signature holds more than drawn');
    snap({ ...none, kind: 'challenge', rowNo: null, c: cc(c[0]), fp: Array.from(LAST.ctilde.slice(0, 3)), fpHex: hex(LAST.ctilde) });
    // The answer: each mask number moved by the challenge times the secret number.
    for (let i = 0; i < 2; i++) {
      const y = LAST.y[i][0];
      snap({ kind: 'answerStart', ansNo: i + 1, ansY: cc(y), ansS: cc(KEY.s1[i][0]), cs: null, ansZ: null, ...moved(y, y) });
      const cs = mul(ML, c, KEY.s1[i]);
      const z = add(ML, LAST.y[i], cs)[0];
      if (z !== SIG.z[i][0] || z !== LAST.z[i][0]) throw new Error(`answer ${i + 1}: ${cc(z)} is not the signed ${cc(SIG.z[i][0])}`);
      snap({ kind: 'answer', cs: cc(cs[0]), ansZ: cc(z), ...moved(y, z), [i ? 'z1' : 'z0']: cc(z) });
    }
    snap({ kind: 'sent', ...moved(state.total, state.total) });
    return steps;
  },
  draw(s, i, all) {
    const c = CLOCK;
    // Each row comes in at the stage that makes it, and steps back while no step uses it.
    const { kind } = s;
    const committing = kind === 'multiply' || kind === 'part';
    const answering = kind === 'answerStart' || kind === 'answer';
    const els: El[] = [
      ...quiet([txt('lab-msg', 12, 26, 'message to sign'), txt('msg', COL[0], 26, s.msg, 'message', 'msg', VALUE)], kind === 'start' || kind === 'challenge'),
      ...quiet(
        [
          txt('lab-grid', 12, 54, 'grid: a public table,'),
          txt('lab-grid2', 12, 76, 'in the public key'),
          txt('a00', COL[0], 54, s.a00, 'public', 'a00', VALUE),
          txt('a01', COL[1], 54, s.a01, 'public', 'a01', VALUE),
          txt('a10', COL[0], 76, s.a10, 'public', 'a10', VALUE),
          txt('a11', COL[1], 76, s.a11, 'public', 'a11', VALUE),
        ],
        kind === 'start' || committing,
      ),
      txt('head-own', 12, 108, 'Kept by the signer, not sent:', 'plain', undefined, HEAD),
      ...quiet([txt('lab-secret', 12, 132, 'secret numbers'), txt('s0', COL[0], 132, s.s0, 'secret', 's0', VALUE), txt('s1', COL[1], 132, s.s1, 'secret', 's1', VALUE)], kind === 'start' || answering),
      ...dial(c, s),
    ];
    if (s.y0 !== null) els.push(txt('lab-mask', 12, 156, 'mask: new for each try'));
    if (committing || s.c !== null) els.push(txt('lab-w', 12, 180, 'commitment: grid times mask'), ...line('lab-part', 12, 204, LABEL, [['part, one of'], [s.nParts, 'plain', 'nParts']]));
    if (s.c !== null) els.push(txt('lab-c', 12, 228, 'challenge'), txt('head-sent', 12, 260, 'Sent, the signature:', 'plain', undefined, HEAD), txt('lab-fp', 12, 284, 'fingerprint, starts'));
    if (answering || kind === 'sent') els.push(txt('lab-z', 12, 308, 'answer'));
    if (s.y0 !== null) els.push(txt('y0', COL[0], 156, s.y0, 'secret', 'y0', VALUE), txt('y1', COL[1], 156, s.y1!, 'secret', 'y1', VALUE));
    if (s.w0 !== null) els.push(txt('w0', COL[0], 180, s.w0, 'plain', 'w0', VALUE));
    if (s.w1 !== null) els.push(txt('w1', COL[1], 180, s.w1, 'plain', 'w1', VALUE));
    if (s.part0 !== null) els.push(txt('part0', COL[0], 204, s.part0, 'plain', 'part0', VALUE));
    if (s.part1 !== null) els.push(txt('part1', COL[1], 204, s.part1, 'plain', 'part1', VALUE));
    if (s.c !== null) els.push(txt('c', COL[0], 228, s.c, 'plain', 'c', VALUE));
    if (s.fp !== null) s.fp.forEach((b, j) => els.push(txt(`fp${j}`, COL[j], 284, b, 'public', `fp.${j}`, VALUE)));
    if (s.z0 !== null) els.push(txt('z0', COL[0], 308, s.z0, 'public', 'z0', VALUE));
    if (s.z1 !== null) els.push(txt('z1', COL[1], 308, s.z1, 'public', 'z1', VALUE));
    // The parts found so far, marked on the dial.
    for (const [j, part] of [s.part0, s.part1].entries()) if (part !== null) els.push(zone(c, `zone-${j}`, s.sectors.find((p) => p.part === part)!));

    if (s.kind === 'start') els.push(...line('did', 12, DID[0], BIG, [['each row starts at'], [s.total, 'plain', 'total']]));
    if (s.kind === 'mask') {
      els.push(focus('focus-a', COL[0], 156, width(s.y0)), focus('focus-b', COL[1], 156, width(s.y1)));
      els.push(...line('did', 12, DID[0], BIG, [['the mask is'], [s.y0!, 'secret', 'y0'], ['and'], [s.y1!, 'secret', 'y1']]));
    }
    if (s.kind === 'multiply') {
      const r = s.rowNo! - 1;
      els.push(focus('focus-a', COL[s.term!], [54, 76][r], width(s.grid)), focus('focus-b', COL[s.term!], 156, width(s.mine)));
      els.push(...line('did', 12, DID[0], BIG, [[`row ${s.rowNo}:`], [s.grid!, 'public', 'grid'], ['times mask'], [s.mine!, 'secret', 'mine'], ['is'], [s.product!, 'plain', 'product']]));
      els.push(...moveLine(DID[1], s));
      els.push(realLine('real-0', 0, `${s.grid}·${s.mine} = ${s.product}, running total ${s.total} (mod ${s.q})`));
    }
    if (s.kind === 'part') {
      els.push(focus('focus-a', COL[s.rowNo! - 1], 204, width(s.part)));
      els.push(...line('did', 12, DID[0], BIG, [['commitment'], [s.total, 'plain', 'total'], ['is in part'], [s.part!, 'plain', 'part']]));
      els.push(...line('went', 12, DID[1], BIG, [['part'], [s.part!, 'plain', 'part'], ['runs from'], [s.partFrom!, 'plain', 'partFrom'], ['to'], [s.partTo!, 'plain', 'partTo']]));
      els.push(realLine('real-0', 0, `HighBits(${s.total}) = ${s.part}`));
    }
    if (s.kind === 'challenge') {
      els.push(focus('focus-a', COL[0], 228, width(s.c)));
      els.push(...line('did', 12, DID[0], BIG, [['fingerprint of'], [s.msg, 'message', 'msg'], ['and parts'], [s.part0!, 'plain', 'part0'], [s.part1!, 'plain', 'part1']]));
      els.push(...line('went', 12, DID[1], BIG, [['starts'], ...s.fp!.map((b, j): Piece => [b, 'public', `fp.${j}`]), ['gives challenge'], [s.c!, 'plain', 'c']]));
      els.push(realLine('real-0', 0, `c̃ = ${s.fpHex!.slice(0, 32)}`), realLine('real-1', 1, `     ${s.fpHex!.slice(32)}`));
    }
    if (s.kind === 'answerStart' || s.kind === 'answer') {
      const j = s.ansNo! - 1;
      els.push(focus('focus-a', COL[j], 156, width(s.ansY)), focus('focus-b', COL[j], 132, width(s.ansS)));
      if (s.kind === 'answerStart') els.push(...line('did', 12, DID[0], BIG, [['answer'], [s.ansNo!, 'plain', 'ansNo'], ['starts at the mask,'], [s.ansY!, 'secret', 'ansY']]));
      else {
        els.push(focus('focus-c', COL[0], 228, width(s.c)));
        els.push(...line('did', 12, DID[0], BIG, [['challenge'], [s.c!, 'plain', 'c'], ['times secret'], [s.ansS!, 'secret', 'ansS'], ['is'], [s.cs!, 'secret', 'cs']]));
        els.push(...moveLine(DID[1], s, [s.ansZ!, 'public', 'ansZ']));
        els.push(realLine('real-0', 0, `z = y + c·s₁ = ${s.ansY} + ${s.c}·${s.ansS} = ${s.ansZ}`));
      }
    }
    if (s.kind === 'sent') {
      els.push({ key: 'focus-a', tag: 'rect', role: 'plain', x: COL[0] - 5, y: 284 - VALUE, a: { width: COL[2] - COL[0] + 3 * VALUE * MONO + 10, height: 2 * 24 + 8 } });
      els.push(...line('did', 12, DID[0], BIG, [['sent: fingerprint'], ...s.fp!.map((b, j): Piece => [b, 'public', `fp.${j}`])]));
      els.push(...line('went', 12, DID[1], BIG, [['and answer'], [s.z0!, 'public', 'z0'], [s.z1!, 'public', 'z1']]));
    }

    // The hand: the commitment's running total (ink), then each answer, from its mask (secret) to where it lands (sent).
    if (s.kind === 'answerStart') els.push(...hand(c, s.total, 'tip', 'secret', [['mask', 'plain'], [s.ansY!, 'secret', 'ansY']]));
    else if (s.kind === 'answer' || s.kind === 'sent') {
      if (s.kind === 'answer') els.push(...move(c, s, 'secret'));
      els.push(...hand(c, s.total, 'tip', 'public', [[`answer ${s.ansNo}`, 'plain'], [s.ansZ!, 'public', 'ansZ'], ...(s.cs === null ? [] : ([['moved by'], [s.cs, 'secret', 'cs']] as Piece[]))]));
    } else {
      const words: Piece[] = s.kind === 'start' || s.kind === 'mask' ? [] : s.kind === 'multiply' ? [[`row ${s.rowNo} so far`, 'plain']] : [['commitment', 'plain']];
      if (s.kind === 'multiply') els.push(...trail(c, all.slice(0, i).filter((t) => t.kind === 'multiply' && t.rowNo === s.rowNo)), ...move(c, s, 'plain'));
      if (s.kind === 'part') els.push(...trail(c, all.slice(0, i).filter((t) => t.kind === 'multiply' && t.rowNo === s.rowNo)));
      els.push(...hand(c, s.total, 'cursor-hand', 'plain', words));
    }
    return els;
  },
  caption(s) {
    if (s.kind === 'start') return `To sign ${s.msg}, the signer uses the public grid and its own secret numbers.`;
    if (s.kind === 'mask') return `The mask: two numbers, ${s.y0} and ${s.y1}, drawn for this try and kept secret.`;
    if (s.kind === 'multiply') return `Row ${s.rowNo}: grid ${s.grid} times mask ${s.mine} is ${s.product}, a move of ${s.size} ${way(s.by)}.`;
    if (s.kind === 'part') return `The commitment ${s.total} falls in part ${s.part}. Only the part is kept.`;
    if (s.kind === 'challenge') return `A fingerprint of the message and parts ${s.part0} and ${s.part1} gives challenge ${s.c}.`;
    if (s.kind === 'answerStart') return `Answer ${s.ansNo} starts where the mask is, at ${s.ansY}.`;
    if (s.kind === 'answer') return `Challenge ${s.c} times secret ${s.ansS} is ${s.cs}, so the mask moves to ${s.ansZ}.`;
    return 'Sent: the fingerprint and the answer. The secret, mask, commitment and challenge stay.';
  },
  check: {
    label: 'Sign the message',
    fields: [{ name: 'msg', label: 'Message', value: MSG }],
    run(v) {
      const m = String(v.msg ?? '').trim().slice(0, 40);
      if (!m) return 'Type a message first.';
      const log: Attempt[] = [];
      const out = mlSign(ML, KEY.sk, enc(m), { record: (a) => log.push(a) });
      const a = log.at(-1)!;
      return `Mask ${cc(a.y[0][0])} ${cc(a.y[1][0])}, parts ${a.w1[0][0]} ${a.w1[1][0]}, challenge ${cc(a.c[0])}, ` + `answer ${cc(a.z[0][0])} ${cc(a.z[1][0])}, after ${out.attempts} ${out.attempts === 1 ? 'try' : 'tries'}.`;
    },
  },
};

// ---------- Scene 2: throwing answers away (ML-DSA) ----------

const { answer: LIMIT, maskLow, maskHigh } = limits(ML);
const MASKS = { low: maskLow, high: maskHigh };

interface RejectStep {
  kind: 'limit' | 'try';
  attempt: number;
  tries: number;
  limit: number;
  minusLimit: number;
  maskLow: number;
  maskHigh: number;
  axis: number;
  minusAxis: number;
  y0: number | null;
  y1: number | null;
  c: number | null;
  z0: number | null;
  z1: number | null;
  zMax: number | null;
  reason: string | null;
  big: number | null;
  edge: number | null;
  kept: number;
  rejected: number;
}

const LINE_Y = 180;
/** Horizontal position of a number on the line from -axis to axis. */
const RX = (v: number, axis: number) => 40 + ((v + axis) * 380) / (2 * axis);

export const mldsaReject: Scene<RejectStep> = {
  id: 'mldsa-reject',
  title: 'Throwing answers away',
  intro: ['mldsa.reject.why'],
  notes: ['mldsa.reject.second', 'mldsa.reject.real'],
  view: [460, 330],
  parts: [
    { title: 'The limit', say: 'mldsa.reject.rule' },
    { title: 'Try until one fits', say: 'mldsa.reject.again' },
  ],
  partOf: (s) => (s.kind === 'limit' ? 0 : 1),
  trace() {
    if (MASKS.high !== ML.gamma1) throw new Error(`the largest mask ${MASKS.high} is not gamma1 ${ML.gamma1}`);
    const axis = Math.max(...LOG.map((a) => a.zMax));
    const fixed = { tries: LOG.length, limit: LIMIT, minusLimit: -LIMIT, maskLow: MASKS.low, maskHigh: MASKS.high, axis, minusAxis: -axis };
    const none = { y0: null, y1: null, c: null, z0: null, z1: null, zMax: null, reason: null, big: null, edge: null };
    const steps: RejectStep[] = [{ ...fixed, ...none, kind: 'limit', attempt: 0, kept: 0, rejected: 0 }];
    let kept = 0;
    let rejected = 0;
    LOG.forEach((a, i) => {
      const zc = a.z.map((p) => cc(p[0]));
      const zMax = Math.max(...zc.map((x) => Math.abs(x)));
      if (zMax !== a.zMax) throw new Error(`try ${i + 1}: zMax ${a.zMax} is not ${zMax}`);
      if ((a.reason === 'answer too big') !== zMax > LIMIT) throw new Error(`try ${i + 1}: reason ${a.reason} does not match zMax ${zMax}`);
      const big = Math.abs(zc[0]) >= Math.abs(zc[1]) ? zc[0] : zc[1];
      steps.push({
        ...fixed,
        kind: 'try',
        attempt: i + 1,
        y0: cc(a.y[0][0]),
        y1: cc(a.y[1][0]),
        c: cc(a.c[0]),
        z0: zc[0],
        z1: zc[1],
        zMax,
        reason: a.reason,
        big,
        edge: big > 0 ? fixed.limit : fixed.minusLimit,
        kept,
        rejected,
      });
      if (a.reason === 'accepted') kept++;
      else rejected++;
    });
    const end = steps.at(-1)!;
    if (end.reason !== 'accepted' || end.z0 !== cc(SIG.z[0][0]) || end.z1 !== cc(SIG.z[1][0])) throw new Error('the last try must be the accepted one');
    return steps;
  },
  draw(s, _i, all) {
    const X = (v: number) => RX(v, s.axis);
    const els: El[] = [];
    if (s.kind === 'limit') {
      els.push(txt('lab-limit', 12, 24, 'limit'), txt('limit', 110, 24, s.limit, 'plain', 'limit', VALUE));
      els.push(txt('lab-masks', 12, 50, 'masks'), txt('maskLow', 110, 50, s.maskLow, 'plain', 'maskLow', VALUE), txt('mask-to', 146, 50, 'to'), txt('maskHigh', 180, 50, s.maskHigh, 'plain', 'maskHigh', VALUE));
    } else {
      const ok = s.reason === 'accepted';
      els.push(txt('lab-mask', 12, 24, 'mask'), txt('y0', 160, 24, s.y0!, 'secret', 'y0', VALUE), txt('y1', 196, 24, s.y1!, 'secret', 'y1', VALUE));
      els.push(txt('lab-challenge', 12, 50, 'challenge'), txt('c', 160, 50, s.c!, 'plain', 'c', VALUE));
      els.push(txt('lab-biggest', 12, 76, 'biggest answer'), txt('zMax', 160, 76, s.zMax!, 'plain', 'zMax', VALUE));
      els.push(txt('lab-reason', 12, 102, 'reason'), txt('reason', 160, 102, s.reason!, ok ? 'ok' : 'fail', 'reason', LABEL));
      els.push(txt('outcome', 330, 102, ok ? 'kept' : 'thrown away', ok ? 'ok' : 'fail', undefined, LABEL));
      const role: Role = ok ? 'public' : 'fail';
      els.push({ key: 'z-dot-0', tag: 'circle', role, x: X(s.z0!), y: LINE_Y, a: { r: 7 } }, txt('z-label-0', X(s.z0!), LINE_Y - 20, 'answer 1', 'plain', undefined, 13, 'middle'));
      els.push({ key: 'z-dot-1', tag: 'circle', role, x: X(s.z1!), y: LINE_Y, a: { r: 7 } }, txt('z-label-1', X(s.z1!), LINE_Y - 36, 'answer 2', 'plain', undefined, 13, 'middle'));
    }
    // The line from -axis to axis, the limit band drawn as a rule (plain), and the numbers that mark its ends.
    els.push({ key: 'band', tag: 'rect', role: 'plain', x: X(-s.limit), y: LINE_Y - 14, a: { width: X(s.limit) - X(-s.limit), height: 28, 'fill-opacity': 0.15 } });
    els.push(txt('band-label', (X(-s.limit) + X(s.limit)) / 2, LINE_Y + 50, 'kept if inside', 'plain', undefined, LABEL, 'middle'));
    els.push({ key: 'line', tag: 'line', role: 'plain', a: { x1: 30, y1: LINE_Y, x2: 430, y2: LINE_Y } });
    for (let v = s.minusAxis; v <= s.axis; v++) els.push({ key: `tick-${v}`, tag: 'line', role: 'plain', a: { x1: X(v), y1: LINE_Y - 6, x2: X(v), y2: LINE_Y + 6 } });
    els.push(
      txt('num-axis-low', X(s.minusAxis), 208, s.minusAxis, 'plain', 'minusAxis', LABEL, 'middle'),
      txt('num-limit-low', X(s.minusLimit), 208, s.minusLimit, 'plain', 'minusLimit', LABEL, 'middle'),
      txt('num-limit', X(s.limit), 208, s.limit, 'plain', 'limit', LABEL, 'middle'),
      txt('num-axis', X(s.axis), 208, s.axis, 'plain', 'axis', LABEL, 'middle'),
    );
    // One square per try so far, in the outcome of that try, with its number and a word.
    if (s.attempt > 0) els.push(txt('tries-label', 12, 254, 'tries'));
    for (let j = 1; j <= s.attempt; j++) {
      const ok = all[j].reason === 'accepted';
      const x = 12 + (j - 1) * 76;
      els.push({ key: `try-${j}`, tag: 'rect', role: ok ? 'ok' : 'fail', x, y: 262, n: 'attempt', a: { width: 24, height: 24 } });
      els.push(txt(`try-num-${j}`, x + 12, 302, j, 'plain', undefined, LABEL, 'middle'));
      els.push(txt(`try-word-${j}`, x + 12, 320, ok ? 'kept' : 'thrown', ok ? 'ok' : 'fail', undefined, 13, 'middle'));
    }
    return els;
  },
  caption(s) {
    if (s.kind === 'limit') {
      return `Each try picks a random mask. Mask numbers run from ${s.maskLow} to ${s.maskHigh}.` + ` The limit: answers are kept only from ${s.minusLimit} to ${s.limit}.`;
    }
    if (s.reason === 'accepted') return `Try ${s.attempt}: answers ${s.z0} and ${s.z1}, both inside the limit. This answer is kept.`;
    if (s.reason === 'answer too big') return `Try ${s.attempt}: answers ${s.z0} and ${s.z1}. ${s.big} is past ${s.edge},` + ` so this try is thrown away.`;
    if (s.reason === 'commitment would shift') return `Try ${s.attempt}: the commitment would move part, so this try is thrown away.`;
    return `Try ${s.attempt}: a later check fails, so this try is thrown away.`;
  },
  check: {
    label: 'Count the tries',
    fields: [{ name: 'msg', label: 'Message', value: MSG_CHANGED }],
    run(v) {
      const m = String(v.msg ?? '').trim().slice(0, 40);
      if (!m) return 'Type a message first.';
      const log: Attempt[] = [];
      mlSign(ML, KEY.sk, enc(m), { record: (a) => log.push(a) });
      const tries = log.length;
      const n1 = log.filter((a) => a.reason === 'answer too big').length;
      const n2 = log.filter((a) => a.reason === 'commitment would shift').length;
      const other = tries - 1 - n1 - n2;
      const tryWord = tries === 1 ? 'try' : 'tries';
      const answerWord = n1 === 1 ? 'answer' : 'answers';
      const commitWord = n2 === 1 ? 'commitment' : 'commitments';
      return `${tries} ${tryWord}: ${n1} ${answerWord} too big, ${n2} ${commitWord} would shift, ` + (other > 0 ? `${other} other, ` : '') + 'then one kept.';
    },
  },
};

// ---------- Scene 3: checking with public numbers only (ML-DSA) ----------

const GOOD = verifyDetail(ML, KEY.pk, enc(MSG), SIG.sig);
const BAD = verifyDetail(ML, KEY.pk, enc(MSG_CHANGED), SIG.sig);

interface VerifyStep extends ClockFields {
  kind: 'start' | 'challenge' | 'multiply' | 'subtract' | 'part' | 'fingerprint' | 'compare' | 'tamper' | 'reject';
  msg: string;
  a00: number;
  a01: number;
  a10: number;
  a11: number;
  t0: number;
  t1: number;
  z0: number;
  z1: number;
  /** The first three bytes of the fingerprint in the signature, and all of it in hexadecimal. */
  fp: number[];
  fpHex: string;
  c: number | null;
  back0: number | null;
  back1: number | null;
  part0: number | null;
  part1: number | null;
  /** The checker's own fingerprint of the message and the parts: first three bytes, and all of it. */
  again: number[] | null;
  againHex: string | null;
  rowNo: number | null;
  term: number | null;
  /** This step's public number, the number it is multiplied by, and their plain product. */
  grid: number | null;
  mine: number | null;
  product: number | null;
  from: number;
  by: number;
  size: number;
  total: number;
  part: number | null;
  partFrom: number | null;
  partTo: number | null;
  outcome: string | null;
}

export const mldsaVerify: Scene<VerifyStep> = {
  id: 'mldsa-verify',
  title: 'Checking with public numbers only',
  intro: ['mldsa.verify.goal'],
  notes: ['mldsa.note.small', 'mldsa.note.guess', 'mldsa.note.round'],
  view: [W, 822],
  parts: [
    { title: 'What the checker has', say: 'mldsa.verify.has' },
    { title: 'Rebuild the parts', say: 'mldsa.verify.rebuild' },
    { title: 'Compare', say: 'mldsa.verify.compare' },
    { title: 'Change the message', say: 'mldsa.verify.tamper' },
  ],
  partOf: (s) => ({ start: 0, challenge: 0, multiply: 1, subtract: 1, part: 1, fingerprint: 2, compare: 2, tamper: 3, reject: 3 })[s.kind],
  trace() {
    if (!GOOD.ok || !GOOD.approx || !GOOD.w1 || !GOOD.again || !GOOD.c || !GOOD.z) throw new Error('the signature must verify');
    if (BAD.ok || !BAD.again || !BAD.w1) throw new Error('the changed message must not verify');
    const z = GOOD.z;
    if (z.some((p, i) => p[0] !== SIG.z[i][0])) throw new Error('the answer read from the signature is not the signed answer');
    const c = GOOD.c;
    if (c.some((x, i) => x !== LAST.c[i])) throw new Error('the checker challenge must be the signer challenge');
    const state: VerifyStep = {
      ...CLOCK_FIELDS,
      kind: 'start',
      msg: MSG,
      a00: KEY.A[0][0][0],
      a01: KEY.A[0][1][0],
      a10: KEY.A[1][0][0],
      a11: KEY.A[1][1][0],
      t0: KEY.t1[0][0],
      t1: KEY.t1[1][0],
      z0: cc(z[0][0]),
      z1: cc(z[1][0]),
      fp: Array.from(SIG.ctilde.slice(0, 3)),
      fpHex: hex(SIG.ctilde),
      c: null,
      back0: null,
      back1: null,
      part0: null,
      part1: null,
      again: null,
      againHex: null,
      rowNo: null,
      term: null,
      grid: null,
      mine: null,
      product: null,
      ...moved(0, 0),
      part: null,
      partFrom: null,
      partTo: null,
      outcome: null,
    };
    const steps: VerifyStep[] = [];
    const snap = (patch: Partial<VerifyStep>) => {
      Object.assign(state, patch);
      steps.push({ ...state });
    };
    const none = { grid: null, mine: null, product: null, term: null, part: null, partFrom: null, partTo: null };
    snap({});
    snap({ kind: 'challenge', c: cc(c[0]) });
    // Rebuild each row: grid times answer, added round the clock, then take away challenge times total.
    for (let r = 0; r < 2; r++) {
      let total = 0;
      for (let j = 0; j < 2; j++) {
        const m = moved(total, add(ML, [total], mul(ML, KEY.A[r][j], z[j]))[0]);
        total = m.total;
        snap({ ...none, ...m, kind: 'multiply', rowNo: r + 1, term: j, grid: KEY.A[r][j][0], mine: cc(z[j][0]), product: KEY.A[r][j][0] * cc(z[j][0]) });
      }
      const m = moved(total, sub(ML, [total], mul(ML, c, KEY.t1[r]))[0]);
      total = m.total;
      if (total !== GOOD.approx[r][0]) throw new Error(`row ${r + 1}: rebuilt ${total} is not the checker's ${GOOD.approx[r][0]}`);
      snap({ ...none, ...m, kind: 'subtract', rowNo: r + 1, term: 2, grid: KEY.t1[r][0], mine: cc(c[0]), product: cc(c[0]) * KEY.t1[r][0], [r ? 'back1' : 'back0']: total });
      const part = highBits(ML, total);
      if (part !== GOOD.w1[r][0] || part !== LAST.w1[r][0]) throw new Error(`row ${r + 1}: part ${part} is not the signer's ${LAST.w1[r][0]}`);
      const p = sectorOf(total);
      snap({ ...none, ...moved(total, total), kind: 'part', part, partFrom: p.from, partTo: p.to, [r ? 'part1' : 'part0']: part });
    }
    if (GOOD.again.some((b, i) => b !== SIG.ctilde[i])) throw new Error('the checker fingerprint must equal the signed one');
    snap({ ...none, kind: 'fingerprint', rowNo: null, again: Array.from(GOOD.again.slice(0, 3)), againHex: hex(GOOD.again) });
    snap({ kind: 'compare', outcome: 'valid' });
    // A changed message: the same parts go in, but another fingerprint comes out.
    if (BAD.w1.some((p, r) => p[0] !== GOOD.w1![r][0])) throw new Error('the changed message must give the same parts');
    if (BAD.again.every((b, i) => b === SIG.ctilde[i])) throw new Error('the changed message must give another fingerprint');
    snap({ kind: 'tamper', msg: MSG_CHANGED, again: Array.from(BAD.again.slice(0, 3)), againHex: hex(BAD.again), outcome: null });
    snap({ kind: 'reject', outcome: 'rejected' });
    return steps;
  },
  draw(s, i, all) {
    const c = CLOCK;
    const { kind } = s;
    const rebuilding = kind === 'multiply' || kind === 'subtract' || kind === 'part';
    const els: El[] = [
      ...quiet([txt('lab-msg', 12, 26, 'message'), txt('msg', COL[0], 26, s.msg, 'message', 'msg', VALUE)], !rebuilding && kind !== 'challenge'),
      ...quiet(
        [
          txt('lab-grid', 12, 54, 'grid: a public table,'),
          txt('lab-grid2', 12, 76, 'in the public key'),
          txt('a00', COL[0], 54, s.a00, 'public', 'a00', VALUE),
          txt('a01', COL[1], 54, s.a01, 'public', 'a01', VALUE),
          txt('a10', COL[0], 76, s.a10, 'public', 'a10', VALUE),
          txt('a11', COL[1], 76, s.a11, 'public', 'a11', VALUE),
          txt('lab-totals', 12, 100, 'totals, in the public key'),
          txt('t0', COL[0], 100, s.t0, 'public', 't0', VALUE),
          txt('t1', COL[1], 100, s.t1, 'public', 't1', VALUE),
        ],
        kind === 'start' || rebuilding,
      ),
      txt('head-sent', 12, 132, 'Received, the signature:', 'plain', undefined, HEAD),
      ...quiet([txt('lab-fp', 12, 156, 'fingerprint, starts'), ...s.fp.map((b, j) => txt(`fp${j}`, COL[j], 156, b, 'public', `fp.${j}`, VALUE))], !rebuilding),
      ...quiet([txt('lab-z', 12, 180, 'answer'), txt('z0', COL[0], 180, s.z0, 'public', 'z0', VALUE), txt('z1', COL[1], 180, s.z1, 'public', 'z1', VALUE)], kind === 'start' || rebuilding),
      ...dial(c, s),
    ];
    // The checker's own rows come in as they are worked out.
    if (kind !== 'start') els.push(txt('head-own', 12, 212, "The checker's own working:", 'plain', undefined, HEAD), txt('lab-c', 12, 236, 'challenge'));
    if (kind !== 'start' && kind !== 'challenge') els.push(txt('lab-back', 12, 260, 'rebuilt commitment'), ...line('lab-part', 12, 284, LABEL, [['part, one of'], [s.nParts, 'plain', 'nParts']]));
    if (s.again !== null) els.push(txt('lab-again', 12, 308, 'its fingerprint, starts'));
    if (s.c !== null) els.push(txt('c', COL[0], 236, s.c, 'plain', 'c', VALUE));
    if (s.back0 !== null) els.push(txt('back0', COL[0], 260, s.back0, 'plain', 'back0', VALUE));
    if (s.back1 !== null) els.push(txt('back1', COL[1], 260, s.back1, 'plain', 'back1', VALUE));
    if (s.part0 !== null) els.push(txt('part0', COL[0], 284, s.part0, 'plain', 'part0', VALUE));
    if (s.part1 !== null) els.push(txt('part1', COL[1], 284, s.part1, 'plain', 'part1', VALUE));
    // The checker's fingerprint is its own working until it is compared: only then does it take an outcome colour.
    const verdict: Role = s.kind === 'compare' ? 'ok' : s.kind === 'reject' ? 'fail' : 'plain';
    if (s.again !== null) s.again.forEach((b, j) => els.push(txt(`again${j}`, COL[j], 308, b, verdict, `again.${j}`, VALUE)));
    for (const [j, part] of [s.part0, s.part1].entries()) if (part !== null) els.push(zone(c, `zone-${j}`, s.sectors.find((p) => p.part === part)!));
    const bytes = (key: 'fp' | 'again', role: Role): Piece[] => s[key]!.map((b, j): Piece => [b, role, `${key}.${j}`]);

    if (s.kind === 'start') els.push(...line('did', 12, DID[0], BIG, [['each row starts at'], [s.total, 'plain', 'total']]));
    if (s.kind === 'challenge') {
      els.push(focus('focus-a', COL[0], 236, width(s.c)));
      els.push(...line('did', 12, DID[0], BIG, [['fingerprint'], ...bytes('fp', 'public')]));
      els.push(...line('went', 12, DID[1], BIG, [['gives challenge'], [s.c!, 'plain', 'c']]));
    }
    if (s.kind === 'multiply') {
      const r = s.rowNo! - 1;
      els.push(focus('focus-a', COL[s.term!], [54, 76][r], width(s.grid)), focus('focus-b', COL[s.term!], 180, width(s.mine)));
      els.push(...line('did', 12, DID[0], BIG, [[`row ${s.rowNo}:`], [s.grid!, 'public', 'grid'], ['times answer'], [s.mine!, 'public', 'mine'], ['is'], [s.product!, 'plain', 'product']]));
      els.push(...moveLine(DID[1], s));
      els.push(realLine('real-0', 0, `${s.grid}·${s.mine} = ${s.product}, running total ${s.total} (mod ${s.q})`));
    }
    if (s.kind === 'subtract') {
      els.push(focus('focus-a', COL[s.rowNo! - 1], 100, width(s.grid)), focus('focus-b', COL[0], 236, width(s.mine)));
      els.push(...line('did', 12, DID[0], BIG, [['take away'], [s.mine!, 'plain', 'mine'], ['times total'], [s.grid!, 'public', 'grid']]));
      els.push(...moveLine(DID[1], s));
      els.push(realLine('real-0', 0, `w′ = A·z − c·t = ${s.total} (mod ${s.q})`));
    }
    if (s.kind === 'part') {
      els.push(focus('focus-a', COL[s.rowNo! - 1], 284, width(s.part)));
      els.push(...line('did', 12, DID[0], BIG, [['rebuilt'], [s.total, 'plain', 'total'], ['is in part'], [s.part!, 'plain', 'part']]));
      els.push(...line('went', 12, DID[1], BIG, [['part'], [s.part!, 'plain', 'part'], ['runs from'], [s.partFrom!, 'plain', 'partFrom'], ['to'], [s.partTo!, 'plain', 'partTo']]));
      els.push(realLine('real-0', 0, `HighBits(${s.total}) = ${s.part}`));
    }
    if (s.kind === 'fingerprint' || s.kind === 'tamper') {
      els.push(...line('did', 12, DID[0], BIG, [['fingerprint of'], [s.msg, 'message', 'msg'], ['and parts'], [s.part0!, 'plain', 'part0'], [s.part1!, 'plain', 'part1']]));
      els.push(...line('went', 12, DID[1], BIG, [['starts'], ...bytes('again', 'plain')]));
      els.push(realLine('real-0', 0, `c̃′ = ${s.againHex!.slice(0, 32)}`), realLine('real-1', 1, `      ${s.againHex!.slice(32)}`));
    }
    if (s.kind === 'compare' || s.kind === 'reject') {
      els.push({ key: 'focus-a', tag: 'rect', role: 'plain', x: COL[0] - 5, y: 156 - VALUE, a: { width: COL[2] - COL[0] + 3 * VALUE * MONO + 10, height: VALUE + 8 } });
      els.push({ key: 'focus-b', tag: 'rect', role: 'plain', x: COL[0] - 5, y: 308 - VALUE, a: { width: COL[2] - COL[0] + 3 * VALUE * MONO + 10, height: VALUE + 8 } });
      els.push(...line('did', 12, DID[0], BIG, [['signed: '], ...bytes('fp', 'public')]));
      els.push(...line('went', 12, DID[1], BIG, [['checker:'], ...bytes('again', verdict), [s.kind === 'compare' ? 'match,' : 'no match,'], [s.outcome!, verdict, 'outcome']]));
      els.push(realLine('real-0', 0, `signed c̃ = ${s.fpHex.slice(0, 32)}`), realLine('real-1', 1, `           ${s.fpHex.slice(32)}`));
    }

    const words: Piece[] = s.kind === 'start' || s.kind === 'challenge' ? [] : s.kind === 'multiply' ? [[`row ${s.rowNo} so far`, 'plain']] : [['rebuilt', 'plain']];
    const sameRow = all.slice(0, i).filter((t) => (t.kind === 'multiply' || t.kind === 'subtract') && t.rowNo === s.rowNo);
    if (s.kind === 'multiply' || s.kind === 'subtract') els.push(...trail(c, sameRow), ...move(c, s, 'plain'));
    if (s.kind === 'part') els.push(...trail(c, sameRow));
    els.push(...hand(c, s.total, 'cursor-hand', 'plain', words));
    return els;
  },
  caption(s) {
    if (s.kind === 'start') return 'The checker has public things only: the key, the message and the signature.';
    if (s.kind === 'challenge') return `The signed fingerprint gives the challenge, ${s.c}, the same way it did for the signer.`;
    if (s.kind === 'multiply') return `Row ${s.rowNo}: grid ${s.grid} times answer ${s.mine} is ${s.product}, a move of ${s.size} ${way(s.by)}.`;
    if (s.kind === 'subtract') return `Take away challenge ${s.mine} times total ${s.grid}: the hand goes to ${s.total}.`;
    if (s.kind === 'part') return `Rebuilt ${s.total} falls in part ${s.part}, the part the signer's commitment was in.`;
    if (s.kind === 'fingerprint') return `The checker fingerprints the message and parts ${s.part0} and ${s.part1} itself.`;
    if (s.kind === 'compare') return 'It is the fingerprint in the signature, so the signature is valid.';
    if (s.kind === 'tamper') return `Change the message to ${s.msg}: the same parts give another fingerprint.`;
    return 'It is not the fingerprint in the signature, so the signature is rejected.';
  },
  check: {
    label: 'Check the message',
    fields: [{ name: 'msg', label: 'Message to check', value: MSG_CHANGED }],
    run(v) {
      const m = String(v.msg ?? '').trim().slice(0, 40);
      if (!m) return 'Type a message first.';
      const r = verifyDetail(ML, KEY.pk, enc(m), SIG.sig);
      const again = Array.from(r.again!.slice(0, 3));
      return `Checked fingerprint starts ${again[0]} ${again[1]} ${again[2]}, signed fingerprint starts ${SIG.ctilde[0]} ${SIG.ctilde[1]} ${SIG.ctilde[2]}: ` + `${r.ok ? 'valid' : 'rejected'}.`;
    },
  },
};

// ---------- Scene 4: signing by revealing points on chains (SLH-DSA) ----------

const SEED = shake256(enc('crypto in motion'), 3);
const [skSeed, skPrf, pkSeed] = [SEED.slice(0, 1), SEED.slice(1, 2), SEED.slice(2, 3)];
const SKEYS = slhKeygen(SLH, skSeed, skPrf, pkSeed);
const C: Ctx = { P: SLH, skSeed, pkSeed };
const top = () => new Adrs().layer(SLH.d - 1);
const LEAF = 1;
const FP = shake256(enc(MSG), 1);
const { w: SLH_W, len1: MSG_DIGITS } = wots(SLH);

interface ChainStep {
  kind: 'chains' | 'digits' | 'reveal' | 'walk' | 'compare';
  chains: number[][];
  fp: number | null;
  nMsg: number | null;
  nSum: number | null;
  digits: number[] | null;
  i: number | null;
  chainNo: number | null;
  shown: number | null;
  at: number | null;
  unit: string | null;
  pk: number;
  rebuilt: number | null;
  ok: boolean | null;
}

const COL_X = [96, 168, 240, 312];
const ROW_Y = [84, 124, 164, 204, 244, 284];

export const slhChains: Scene<ChainStep> = {
  id: 'slh-chains',
  title: 'Signing by revealing points on chains',
  intro: ['slhdsa.chain.goal'],
  notes: ['slhdsa.note.chains', 'slhdsa.chain.checksum', 'slhdsa.chain.once'],
  view: [460, 350],
  parts: [
    { title: 'Six chains', say: 'slhdsa.chain.idea' },
    { title: 'Sign', say: 'slhdsa.chain.sign' },
    { title: 'Check', say: 'slhdsa.chain.check' },
  ],
  partOf: (s) => ({ chains: 0, digits: 1, reveal: 1, walk: 2, compare: 2 })[s.kind],
  trace() {
    const gen = wotsPkGen(C, top().type(0).keyPair(LEAF));
    const dg = slhDigits(SLH, FP).all;
    const sig = wotsSign(C, FP, top().type(0).keyPair(LEAF));
    const back = wotsPkFromSig(C, sig, FP, top().type(0).keyPair(LEAF));
    const chains = gen.chains.map((ch) => ch.map((v) => v[0]));
    for (let i = 0; i < dg.length; i++) {
      if (sig[i][0] !== gen.chains[i][dg[i]][0]) throw new Error(`chain ${i}: revealed point is not on the chain`);
      if (back.chains[i].at(-1)![0] !== gen.chains[i][SLH_W - 1][0]) throw new Error(`chain ${i}: the end does not match`);
    }
    if (back.pk[0] !== gen.pk[0]) throw new Error('the rebuilt key does not match the public key');
    const state: ChainStep = { kind: 'chains', chains, fp: null, nMsg: null, nSum: null, digits: null, i: null, chainNo: null, shown: null, at: null, unit: null, pk: gen.pk[0], rebuilt: null, ok: null };
    const steps: ChainStep[] = [];
    const snap = (patch: Partial<ChainStep>) => {
      Object.assign(state, patch);
      steps.push({ ...state });
    };
    snap({});
    snap({ kind: 'digits', fp: FP[0], nMsg: MSG_DIGITS, nSum: dg.length - MSG_DIGITS, digits: dg });
    for (let i = 0; i < dg.length; i++) snap({ kind: 'reveal', i, chainNo: i + 1, shown: sig[i][0], at: dg[i], unit: dg[i] === 1 ? 'step' : 'steps' });
    snap({ kind: 'walk' });
    snap({ kind: 'compare', rebuilt: back.pk[0], ok: back.pk[0] === gen.pk[0] });
    return steps;
  },
  draw(s) {
    const els: El[] = [];
    if (s.digits) {
      els.push(txt('nMsg', 14, 30, s.nMsg!, 'plain', 'nMsg'), txt('lab-nmsg', 36, 30, 'message digits'));
      els.push(txt('nSum', 210, 30, s.nSum!, 'plain', 'nSum'), txt('lab-nsum', 236, 30, 'checksum digits'));
    }
    els.push(txt('head-digit', 14, 56, 'digit', 'plain', undefined, 13));
    els.push(txt('head-start', COL_X[0], 56, 'secret', 'secret', undefined, 13, 'middle'));
    els.push(txt('head-steps', COL_X[1] + 36, 56, 'steps along', 'plain', undefined, 13, 'middle'));
    els.push(txt('head-end', COL_X[3], 56, 'chain end', 'plain', undefined, 13, 'middle'));
    const last = s.chains[0].length - 1;
    // A value is sent once revealed, and each row's reveal is sent on its own reveal step. The walk and the compare reveal every row.
    const sent = (r: number) => s.kind === 'walk' || s.kind === 'compare' || (s.kind === 'reveal' && r <= s.i!);
    s.chains.forEach((row, r) => {
      const y = ROW_Y[r];
      const a = s.digits ? s.digits[r] : -1;
      if (s.digits) els.push(txt(`digit-${r}`, 14, y + 5, s.digits[r], 'plain', `digits.${r}`));
      if (s.digits && r < MSG_DIGITS) els.push(txt(`row-${r}`, 350, y + 5, 'message', 'plain'));
      if (s.digits && r >= MSG_DIGITS) els.push(txt(`row-${r}`, 350, y + 5, 'checksum', 'plain'));
      row.forEach((_, c) => {
        if (c < last) els.push({ key: `edge-${r}-${c}`, tag: 'line', role: 'plain', a: { x1: COL_X[c] + 8, y1: y, x2: COL_X[c + 1] - 8, y2: y } });
      });
      row.forEach((_, c) => {
        const isSent = sent(r) && c === a;
        const shows = c === 0 || c === last || isSent || ((s.kind === 'walk' || s.kind === 'compare') && c > a);
        const role: Role = isSent ? 'public' : c === 0 ? 'secret' : 'plain';
        els.push({ key: `node-${r}-${c}`, tag: 'circle', role, x: COL_X[c], y, a: { r: 7 } });
        if (shows) {
          const k = s.kind === 'reveal' && r === s.i && isSent ? 'shown' : `chains.${r}.${c}`;
          els.push(txt(`val-${r}-${c}`, COL_X[c], y - 10, row[c], role, k, LABEL, 'middle'));
        }
        if (isSent) els.push(txt(`sent-${r}-${c}`, COL_X[c], y + 16, 'sent', 'public', undefined, 11, 'middle'));
      });
    });
    if (s.fp !== null) els.push(txt('lab-fp', 14, 314, 'fingerprint'), txt('fp', 150, 314, s.fp, 'plain', 'fp', VALUE));
    els.push(txt('lab-pk', 14, 338, 'public key'), txt('pk', 150, 338, s.pk, 'public', 'pk', VALUE));
    if (s.rebuilt !== null) els.push(txt('lab-rebuilt', 200, 338, 'rebuilt'), txt('rebuilt', 280, 338, s.rebuilt, s.ok ? 'ok' : 'fail', 'rebuilt', VALUE));
    return els;
  },
  caption(s) {
    if (s.kind === 'chains') return `${s.chains.length} chains: each starts from a secret value and is fingerprinted ${SLH_W - 1} times.`;
    if (s.kind === 'digits') return `The message fingerprint ${s.fp} gives message digits ${s.digits!.slice(0, MSG_DIGITS).join(' ')}, and checksum digits ${s.digits!.slice(MSG_DIGITS).join(' ')}.`;
    if (s.kind === 'reveal') return `Chain ${s.chainNo}: digit ${s.at}, so reveal the point ${s.at} ${s.unit} along: ${s.shown}.`;
    if (s.kind === 'walk') return 'The checker fingerprints each revealed point on, along its chain, to the chain end.';
    return `The checker's chain ends fingerprint to ${s.rebuilt}, the public key. Valid.`;
  },
  check: {
    label: 'Sign the message',
    fields: [{ name: 'msg', label: 'Message', value: MSG }],
    run(v) {
      const m = String(v.msg ?? '').trim().slice(0, 40);
      if (!m) return 'Type a message first.';
      const f = shake256(enc(m), 1);
      const dg = slhDigits(SLH, f).all;
      const sig = wotsSign(C, f, top().type(0).keyPair(LEAF));
      return `Fingerprint ${f[0]}: digits ${dg.slice(0, MSG_DIGITS).join(' ')}, ` + `checksum ${dg.slice(MSG_DIGITS).join(' ')}, revealed ${sig.map((x) => x[0]).join(' ')}.`;
    },
  },
};

// ---------- Scene 5: many one-time keys under one fingerprint (SLH-DSA) ----------

const TREE_SIG = xmssSign(C, FP, LEAF, top());
const TREE_LEAF_X = [60, 170, 290, 400];
const TREE_MID_X = [115, 345];
const TREE_LEAF_Y = 212;
const TREE_MID_Y = 146;
const TREE_ROOT = { x: 230, y: 74 };
/** Where the climb stands at each level: the leaf, its parent, the root. */
const CLIMB = [
  { x: TREE_LEAF_X[1], y: TREE_LEAF_Y },
  { x: TREE_MID_X[0], y: TREE_MID_Y },
  { x: TREE_ROOT.x, y: TREE_ROOT.y },
];
/** The sibling of the used leaf, and of its parent, are the two values the signature sends. */
const SIBLING_LEAF = LEAF ^ 1;
const SIBLING_PAIR = (LEAF >> 1) ^ 1;

interface TreeStep {
  kind: 'leaves' | 'pairs' | 'root' | 'sign' | 'climb' | 'match' | 'tamper';
  leaves: number[];
  leafCount: number;
  pairs: number[] | null;
  root: number | null;
  pk: number;
  leafNo: number | null;
  auth: number[] | null;
  level: number | null;
  node: number | null;
  rebuilt: number | null;
  ok: boolean | null;
  msg: string | null;
}

export const slhTree: Scene<TreeStep> = {
  id: 'slh-tree',
  title: 'Many one-time keys under one fingerprint',
  intro: ['slhdsa.tree.goal'],
  notes: ['slhdsa.tree.hash', 'slhdsa.note.toy'],
  view: [460, 345],
  parts: [
    { title: 'One root over many keys', say: 'slhdsa.tree.idea' },
    { title: 'Sign with one leaf', say: 'slhdsa.tree.leaf' },
    { title: 'Climb to the root', say: 'slhdsa.tree.path' },
  ],
  partOf: (s) => ({ leaves: 0, pairs: 0, root: 0, sign: 1, climb: 2, match: 2, tamper: 2 })[s.kind],
  trace() {
    const out = xmssPkFromSig(C, LEAF, TREE_SIG, FP, top());
    const badOut = xmssPkFromSig(C, LEAF, TREE_SIG, shake256(enc(MSG_CHANGED), 1), top());
    const leaves = Array.from({ length: 2 ** SLH.hp }, (_, i) => xmssNode(C, i, 0, top())[0]);
    const pairs = [xmssNode(C, 0, 1, top())[0], xmssNode(C, 1, 1, top())[0]];
    const root = xmssNode(C, 0, SLH.hp, top())[0];
    if (root !== SKEYS.pk[1]) throw new Error('the root must be the public key');
    if (out.path[0][0] !== leaves[LEAF]) throw new Error('the signing leaf must be on the path');
    if (badOut.root[0] === root) throw new Error('a changed message must give another root');
    const auth = TREE_SIG.auth.map((x) => x[0]);
    const state: TreeStep = { kind: 'leaves', leaves, leafCount: 2 ** SLH.hp, pairs: null, root: null, pk: SKEYS.pk[1], leafNo: null, auth: null, level: null, node: null, rebuilt: null, ok: null, msg: null };
    const steps: TreeStep[] = [];
    const snap = (patch: Partial<TreeStep>) => {
      Object.assign(state, patch);
      steps.push({ ...state });
    };
    snap({});
    snap({ kind: 'pairs', pairs, root });
    snap({ kind: 'root', root });
    snap({ kind: 'sign', leafNo: LEAF + 1, auth });
    for (let k = 0; k < out.path.length; k++) snap({ kind: 'climb', level: k, node: out.path[k][0] });
    snap({ kind: 'match', rebuilt: out.root[0], ok: out.root[0] === root });
    snap({ kind: 'tamper', msg: MSG_CHANGED, rebuilt: badOut.root[0], ok: badOut.root[0] === root });
    return steps;
  },
  draw(s) {
    const els: El[] = [];
    if (s.msg !== null) els.push(txt('lab-msg', 12, 24, 'message'), txt('msg', 110, 24, s.msg, 'message', 'msg', VALUE));
    // The climb's edges are the checker's working (plain) until the final comparison colours them.
    const finalStep = s.kind === 'match' || s.kind === 'tamper';
    const pathRole: Role = s.kind === 'match' ? 'ok' : s.kind === 'tamper' ? 'fail' : 'plain';
    const climbed = s.kind === 'climb' ? s.level! : finalStep ? CLIMB.length - 1 : 0;
    for (let i = 0; i < 4; i++) {
      const m = TREE_MID_X[i >> 1];
      els.push({ key: `edge-leaf-${i}`, tag: 'line', role: 'plain', a: { x1: TREE_LEAF_X[i], y1: TREE_LEAF_Y - 10, x2: m, y2: TREE_MID_Y + 10 } });
    }
    for (let i = 0; i < 2; i++) els.push({ key: `edge-mid-${i}`, tag: 'line', role: 'plain', a: { x1: TREE_MID_X[i], y1: TREE_MID_Y - 10, x2: TREE_ROOT.x, y2: TREE_ROOT.y + 10 } });
    for (let j = 0; j < CLIMB.length - 1 && j < climbed; j++) {
      const a = CLIMB[j];
      const b = CLIMB[j + 1];
      els.push({ key: `path-${j}`, tag: 'line', role: pathRole, a: { x1: a.x, y1: a.y - 10, x2: b.x, y2: b.y + 10 } });
    }
    const sent = s.auth !== null;
    s.leaves.forEach((v, i) => {
      const role: Role = sent && i === SIBLING_LEAF ? 'public' : 'plain';
      els.push({ key: `leaf-${i}`, tag: 'circle', role, x: TREE_LEAF_X[i], y: TREE_LEAF_Y, a: { r: 9 } });
      els.push(txt(`leaf-val-${i}`, TREE_LEAF_X[i], TREE_LEAF_Y + 26, v, role, `leaves.${i}`, LABEL, 'middle'));
    });
    els.push(txt('lab-leaves', 12, 262, "one-time public keys (key maker's working)", 'plain', undefined, HEAD));
    if (s.leafNo !== null) els.push({ key: 'cursor-leaf', tag: 'circle', role: 'plain', x: TREE_LEAF_X[LEAF], y: TREE_LEAF_Y, a: { r: 15, 'fill-opacity': 0 } }, txt('lab-used', TREE_LEAF_X[LEAF] + 20, TREE_LEAF_Y + 5, 'key used', 'plain', undefined, LABEL));
    if (s.pairs) {
      els.push(txt('lab-pairs', 12, 150, 'pairs', 'plain'));
      s.pairs.forEach((v, i) => {
        const role: Role = sent && i === SIBLING_PAIR ? 'public' : 'plain';
        els.push({ key: `mid-${i}`, tag: 'circle', role, x: TREE_MID_X[i], y: TREE_MID_Y, a: { r: 9 } });
        els.push(txt(`mid-val-${i}`, TREE_MID_X[i] + 12, TREE_MID_Y + 5, v, role, `pairs.${i}`, LABEL));
      });
    }
    if (s.root !== null) {
      els.push({ key: 'root', tag: 'circle', role: 'public', x: TREE_ROOT.x, y: TREE_ROOT.y, a: { r: 10 } });
      els.push(txt('lab-root', TREE_ROOT.x - 52, TREE_ROOT.y + 5, 'root'));
      els.push(txt('root-val', TREE_ROOT.x + 14, TREE_ROOT.y + 5, s.root, 'public', 'root', LABEL));
      els.push(txt('lab-pk', TREE_ROOT.x + 60, TREE_ROOT.y + 5, 'public key'));
    }
    if (s.level !== null) els.push(txt('lab-level', 12, 290, 'level'), txt('level', 80, 290, s.level, 'plain', 'level', VALUE), txt('lab-node', 130, 290, 'node'), txt('node', 190, 290, s.node!, 'plain', 'node', VALUE));
    if (s.rebuilt !== null) els.push(txt('lab-rebuilt', 12, 312, 'rebuilt'), txt('rebuilt', 110, 312, s.rebuilt, s.ok ? 'ok' : 'fail', 'rebuilt', VALUE));
    if (s.auth !== null) els.push(txt('lab-auth', 12, 334, 'sent in signature'), txt('auth0', 176, 334, s.auth[0], 'public', 'auth.0', VALUE), txt('auth1', 214, 334, s.auth[1], 'public', 'auth.1', VALUE));
    return els;
  },
  caption(s) {
    if (s.kind === 'leaves') return `${s.leafCount} one-time public keys: ${s.leaves.join(', ')}.`;
    if (s.kind === 'pairs') return `Fingerprint them in pairs, ${s.pairs!.join(' and ')}, then once more: ${s.root}, the root.`;
    if (s.kind === 'root') return `The root, ${s.root}, is the public key.`;
    if (s.kind === 'sign') return `The signature uses leaf ${s.leafNo} of ${s.leafCount}. It sends ${s.auth!.join(' and ')} beside its path.`;
    if (s.kind === 'climb' && s.node === s.root) return `Climb level ${s.level}: the node is ${s.node}, the top of the tree.`;
    if (s.kind === 'climb') return `Climb level ${s.level}: the node is ${s.node}, fingerprinted with its sibling next.`;
    if (s.kind === 'match') return `The climb ends at ${s.rebuilt}, which is the public key. Valid.`;
    return `Changed to ${s.msg}, the climb ends at ${s.rebuilt}, not ${s.pk}. Rejected.`;
  },
  check: {
    label: 'Climb the path',
    fields: [{ name: 'msg', label: 'Message', value: MSG_CHANGED }],
    run(v) {
      const m = String(v.msg ?? '').trim().slice(0, 40);
      if (!m) return 'Type a message first.';
      const root = xmssPkFromSig(C, LEAF, TREE_SIG, shake256(enc(m), 1), top()).root[0];
      const verdict = root === SKEYS.pk[1] ? 'valid' : 'rejected';
      return `The climb ends at ${root}; the public key is ${SKEYS.pk[1]}: ${verdict}.`;
    },
  },
};

// ---------- Scene 6: what a signature costs in bytes ----------

const SCHEMES = ['ed25519', 'rsa2048', 'mldsa65', 'slhdsa128s'];
const SIZES = signatureSizes();
/** One square is one Ed25519 signature: its size is read from the crypto module, not typed here. */
const SQUARE = SIZES[0].sig;

interface SizeStep {
  name: string;
  pk: number;
  sig: number;
  blocks: number;
  square: number;
  shown: number;
  unit: string;
  runs: { name: string; pk: number; sig: number; blocks: number }[];
}

export const pqSizes: Scene<SizeStep> = {
  id: 'pq-sizes',
  title: 'What a signature costs in bytes',
  intro: ['pqsign.size.sig', 'pqsign.size.keys'],
  notes: ['pqsign.size.ratio'],
  view: [460, 430],
  trace() {
    return SIZES.map((sz, i): SizeStep => {
      const run = (x: (typeof SIZES)[number]) => ({ name: x.name, pk: x.pk, sig: x.sig, blocks: Math.ceil(x.sig / SQUARE) });
      const blocks = Math.ceil(sz.sig / SQUARE);
      return { name: sz.name, pk: sz.pk, sig: sz.sig, blocks, square: SQUARE, shown: i, unit: blocks === 1 ? 'square' : 'squares', runs: SIZES.slice(0, i + 1).map(run) };
    });
  },
  draw(s) {
    const els: El[] = [];
    // The key of the picture: what one square stands for.
    let x = 12;
    const pieces: [string | number, Role, string?][] = [['one square is', 'plain'], [s.square, 'public', 'square'], ['bytes of signature, sent', 'plain']];
    for (const [t, role, k] of pieces) {
      els.push(txt(`key-${k ?? String(t)}`, x, 20, t, role, k, LABEL));
      x += (String(t).length + 1) * LABEL * MONO;
    }
    let y = 44;
    s.runs.forEach((run, i) => {
      const key = SCHEMES[i];
      els.push(txt(`name-${key}`, 12, y, run.name));
      const line = (ly: number, parts: [string | number, Role, string?][], id: string) => {
        let lx = 12;
        parts.forEach(([t, role, k], j) => {
          els.push(txt(`${id}-${key}-${j}`, lx, ly, t, role, k, LABEL));
          lx += (String(t).length + 1) * LABEL * MONO;
        });
      };
      line(y + 18, [[run.sig, 'public', `runs.${i}.sig`], ['bytes signature', 'plain']], 'sig');
      line(y + 34, [[run.pk, 'plain', `runs.${i}.pk`], ['bytes public key', 'plain']], 'pk');
      const squaresTop = y + 48;
      for (let j = 0; j < run.blocks; j++) {
        const col = j % 20;
        const row = Math.floor(j / 20);
        els.push({ key: `sq-${key}-${j}`, tag: 'rect', role: 'public', x: 12 + col * 11, y: squaresTop + row * 11, n: i === s.shown ? 'blocks' : undefined, a: { width: 8, height: 8 } });
      }
      y = squaresTop + Math.ceil(run.blocks / 20) * 11 + 14;
    });
    return els;
  },
  caption(s) {
    return `${s.name}: ${s.sig} bytes, ${s.blocks} ${s.unit}, with a ${s.pk}-byte public key.`;
  },
  check: {
    label: 'Count the bytes',
    fields: [{ name: 'count', label: 'Signatures in a page load', value: '5' }],
    run(v) {
      const raw = String(v.count ?? '').trim();
      const n = /^\d+$/.test(raw) ? Number(raw) : NaN;
      if (!Number.isInteger(n) || n < 1 || n > 1000) return 'Type a whole number from 1 to 1000.';
      const [ed, , ml, slh] = SIZES;
      const noun = n === 1 ? 'signature' : 'signatures';
      return `${n} ${noun}: ${ed.name} ${n * ed.sig} bytes, ${ml.name} ${n * ml.sig} bytes, ` + `${slh.name} ${n * slh.sig} bytes.`;
    },
  },
};
