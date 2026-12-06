import { shake256 } from '../crypto/keccak';
import { centred } from '../crypto/mlkem';
import { highBits, keygen as mlKeygen, sign as mlSign, TOY as ML, verifyDetail, type Attempt } from '../crypto/mldsa';
import { Adrs, digits as slhDigits, keygen as slhKeygen, TOY as SLH, wots, wotsPkFromSig, wotsPkGen, wotsSign, xmssNode, xmssPkFromSig, xmssSign, type Ctx } from '../crypto/slhdsa';
import { signatureSizes } from '../crypto/sigsizes';
import type { El, Role, Scene } from '../engine/scene';

const enc = (s: string) => new TextEncoder().encode(s);
const cc = (x: number) => centred(x, ML.q);
const modq = (x: number) => ((x % ML.q) + ML.q) % ML.q;
const LABEL = 15;
const VALUE = 18;
const MONO = 0.6;
const MSG = 'hello';

// ---------- Shared drawing: the clock of ML.q positions, as in mlkem.ts ----------

interface Dial {
  cx: number;
  cy: number;
  r: number;
}
const round1 = (x: number) => Math.round(x * 10) / 10;
/** A point at clock position v (0 at the top, clockwise), `out` units outside the rim. */
function at(c: Dial, v: number, out = 0): [number, number] {
  const a = (2 * Math.PI * v) / ML.q;
  return [round1(c.cx + (c.r + out) * Math.sin(a)), round1(c.cy - (c.r + out) * Math.cos(a))];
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
const dotAt = (key: string, c: Dial, v: number, role: Role): El => {
  const [x, y] = at(c, v);
  return { key, tag: 'circle', role, x, y, a: { r: 6 } };
};

/** Sectors of the clock: runs of positions that share one high part, found by the real rounding. */
const SECTORS = (() => {
  const out: { part: number; from: number; len: number; mid: number }[] = [];
  for (let v = 0; v < ML.q; v++) {
    if (highBits(ML, v) === highBits(ML, modq(v - 1))) continue;
    let len = 0;
    while (len < ML.q && highBits(ML, v + len) === highBits(ML, v)) len++;
    out.push({ part: highBits(ML, v), from: v, len, mid: (v + Math.floor((len - 1) / 2)) % ML.q });
  }
  return out;
})();

/** The dial: a rim, one tick per position, a mark at each sector edge, and a label for each part. */
function dial(c: Dial, highlight: number | null): El[] {
  const ticks = Array.from({ length: ML.q }, (_, v): El => {
    const [x1, y1] = at(c, v);
    const [x2, y2] = at(c, v, -5);
    return { key: `tick-${v}`, tag: 'line', role: 'plain', a: { x1, y1, x2, y2 } };
  });
  const edges = SECTORS.map((s): El => {
    const [x1, y1] = at(c, s.from, 4);
    const [x2, y2] = at(c, s.from, -9);
    return { key: `edge-${s.from}`, tag: 'line', role: 'plain', a: { x1, y1, x2, y2, 'stroke-width': 3 } };
  });
  const labels = SECTORS.map((s): El => {
    const [x, y] = at(c, s.mid, 30);
    return txt(`part-${s.part}`, x, y + 5, `part ${s.part}`, s.part === highlight ? 'public' : 'plain', undefined, LABEL, 'middle');
  });
  return [{ key: 'face', tag: 'circle', role: 'plain', x: c.cx, y: c.cy, a: { r: c.r } }, ...ticks, ...edges, ...labels];
}

// ---------- Scene 1: commit, challenge, answer (ML-DSA) ----------

const KEY = mlKeygen(ML, shake256(enc('crypto in motion'), 32));
const LOG: Attempt[] = [];
const SIG = mlSign(ML, KEY.sk, enc(MSG), { record: (a) => LOG.push(a) });
const LAST = LOG.at(-1)!;
const DIAL: Dial = { cx: 350, cy: 190, r: 62 };

interface SignStep {
  kind: 'start' | 'mask' | 'commit' | 'challenge' | 'answer';
  a00: number;
  a01: number;
  a10: number;
  a11: number;
  s0: number;
  s1: number;
  t0: number;
  t1: number;
  y0: number | null;
  y1: number | null;
  rowNo: number | null;
  rowW: number | null;
  rowPart: number | null;
  w0: number | null;
  w1: number | null;
  part0: number | null;
  part1: number | null;
  fp0: number | null;
  fp1: number | null;
  fp2: number | null;
  c: number | null;
  z0: number | null;
  z1: number | null;
  ansNo: number | null;
  ansY: number | null;
  ansS: number | null;
  ansZ: number | null;
}

export const mldsaSign: Scene<SignStep> = {
  id: 'mldsa-sign',
  title: 'Commit, challenge, answer',
  intro: ['quantum.signatures', 'mldsa.standard', 'mldsa.sign.idea'],
  notes: ['mldsa.sign.size'],
  view: [460, 340],
  trace() {
    const state: SignStep = {
      kind: 'start',
      a00: KEY.A[0][0][0],
      a01: KEY.A[0][1][0],
      a10: KEY.A[1][0][0],
      a11: KEY.A[1][1][0],
      s0: cc(KEY.s1[0][0]),
      s1: cc(KEY.s1[1][0]),
      t0: KEY.t1[0][0],
      t1: KEY.t1[1][0],
      y0: null,
      y1: null,
      rowNo: null,
      rowW: null,
      rowPart: null,
      w0: null,
      w1: null,
      part0: null,
      part1: null,
      fp0: null,
      fp1: null,
      fp2: null,
      c: null,
      z0: null,
      z1: null,
      ansNo: null,
      ansY: null,
      ansS: null,
      ansZ: null,
    };
    const steps: SignStep[] = [];
    const snap = (patch: Partial<SignStep>) => {
      Object.assign(state, patch);
      steps.push({ ...state });
    };
    snap({});
    const y = LAST.y.map((p) => p[0]);
    snap({ kind: 'mask', y0: cc(y[0]), y1: cc(y[1]) });
    const parts: number[] = [];
    const ws: number[] = [];
    for (let r = 0; r < 2; r++) {
      const expect = modq(KEY.A[r][0][0] * y[0] + KEY.A[r][1][0] * y[1]);
      if (LAST.w[r][0] !== expect) throw new Error(`row ${r}: commitment ${LAST.w[r][0]} is not ${expect}`);
      const part = LAST.w1[r][0];
      if (part !== highBits(ML, LAST.w[r][0])) throw new Error(`row ${r}: part ${part} is not the high part`);
      ws.push(LAST.w[r][0]);
      parts.push(part);
      snap({ kind: 'commit', rowNo: r + 1, rowW: LAST.w[r][0], rowPart: part, w0: ws[0] ?? null, w1: ws[1] ?? null, part0: parts[0] ?? null, part1: parts[1] ?? null });
    }
    snap({ kind: 'challenge', fp0: LAST.ctilde[0], fp1: LAST.ctilde[1], fp2: LAST.ctilde[2], c: cc(LAST.c[0]) });
    for (let i = 0; i < 2; i++) {
      const z = modq(y[i] + LAST.c[0] * KEY.s1[i][0]);
      if (cc(z) !== cc(SIG.z[i][0])) throw new Error(`answer ${i + 1}: ${cc(z)} is not ${cc(SIG.z[i][0])}`);
      const zc = cc(LAST.z[i][0]);
      snap({ kind: 'answer', ansNo: i + 1, ansY: cc(y[i]), ansS: cc(KEY.s1[i][0]), ansZ: zc, ...(i === 0 ? { z0: zc } : { z1: zc }) });
    }
    return steps;
  },
  draw(s) {
    const els: El[] = [
      txt('lab-grid', 12, 28, 'public grid'),
      txt('a00', 124, 28, s.a00, 'public', 'a00', VALUE),
      txt('a01', 164, 28, s.a01, 'public', 'a01', VALUE),
      txt('a10', 124, 52, s.a10, 'public', 'a10', VALUE),
      txt('a11', 164, 52, s.a11, 'public', 'a11', VALUE),
      txt('lab-secret', 12, 84, 'secret'),
      txt('s0', 124, 84, s.s0, 'secret', 's0', VALUE),
      txt('s1', 164, 84, s.s1, 'secret', 's1', VALUE),
      txt('lab-totals', 12, 136, 'totals'),
      txt('t0', 124, 136, s.t0, 'public', 't0', VALUE),
      txt('t1', 164, 136, s.t1, 'public', 't1', VALUE),
    ];
    if (s.y0 !== null) els.push(txt('lab-mask', 12, 110, 'mask'), txt('y0', 124, 110, s.y0, 'secret', 'y0', VALUE), txt('y1', 164, 110, s.y1!, 'secret', 'y1', VALUE));
    if (s.w0 !== null) els.push(txt('lab-w', 12, 162, 'commitment'), txt('w0', 124, 162, s.w0, 'public', 'w0', VALUE));
    if (s.w1 !== null) els.push(txt('w1', 164, 162, s.w1!, 'public', 'w1', VALUE));
    if (s.part0 !== null) els.push(txt('lab-part', 12, 188, 'part'), txt('part0', 124, 188, s.part0, 'public', 'part0', VALUE), txt('part1', 164, 188, s.part1!, 'public', 'part1', VALUE));
    if (s.fp0 !== null) els.push(txt('lab-fp', 12, 214, 'fingerprint'), txt('fp0', 124, 214, s.fp0, 'public', 'fp0', VALUE), txt('fp1', 162, 214, s.fp1!, 'public', 'fp1', VALUE), txt('fp2', 200, 214, s.fp2!, 'public', 'fp2', VALUE));
    if (s.c !== null) els.push(txt('lab-c', 12, 240, 'challenge'), txt('c', 124, 240, s.c, 'public', 'c', VALUE));
    if (s.z0 !== null) els.push(txt('lab-z', 12, 266, 'answer'), txt('z0', 124, 266, s.z0, 'public', 'z0', VALUE));
    if (s.z1 !== null) els.push(txt('z1', 164, 266, s.z1, 'public', 'z1', VALUE));
    const highlight = s.kind === 'commit' ? s.rowPart : null;
    els.push(...dial(DIAL, highlight));
    if (s.w0 !== null) els.push(dotAt('w-dot-0', DIAL, s.w0, 'public'));
    if (s.w1 !== null) els.push(dotAt('w-dot-1', DIAL, s.w1, 'public'));
    return els;
  },
  caption(s) {
    if (s.kind === 'start') return 'The grid and totals are public. The secret stays hidden.';
    if (s.kind === 'mask') return `Pick a secret mask: ${s.y0} and ${s.y1}. Nobody else sees it.`;
    if (s.kind === 'commit') return `Row ${s.rowNo}: grid times mask is ${s.rowW} on the clock, which is in part ${s.rowPart}.`;
    if (s.kind === 'challenge') return `The fingerprint of the message and parts ${s.part0}, ${s.part1} gives the challenge ${s.c}.`;
    return `Answer ${s.ansNo}: mask ${s.ansY} plus challenge ${s.c} times secret ${s.ansS} makes ${s.ansZ}.`;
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
      return `Mask ${cc(a.y[0][0])} ${cc(a.y[1][0])}, parts ${a.w1[0][0]} ${a.w1[1][0]}, challenge ${cc(a.c[0])}, ` + `answer ${cc(a.z[0][0])} ${cc(a.z[1][0])}, after ${out.attempts} tries.`;
    },
  },
};

// ---------- Scene 2: throwing answers away (ML-DSA) ----------

const LIMIT = ML.gamma1 - ML.tau * ML.eta - 1;

interface RejectStep {
  kind: 'limit' | 'try';
  attempt: number;
  tries: number;
  limit: number;
  maskLow: number;
  maskHigh: number;
  keepLow: number;
  y0: number | null;
  y1: number | null;
  c: number | null;
  z0: number | null;
  z1: number | null;
  zMax: number | null;
  r0Max: number | null;
  reason: string | null;
  big: number | null;
  edge: number | null;
  kept: number;
  rejected: number;
}

const RX = (v: number) => 40 + ((v + 10) * 380) / 20;

export const mldsaReject: Scene<RejectStep> = {
  id: 'mldsa-reject',
  title: 'Throwing answers away',
  intro: ['mldsa.reject.why'],
  notes: ['mldsa.reject.second', 'mldsa.reject.real'],
  view: [460, 300],
  trace() {
    const fixed = { tries: LOG.length, limit: LIMIT, maskLow: -(ML.gamma1 - 1), maskHigh: ML.gamma1, keepLow: -LIMIT };
    const none = { y0: null, y1: null, c: null, z0: null, z1: null, zMax: null, r0Max: null, reason: null, big: null, edge: null };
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
        r0Max: a.r0Max,
        reason: a.reason,
        big,
        edge: big > 0 ? LIMIT : -LIMIT,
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
    const els: El[] = [
      txt('lab-mask', 12, 24, 'mask'),
      txt('lab-challenge', 12, 50, 'challenge'),
      txt('lab-biggest', 12, 76, 'biggest'),
      txt('lab-reason', 12, 102, 'reason'),
    ];
    if (s.kind === 'try') {
      els.push(
        txt('y0', 110, 24, s.y0!, 'secret', 'y0', VALUE),
        txt('y1', 150, 24, s.y1!, 'secret', 'y1', VALUE),
        txt('c', 110, 50, s.c!, 'public', 'c', VALUE),
        txt('zmax', 110, 76, s.zMax!, 'plain', 'zMax', VALUE),
        txt('reason', 110, 102, s.reason!, s.reason === 'accepted' ? 'ok' : 'fail', 'reason'),
        txt('outcome', 300, 102, s.reason === 'accepted' ? 'kept' : 'thrown away', s.reason === 'accepted' ? 'ok' : 'fail'),
      );
    }
    // The number line from -10 to 10, the allowed band from -5 to 5.
    const lineY = 186;
    els.push({ key: 'band', tag: 'rect', role: 'ok', x: RX(-LIMIT), y: lineY - 14, a: { width: RX(LIMIT) - RX(-LIMIT), height: 28, 'fill-opacity': 0.15 } });
    els.push(txt('band-label', (RX(-LIMIT) + RX(LIMIT)) / 2, 234, 'kept if inside', 'ok', undefined, LABEL, 'middle'));
    els.push({ key: 'line', tag: 'line', role: 'plain', a: { x1: 30, y1: lineY, x2: 430, y2: lineY } });
    for (let v = -10; v <= 10; v++) els.push({ key: `tick-${v}`, tag: 'line', role: 'plain', a: { x1: RX(v), y1: lineY - 6, x2: RX(v), y2: lineY + 6 } });
    for (const v of [-10, -5, 0, 5, 10]) els.push(txt(`num-${v}`, RX(v), 208, v, 'plain', undefined, LABEL, 'middle'));
    if (s.kind === 'try') {
      const accepted = s.reason === 'accepted';
      const role: Role = accepted ? 'public' : 'fail';
      els.push(
        { key: 'z-dot-0', tag: 'circle', role, x: RX(s.z0!), y: 160, a: { r: 7 } },
        { key: 'z-dot-1', tag: 'circle', role, x: RX(s.z1!), y: 130, a: { r: 7 } },
      );
    }
    // One square per try so far, each in the role of its outcome.
    for (let j = 1; j <= s.attempt; j++) {
      const ok = all[j].reason === 'accepted';
      els.push({ key: `try-${j}`, tag: 'rect', role: ok ? 'ok' : 'fail', x: 90 + (j - 1) * 44, y: 252, n: 'attempt', a: { width: 24, height: 24 } });
      els.push(txt(`try-label-${j}`, 102 + (j - 1) * 44, 296, j, 'plain', undefined, LABEL, 'middle'));
    }
    if (s.attempt === 0) els.push(txt('tries-label', 12, 270, 'no tries yet'));
    else els.push(txt('tries-label', 12, 270, 'tries'));
    return els;
  },
  caption(s) {
    if (s.kind === 'limit') return `Masks run from ${s.maskLow} to ${s.maskHigh}. Answers are kept only between ${s.keepLow} and ${s.limit}.`;
    if (s.reason === 'accepted') return `Try ${s.attempt}: answers ${s.z0} and ${s.z1}, both inside. This answer is kept.`;
    if (s.reason === 'answer too big') return `Try ${s.attempt}: answers ${s.z0} and ${s.z1}. ` + `${s.big} is past ${s.edge}, so this try is thrown away.`;
    return `Try ${s.attempt}: the commitment would move part, so this try is thrown away.`;
  },
  check: {
    label: 'Count the tries',
    fields: [{ name: 'msg', label: 'Message', value: 'hellp' }],
    run(v) {
      const m = String(v.msg ?? '').trim().slice(0, 40);
      if (!m) return 'Type a message first.';
      const log: Attempt[] = [];
      mlSign(ML, KEY.sk, enc(m), { record: (a) => log.push(a) });
      const tries = log.length;
      const n1 = log.filter((a) => a.reason === 'answer too big').length;
      const n2 = log.filter((a) => a.reason === 'commitment would shift').length;
      const tryWord = tries === 1 ? 'try' : 'tries';
      const answerWord = n1 === 1 ? 'answer' : 'answers';
      const commitWord = n2 === 1 ? 'commitment' : 'commitments';
      return `${tries} ${tryWord}: ${n1} ${answerWord} too big, ` + `${n2} ${commitWord} would shift, then one kept.`;
    },
  },
};

// ---------- Scene 3: checking with public numbers only (ML-DSA) ----------

const GOOD = verifyDetail(ML, KEY.pk, enc(MSG), SIG.sig);
const BAD = verifyDetail(ML, KEY.pk, enc('hellox'), SIG.sig);

interface VerifyStep {
  kind: 'start' | 'rebuild' | 'compare' | 'tamper';
  a00: number;
  a01: number;
  a10: number;
  a11: number;
  t0: number;
  t1: number;
  z0: number;
  z1: number;
  c: number;
  fp0: number;
  fp1: number;
  fp2: number;
  rowNo: number | null;
  back: number | null;
  signer: number | null;
  back0: number | null;
  back1: number | null;
  again0: number | null;
  again1: number | null;
  again2: number | null;
  ok: boolean | null;
  msg: string | null;
  outcome: string | null;
}

export const mldsaVerify: Scene<VerifyStep> = {
  id: 'mldsa-verify',
  title: 'Checking with public numbers only',
  intro: ['mldsa.verify.rebuild', 'mldsa.verify.tamper'],
  notes: ['mldsa.note.small', 'mldsa.note.guess', 'mldsa.note.round'],
  view: [460, 340],
  trace() {
    if (!GOOD.ok || !GOOD.approx || !GOOD.w1 || !GOOD.again || BAD.ok || !BAD.again) throw new Error('the good signature must verify and the changed one must not');
    const state: VerifyStep = {
      kind: 'start',
      a00: KEY.A[0][0][0],
      a01: KEY.A[0][1][0],
      a10: KEY.A[1][0][0],
      a11: KEY.A[1][1][0],
      t0: KEY.t1[0][0],
      t1: KEY.t1[1][0],
      z0: cc(SIG.z[0][0]),
      z1: cc(SIG.z[1][0]),
      c: cc(SIG.c[0]),
      fp0: SIG.ctilde[0],
      fp1: SIG.ctilde[1],
      fp2: SIG.ctilde[2],
      rowNo: null,
      back: null,
      signer: null,
      back0: null,
      back1: null,
      again0: null,
      again1: null,
      again2: null,
      ok: null,
      msg: null,
      outcome: null,
    };
    const steps: VerifyStep[] = [];
    const snap = (patch: Partial<VerifyStep>) => {
      Object.assign(state, patch);
      steps.push({ ...state });
    };
    snap({});
    const backs: number[] = [];
    for (let r = 0; r < 2; r++) {
      const back = GOOD.approx[r][0];
      const expect = modq(KEY.A[r][0][0] * SIG.z[0][0] + KEY.A[r][1][0] * SIG.z[1][0] - SIG.c[0] * KEY.t1[r][0]);
      if (back !== expect) throw new Error(`row ${r}: rebuilt ${back} is not ${expect}`);
      const signer = LAST.w1[r][0];
      if (GOOD.w1[r][0] !== signer) throw new Error(`row ${r}: part ${GOOD.w1[r][0]} is not the signer's ${signer}`);
      backs.push(back);
      snap({ kind: 'rebuild', rowNo: r + 1, back, signer, back0: backs[0] ?? null, back1: backs[1] ?? null });
    }
    const again = Array.from(GOOD.again.slice(0, 3));
    snap({ kind: 'compare', again0: again[0], again1: again[1], again2: again[2], ok: true, msg: MSG, outcome: 'signature valid' });
    const bagain = Array.from(BAD.again.slice(0, 3));
    snap({ kind: 'tamper', again0: bagain[0], again1: bagain[1], again2: bagain[2], ok: false, msg: 'hellox', outcome: 'signature rejected' });
    return steps;
  },
  draw(s) {
    const els: El[] = [
      txt('lab-grid', 12, 24, 'grid'),
      txt('a00', 104, 24, s.a00, 'public', 'a00', VALUE),
      txt('a01', 142, 24, s.a01, 'public', 'a01', VALUE),
      txt('a10', 104, 48, s.a10, 'public', 'a10', VALUE),
      txt('a11', 142, 48, s.a11, 'public', 'a11', VALUE),
      txt('lab-totals', 12, 76, 'totals'),
      txt('t0', 104, 76, s.t0, 'public', 't0', VALUE),
      txt('t1', 142, 76, s.t1, 'public', 't1', VALUE),
      txt('lab-answer', 12, 102, 'answer'),
      txt('z0', 104, 102, s.z0, 'public', 'z0', VALUE),
      txt('z1', 142, 102, s.z1, 'public', 'z1', VALUE),
      txt('lab-challenge', 12, 128, 'challenge'),
      txt('c', 104, 128, s.c, 'public', 'c', VALUE),
      txt('lab-signed', 12, 154, 'signed'),
      txt('fp0', 104, 154, s.fp0, 'public', 'fp0', VALUE),
      txt('fp1', 142, 154, s.fp1, 'public', 'fp1', VALUE),
      txt('fp2', 180, 154, s.fp2, 'public', 'fp2', VALUE),
    ];
    if (s.again0 !== null) {
      const role: Role = s.ok ? 'ok' : 'fail';
      els.push(
        txt('lab-again', 12, 180, 'worked out'),
        txt('again0', 104, 180, s.again0, role, 'again0', VALUE),
        txt('again1', 142, 180, s.again1!, role, 'again1', VALUE),
        txt('again2', 180, 180, s.again2!, role, 'again2', VALUE),
      );
    }
    if (s.outcome !== null) els.push(txt('outcome', 12, 210, s.outcome, s.ok ? 'ok' : 'fail', 'outcome', VALUE));
    if (s.kind === 'rebuild') {
      els.push(txt('lab-row', 12, 240, 'row'), txt('rowNo', 60, 240, s.rowNo!, 'plain', 'rowNo', VALUE));
      els.push(txt('lab-back', 100, 240, 'rebuilt'), txt('back', 180, 240, s.back!, 'public', 'back', VALUE));
      els.push(txt('lab-signer', 12, 268, "signer's part"), txt('signer', 150, 268, s.signer!, 'public', 'signer', VALUE));
    }
    if (s.msg !== null) els.push(txt('lab-msg', 12, 300, 'message'), txt('msg', 110, 300, s.msg, 'plain', 'msg', VALUE));
    const highlight = s.kind === 'rebuild' && s.signer !== null ? s.signer : null;
    els.push(...dial(DIAL, highlight));
    if (s.back0 !== null) els.push(dotAt('back-dot-0', DIAL, s.back0, 'public'));
    if (s.back1 !== null) els.push(dotAt('back-dot-1', DIAL, s.back1, 'public'));
    return els;
  },
  caption(s) {
    if (s.kind === 'start') return `The checker has the grid, the totals ${s.t0} and ${s.t1}, the answer and the challenge.`;
    if (s.kind === 'rebuild') return `Row ${s.rowNo}: grid times answer minus challenge times total is ${s.back}: part ${s.signer}, as signed.`;
    if (s.kind === 'compare') return `The fingerprint worked out again starts ${s.again0} ${s.again1} ${s.again2}, the same as signed. Valid.`;
    return `Change ${MSG} to ${s.msg}: the fingerprint starts ${s.again0} ${s.again1} ${s.again2} instead. Rejected.`;
  },
  check: {
    label: 'Check the message',
    fields: [{ name: 'msg', label: 'Message to check', value: 'hellox' }],
    run(v) {
      const m = String(v.msg ?? '').trim().slice(0, 40);
      if (!m) return 'Type a message first.';
      const r = verifyDetail(ML, KEY.pk, enc(m), SIG.sig);
      const again = Array.from(r.again!.slice(0, 3));
      return `Fingerprint starts ${again[0]} ${again[1]} ${again[2]}, signed one starts ${SIG.ctilde[0]} ${SIG.ctilde[1]} ${SIG.ctilde[2]}: ` + `${r.ok ? 'valid' : 'rejected'}.`;
    },
  },
};

// ---------- Scene 4: signing by revealing points on hash chains (SLH-DSA) ----------

const SEED = shake256(enc('crypto in motion'), 3);
const [skSeed, skPrf, pkSeed] = [SEED.slice(0, 1), SEED.slice(1, 2), SEED.slice(2, 3)];
const SKEYS = slhKeygen(SLH, skSeed, skPrf, pkSeed);
const C: Ctx = { P: SLH, skSeed, pkSeed };
const top = () => new Adrs().layer(SLH.d - 1);
const LEAF = 1;
const FP = shake256(enc(MSG), 1);
const { w: SLH_W, len1: MSG_DIGITS, len2: SUM_DIGITS } = wots(SLH);

interface ChainStep {
  kind: 'chains' | 'digits' | 'reveal' | 'finish';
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
const ROW_Y = [78, 114, 150, 186, 222, 258];

export const slhChains: Scene<ChainStep> = {
  id: 'slh-chains',
  title: 'Signing by revealing points on hash chains',
  intro: ['slhdsa.chain.idea', 'slhdsa.chain.sign'],
  notes: ['slhdsa.chain.checksum', 'slhdsa.chain.once'],
  view: [460, 340],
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
    snap({ kind: 'digits', fp: FP[0], nMsg: MSG_DIGITS, nSum: SUM_DIGITS, digits: dg });
    for (let i = 0; i < dg.length; i++) snap({ kind: 'reveal', i, chainNo: i + 1, shown: sig[i][0], at: dg[i], unit: dg[i] === 1 ? 'step' : 'steps' });
    snap({ kind: 'finish', rebuilt: back.pk[0], ok: back.pk[0] === gen.pk[0] });
    return steps;
  },
  draw(s) {
    const els: El[] = [];
    if (s.digits) {
      els.push(txt('nMsg', 14, 30, s.nMsg!, 'plain', 'nMsg'), txt('lab-nmsg', 36, 30, 'message digits'));
      els.push(txt('nSum', 210, 30, s.nSum!, 'plain', 'nSum'), txt('lab-nsum', 236, 30, 'checksum digits'));
    }
    const last = s.chains[0].length - 1;
    // Rows up to the current reveal show their revealed point; the finish step reveals every row.
    const revealedTo = s.kind === 'finish' ? s.chains.length - 1 : (s.i ?? -1);
    s.chains.forEach((row, r) => {
      const y = ROW_Y[r];
      const at = s.digits ? s.digits[r] : -1;
      if (s.digits) els.push(txt(`digit-${r}`, 14, y + 5, s.digits[r], 'plain', `digits.${r}`));
      row.forEach((_, c) => {
        if (c < last) {
          const forward = s.kind === 'finish' && c >= at && r <= revealedTo;
          els.push({ key: `edge-${r}-${c}`, tag: 'line', role: forward ? 'ok' : 'plain', a: { x1: COL_X[c] + 8, y1: y, x2: COL_X[c + 1] - 8, y2: y } });
        }
      });
      row.forEach((_, c) => {
        const revealed = r <= revealedTo && c === at;
        const role: Role = c === 0 ? 'secret' : c === last ? 'public' : 'plain';
        els.push({ key: `node-${r}-${c}`, tag: 'circle', role: revealed ? 'message' : role, x: COL_X[c], y, a: { r: 7 } });
        // Ends are always shown. A middle value shows once revealed, and after the reveal on the finish step.
        const shows = c === 0 || c === last || (revealed && s.digits !== null) || (s.kind === 'finish' && c > at);
        if (shows) {
          const k = r === s.i && revealed ? 'shown' : `chains.${r}.${c}`;
          els.push(txt(`val-${r}-${c}`, COL_X[c], y - 10, s.chains[r][c], revealed ? 'message' : role === 'secret' ? 'plain' : role, k, LABEL, 'middle'));
        }
      });
      els.push(txt(`row-${r}`, 380, y + 5, r < MSG_DIGITS ? 'message' : 'checksum'));
    });
    els.push(txt('hash', 204, 56, 'hash', 'plain', undefined, LABEL, 'middle'));
    if (s.fp !== null) els.push(txt('lab-fp', 14, 300, 'fingerprint'), txt('fp', 150, 300, s.fp, 'public', 'fp', VALUE));
    els.push(txt('lab-pk', 14, 326, 'public key'), txt('pk', 150, 326, s.pk, 'public', 'pk', VALUE));
    if (s.rebuilt !== null) els.push(txt('lab-rebuilt', 200, 326, 'rebuilt'), txt('rebuilt', 290, 326, s.rebuilt, s.ok ? 'ok' : 'fail', 'rebuilt', VALUE));
    return els;
  },
  caption(s) {
    if (s.kind === 'chains') return `${s.chains.length} chains: each starts at a secret byte and is hashed ${SLH_W - 1} times.`;
    if (s.kind === 'digits') return `The message fingerprint ${s.fp} gives digits ${s.digits!.slice(0, MSG_DIGITS).join(' ')}, and checksum digits ${s.digits!.slice(MSG_DIGITS).join(' ')}.`;
    if (s.kind === 'reveal') return `Chain ${s.chainNo}: digit ${s.at}, so reveal the point ${s.at} ${s.unit} along: ${s.shown}.`;
    return `The checker hashes each revealed point to the end and gets ${s.rebuilt}, the public key.`;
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
  intro: ['slhdsa.tree.idea', 'slhdsa.tree.path', 'slhdsa.tree.hash'],
  notes: ['slhdsa.note.toy'],
  view: [460, 320],
  trace() {
    const out = xmssPkFromSig(C, LEAF, TREE_SIG, FP, top());
    const badOut = xmssPkFromSig(C, LEAF, TREE_SIG, shake256(enc('hellp'), 1), top());
    const leaves = Array.from({ length: 2 ** SLH.hp }, (_, i) => xmssNode(C, i, 0, top())[0]);
    const pairs = [xmssNode(C, 0, 1, top())[0], xmssNode(C, 1, 1, top())[0]];
    const root = xmssNode(C, 0, SLH.hp, top())[0];
    if (root !== SKEYS.pk[1]) throw new Error('the root must be the public key');
    if (out.path[0][0] !== leaves[LEAF]) throw new Error('the signing leaf must be on the path');
    const auth = TREE_SIG.auth.map((x) => x[0]);
    const state: TreeStep = { kind: 'leaves', leaves, leafCount: 2 ** SLH.hp, pairs: null, root: null, pk: SKEYS.pk[1], leafNo: null, auth: null, level: null, node: null, rebuilt: null, ok: null, msg: null };
    const steps: TreeStep[] = [];
    const snap = (patch: Partial<TreeStep>) => {
      Object.assign(state, patch);
      steps.push({ ...state });
    };
    snap({});
    snap({ kind: 'pairs', pairs });
    snap({ kind: 'root', root });
    snap({ kind: 'sign', leafNo: LEAF + 1, auth });
    for (let k = 0; k < out.path.length; k++) snap({ kind: 'climb', level: k, node: out.path[k][0] });
    snap({ kind: 'match', rebuilt: out.root[0], ok: out.root[0] === root });
    snap({ kind: 'tamper', msg: 'hellp', rebuilt: badOut.root[0], ok: badOut.root[0] === root });
    return steps;
  },
  draw(s) {
    const els: El[] = [];
    if (s.msg !== null) els.push(txt('lab-msg', 12, 24, 'message'), txt('msg', 110, 24, s.msg, 'plain', 'msg', VALUE));
    // Edges: leaves to pairs, pairs to the root. The climb and the match colour the path.
    const climbed = s.kind === 'climb' ? s.level! : s.kind === 'match' || s.kind === 'tamper' ? CLIMB.length - 1 : -1;
    for (let i = 0; i < 4; i++) {
      const m = TREE_MID_X[i >> 1];
      els.push({ key: `edge-leaf-${i}`, tag: 'line', role: 'plain', a: { x1: TREE_LEAF_X[i], y1: TREE_LEAF_Y - 10, x2: m, y2: TREE_MID_Y + 10 } });
    }
    for (let i = 0; i < 2; i++) els.push({ key: `edge-mid-${i}`, tag: 'line', role: 'plain', a: { x1: TREE_MID_X[i], y1: TREE_MID_Y - 10, x2: TREE_ROOT.x, y2: TREE_ROOT.y + 10 } });
    if (s.kind === 'match' || s.kind === 'tamper' || s.kind === 'climb') {
      const bad = s.kind === 'tamper';
      for (let j = 0; j < CLIMB.length - 1; j++) {
        if (j >= climbed) break;
        const a = CLIMB[j];
        const b = CLIMB[j + 1];
        els.push({ key: `path-${j}`, tag: 'line', role: bad ? 'fail' : 'ok', a: { x1: a.x, y1: a.y - 10, x2: b.x, y2: b.y + 10 } });
      }
    }
    s.leaves.forEach((v, i) => {
      els.push({ key: `leaf-${i}`, tag: 'circle', role: 'public', x: TREE_LEAF_X[i], y: TREE_LEAF_Y, a: { r: 9 } });
      els.push(txt(`leaf-val-${i}`, TREE_LEAF_X[i], TREE_LEAF_Y + 26, v, 'public', `leaves.${i}`, LABEL, 'middle'));
    });
    if (s.leafNo !== null) els.push({ key: 'leaf-ring', tag: 'circle', role: 'message', x: TREE_LEAF_X[LEAF], y: TREE_LEAF_Y, a: { r: 15, 'fill-opacity': 0 } }, txt('lab-used', TREE_LEAF_X[LEAF], TREE_LEAF_Y + 46, 'one-time key used', 'message', undefined, LABEL, 'middle'));
    if (s.pairs) {
      s.pairs.forEach((v, i) => {
        els.push({ key: `mid-${i}`, tag: 'circle', role: 'public', x: TREE_MID_X[i], y: TREE_MID_Y, a: { r: 9 } });
        els.push(txt(`mid-val-${i}`, TREE_MID_X[i] + 12, TREE_MID_Y + 5, v, 'public', `pairs.${i}`, LABEL));
      });
    }
    if (s.root !== null) {
      els.push({ key: 'root', tag: 'circle', role: 'public', x: TREE_ROOT.x, y: TREE_ROOT.y, a: { r: 10 } });
      els.push(txt('root-val', TREE_ROOT.x + 14, TREE_ROOT.y + 5, s.root, 'public', 'root', LABEL));
      els.push(txt('lab-pk', TREE_ROOT.x + 60, TREE_ROOT.y + 5, 'public key'));
    }
    if (s.level !== null) els.push(txt('lab-level', 12, 274, 'level'), txt('level', 80, 274, s.level, 'plain', 'level', VALUE), txt('lab-node', 130, 274, 'node'), txt('node', 190, 274, s.node!, 'plain', 'node', VALUE));
    if (s.rebuilt !== null) els.push(txt('lab-rebuilt', 12, 294, 'rebuilt'), txt('rebuilt', 110, 294, s.rebuilt, s.ok ? 'ok' : 'fail', 'rebuilt', VALUE));
    if (s.auth !== null) els.push(txt('lab-auth', 12, 314, 'sent in signature'), txt('auth0', 176, 314, s.auth[0], 'public', 'auth.0', LABEL), txt('auth1', 214, 314, s.auth[1], 'public', 'auth.1', LABEL));
    return els;
  },
  caption(s) {
    if (s.kind === 'leaves') return `${s.leafCount} one-time public keys: ${s.leaves.join(', ')}.`;
    if (s.kind === 'pairs') return `Fingerprint them in pairs, ${s.pairs!.join(' and ')}, then once more: ${s.root} is the public key.`;
    if (s.kind === 'root') return `${s.root} is the root, and the public key is ${s.pk}.`;
    if (s.kind === 'sign') return `Leaf ${s.leafNo} signs. The signature carries ${s.auth!.join(' and ')} from beside the path.`;
    if (s.kind === 'climb') return `Climb level ${s.level}: the node is ${s.node}, fingerprinted with its sibling.`;
    if (s.kind === 'match') return `The climb ends at ${s.rebuilt}, which is the public key. Valid.`;
    return `Changed to ${s.msg}, the climb ends at ${s.rebuilt}, not ${s.pk}. Rejected.`;
  },
  check: {
    label: 'Climb the path',
    fields: [{ name: 'msg', label: 'Message', value: 'hellp' }],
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

interface SizeStep {
  name: string;
  pk: number;
  sig: number;
  blocks: number;
  shown: number;
  unit: string;
  runs: { name: string; pk: number; sig: number; blocks: number }[];
}

export const pqSizes: Scene<SizeStep> = {
  id: 'pq-sizes',
  title: 'What a signature costs in bytes',
  intro: ['pqsign.size.sig', 'pqsign.size.keys'],
  notes: ['pqsign.size.ratio'],
  view: [460, 340],
  trace() {
    return SIZES.map((sz, i): SizeStep => {
      const run = (x: (typeof SIZES)[number]) => ({ name: x.name, pk: x.pk, sig: x.sig, blocks: Math.ceil(x.sig / 64) });
      const blocks = Math.ceil(sz.sig / 64);
      return { name: sz.name, pk: sz.pk, sig: sz.sig, blocks, shown: i, unit: blocks === 1 ? 'square' : 'squares', runs: SIZES.slice(0, i + 1).map(run) };
    });
  },
  draw(s) {
    const els: El[] = [];
    let y = 24;
    s.runs.forEach((run, i) => {
      const key = SCHEMES[i];
      const current = i === s.shown;
      els.push(txt(`name-${key}`, 12, y, run.name));
      const pieces: [string | number, Role?, string?][] = [[run.sig, 'public', `runs.${i}.sig`], ['bytes signature, public key'], [run.pk, 'plain', `runs.${i}.pk`], ['bytes']];
      let x = 12;
      pieces.forEach(([t, role = 'plain', k], j) => {
        els.push(txt(`sig-${key}-${j}`, x, y + 20, t, role, k, LABEL));
        x += (String(t).length + 1) * LABEL * MONO;
      });
      const squaresTop = y + 36;
      for (let j = 0; j < run.blocks; j++) {
        const col = j % 20;
        const row = Math.floor(j / 20);
        els.push({ key: `sq-${key}-${j}`, tag: 'rect', role: 'public', x: 12 + col * 11, y: squaresTop + row * 11, n: current ? 'blocks' : undefined, a: { width: 8, height: 8 } });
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
      return `${n} signatures: ${ed.name} ${n * ed.sig} bytes, ${ml.name} ${n * ml.sig}, ` + `${slh.name} ${n * slh.sig}.`;
    },
  },
};
