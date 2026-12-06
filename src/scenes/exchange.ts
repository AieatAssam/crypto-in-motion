import { dhPublic, dhShared, ladder, listenerTries, points, TOY_BASE, TOY_CURVE, type LadderStep } from '../crypto/dh';
import { nextPrime } from '../crypto/rsa';
import { type El, type Role, type Scene } from '../engine/scene';

// Shared clock geometry: position 0 at the top, ticks run clockwise.
// The clock sits high and to the right of centre, so the words beside its markers fit inside the view.
const CX = 200;
const CY = 130;
const RIM = 95;
const OUTSIDE = RIM + 16;
const INSIDE = RIM - 16;

const P = 23n;
const G = 5n;
const BROWSER_SECRET = 6n;
const SERVER_SECRET = 15n;

/** The point for `value` on a clock of `p` ticks, `radius` from the centre. */
function clockPoint(value: bigint, p: bigint, radius: number): { x: number; y: number } {
  const angle = (2 * Math.PI * Number(value)) / Number(p);
  return { x: CX + radius * Math.sin(angle), y: CY - radius * Math.cos(angle) };
}

/** The face of a clock: a rim, and one dot per tick. `tiedTo` names the trace field the tick count equals, if the scene has one. */
function clockFace(p: bigint, tiedTo?: string): El[] {
  const ticks = Array.from({ length: Number(p) }, (_, i): El => ({ key: `tick${i}`, tag: 'circle', role: 'plain', ...clockPoint(BigInt(i), p, RIM), a: { r: 2.5 }, n: tiedTo }));
  return [{ key: 'rim', tag: 'circle', role: 'plain', x: CX, y: CY, a: { r: RIM } }, ...ticks];
}

/** A text element for the list under a clock. */
function txt(key: string, x: number, y: number, text: string | number | bigint, role: Role = 'plain', k?: string): El {
  return { key, tag: 'text', role, x, y, text, k, a: { 'font-size': 14 } };
}

/** A word beside a marker on the clock rim, on the side away from the centre. */
function markerLabel(key: string, value: bigint, p: bigint, text: string): El {
  const { x, y } = clockPoint(value, p, OUTSIDE + 14);
  const right = x >= CX;
  return { key, tag: 'text', role: 'plain', x: x + (right ? 4 : -4), y: y + 5, text, a: { 'font-size': 14, 'text-anchor': right ? 'start' : 'end' } };
}

/** `n` values: first, then the previous one times mult, on the clock of size P. */
function chain(first: bigint, n: number, mult: bigint): bigint[] {
  const out: bigint[] = [];
  let v = first;
  for (let i = 0; i < n; i++) {
    out.push(v);
    v = (v * mult) % P;
  }
  return out;
}

interface ClockStep {
  phase: 'walk' | 'finish' | 'same';
  who: 'browser' | 'server' | 'both';
  count: number | null;
  value: bigint;
  p: bigint;
  g: bigint;
  a: bigint;
  b: bigint;
  sentA: bigint | null;
  sentB: bigint | null;
  shared: bigint | null;
}

/** Whole numbers 1 to 21 only, or null. */
function clockSecret(s: string): bigint | null {
  return /^\d+$/.test(s) && +s >= 1 && +s <= Number(P) - 2 ? BigInt(s) : null;
}

export const dhClock: Scene<ClockStep> = {
  id: 'dh-clock',
  title: 'Meeting on a clock',
  intro: ['dh.clock.walk', 'dh.clock.shared'],
  notes: ['dh.clock.size'],
  view: [480, 380],
  trace() {
    const walkA = chain(G, Number(BROWSER_SECRET), G);
    const sentA = walkA.at(-1)!;
    if (sentA !== dhPublic(G, BROWSER_SECRET, P)) throw new Error('browser walk must end at its public value');
    const walkB = chain(G, Number(SERVER_SECRET), G);
    const sentB = walkB.at(-1)!;
    if (sentB !== dhPublic(G, SERVER_SECRET, P)) throw new Error('server walk must end at its public value');
    const finA = chain(sentB, Number(BROWSER_SECRET), sentB);
    const sharedA = finA.at(-1)!;
    if (sharedA !== dhShared(sentB, BROWSER_SECRET, P)) throw new Error('browser finish must reach the shared value');
    const finB = chain(sentA, Number(SERVER_SECRET), sentA);
    const sharedB = finB.at(-1)!;
    if (sharedB !== dhShared(sentA, SERVER_SECRET, P) || sharedB !== sharedA) throw new Error('both sides must land on the same value');

    const base = { p: P, g: G, a: BROWSER_SECRET, b: SERVER_SECRET };
    const steps: ClockStep[] = [];
    walkA.forEach((value, i) =>
      steps.push({ ...base, phase: 'walk', who: 'browser', count: i + 1, value, sentA: i + 1 === walkA.length ? sentA : null, sentB: null, shared: null }),
    );
    walkB.forEach((value, i) =>
      steps.push({ ...base, phase: 'walk', who: 'server', count: i + 1, value, sentA, sentB: i + 1 === walkB.length ? sentB : null, shared: null }),
    );
    finA.forEach((value, i) => steps.push({ ...base, phase: 'finish', who: 'browser', count: i + 1, value, sentA, sentB, shared: null }));
    finB.forEach((value, i) => steps.push({ ...base, phase: 'finish', who: 'server', count: i + 1, value, sentA, sentB, shared: null }));
    steps.push({ ...base, phase: 'same', who: 'both', count: null, value: sharedB, sentA, sentB, shared: sharedB });
    return steps;
  },
  draw(s) {
    const total = s.who === 'server' ? Number(s.b) : Number(s.a);
    const role: Role = s.phase === 'walk' ? (s.count === total ? 'public' : 'plain') : 'secret';
    const who = s.who === 'server' ? 'server' : 'browser';
    const countLabel = s.phase === 'walk' ? `${who}'s secret count so far` : 'multiplications done, of the secret count';
    return [
      ...clockFace(s.p, 'p'),
      { key: 'hand', tag: 'circle', role, ...clockPoint(s.value, s.p, RIM), a: { r: 7 } },
      ...(s.sentA !== null ? [{ key: 'sentA', tag: 'circle' as const, role: 'public' as const, ...clockPoint(s.sentA, s.p, OUTSIDE), a: { r: 5 } }, markerLabel('sentA-tag', s.sentA, s.p, 'browser')] : []),
      ...(s.sentB !== null ? [{ key: 'sentB', tag: 'circle' as const, role: 'public' as const, ...clockPoint(s.sentB, s.p, OUTSIDE), a: { r: 5 } }, markerLabel('sentB-tag', s.sentB, s.p, 'server')] : []),
      ...(s.count !== null ? [txt('count', 20, 268, s.count, 'secret', 'count'), txt('count-label', 52, 268, countLabel)] : []),
      txt('value', 20, 292, s.value, role, 'value'),
      txt('value-label', 52, 292, 'clock position now'),
      ...(s.shared !== null ? [txt('shared', 20, 316, s.shared, 'secret', 'shared'), txt('shared-label', 52, 316, 'both hold this, never sent')] : []),
      ...(s.sentA !== null ? [txt('sentA-value', 20, 340, s.sentA, 'public', 'sentA'), txt('sentA-label', 52, 340, 'browser sent')] : []),
      ...(s.sentB !== null ? [txt('sentB-value', 20, 364, s.sentB, 'public', 'sentB'), txt('sentB-label', 52, 364, 'server sent')] : []),
    ];
  },
  caption(s) {
    const total = s.who === 'server' ? Number(s.b) : Number(s.a);
    if (s.phase === 'same') return `Both land on ${s.shared}. It was never sent.`;
    if (s.phase === 'walk') {
      const who = s.who === 'server' ? 'Server' : 'Browser';
      if (s.count === total) return `${who} sends ${s.value}, its landing point.`;
      return `${who} multiplies by ${s.g}: ${s.count} of ${total} times. Now at ${s.value}.`;
    }
    const who = s.who === 'server' ? 'Server' : 'Browser';
    const start = s.who === 'server' ? s.sentA : s.sentB;
    const theirs = s.who === 'server' ? "the browser's" : "the server's";
    return `${who} multiplies by ${start}, ${theirs} landing point: ${s.count} of ${total} times. Now at ${s.value}.`;
  },
  check: {
    label: 'Try your own counts',
    fields: [
      { name: 'a', label: 'Browser secret count', value: '6' },
      { name: 'b', label: 'Server secret count', value: '15' },
    ],
    run(v) {
      const a = clockSecret(v.a);
      const b = clockSecret(v.b);
      if (a === null || b === null) return 'Use whole numbers from 1 to 21.';
      const sentA = dhPublic(G, a, P);
      const sentB = dhPublic(G, b, P);
      const sharedA = dhShared(sentB, a, P);
      const sharedB = dhShared(sentA, b, P);
      if (sharedA !== sharedB) return 'The two sides ended on different values. This should not happen.';
      return `Browser sends ${sentA}, server sends ${sentB}. Both end on ${sharedA}.`;
    },
  },
};

interface ListenStep {
  count: number;
  value: bigint;
  target: bigint;
  found: boolean;
}

export const dhListener: Scene<ListenStep> = {
  id: 'dh-listener',
  title: 'What a listener has to do',
  intro: ['dh.listener.count', 'dh.listener.growth'],
  notes: ['dh.listener.note'],
  view: [480, 380],
  trace() {
    const target = dhPublic(G, BROWSER_SECRET, P);
    const n = listenerTries(G, target, P);
    const steps = chain(G, n, G).map((value, i): ListenStep => ({ count: i + 1, value, target, found: value === target }));
    const last = steps.at(-1)!;
    if (last.count !== Number(BROWSER_SECRET) || !last.found) throw new Error('the listener must find the browser secret count');
    return steps;
  },
  draw(s, i, all) {
    return [
      ...clockFace(P),
      { key: 'target', tag: 'circle', role: 'public', ...clockPoint(s.target, P, OUTSIDE), a: { r: 5 } },
      markerLabel('target-tag', s.target, P, 'seen on the wire'),
      // Trail dots are larger than the rim ticks, so the walk reads as marks, not as the clock face.
      ...all.slice(0, i + 1).map((t): El => ({ key: `v${t.count}`, tag: 'circle', role: 'attacker', ...clockPoint(t.value, P, INSIDE), a: { r: 5 }, n: 'count' })),
      { key: 'hand', tag: 'circle', role: 'attacker', ...clockPoint(s.value, P, RIM), a: { r: 7 } },
      txt('count', 20, 268, s.count, 'attacker', 'count'),
      txt('count-label', 52, 268, 'steps walked'),
      txt('target', 20, 292, s.target, 'public', 'target'),
      txt('target-label', 52, 292, 'seen on the wire'),
      ...(s.found ? [txt('secret', 20, 316, s.count, 'attacker'), txt('secret-label', 52, 316, "the browser's secret count")] : []),
    ];
  },
  caption(s) {
    if (s.found) return `Step ${s.count} lands on ${s.target}. The browser's secret count is ${s.count}.`;
    return `Listener multiplies by ${G}: step ${s.count}, now at ${s.value}. Not yet.`;
  },
  check: {
    label: 'Walk a bigger clock',
    fields: [{ name: 'digits', label: 'Digits in the clock size', value: '4' }],
    run(v) {
      if (!/^\d+$/.test(v.digits) || +v.digits < 2 || +v.digits > 6) return 'Use a whole number of digits from 2 to 6.';
      const p = nextPrime(5n * 10n ** BigInt(+v.digits - 1));
      let g = 2n;
      while (listenerTries(g, 1n, p) !== Number(p - 1n)) g++;
      const target = dhPublic(g, ((p - 1n) * 2n) / 3n, p);
      const start = performance.now();
      const n = listenerTries(g, target, p);
      const ms = (performance.now() - start).toFixed(1);
      return `Clock of ${p} positions: ${n} steps walked in ${ms} ms on this device.`;
    },
  },
};

interface LadderRow {
  who: 'browser' | 'server' | 'both';
  phase: 'send' | 'finish' | 'same';
  round: number | null;
  bit: number | null;
  at: string;
  times: bigint | null;
  start: bigint | null;
  pointCount: number;
  sentA: bigint | null;
  sentB: bigint | null;
  shared: bigint | null;
}

const POINTS = points(TOY_CURVE);
const SCALE = 280 / Number(TOY_CURVE.p);
const sx = (u: bigint) => 20 + Number(u) * SCALE;
const sy = (v: bigint) => 330 - Number(v) * SCALE;

/**
 * Sent-point marks: two slots, always drawn from the first step, so they sit below the current-position marks
 * in the picture. A slot has zero size until its point is sent.
 */
function sentSlots(name: string, u: bigint | null): El[] {
  const pts = u === null ? [] : POINTS.filter(([pu]) => pu === u);
  return [0, 1].map((i): El => {
    const pt = pts[i];
    return { key: `${name}${i}`, tag: 'circle', role: 'public', x: pt ? sx(pt[0]) : 0, y: pt ? sy(pt[1]) : 0, a: { r: pt ? 9 : 0 } };
  });
}

/** Run one ladder and check it against the plain function, so the trace cannot drift from the crypto. */
function runLadder(k: bigint, u: bigint): { out: bigint; steps: LadderStep[] } {
  const steps: LadderStep[] = [];
  const out = ladder(k, u, TOY_CURVE, (s) => steps.push(s));
  const last = steps.at(-1)!;
  if ((last.low ?? 0n) !== out) throw new Error('the last recorded point must be the result');
  if (last.lowTimes !== k) throw new Error('the last count must be the secret');
  return { out, steps };
}

const small = (s: string): bigint | null => (/^\d+$/.test(s) && +s >= 1 && +s <= 2 ** TOY_CURVE.bits - 1 ? BigInt(s) : null);

export const curveLadder: Scene<LadderRow> = {
  id: 'curve-ladder',
  title: 'The same meeting on a curve',
  intro: ['curve.points', 'curve.ladder', 'curve.same'],
  notes: ['curve.size', 'curve.picture'],
  view: [480, 512],
  trace() {
    const a1 = runLadder(37n, TOY_BASE);
    const sentA = a1.out;
    const b1 = runLadder(22n, TOY_BASE);
    const sentB = b1.out;
    const a2 = runLadder(37n, sentB);
    const shared = a2.out;
    const b2 = runLadder(22n, sentA);
    if (b2.out !== shared) throw new Error('the server must reach the same left-right position');

    const sequence = [
      { who: 'browser', phase: 'send', run: a1, start: TOY_BASE },
      { who: 'server', phase: 'send', run: b1, start: TOY_BASE },
      { who: 'browser', phase: 'finish', run: a2, start: sentB },
      { who: 'server', phase: 'finish', run: b2, start: sentA },
    ] as const;
    const rows: LadderRow[] = sequence.flatMap(({ who, phase, run, start }, i) => {
      const last = run.steps.length - 1;
      return run.steps.map((s, j): LadderRow => ({
        who,
        phase,
        round: j + 1,
        bit: s.bit,
        at: s.low === null ? 'none' : String(s.low),
        times: s.lowTimes,
        start,
        pointCount: POINTS.length,
        sentA: i > 0 || j === last ? sentA : null,
        sentB: i > 1 || (i === 1 && j === last) ? sentB : null,
        shared: i > 2 || (i === 2 && j === last) ? shared : null,
      }));
    });
    rows.push({ who: 'both', phase: 'same', round: null, bit: null, at: String(shared), times: null, start: null, pointCount: POINTS.length, sentA, sentB, shared });
    return rows;
  },
  draw(s) {
    // The current-position marks come last, so the sent marks never hide them.
    // On the sent point itself the current mark takes the secret colour, so it still shows inside the blue sent mark.
    const curRole: Role = s.phase === 'send' && s.round !== TOY_CURVE.bits ? 'plain' : 'secret';
    const curMarks = POINTS.filter(([u]) => String(u) === s.at).map(([u, v], i): El => ({ key: `cur${i}`, tag: 'circle', role: curRole, x: sx(u), y: sy(v), a: { r: 5 } }));
    const bitText = s.bit === null ? [] : [txt('bit', 20, 400, s.bit === 1 ? 'on' : 'off', 'secret')];
    return [
      ...POINTS.map(([u, v]): El => ({ key: `pt-${u}-${v}`, tag: 'circle', role: 'plain', x: sx(u), y: sy(v), a: { r: 2.5 }, n: 'pointCount' })),
      ...sentSlots('sentA', s.sentA),
      ...sentSlots('sentB', s.sentB),
      ...curMarks,
      ...(s.round !== null ? [txt('round', 20, 376, s.round, 'plain', 'round'), txt('round-label', 52, 376, `round of ${TOY_CURVE.bits}`)] : []),
      ...bitText,
      ...(s.round !== null ? [txt('choice-label', 52, 400, 'choice in the secret')] : []),
      ...(s.times !== null ? [txt('times-label', 20, 424, 'multiple of the starting point:', 'plain'), txt('times', 290, 424, s.times, 'secret', 'times')] : []),
      ...(s.sentA !== null ? [txt('sentA-value', 20, 448, s.sentA, 'public', 'sentA'), txt('sentA-label', 52, 448, 'browser sent')] : []),
      ...(s.sentB !== null ? [txt('sentB-value', 20, 472, s.sentB, 'public', 'sentB'), txt('sentB-label', 52, 472, 'server sent')] : []),
      ...(s.shared !== null ? [txt('shared', 20, 496, s.shared, 'secret', 'shared'), txt('shared-label', 52, 496, 'both hold this left-right position')] : []),
      txt('axis-up-down', 20, 34, 'up-down position'),
      txt('axis-left-right', 20, 354, 'left-right position'),
    ];
  },
  caption(s) {
    if (s.phase === 'same') return `Both hold ${s.shared}. The left-right position was never sent.`;
    const who = s.who === 'browser' ? 'Browser' : 'Server';
    if (s.phase === 'send' && s.round === TOY_CURVE.bits) return `${who} sends ${s.at}, its left-right position.`;
    const lead = s.phase === 'finish' ? `${who} starts from ${s.start}, the ${s.who === 'browser' ? "server's" : "browser's"} point. ` : '';
    if (s.at === 'none') return `${lead}${who}, round ${s.round}: choice is off. Still at the empty point.`;
    const where = s.times === 1n ? 'the start' : `${s.times} times`;
    if (s.bit === 1) return `${lead}${who}, round ${s.round}: choice is on. Double and move one further: at ${where}.`;
    return `${lead}${who}, round ${s.round}: choice is off. Double: at ${where}.`;
  },
  check: {
    label: 'Try your own secrets',
    fields: [
      { name: 'a', label: 'Browser secret', value: '37' },
      { name: 'b', label: 'Server secret', value: '22' },
    ],
    run(v) {
      const a = small(v.a);
      const b = small(v.b);
      if (a === null || b === null) return 'Use whole numbers from 1 to 63.';
      const sentA = ladder(a, TOY_BASE, TOY_CURVE);
      const sentB = ladder(b, TOY_BASE, TOY_CURVE);
      const shared = ladder(a, sentB, TOY_CURVE);
      if (sentA === 0n || sentB === 0n || shared === 0n) return 'The count hit a dead spot of this small curve. Try another.';
      if (ladder(b, sentA, TOY_CURVE) !== shared) return 'The two sides ended on different values. This should not happen.';
      return `Browser sends ${sentA}, server sends ${sentB}. Both arrive at ${shared}.`;
    },
  },
};
