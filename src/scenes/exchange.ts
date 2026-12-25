import { dhPublic, dhShared, ladder, listenerTries, points, TOY_BASE, TOY_CURVE, type LadderStep } from '../crypto/dh';
import { nextPrime } from '../crypto/rsa';
import { trail, type El, type Role, type Scene } from '../engine/scene';

// Shared clock geometry: position 0 at the top, ticks run clockwise.
// The clock sits high and to the right of centre, so the words beside its markers fit inside the view.
export const CX = 240;
export const CY = 150;
export const RIM = 95;
const NUMBERS = RIM + 13;
const OUTSIDE = RIM + 28;

const P = 23n;
const G = 5n;
const BROWSER_SECRET = 7n;
const SERVER_SECRET = 3n;

/** The point for `value` on a clock of `p` ticks, `radius` from the centre. */
export function clockPoint(value: bigint, p: bigint, radius: number): { x: number; y: number } {
  const angle = (2 * Math.PI * Number(value)) / Number(p);
  return { x: CX + radius * Math.sin(angle), y: CY - radius * Math.cos(angle) };
}

/** The face of a clock: a rim, and one dot per tick. `tiedTo` names the trace field the tick count equals, if the scene has one. */
export function clockFace(p: bigint, tiedTo?: string): El[] {
  const ticks = Array.from({ length: Number(p) }, (_, i): El => ({ key: `tick${i}`, tag: 'circle', role: 'plain', ...clockPoint(BigInt(i), p, RIM), a: { r: 2.5 }, n: tiedTo }));
  const numbers = Array.from({ length: Number(p) }, (_, i): El => {
    const { x, y } = clockPoint(BigInt(i), p, NUMBERS);
    return { key: `num${i}`, tag: 'text', role: 'plain', x, y: y + 4, text: i, a: { 'font-size': 11, 'text-anchor': 'middle' } };
  });
  return [{ key: 'rim', tag: 'circle', role: 'plain', x: CX, y: CY, a: { r: RIM } }, ...ticks, ...numbers];
}

/** The walk so far, kept on the clock. It starts from 1, because the first multiplication is 1 times the starting number. */
const hops = (values: bigint[], p: bigint, role: Role, tiedTo?: string) => trail([1n, ...values].map((v) => clockPoint(v, p, RIM)), role, tiedTo);

/** A text element for the list under a clock. */
export function txt(key: string, x: number, y: number, text: string | number | bigint, role: Role = 'plain', k?: string, weight = 400): El {
  return { key, tag: 'text', role, x, y, text, k, a: { 'font-size': 14, 'font-weight': weight } };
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

type Side = 'browser' | 'server';
/** One side's own clock: where its hand is and the multiplication that brought it there. */
interface SideState {
  secret: bigint;
  /** What it multiplies by: the public start on the first walk, the number it received on the second. */
  by: bigint;
  done: number;
  /** Where the hand was, what the multiplication gave before wrapping, the laps taken off and where the hand is. */
  from: bigint | null;
  product: bigint | null;
  laps: bigint | null;
  at: bigint;
  been: bigint[];
}

interface ClockStep {
  part: number;
  kind: 'ready' | 'walk' | 'send' | 'same';
  who: Side | null;
  p: bigint;
  g: bigint;
  browser: SideState;
  server: SideState;
  sentA: bigint | null;
  sentB: bigint | null;
  shared: bigint | null;
}

/** The two clocks stand side by side, one for each side of the meeting. */
const SIDES = [
  { who: 'browser', cx: 120 },
  { who: 'server', cx: 360 },
] as const;
const SMALL = { cy: 168, rim: 78 };
const onSide = (cx: number, value: bigint, p: bigint, radius: number) => {
  const angle = (2 * Math.PI * Number(value)) / Number(p);
  return { x: cx + radius * Math.sin(angle), y: SMALL.cy - radius * Math.cos(angle) };
};
const mid = (key: string, x: number, y: number, text: string | number | bigint, role: Role = 'plain', k?: string, size = 14, weight = 400): El => ({
  key,
  tag: 'text',
  role,
  x,
  y,
  text,
  k,
  a: { 'font-size': size, 'font-weight': weight, 'text-anchor': 'middle' },
});

/** Whole numbers 1 to 21 only, or null. */
function clockSecret(s: string): bigint | null {
  return /^\d+$/.test(s) && +s >= 1 && +s <= Number(P) - 2 ? BigInt(s) : null;
}

export const dhClock: Scene<ClockStep> = {
  id: 'dh-clock',
  title: 'Meeting on a clock',
  intro: ['dh.clock.goal'],
  notes: ['dh.clock.size'],
  view: [480, 440],
  parts: [
    { title: 'What each side has', say: 'dh.clock.setup' },
    { title: 'Walk in private', say: 'dh.clock.walk' },
    { title: 'Swap', say: 'dh.clock.swap' },
    { title: 'Walk again', say: 'dh.clock.again' },
    { title: 'Same place', say: 'dh.clock.shared' },
  ],
  partOf: (s) => s.part,
  trace() {
    const side = (secret: bigint): SideState => ({ secret, by: G, done: 0, from: null, product: null, laps: null, at: 1n, been: [] });
    let now: ClockStep = { part: 0, kind: 'ready', who: null, p: P, g: G, browser: side(BROWSER_SECRET), server: side(SERVER_SECRET), sentA: null, sentB: null, shared: null };
    const steps: ClockStep[] = [now];
    const push = (change: Partial<ClockStep>) => steps.push((now = { ...now, ...change }));
    /** Multiply by `by` the secret number of times, one step each, and check the end against the crypto. */
    const walk = (part: number, who: Side, by: bigint) => {
      now = { ...now, [who]: { ...side(now[who].secret), by } };
      for (let i = 1; i <= Number(now[who].secret); i++) {
        const { at: from, been, secret } = now[who];
        const product = from * by;
        push({ part, kind: 'walk', who, [who]: { secret, by, done: i, from, product, laps: product / P, at: product % P, been: [...been, from] } });
      }
      if (now[who].at !== dhShared(by, now[who].secret, P)) throw new Error('a walk must end where the crypto says');
    };
    walk(1, 'browser', G);
    walk(1, 'server', G);
    push({ part: 2, kind: 'send', who: 'browser', sentA: dhPublic(G, BROWSER_SECRET, P) });
    push({ part: 2, kind: 'send', who: 'server', sentB: dhPublic(G, SERVER_SECRET, P) });
    if (now.browser.at !== now.sentA || now.server.at !== now.sentB) throw new Error('each side sends where its hand stopped');
    walk(3, 'browser', now.sentB!);
    walk(3, 'server', now.sentA!);
    if (now.browser.at !== now.server.at) throw new Error('both sides must land on the same value');
    push({ part: 4, kind: 'same', who: null, shared: now.browser.at });
    return steps;
  },
  draw(s) {
    const out: El[] = [];
    for (const { who, cx } of SIDES) {
      const me = s[who];
      const active = s.who === who || s.who === null;
      const spot = (v: bigint, r = SMALL.rim) => onSide(cx, v, s.p, r);
      // The first landing point stays private until it is sent; everything on the second walk is secret.
      const role: Role = s.part >= 3 && me.by !== s.g ? 'secret' : me.done === Number(me.secret) ? 'public' : 'working';
      out.push(
        mid(`${who}-name`, cx, 24, who, 'plain', undefined, 18, active ? 700 : 400),
        mid(`${who}-secret`, cx, 46, `secret count: ${me.secret}`, 'secret'),
        { key: `${who}-rim`, tag: 'circle', role: 'plain', x: cx, y: SMALL.cy, a: { r: SMALL.rim } },
      );
      for (let v = 0n; v < s.p; v++) {
        const at = spot(v, SMALL.rim + 13);
        out.push(mid(`${who}-num${v}`, at.x, at.y + 4, v, 'plain', undefined, 11, v === me.at ? 700 : 400));
      }
      me.been.forEach((v, i) => out.push({ key: `${who}-been${i}`, tag: 'circle', role, ...spot(v), a: { r: 3.5, opacity: 0.35 } }));
      if (me.from !== null && s.who === who && s.kind === 'walk') {
        const [a, b] = [spot(me.from), spot(me.at)];
        out.push({ key: `${who}-hop`, tag: 'line', role: role === 'working' ? 'plain' : role, a: { x1: a.x, y1: a.y, x2: b.x, y2: b.y } });
      }
      out.push({ key: `${who}-hand`, tag: 'circle', role, ...spot(me.at), a: { r: 8 } });
      // One pip for each multiplication the secret asks for, filled as they are done.
      for (let i = 0; i < Number(me.secret); i++) {
        const x = cx + (i - (Number(me.secret) - 1) / 2) * 16;
        out.push({ key: `${who}-pip${i}`, tag: 'circle', role: 'plain', x, y: 284, a: { r: 5 } });
        if (i < me.done) out.push({ key: `${who}-done${i}`, tag: 'circle', role: 'secret', x, y: 284, a: { r: 5 }, n: `${who}.done` });
      }
      out.push(mid(`${who}-by`, cx, 310, `multiply by ${me.by}`, 'public'));
      if (me.product !== null && s.who === who && s.kind === 'walk') {
        out.push(mid(`${who}-sum`, cx, 336, `${me.from} times ${me.by} is ${me.product}`));
        out.push(mid(`${who}-wrap`, cx, 356, me.laps === 0n ? 'no lap to take off' : `take off ${me.product - me.at}, leaves ${me.at}`));
      }
      if (s.shared !== null) out.push(mid(`${who}-shared`, cx, 346, `ends on ${me.at}`, 'secret', undefined, 18, 700));
    }
    // Below the two sides is the wire. A sent number leaves the sender's hand and comes to rest under the receiver.
    out.push({ key: 'wire', tag: 'line', role: 'plain', a: { x1: 20, y1: 376, x2: 460, y2: 376 } }, mid('wire-label', 240, 396, 'the wire, open to anyone'));
    const sent = [
      { key: 'sentA', v: s.sentA, from: s.browser, cx: 120, x: 290, label: 'from browser' },
      { key: 'sentB', v: s.sentB, from: s.server, cx: 360, x: 50, label: 'from server' },
    ];
    for (const { key, v, from, cx, x, label } of sent) {
      const gone = v !== null;
      out.push({ key: `${key}-dot`, tag: 'circle', role: 'public', ...(gone ? { x: x - 16, y: 419 } : onSide(cx, from.at, s.p, SMALL.rim)), a: { r: gone ? 7 : 0 } });
      if (gone) out.push(txt(`${key}-label`, x, 424, label), txt(key, x + 112, 424, v, 'public', key, 700));
    }
    return out;
  },
  caption(s) {
    if (s.kind === 'ready') return `Both hands wait on 1. The clock of ${s.p} and the number ${s.g} are public.`;
    if (s.kind === 'same') return `Both hands stopped on ${s.shared}. That number never crossed the wire.`;
    const who = s.who === 'server' ? 'server' : 'browser';
    const me = s[who];
    const Name = who === 'server' ? 'Server' : 'Browser';
    if (s.kind === 'send') return `${Name} sends ${me.at}, the place its hand stopped. Its count stays secret.`;
    const wrap = me.laps === 0n ? `${me.product}` : `${me.product}, which wraps round to ${me.at}`;
    return `${Name}, multiplication ${me.done} of ${me.secret}: ${me.from} times ${me.by} is ${wrap}.`;
  },
  check: {
    label: 'Try your own counts',
    fields: [
      { name: 'a', label: 'Browser secret count', value: '7' },
      { name: 'b', label: 'Server secret count', value: '3' },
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
  view: [480, 390],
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
      markerLabel('target-tag', s.target, P, 'seen'),
      ...hops(all.slice(0, i + 1).map((t) => t.value), P, 'attacker', 'count'),
      { key: 'hand', tag: 'circle', role: 'attacker', ...clockPoint(s.value, P, RIM), a: { r: 7 } },
      txt('count', 20, 320, s.count, 'attacker', 'count'),
      txt('count-label', 52, 320, 'steps walked'),
      txt('target', 20, 344, s.target, 'public', 'target'),
      txt('target-label', 52, 344, 'seen on the wire'),
      ...(s.found ? [txt('secret', 20, 368, s.count, 'attacker'), txt('secret-label', 52, 368, "the browser's secret count")] : []),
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
  /** Where the count has been in this walk, before now. */
  path: string[];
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
  intro: ['curve.points'],
  notes: ['curve.size', 'curve.picture'],
  view: [480, 512],
  parts: [
    { title: 'Double, and sometimes one more', say: 'curve.ladder' },
    { title: 'Swap and walk again', say: 'curve.same' },
  ],
  partOf: (s) => (s.phase === 'send' ? 0 : 1),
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
      const path = run.steps.map((s) => (s.low === null ? 'none' : String(s.low)));
      const rows = run.steps.map((s, j): LadderRow => ({
        who,
        phase,
        round: j + 1,
        bit: s.bit,
        at: s.low === null ? 'none' : String(s.low),
        times: s.lowTimes,
        path: path.slice(0, j),
        start,
        pointCount: POINTS.length,
        sentA: i > 0 || j === last ? sentA : null,
        sentB: i > 1 || (i === 1 && j === last) ? sentB : null,
        shared: i > 2 || (i === 2 && j === last) ? shared : null,
      }));
      // The first walk goes round by round. The other three move the same way, so they show where they start and where they land.
      return i === 0 ? rows : phase === 'send' ? rows.slice(-1) : [rows[0], rows[last]];
    });
    rows.push({ who: 'both', phase: 'same', round: null, bit: null, at: String(shared), times: null, path: [], start: null, pointCount: POINTS.length, sentA, sentB, shared });
    return rows;
  },
  draw(s) {
    // The current-position marks come last, so the sent marks never hide them.
    // On the sent point itself the current mark takes the secret colour, so it still shows inside the blue sent mark.
    const curRole: Role = s.phase === 'send' && s.round !== TOY_CURVE.bits ? 'plain' : 'secret';
    // Earlier positions of this run stay as faint marks, so the picture shows where the count has been.
    const run = s.path.filter((at) => at !== s.at);
    const pastMarks = POINTS.filter(([u]) => run.includes(String(u))).map(([u, v]): El => ({ key: `past-${u}-${v}`, tag: 'circle', role: curRole, x: sx(u), y: sy(v), a: { r: 4, opacity: 0.4 } }));
    const curMarks = POINTS.filter(([u]) => String(u) === s.at).map(([u, v], i): El => ({ key: `cur${i}`, tag: 'circle', role: curRole, x: sx(u), y: sy(v), a: { r: 5 } }));
    const bitText = s.bit === null ? [] : [txt('bit', 20, 400, s.bit === 1 ? 'on' : 'off', 'secret')];
    return [
      ...POINTS.map(([u, v]): El => ({ key: `pt-${u}-${v}`, tag: 'circle', role: 'plain', x: sx(u), y: sy(v), a: { r: 2.5 }, n: 'pointCount' })),
      ...sentSlots('sentA', s.sentA),
      ...sentSlots('sentB', s.sentB),
      ...pastMarks,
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
    if (s.round === TOY_CURVE.bits) {
      const same = s.who === 'server' ? 'the same way, ' : '';
      if (s.phase === 'send') return `${who}, ${same}after ${s.round} rounds: ${s.times} times the start. It sends ${s.at}, the left-right position.`;
      return `${who}, after ${s.round} rounds of its own count: at ${s.at}.`;
    }
    if (s.phase === 'finish') return `${who} walks its own count again, from ${s.start}, ` + `the place the ${s.who === 'browser' ? 'server' : 'browser'} sent.`;
    if (s.times === 1n) return `${who}, round ${s.round}: the choice is on, so step onto the starting point.`;
    if (s.at === 'none') return `${who}, round ${s.round}: choice is off. Still at the empty point.`;
    if (s.bit === 1) return `${who}, round ${s.round}: the choice is on. ` + `Double and go one further, to ${s.times} times the start.`;
    return `${who}, round ${s.round}: the choice is off. Double, to ${s.times} times the start.`;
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
