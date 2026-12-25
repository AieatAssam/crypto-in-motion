import { clockSeeded, clockSession, drbgGenerate, drbgInstantiate, drbgStart, recoverFromRepeat, scalarFromBytes, searchClock, type DrbgCall } from '../crypto/randomness';
import { differing, hex, utf8 } from '../crypto/fingerprints';
import { P256, P256_G, TOY, ecdsaFingerprint, ecdsaSignWith } from '../crypto/signatures';
import { times, type Point } from '../crypto/trust';
import { type El, type Role, type Scene } from '../engine/scene';

/** A whole number from a form, or null when it does not fit. Checked before any arithmetic. */
function whole(text: string, min: number, max: number): number | null {
  const t = text.trim();
  if (!/^\d{1,6}$/.test(t)) return null;
  const n = Number(t);
  return n >= min && n <= max ? n : null;
}

const pointsEqual = (a: Point, b: Point) => a !== null && b !== null && a[0] === b[0] && a[1] === b[1];

// ---------- Scene 1: stretching a seed ----------

const SEED = 'seed 42';
const SEED3 = 'seed 43';
const CELL_X = 88;
const PITCH = 24;
const TOP = { K: 30, V: 88, O: 146, P: 204 };

/** Byte positions (0 to 31) where two hex strings differ. */
const changedAt = (a: string, b: string) => Array.from({ length: 32 }, (_, i) => i).filter((i) => a.slice(2 * i, 2 * i + 2) !== b.slice(2 * i, 2 * i + 2));

interface DrbgStep {
  phase: 'start' | 'mix' | 'out' | 'forget' | 'again' | 'other';
  made: string;
  /** The separator byte of the HMAC call that made K (00 or 01), from the trace. */
  sep: string;
  K: string;
  V: string;
  out: string;
  out8: string;
  out2: string;
  out2h: string;
  out3: string;
  seed: string;
  seed3: string;
  value8: string;
  changed: number;
  differ: number;
}

function cellAt(top: number, b: number) {
  return { x: CELL_X + (b % 16) * PITCH, y: top + Math.floor(b / 16) * PITCH };
}

/** Thirty-two bytes as two rows of sixteen cells: a rectangle per byte, its two hex characters inside. */
function byteRow(prefix: string, value: string, top: number, roleOf: (i: number) => Role): El[] {
  return Array.from({ length: 32 }, (_, i): El[] => {
    const { x, y } = cellAt(top, i);
    return [
      { key: `${prefix}${i}`, tag: 'rect', role: 'plain', x, y, a: { width: 22, height: 20 } },
      { key: `${prefix}${i}t`, tag: 'text', role: roleOf(i), x: x + 11, y: y + 15, text: value.slice(2 * i, 2 * i + 2), a: { 'text-anchor': 'middle' } },
    ];
  }).flat();
}

export const randDrbg: Scene<DrbgStep> = {
  id: 'rand-drbg',
  title: 'Stretching a seed',
  intro: ['rand.drbg.stretch'],
  notes: ['rand.drbg.seed', 'rand.drbg.standard'],
  view: [480, 380],
  parts: [
    { title: 'Mix in the seed', say: 'rand.drbg.mix' },
    { title: 'Make output', say: 'rand.drbg.out' },
    { title: 'Same seed, same bytes', say: 'rand.drbg.same' },
  ],
  partOf: (s) => ({ start: 0, mix: 0, out: 1, forget: 1, again: 2, other: 2 })[s.phase],
  trace() {
    const start = drbgStart();
    const mixed: DrbgCall[] = [];
    const st = drbgInstantiate(utf8(SEED), undefined, undefined, (c) => mixed.push(c));
    const outCalls: DrbgCall[] = [];
    const g = drbgGenerate(st, 32, (c) => outCalls.push(c));
    const out = hex(g.out);
    const again = hex(drbgGenerate(drbgInstantiate(utf8(SEED)), 32).out);
    const other = drbgGenerate(drbgInstantiate(utf8(SEED3)), 32).out;
    if (again !== out) throw new Error('the same seed must give the same output');
    if (hex(outCalls[0].value) !== out) throw new Error('the first generate call is the output');
    if (hex(g.state.K) !== hex(outCalls[1].value) || hex(g.state.V) !== hex(outCalls[2].value)) throw new Error('the update calls must leave the new K and V');

    let cur: DrbgStep = {
      phase: 'start', made: '', sep: '', K: hex(start.K), V: hex(start.V), out: '', out8: '', out2: '', out2h: '', out3: '',
      seed: SEED, seed3: SEED3, value8: '', changed: 0, differ: 0,
    };
    const steps: DrbgStep[] = [cur];
    const next = (patch: Partial<DrbgStep>) => {
      const changed = changedAt(cur.K, patch.K ?? cur.K).length + changedAt(cur.V, patch.V ?? cur.V).length;
      cur = { ...cur, ...patch, changed };
      steps.push(cur);
    };
    mixed.forEach((c) => {
      const v = hex(c.value);
      next({ phase: 'mix', made: c.made, sep: c.sep === undefined ? '' : hex(Uint8Array.of(c.sep)), value8: v.slice(0, 8), ...(c.made === 'K' ? { K: v } : { V: v }) });
    });
    next({ phase: 'out', made: 'V', out, out8: out.slice(0, 8) });
    next({ phase: 'forget', made: 'K', sep: hex(Uint8Array.of(outCalls[1].sep!)), K: hex(outCalls[1].value), value8: hex(outCalls[1].value).slice(0, 8) });
    next({ phase: 'forget', made: 'V', sep: '', V: hex(outCalls[2].value), value8: hex(outCalls[2].value).slice(0, 8) });
    next({ phase: 'again', out2: again, out2h: again.slice(0, 8) });
    next({ phase: 'other', out3: hex(other), differ: differing(g.out, other) });
    return steps;
  },
  draw(s, i, all) {
    const prev = all[i - 1];
    const marks: El[] = prev
      ? [
          ...changedAt(prev.K, s.K).map((b): El => ({ key: `cursorK${b}`, tag: 'rect', role: 'plain', ...cellAt(TOP.K, b), a: { width: 26, height: 24 }, n: 'changed' })),
          ...changedAt(prev.V, s.V).map((b): El => ({ key: `cursorV${b}`, tag: 'rect', role: 'plain', ...cellAt(TOP.V, b), a: { width: 26, height: 24 }, n: 'changed' })),
        ]
      : [];
    // Shift the outlines 2 units out so they frame their cell.
    for (const m of marks) {
      m.x = (m.x ?? 0) - 2;
      m.y = (m.y ?? 0) - 2;
    }
    const pv = s.phase === 'again' ? s.out2 : s.out3;
    const p = s.phase === 'again' || s.phase === 'other';
    // The formula is shown only on steps that make K or V, with the separator from the trace.
    const formula =
      s.phase === 'mix' || s.phase === 'forget' || s.phase === 'out'
        ? s.made === 'K'
          ? `K = HMAC(K, V || ${s.sep}${s.phase === 'mix' ? ' || seed' : ''})`
          : 'V = HMAC(K, V)'
        : '';
    return [
      { key: 'seed', tag: 'text', role: 'secret', x: 8, y: 18, text: s.seed, k: 'seed' },
      ...byteRow('K', s.K, TOP.K, () => 'secret'),
      ...byteRow('V', s.V, TOP.V, () => 'secret'),
      ...byteRow('O', s.out, TOP.O, () => 'secret'),
      ...(p ? byteRow('P', pv, TOP.P, () => 'secret') : []),
      { key: 'label-K', tag: 'text', role: 'plain', x: 8, y: TOP.K + 15, text: 'key K' },
      { key: 'label-V', tag: 'text', role: 'plain', x: 8, y: TOP.V + 15, text: 'value V' },
      { key: 'label-O', tag: 'text', role: 'plain', x: 8, y: TOP.O + 15, text: 'output' },
      ...(p ? [{ key: 'label-P', tag: 'text', role: 'plain', x: 8, y: TOP.P + 15, text: s.phase === 'again' ? 'again' : 'other' } as El] : []),
      { key: 'changed', tag: 'text', role: 'plain', x: 8, y: 262, text: s.changed, k: 'changed' },
      { key: 'changed-label', tag: 'text', role: 'plain', x: 50, y: 262, text: 'bytes changed since the last step' },
      ...(s.out8 ? [
        { key: 'out8', tag: 'text', role: 'secret', x: 8, y: 290, text: s.out8, k: 'out8' } as El,
        { key: 'out8-label', tag: 'text', role: 'plain', x: 112, y: 290, text: 'output starts' } as El,
      ] : []),
      ...(s.phase === 'again' ? [
        { key: 'out2h', tag: 'text', role: 'secret', x: 8, y: 318, text: s.out2h, k: 'out2h' } as El,
        { key: 'out2h-label', tag: 'text', role: 'plain', x: 112, y: 318, text: 'second run starts' } as El,
        { key: 'same', tag: 'text', role: 'ok', x: 8, y: 344, text: 'Identical to the first run' } as El,
      ] : []),
      ...(s.phase === 'other' ? [
        { key: 'seed3', tag: 'text', role: 'secret', x: 8, y: 318, text: s.seed3, k: 'seed3' } as El,
        { key: 'other-label', tag: 'text', role: 'plain', x: 110, y: 318, text: 'other seed' } as El,
        { key: 'differ', tag: 'text', role: 'plain', x: 8, y: 344, text: s.differ, k: 'differ' } as El,
        { key: 'differ-label', tag: 'text', role: 'plain', x: 50, y: 344, text: 'switches differ from the first run' } as El,
      ] : []),
      ...(formula ? [{ key: 'real-k', tag: 'text', role: 'plain', real: true, x: 8, y: 370, text: formula } as El] : []),
      ...marks,
    ];
  },
  caption(s) {
    switch (s.phase) {
      case 'start':
        return 'Start: every byte of K is 00 and every byte of V is 01.';
      case 'mix':
        return `The seed is mixed in. ${s.made} becomes ${s.value8} and so on.`;
      case 'out':
        return 'Fingerprint V with K as the key. ' + `The result, ${s.out8} and so on, is the output.`;
      case 'forget':
        return `The old ${s.made} is overwritten: it becomes ${s.value8} and so on.`;
      case 'again':
        return `Same seed, run again: ${s.out2h} and so on, every byte the same.`;
      case 'other':
        return `Seed ${s.seed3} gives ${s.out3.slice(0, 8)} and so on: ${s.differ} switches differ.`;
    }
  },
  check: {
    label: 'Run twice',
    fields: [
      { name: 'seed', label: 'Seed', value: SEED },
      { name: 'bytes', label: 'Bytes', value: '16' },
    ],
    run(v) {
      if (v.seed.length < 1 || v.seed.length > 100) return 'Use a seed of 1 to 100 characters.';
      const n = whole(v.bytes, 1, 64);
      if (n === null) return 'Use 1 to 64 bytes.';
      const a = hex(drbgGenerate(drbgInstantiate(utf8(v.seed)), n).out);
      const b = hex(drbgGenerate(drbgInstantiate(utf8(v.seed)), n).out);
      return `First run ${a}. Second run ${b}. ${a === b ? 'Identical' : 'Different'}.`;
    },
  },
};

// ---------- Scene 2: one number used twice ----------

const M1 = 'Pay Bob 50';
const M2 = 'Pay Ann 30';
const D = 23n;
const K = 37n;
const RING = { cx: 120, cy: 236, r: 88 };

interface RepeatStep {
  phase: 'sign1' | 'sign2' | 'notice' | 'subtract' | 'count' | 'key';
  msg1: string;
  msg2: string;
  order: bigint;
  z1: bigint;
  z2: bigint;
  r: bigint;
  r2: bigint;
  s1: bigint;
  s2: bigint;
  sameFirst: boolean;
  dz?: bigint;
  ds?: bigint;
  k?: bigint;
  d?: bigint;
  ok?: boolean;
}

/** A point on the ring of `n` positions, position 0 at the top, clockwise. Layout only. */
function onRing(pos: bigint, n: bigint, radius = RING.r) {
  const turn = (Number(pos) / Number(n)) * 2 * Math.PI;
  return { x: RING.cx + radius * Math.sin(turn), y: RING.cy - radius * Math.cos(turn) };
}

/** Where the number of a marked position goes: outside the ring, centred on the mark. */
function beside(pos: bigint, n: bigint) {
  const { x, y } = onRing(pos, n, RING.r + 19);
  return { x, y: y + 4 };
}

export const randRepeat: Scene<RepeatStep> = {
  id: 'rand-repeat',
  title: 'One number used twice',
  intro: ['rand.repeat.goal'],
  notes: ['rand.repeat.full', 'rand.repeat.size', 'rand.repeat.fix'],
  view: [480, 380],
  parts: [
    { title: 'Two signatures', say: 'rand.repeat.same' },
    { title: 'Find the count', say: 'rand.repeat.algebra' },
    { title: 'Find the key', say: 'rand.repeat.key' },
  ],
  partOf: (s) => ({ sign1: 0, sign2: 0, notice: 0, subtract: 1, count: 1, key: 2 })[s.phase],
  trace() {
    const z1 = ecdsaFingerprint(TOY.C, utf8(M1));
    const z2 = ecdsaFingerprint(TOY.C, utf8(M2));
    const a = ecdsaSignWith(TOY.C, TOY.G, D, z1, K);
    const b = ecdsaSignWith(TOY.C, TOY.G, D, z2, K);
    if (!a || !b) throw new Error('the toy signatures must exist');
    const rec = recoverFromRepeat(TOY.C.order, a.r, z1, a.s, z2, b.s);
    if (rec.k !== K || rec.d !== D) throw new Error('the repeated count must give the private count back');
    if (!pointsEqual(times(TOY.C, rec.d, TOY.G), times(TOY.C, D, TOY.G))) throw new Error('the recovered key must match the public key');
    const base = { msg1: M1, msg2: M2, order: TOY.C.order, z1, z2, r: a.r, r2: b.r, s1: a.s, s2: b.s, sameFirst: a.r === b.r };
    return [
      { ...base, phase: 'sign1' },
      { ...base, phase: 'sign2' },
      { ...base, phase: 'notice' },
      { ...base, phase: 'subtract', dz: rec.dz, ds: rec.ds },
      { ...base, phase: 'count', dz: rec.dz, ds: rec.ds, k: rec.k },
      { ...base, phase: 'key', dz: rec.dz, ds: rec.ds, k: rec.k, d: rec.d, ok: true },
    ];
  },
  draw(s, i) {
    const els: El[] = [
      { key: 'msg1', tag: 'text', role: 'message', x: 8, y: 28, text: s.msg1 },
      { key: 'r', tag: 'text', role: 'public', x: 8, y: 52, text: s.r, k: 'r' },
      { key: 'r-label', tag: 'text', role: 'plain', x: 50, y: 52, text: 'first half' },
      { key: 's1', tag: 'text', role: 'public', x: 8, y: 76, text: s.s1, k: 's1' },
      { key: 's1-label', tag: 'text', role: 'plain', x: 50, y: 76, text: 'second half' },
    ];
    if (i >= 1) {
      els.push(
        { key: 'msg2', tag: 'text', role: 'message', x: 258, y: 28, text: s.msg2 },
        { key: 'r2', tag: 'text', role: 'public', x: 258, y: 52, text: s.r2, k: 'r2' },
        { key: 'r2-label', tag: 'text', role: 'plain', x: 300, y: 52, text: 'first half' },
        { key: 's2', tag: 'text', role: 'public', x: 258, y: 76, text: s.s2, k: 's2' },
        { key: 's2-label', tag: 'text', role: 'plain', x: 300, y: 76, text: 'second half' },
      );
    }
    if (i === 2) {
      els.push(
        { key: 'same-1', tag: 'rect', role: 'attacker', x: 4, y: 40, a: { width: 40, height: 22 } },
        { key: 'same-2', tag: 'rect', role: 'attacker', x: 254, y: 40, a: { width: 40, height: 22 } },
        { key: 'same-label', tag: 'text', role: 'attacker', x: 8, y: 116, text: 'same first half' },
      );
    }
    const ring: El[] = Array.from({ length: Number(s.order) }, (_, p): El => ({ key: `c${p}`, tag: 'circle', role: 'plain', ...onRing(BigInt(p), s.order), a: { r: 2 }, n: 'order' }));
    els.push(
      ...ring,
      { key: 'zero', tag: 'text', role: 'plain', x: RING.cx, y: RING.cy - RING.r - 10, text: '0', a: { 'text-anchor': 'middle' } },
      { key: 'order', tag: 'text', role: 'plain', x: RING.cx, y: RING.cy, text: s.order, k: 'order', a: { 'text-anchor': 'middle' } },
      { key: 'order-label', tag: 'text', role: 'plain', x: RING.cx, y: RING.cy + 22, text: 'positions', a: { 'text-anchor': 'middle' } },
    );
    if (i >= 3) {
      const dz = s.dz!;
      const ds = s.ds!;
      const at = (p: bigint) => beside(p, s.order);
      els.push(
        { key: 'dz', tag: 'text', role: 'attacker', x: 252, y: 150, text: dz, k: 'dz' },
        { key: 'dz-label', tag: 'text', role: 'plain', x: 278, y: 150, text: 'fingerprints apart' },
        { key: 'ds', tag: 'text', role: 'attacker', x: 252, y: 178, text: ds, k: 'ds' },
        { key: 'ds-label', tag: 'text', role: 'plain', x: 278, y: 178, text: 'second halves apart' },
        { key: 'mark-dz', tag: 'circle', role: 'attacker', ...onRing(dz, s.order), a: { r: 5 } },
        { key: 'mark-dz-t', tag: 'text', role: 'attacker', ...at(dz), text: dz, k: 'dz', a: { 'text-anchor': 'middle' } },
        { key: 'mark-ds', tag: 'circle', role: 'attacker', ...onRing(ds, s.order), a: { r: 5 } },
        { key: 'mark-ds-t', tag: 'text', role: 'attacker', ...at(ds), text: ds, k: 'ds', a: { 'text-anchor': 'middle' } },
        { key: 'real-k', tag: 'text', role: 'plain', real: true, x: 8, y: 352, text: `k = (${s.z1} - ${s.z2}) / (${s.s1} - ${s.s2}) mod ${s.order}` },
      );
    }
    if (i >= 4) {
      const k = s.k!;
      els.push(
        { key: 'k', tag: 'text', role: 'attacker', x: 252, y: 206, text: k, k: 'k' },
        { key: 'k-label', tag: 'text', role: 'plain', x: 278, y: 206, text: 'the repeated count' },
        { key: 'mark-k', tag: 'circle', role: 'attacker', ...onRing(k, s.order), a: { r: 5 } },
        { key: 'mark-k-t', tag: 'text', role: 'attacker', ...beside(k, s.order), text: k, k: 'k', a: { 'text-anchor': 'middle' } },
        { key: 'real-d', tag: 'text', role: 'plain', real: true, x: 8, y: 372, text: `d = (${s.s1} * ${s.k} - ${s.z1}) / ${s.r} mod ${s.order}` },
      );
    }
    if (i >= 5) {
      els.push(
        { key: 'd', tag: 'text', role: 'secret', x: 252, y: 236, text: s.d!, k: 'd' },
        { key: 'd-label', tag: 'text', role: 'plain', x: 278, y: 236, text: 'private count' },
        { key: 'match', tag: 'text', role: 'attacker', x: 252, y: 266, text: 'matches the public key' },
      );
    }
    return els;
  },
  caption(s) {
    switch (s.phase) {
      case 'sign1':
        return `First signature: the first half is ${s.r}.`;
      case 'sign2':
        return `Second signature: the first half is ${s.r2} too.`;
      case 'notice':
        return `Both signatures start with ${s.r}. Almost certainly the same secret count was used twice.`;
      case 'subtract':
        return `Fingerprints differ by ${s.dz}, second halves by ${s.ds}.`;
      case 'count':
        return `Dividing gives the repeated count, ${s.k}.`;
      case 'key':
        return `With the count known, one more division gives the private count, ${s.d}.`;
    }
  },
  check: {
    label: 'Recover the key',
    fields: [
      { name: 'd', label: 'Private count', value: String(D) },
      { name: 'k', label: 'Repeated count', value: String(K) },
      { name: 'm1', label: 'First message', value: M1 },
      { name: 'm2', label: 'Second message', value: M2 },
    ],
    run(v) {
      const d = whole(v.d, 1, 100);
      const k = whole(v.k, 1, 100);
      if (d === null || k === null) return 'Use whole numbers from 1 to 100 for the counts.';
      if (v.m1.length < 1 || v.m1.length > 200 || v.m2.length < 1 || v.m2.length > 200) return 'Use messages of 1 to 200 characters.';
      const z1 = ecdsaFingerprint(TOY.C, utf8(v.m1));
      const z2 = ecdsaFingerprint(TOY.C, utf8(v.m2));
      const a = ecdsaSignWith(TOY.C, TOY.G, BigInt(d), z1, BigInt(k));
      const b = ecdsaSignWith(TOY.C, TOY.G, BigInt(d), z2, BigInt(k));
      if (!a || !b) return 'That count gives an unusable signature on this small curve. Try another.';
      try {
        const rec = recoverFromRepeat(TOY.C.order, a.r, z1, a.s, z2, b.s);
        return `Both signatures start with ${a.r}. Recovered count ${rec.k}, recovered private count ${rec.d}.`;
      } catch {
        return 'These two messages give no equation to solve on this small clock. Try another pair.';
      }
    },
  },
};

// ---------- Scene 3: guessing the seed ----------

const T = Date.UTC(2023, 10, 14, 13) / 1000;
/** The search tries this many seconds, counting up to the program's second. 200 keeps a browser search well under a tenth of a second. */
const SPAN = 200;
const FIRST = T - SPAN + 1;
/** The picture shows only the last few tries. */
const SHOWN = 6;
const BOX = [
  { x: 8, y: 140 },
  { x: 168, y: 140 },
  { x: 328, y: 140 },
  { x: 8, y: 218 },
  { x: 168, y: 218 },
  { x: 328, y: 218 },
];
const clockOf = (t: number) => new Date(t * 1000).toISOString().slice(11, 19);
const firstTwelve = (d: bigint) => d.toString(16).padStart(64, '0').slice(0, 12);

interface Box {
  second: string;
  got8: string;
  match: boolean;
}

interface ClockStep {
  phase: 'sent' | 'try' | 'key';
  seed: string;
  sent8: string;
  clock: string;
  /** Seconds tried up to and including this step. */
  tries: number;
  /** Seconds the search tries in all, from the trace search. */
  total: number;
  /** Boxes filled in the picture. */
  shown: number;
  /** Index of the box being tried, -1 when none. */
  box: number;
  second: string;
  got8: string;
  match: boolean;
  clockTimes: string[];
  boxes: Box[];
  keyStart: string;
  found: string;
}

export const randClock: Scene<ClockStep> = {
  id: 'rand-clock',
  title: 'Guessing the seed',
  intro: ['rand.clock.goal'],
  notes: ['rand.clock.seed', 'rand.clock.netscape', 'rand.clock.debian'],
  view: [480, 384],
  parts: [
    { title: 'What is seen', say: 'rand.clock.setup' },
    { title: 'Try every second', say: 'rand.clock.search' },
    { title: 'The same key', say: 'rand.clock.key' },
  ],
  partOf: (s) => ({ sent: 0, try: 1, key: 2 })[s.phase],
  trace() {
    const sess = clockSession(T);
    const sent8 = hex(sess.sent).slice(0, 8);
    const found = searchClock(sess.sent, FIRST, T);
    const foundAt = found.second;
    if (foundAt !== T || found.tries !== SPAN) throw new Error(`the search must find the program second after ${SPAN} tries`);
    const programKey = scalarFromBytes(sess.secret, P256.order);
    const foundKey = scalarFromBytes(clockSession(foundAt).secret, P256.order);
    if (foundKey !== programKey || !pointsEqual(times(P256, foundKey, P256_G), times(P256, programKey, P256_G))) {
      throw new Error('the key derived from the found second must equal the program key');
    }
    const total = found.tries;
    const clockTimes = Array.from({ length: SHOWN }, (_, j) => clockOf(T - (SHOWN - 1) + j));
    const base = { seed: String(T), sent8, clock: clockOf(T), total, clockTimes };
    const steps: ClockStep[] = [{ ...base, phase: 'sent', tries: 0, shown: 0, box: -1, second: '', got8: '', match: false, boxes: [], keyStart: '', found: '' }];
    const boxes: Box[] = [];
    for (let j = 0; j < SHOWN; j++) {
      const t = T - (SHOWN - 1) + j;
      const got8 = hex(drbgGenerate(clockSeeded(t), 32).out).slice(0, 8);
      boxes.push({ second: clockOf(t), got8, match: got8 === sent8 });
      steps.push({
        ...base, phase: 'try', tries: total - (SHOWN - 1) + j, shown: j + 1, box: j, second: clockOf(t), got8, match: got8 === sent8,
        boxes: [...boxes], keyStart: '', found: '',
      });
    }
    if (!boxes[SHOWN - 1].match) throw new Error('the last try must match the bytes sent');
    steps.push({
      ...base, phase: 'key', tries: total, shown: SHOWN, box: -1, second: '', got8: '', match: false,
      boxes: [...boxes], keyStart: firstTwelve(foundKey), found: clockOf(foundAt),
    });
    return steps;
  },
  draw(s) {
    const els: El[] = [
      { key: 'sent-box', tag: 'rect', role: 'plain', x: 8, y: 8, a: { width: 464, height: 36 } },
      { key: 'sent8', tag: 'text', role: 'public', x: 16, y: 32, text: s.sent8, k: 'sent8' },
      { key: 'sent-label', tag: 'text', role: 'plain', x: 120, y: 32, text: 'bytes sent in the open' },
      { key: 'clock-label', tag: 'text', role: 'plain', x: 8, y: 58, text: 'Clock the program used' },
      { key: 'clock', tag: 'text', role: 'plain', x: 340, y:58, text: s.clock, k: 'clock' },
      { key: 'tries-label', tag: 'text', role: 'plain', x: 8, y: 80, text: 'Seconds tried so far' },
      { key: 'tries', tag: 'text', role: 'plain', x: 340, y:80, text: s.tries, k: 'tries' },
      { key: 'total-label', tag: 'text', role: 'plain', x: 8, y: 102, text: 'Seconds in this short search' },
      { key: 'total', tag: 'text', role: 'plain', x: 340, y:102, text: s.total, k: 'total' },
      { key: 'shown-label', tag: 'text', role: 'plain', x: 8, y: 124, text: 'Last ones shown in the picture' },
      { key: 'shown', tag: 'text', role: 'plain', x: 340, y:124, text: s.shown, k: 'shown' },
    ];
    for (let j = 0; j < SHOWN; j++) {
      const { x, y } = BOX[j];
      const tried = s.boxes[j];
      const isCurrent = j === s.box;
      els.push({ key: `box${j}`, tag: 'rect', role: tried ? 'attacker' : 'plain', x, y, a: { width: 144, height: 70 } });
      els.push({ key: `time${j}`, tag: 'text', role: 'plain', x: x + 8, y: y + 22, text: tried ? tried.second : s.clockTimes[j], ...(isCurrent ? { k: 'second' } : {}) });
      if (tried) {
        els.push(
          { key: `got${j}`, tag: 'text', role: 'attacker', x: x + 8, y: y + 44, text: tried.got8, ...(isCurrent ? { k: 'got8' } : {}) },
          { key: `verdict${j}`, tag: 'text', role: 'attacker', x: x + 8, y: y + 64, text: tried.match ? 'Match' : 'No match' },
        );
      }
    }
    if (s.box >= 0) els.push({ key: 'cursor', tag: 'rect', role: 'plain', x: BOX[s.box].x - 4, y: BOX[s.box].y - 4, a: { width: 152, height: 78 } });
    if (s.phase === 'key') {
      els.push(
        { key: 'cursor-key', tag: 'rect', role: 'plain', x: 4, y: 300, a: { width: 132, height: 26 } },
        { key: 'key-text', tag: 'text', role: 'secret', x: 8, y: 318, text: s.keyStart, k: 'keyStart' },
        { key: 'key-label', tag: 'text', role: 'plain', x: 150, y: 318, text: 'private key, recovered' },
        { key: 'key-match', tag: 'text', role: 'attacker', x: 8, y: 340, text: 'Page check: same key as the program made' },
      );
    }
    els.push({ key: 'real-seed', tag: 'text', role: 'plain', real: true, x: 8, y: 358, text: `seed = ${s.seed}` });
    if (s.phase === 'key') els.push({ key: 'real-d', tag: 'text', role: 'plain', real: true, x: 8, y: 376, text: 'd = output mod (n - 1) + 1' });
    return els;
  },
  caption(s) {
    switch (s.phase) {
      case 'sent':
        return `The program sent ${s.sent8} and so on. Its clock read ${s.clock}.`;
      case 'try':
        return `Try ${s.tries} of ${s.total}, at ${s.second}. The generator gives ${s.got8} and so on.` + (s.match ? ' It matches the bytes sent. That was the seed.' : ' No match.');
      case 'key':
        return `Seeded with ${s.found}, the generator gives a private key beginning ${s.keyStart}.`;
    }
  },
  check: {
    label: 'Search',
    fields: [
      { name: 'start', label: 'Program started, seconds after 13:00 (0 to 3599)', value: '120' },
      { name: 'from', label: `Search starts, seconds after 13:00 (it tries ${SPAN} seconds)`, value: '0' },
    ],
    run(v) {
      const start = whole(v.start, 0, 3599);
      const from = whole(v.from, 0, 3599);
      if (start === null || from === null) return 'Use whole numbers in the ranges shown.';
      const sess = clockSession(T + start);
      const r = searchClock(sess.sent, T + from, T + from + SPAN - 1);
      if (r.second === null) return `Not found in ${r.tries} tries. The start time was outside the search range.`;
      return `Found after ${r.tries} tries. The private key begins ${firstTwelve(scalarFromBytes(clockSession(r.second).secret, P256.order))}.`;
    },
  },
};
