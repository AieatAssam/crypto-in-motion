import { P_SEEDS, TOY_P, TOY_W, dualEc, lift, makeQ, offsetsTried, predictNext, seedFromClock } from '../crypto/trust';
import { iroot, K, PRIMES, rootBits } from '../crypto/sha2';
import type { El, Scene } from '../engine/scene';

// ---------- Constants from a public rule (SHA-256) ----------

interface RootStep {
  index: number;
  prime: bigint;
  whole: number;
  fraction: string;
  constant: string;
  ones: number;
  bits: number[];
}

const NINE = 10n ** 9n;

export const trustRoots: Scene<RootStep> = {
  id: 'trust-roots',
  title: 'Constants from a public rule',
  intro: ['trust.roots.rule'],
  notes: ['trust.roots.why'],
  view: [460, 280],
  trace() {
    return PRIMES.slice(0, 8).map((prime, i): RootStep => {
      const whole = iroot(prime, 3n);
      const root = iroot(prime * 10n ** 27n, 3n);
      if (root / NINE !== whole) throw new Error('the whole part of the root must match');
      if (K[i] !== rootBits(prime, 3n)) throw new Error(`constant ${i + 1} differs from its prime root`);
      const bits = Array.from({ length: 32 }, (_, j) => (K[i] >>> (31 - j)) & 1);
      return {
        index: i + 1,
        prime,
        whole: Number(whole),
        fraction: (root % NINE).toString().padStart(9, '0'),
        constant: K[i].toString(16).padStart(8, '0'),
        ones: bits.reduce((a, b) => a + b, 0),
        bits,
      };
    });
  },
  draw(s) {
    const x0 = 40;
    const len = 380;
    const y = 70;
    const switches = s.bits.map((on, j): El => ({
      key: `b${j}`,
      tag: 'rect',
      role: on ? 'public' : 'plain',
      x: x0 + (j % 16) * 24,
      y: 150 + Math.floor(j / 16) * 28,
      a: { width: 20, height: 20 },
      n: on ? 'ones' : undefined,
    }));
    return [
      { key: 'prime', tag: 'text', role: 'plain', x: 10, y: 28, text: s.prime, k: 'prime' },
      { key: 'prime-label', tag: 'text', role: 'plain', x: 70, y: 28, text: 'prime' },
      { key: 'line', tag: 'line', role: 'plain', x: x0, y, a: { x1: 0, y1: 0, x2: len, y2: 0 } },
      { key: 'whole', tag: 'text', role: 'plain', x: 8, y: y + 6, text: s.whole, k: 'whole' },
      { key: 'whole-next', tag: 'text', role: 'plain', x: x0 + len + 8, y: y + 6, text: s.whole + 1 },
      { key: 'mark', tag: 'circle', role: 'public', x: x0 + (parseInt(s.constant, 16) / 2 ** 32) * len, y, a: { r: 6 } },
      { key: 'fraction', tag: 'text', role: 'plain', x: 10, y: 110, text: s.fraction, k: 'fraction' },
      { key: 'fraction-label', tag: 'text', role: 'plain', x: 130, y: 110, text: 'first digits after the point' },
      ...switches,
      { key: 'ones', tag: 'text', role: 'plain', x: 10, y: 218, text: s.ones, k: 'ones' },
      { key: 'ones-label', tag: 'text', role: 'plain', x: 50, y: 218, text: 'switches on' },
      { key: 'constant', tag: 'text', role: 'plain', x: 10, y: 252, text: s.constant, k: 'constant', real: true },
      { key: 'constant-label', tag: 'text', role: 'plain', x: 130, y: 252, text: 'constant in hex', real: true },
    ];
  },
  caption(s) {
    return (
      `Prime number ${s.index} is ${s.prime}: its cube root is ${s.whole} and a bit.` +
      ' In zeros and ones, the part after the point starts with these switches.'
    );
  },
  check: {
    label: 'Redo the sum',
    fields: [{ name: 'n', label: 'Which prime, 1 to 64', value: '1' }],
    run(v) {
      const i = Number(v.n);
      if (!Number.isInteger(i) || i < 1 || i > 64) return 'Use a whole number from 1 to 64.';
      const p = PRIMES[i - 1];
      const mine = rootBits(p, 3n).toString(16).padStart(8, '0');
      const table = K[i - 1].toString(16).padStart(8, '0');
      return mine === table
        ? `Prime ${p} gives the constant ${mine}, the same value SHA-256 uses.`
        : `Prime ${p} gives ${mine}, but the table has ${table}. They differ.`;
    },
  },
};

// ---------- Reproducing the P-256 seed ----------

interface SeedStep {
  made: number;
  time: string;
  candidate: number;
  bytes: string[];
  published: string[];
  matched: number;
  state: string;
  all: boolean;
}

const cellX = (i: number) => 92 + (i % 10) * 37;
const cellY = (i: number) => (i < 10 ? 214 : 286);

export const trustSeeds: Scene<SeedStep> = {
  id: 'trust-seeds',
  title: 'Reproducing the P-256 seed',
  intro: ['trust.seeds.published'],
  notes: ['trust.seeds.check', 'trust.seeds.confirm', 'trust.seeds.open', 'trust.seeds.disclosure'],
  view: [460, 340],
  parts: [
    { title: 'An unexplained seed', say: 'trust.seeds.story' },
    { title: 'Make it again', say: 'trust.seeds.found' },
  ],
  partOf: (s) => (s.made ? 1 : 0),
  trace() {
    const S = P_SEEDS['P-256'];
    const t = Date.parse(S.time) / 1000;
    const published = S.seed.match(/../g)!;
    const recorded: { state: bigint; byte: number }[] = [];
    const final = seedFromClock(t, S.candidate, (state, byte) => recorded.push({ state, byte }));
    const bytes = recorded.map((r) => r.byte.toString(16).padStart(2, '0'));
    if (final !== S.seed || bytes.join('') !== S.seed) throw new Error('the routine must reproduce the published seed');
    const steps: SeedStep[] = [
      { made: 0, time: S.time, candidate: S.candidate, bytes: [], published, matched: 0, state: '', all: false },
    ];
    recorded.forEach((r, i) => {
      const made = bytes.slice(0, i + 1);
      steps.push({
        made: i + 1,
        time: S.time,
        candidate: S.candidate,
        bytes: made,
        published,
        matched: made.filter((b, j) => b === published[j]).length,
        state: r.state.toString(16).padStart(12, '0'),
        all: i === 19 && made.join('') === S.seed,
      });
    });
    // Every byte is made the same way: the first three show it, then the two rows end.
    return steps.filter((s) => s.made <= 3 || s.made === 10 || s.made === 20);
  },
  draw(s) {
    const pubs = s.published.map((b, i): El => ({
      key: `p${i}`,
      tag: 'text',
      role: 'public',
      x: cellX(i),
      y: cellY(i),
      text: b,
      k: `published.${i}`,
      a: { 'text-anchor': 'middle' },
    }));
    const made = s.bytes.flatMap((b, i): El[] => {
      const ok = b === s.published[i];
      const y = cellY(i) + 22;
      return [
        {
          key: `s${i}`,
          tag: 'rect',
          role: ok ? 'ok' : 'fail',
          x: cellX(i) - 7,
          y: y + 8,
          a: { width: 14, height: 14 },
          n: ok ? 'matched' : undefined,
        },
        { key: `m${i}`, tag: 'text', role: 'plain', x: cellX(i), y, text: b, k: `bytes.${i}`, a: { 'text-anchor': 'middle' } },
      ];
    });
    return [
      { key: 'time', tag: 'text', role: 'plain', x: 10, y: 24, text: s.time, k: 'time' },
      { key: 'time-label', tag: 'text', role: 'plain', x: 10, y: 44, text: 'reported start time for the routine' },
      { key: 'candidate', tag: 'text', role: 'plain', x: 10, y: 70, text: s.candidate, k: 'candidate' },
      { key: 'candidate-label', tag: 'text', role: 'plain', x: 10, y: 90, text: 'candidate number' },
      { key: 'matched', tag: 'text', role: 'ok', x: 10, y: 116, text: s.matched, k: 'matched' },
      { key: 'matched-label', tag: 'text', role: 'plain', x: 10, y: 136, text: 'bytes match of 20' },
      { key: 'state', tag: 'text', role: 'plain', x: 10, y: 162, text: s.state, k: 'state', real: true },
      { key: 'state-label', tag: 'text', role: 'plain', x: 10, y: 182, text: 'generator state, 48 bits', real: true },
      { key: 'printed-1', tag: 'text', role: 'plain', x: 10, y: cellY(0), text: 'printed' },
      { key: 'made-1', tag: 'text', role: 'plain', x: 10, y: cellY(0) + 22, text: 'made' },
      { key: 'printed-2', tag: 'text', role: 'plain', x: 10, y: cellY(10), text: 'printed' },
      { key: 'made-2', tag: 'text', role: 'plain', x: 10, y: cellY(10) + 22, text: 'made' },
      ...pubs,
      ...made,
    ];
  },
  caption(s) {
    if (s.made === 0) return `The ${s.published.length} bytes the standard prints. The routine has made none yet.`;
    if (s.all) return 'All 20 bytes match the seed printed in the standard.';
    if (s.made === 10) return `${s.made} bytes made, and ${s.matched} of them match.`;
    const b = s.bytes[s.made - 1];
    const p = s.published[s.made - 1];
    return `Byte ${s.made} from the routine is ${b}. The standard prints ${p}.` + (b === p ? '' : ' They differ.');
  },
  check: {
    label: 'Run the routine',
    fields: [
      { name: 'curve', label: 'Curve', value: 'P-256' },
      { name: 'time', label: 'Start time, UTC', value: P_SEEDS['P-256'].time },
      { name: 'candidate', label: 'Candidate', value: String(P_SEEDS['P-256'].candidate) },
    ],
    run(v) {
      if (!Object.hasOwn(P_SEEDS, v.curve)) return `Use one of ${Object.keys(P_SEEDS).join(', ')}.`;
      const S = P_SEEDS[v.curve as keyof typeof P_SEEDS];
      const ms = Date.parse(v.time);
      if (Number.isNaN(ms) || ms % 1000 !== 0) return 'Use a time in whole seconds, such as 1997-08-16T01:52:34Z.';
      const n = Number(v.candidate);
      if (!Number.isInteger(n) || n < 1 || n > 20000) return 'Use a whole number from 1 to 20000.';
      const out = seedFromClock(ms / 1000, n);
      const verdict = out === S.seed ? 'match' : 'differ';
      return `The routine gives ${out}. The standard prints ${S.seed}.` + ` They ${verdict}.`;
    },
  },
};

// ---------- A generator with a shortcut built in (toy Dual_EC) ----------

const SIZE = 240;
const scale = SIZE / Number(TOY_W.p);
const px = (x: bigint | number) => 30 + Number(x) * scale;
const py = (y: bigint | number) => 260 - Number(y) * scale;
const TOY_Q = makeQ(TOY_W, TOY_P, 7n);

/** Every affine point of the toy curve: both mirror images of each liftable x. */
const POINTS: [bigint, bigint][] = (() => {
  const out: [bigint, bigint][] = [];
  for (let x = 0n; x < TOY_W.p; x++) {
    const P = lift(TOY_W, x);
    if (!P) continue;
    out.push(P);
    if (P[1] !== 0n) out.push([x, TOY_W.p - P[1]]);
  }
  return out;
})();

interface DualStep {
  phase: 'run' | 'shortcut' | 'predict';
  round: number;
  state: bigint;
  output: bigint;
  seen: bigint;
  predictedState: bigint | null;
  predictedOutput: bigint | null;
  matches: number;
  pointCount: number;
}

export const trustDualEc: Scene<DualStep> = {
  id: 'trust-dualec',
  title: 'A generator with a shortcut built in',
  intro: ['trust.dualec.goal'],
  notes: ['trust.dualec.toy', 'trust.dualec.2007', 'trust.dualec.2013', 'trust.dualec.2014', 'trust.dualec.juniper', 'trust.dualec.size'],
  view: [480, 330],
  parts: [
    { title: 'Run the generator', say: 'trust.dualec.how' },
    { title: 'Use the shortcut', say: 'trust.dualec.shortcut' },
    { title: 'Predict the rest', say: 'trust.dualec.predict' },
  ],
  partOf: (s) => ({ run: 0, shortcut: 1, predict: 2 })[s.phase],
  trace() {
    const real = dualEc(TOY_W, TOY_P, TOY_Q, 5n, 4);
    const guess = predictNext(TOY_W, TOY_P, TOY_Q, 7n, real[0].output, 3);
    if (guess.length !== 3 || guess.some((g, i) => g.state !== real[i + 1].state || g.output !== real[i + 1].output)) {
      throw new Error('the shortcut must predict the generator exactly');
    }
    const pointCount = POINTS.length;
    const steps: DualStep[] = real.map((r, i) => ({
      phase: 'run',
      round: i + 1,
      state: r.state,
      output: r.output,
      seen: r.output,
      predictedState: null,
      predictedOutput: null,
      matches: 0,
      pointCount,
    }));
    steps.push({
      phase: 'shortcut',
      round: 1,
      state: real[0].state,
      output: real[0].output,
      seen: real[0].output,
      predictedState: guess[0].state,
      predictedOutput: null,
      matches: 0,
      pointCount,
    });
    let matches = 0;
    for (let round = 2; round <= 4; round++) {
      const g = guess[round - 2];
      if (g.output === real[round - 1].output) matches++;
      steps.push({
        phase: 'predict',
        round,
        state: real[round - 1].state,
        output: real[round - 1].output,
        seen: real[round - 1].output,
        predictedState: g.state,
        predictedOutput: g.output,
        matches,
        pointCount,
      });
    }
    return steps;
  },
  draw(s) {
    const points = POINTS.map(([x, y]): El => ({
      key: `pt-${x}-${y}`,
      tag: 'circle',
      role: 'plain',
      x: px(x),
      y: py(y),
      a: { r: 2.5 },
      n: 'pointCount',
    }));
    const attacker: El[] = [];
    if (s.predictedState !== null) {
      attacker.push(
        { key: 'predictedState', tag: 'circle', role: 'attacker', x: px(s.predictedState), y: 274, a: { r: 4 } },
        { key: 'predictedState-value', tag: 'text', role: 'attacker', x: 290, y: 140, text: s.predictedState, k: 'predictedState' },
        { key: 'predictedState-label', tag: 'text', role: 'plain', x: 290, y: 157, text: 'state worked out by' },
        { key: 'predictedState-label2', tag: 'text', role: 'plain', x: 290, y: 174, text: 'the attacker' },
      );
    }
    if (s.predictedOutput !== null) {
      attacker.push(
        { key: 'predictedOutput', tag: 'circle', role: 'attacker', x: px(s.predictedOutput), y: 286, a: { r: 4 } },
        { key: 'predictedOutput-value', tag: 'text', role: 'attacker', x: 290, y: 200, text: s.predictedOutput, k: 'predictedOutput' },
        { key: 'predictedOutput-label', tag: 'text', role: 'plain', x: 290, y: 217, text: 'output predicted' },
      );
    }
    if (s.phase !== 'run') {
      attacker.push(
        { key: 'matches', tag: 'text', role: 'ok', x: 290, y: 245, text: s.matches, k: 'matches' },
        { key: 'matches-label', tag: 'text', role: 'plain', x: 290, y: 262, text: 'predictions correct' },
      );
    }
    return [
      { key: 'frame', tag: 'rect', role: 'plain', x: 30, y: 20, a: { width: SIZE, height: SIZE } },
      ...points,
      { key: 'P', tag: 'circle', role: 'public', x: px(TOY_P![0]), y: py(TOY_P![1]), a: { r: 6 } },
      { key: 'Q', tag: 'circle', role: 'public', x: px(TOY_Q![0]), y: py(TOY_Q![1]), a: { r: 6 } },
      { key: 'legend-P', tag: 'circle', role: 'public', x: 292, y: 292, a: { r: 5 } },
      { key: 'legend-P-label', tag: 'text', role: 'plain', x: 304, y: 297, text: 'first point' },
      { key: 'legend-Q', tag: 'circle', role: 'public', x: 292, y: 314, a: { r: 5 } },
      { key: 'legend-Q-label', tag: 'text', role: 'plain', x: 304, y: 319, text: 'second point' },
      { key: 'state', tag: 'line', role: 'secret', x: px(s.state), y: 20, a: { x1: 0, y1: 0, x2: 0, y2: SIZE } },
      { key: 'state-value', tag: 'text', role: 'secret', x: 290, y: 40, text: s.state, k: 'state' },
      { key: 'state-label', tag: 'text', role: 'plain', x: 290, y: 57, text: 'hidden state' },
      { key: 'out', tag: 'line', role: 'public', x: px(s.output), y: 20, a: { x1: 0, y1: 0, x2: 0, y2: SIZE } },
      { key: 'output-value', tag: 'text', role: 'public', x: 290, y: 90, text: s.output, k: 'output' },
      { key: 'output-label', tag: 'text', role: 'plain', x: 290, y: 107, text: 'output, seen by all' },
      ...attacker,
    ];
  },
  caption(s) {
    if (s.phase === 'run') return `Round ${s.round}: the hidden state moves to ${s.state}. The output is ${s.output}.`;
    if (s.phase === 'shortcut') return `The attacker multiplies the point at ${s.seen} by the secret number. Next state: ${s.predictedState}.`;
    return `Round ${s.round}: predicted ${s.predictedOutput}, generator gave ${s.output}.`;
  },
  check: {
    label: 'Try a secret number',
    fields: [
      { name: 'seed', label: 'Seed', value: '5' },
      { name: 'd', label: "Attacker's number", value: '7' },
    ],
    run(v) {
      const seed = Number(v.seed);
      const d = Number(v.d);
      if (!Number.isInteger(seed) || seed < 1 || seed > 100) return 'Use a whole seed from 1 to 100.';
      if (!Number.isInteger(d) || d < 1 || d > 100) return 'Use a whole number from 1 to 100.';
      let real;
      try {
        real = dualEc(TOY_W, TOY_P, TOY_Q, BigInt(seed), 4);
      } catch {
        return `The generator could not run from seed ${seed}. Try another seed.`;
      }
      const o = real.map((r) => r.output);
      const head = `Generator: ${o.join(' ')}. Attacker predicted ${o.slice(1).join(' ')} from ${o[0]}`;
      try {
        const guess = predictNext(TOY_W, TOY_P, TOY_Q, BigInt(d), o[0], 3);
        const right = guess.every((g, i) => g.state === real[i + 1].state && g.output === real[i + 1].output);
        return right ? `${head}: all correct.` : `${head}: wrong. Only the right number works.`;
      } catch {
        return `${head}: wrong. Only the right number works.`;
      }
    },
  },
};

// ---------- Choosing the smallest that works ----------

interface SmallStep {
  offset: number;
  prime: boolean;
  tried: number;
  /** Every number tested so far. */
  cells: { offset: number; prime: boolean }[];
}

export const trustSmallest: Scene<SmallStep> = {
  id: 'trust-smallest',
  title: 'Choosing the smallest that works',
  intro: ['trust.small.prime'],
  notes: ['trust.small.rule', 'trust.small.contrast'],
  view: [460, 210],
  trace() {
    const tried = offsetsTried(255);
    if (!tried.at(-1)?.prime) throw new Error('the walk must end at a prime');
    const steps = tried.map((t, i): SmallStep => ({ offset: t.offset, prime: t.prime, tried: i + 1, cells: tried.slice(0, i + 1) }));
    // One failed test looks like another, so the middle of the count goes by in two steps.
    return steps.filter((s) => s.tried <= 3 || s.tried === 10 || s.tried >= steps.length - 1);
  },
  draw(s) {
    const cells = s.cells.flatMap((c, j): El[] => {
      const x = 20 + (j % 10) * 44;
      const y = j < 10 ? 70 : 140;
      return [
        { key: `c${c.offset}`, tag: 'rect', role: c.prime ? 'ok' : 'fail', x, y, a: { width: 36, height: 36 }, n: 'tried' },
        { key: `t${c.offset}`, tag: 'text', role: 'plain', x: x + 18, y: y + 54, text: c.offset, a: { 'text-anchor': 'middle' } },
      ];
    });
    return [
      { key: 'offset', tag: 'text', role: 'plain', x: 20, y: 24, text: s.offset, k: 'offset' },
      { key: 'offset-label', tag: 'text', role: 'plain', x: 60, y: 24, text: 'below the round number' },
      { key: 'tried', tag: 'text', role: 'plain', x: 20, y: 46, text: s.tried, k: 'tried' },
      { key: 'tried-label', tag: 'text', role: 'plain', x: 60, y: 46, text: 'numbers tested' },
      ...cells,
    ];
  },
  caption(s, i, all) {
    const skipped = s.tried - (all[i - 1]?.tried ?? 0);
    if (skipped > 1) return `${skipped} more numbers tested, down to ${s.offset} below: no prime among them.`;
    return s.prime
      ? `${s.offset} below: a prime. This is the Curve25519 clock size.`
      : `${s.offset} below the round number: not a prime.`;
  },
  check: {
    label: 'Count down',
    fields: [{ name: 'bits', label: 'How many twos to multiply together', value: '255' }],
    run(v) {
      const bits = Number(v.bits);
      if (!Number.isInteger(bits) || bits < 8 || bits > 600) return 'Use a whole number from 8 to 600.';
      const tried = offsetsTried(bits);
      return `The first prime is ${tried.at(-1)!.offset} below. It took ${tried.length} tests.`;
    },
  },
};
