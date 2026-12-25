import { decrypt, encrypt, factorsFromLoop, gcd, isPrime, keygen, longMultiply, loopLength, modpow, semiprime, trialDivide } from '../crypto/rsa';
import { trail, type El, type Role, type Scene } from '../engine/scene';

interface MultiplyStep {
  p: bigint;
  q: bigint;
  rows: bigint;
  dots: bigint;
  done: boolean;
}

export const rsaMultiply: Scene<MultiplyStep> = {
  id: 'rsa-multiply',
  title: 'Multiplying two primes',
  intro: ['rsa.multiply.rect', 'rsa.multiply.public'],
  notes: ['rsa.multiply.rows', 'rsa.multiply.size'],
  view: [360, 300],
  trace() {
    const k = keygen(7n, 11n, 7n);
    const steps = Array.from({ length: Number(k.q) }, (_, i): MultiplyStep => {
      const rows = BigInt(i + 1);
      return { p: k.p, q: k.q, rows, dots: k.p * rows, done: rows === k.q };
    });
    if (steps.at(-1)!.dots !== k.n) throw new Error('the last count must equal n');
    return steps;
  },
  draw(s) {
    const width = Number(s.p);
    const role = s.done ? 'public' : 'plain';
    const dots = Array.from({ length: Number(s.dots) }, (_, i): El => ({
      key: `d${i}`,
      tag: 'circle',
      role,
      x: 30 + (i % width) * 22,
      y: 30 + Math.floor(i / width) * 22,
      a: { r: 7 },
      n: 'dots',
    }));
    return [
      ...dots,
      { key: 'p', tag: 'text', role: 'secret', x: 180, y: 60, text: s.p, k: 'p' },
      { key: 'p-label', tag: 'text', role: 'plain', x: 230, y: 60, text: 'wide' },
      { key: 'rows', tag: 'text', role: 'secret', x: 180, y: 110, text: s.rows, k: 'rows' },
      { key: 'rows-label', tag: 'text', role: 'plain', x: 230, y: 110, text: 'rows so far' },
      { key: 'dots', tag: 'text', role, x: 180, y: 170, text: s.dots, k: 'dots' },
      { key: 'dots-label', tag: 'text', role: 'plain', x: 230, y: 170, text: 'dots in all' },
    ];
  },
  caption(s) {
    return s.done
      ? `${s.dots} dots. The count is published. The two sides stay secret.`
      : `${s.p} dots wide, ${s.rows} ${s.rows === 1n ? 'row' : 'rows'} so far: ${s.dots} dots.`;
  },
  check: {
    label: 'Multiply',
    fields: [
      { name: 'p', label: 'First prime', value: '7' },
      { name: 'q', label: 'Second prime', value: '11' },
    ],
    run(v) {
      const p = BigInt(v.p);
      const q = BigInt(v.q);
      if (p > 1000000n || q > 1000000n) return 'Use primes up to one million.';
      if (!isPrime(p) || !isPrime(q)) return 'Both numbers must be primes.';
      const { product, products } = longMultiply(p, q);
      return `${p} wide by ${q} high makes ${product} dots. Long multiplication took ${products} single-digit products.`;
    },
  },
};

interface FactorStep {
  n: bigint;
  width: bigint;
  rows: bigint;
  leftover: bigint;
  found: boolean;
}

export const rsaFactor: Scene<FactorStep> = {
  id: 'rsa-factor',
  title: 'Finding the sides again',
  intro: ['rsa.factor.widths'],
  notes: ['rsa.factor.found'],
  view: [360, 340],
  trace() {
    const n = keygen(7n, 11n, 7n).n;
    return trialDivide(n).attempts.map((a) => ({
      n,
      width: a.width,
      rows: a.rows,
      leftover: a.leftover,
      found: a.leftover === 0n,
    }));
  },
  draw(s) {
    const n = Number(s.n);
    const width = Number(s.width);
    const short = Number(s.leftover);
    const dots = Array.from({ length: n }, (_, i): El => {
      const stray = i >= n - short;
      return {
        key: `d${i}`,
        tag: 'circle',
        role: s.found ? 'ok' : stray ? 'fail' : 'attacker',
        x: 30 + (i % width) * 8,
        y: 30 + Math.floor(i / width) * 8,
        a: { r: 3 },
        n: stray ? 'leftover' : undefined,
      };
    });
    return [
      ...dots,
      { key: 'width', tag: 'text', role: 'attacker', x: 130, y: 60, text: s.width, k: 'width' },
      { key: 'width-label', tag: 'text', role: 'plain', x: 155, y: 60, text: 'dots in each row' },
      { key: 'rows', tag: 'text', role: 'attacker', x: 130, y: 110, text: s.rows, k: 'rows' },
      { key: 'rows-label', tag: 'text', role: 'plain', x: 155, y: 110, text: 'full rows' },
      { key: 'leftover', tag: 'text', role: s.found ? 'ok' : 'fail', x: 130, y: 160, text: s.leftover, k: 'leftover' },
      { key: 'leftover-label', tag: 'text', role: 'plain', x: 155, y: 160, text: 'dots left over' },
    ];
  },
  caption(s) {
    if (s.found) return `Rows of ${s.width}: ${s.rows} full rows, none left over.` + ` The sides are ${s.width} and ${s.rows}.`;
    const left = s.leftover === 1n ? '1 dot' : `${s.leftover} dots`;
    return `Rows of ${s.width}: ${s.rows} full rows, ${left} left over. Not a side.`;
  },
  check: {
    label: 'Try every width',
    fields: [{ name: 'n', label: 'Number', value: '77' }],
    run(v) {
      const n = BigInt(v.n);
      if (n < 4n || n > 10n ** 12n) return 'Use a number from 4 to one trillion.';
      const r = trialDivide(n, 0);
      return r.width === n
        ? `Tried ${r.tried} widths. No width fits: n is prime.`
        : `Tried ${r.tried} widths. n is ${r.width} by ${r.rows}.`;
    },
  },
};

interface Run {
  digits: number;
  n: bigint;
  tried: number;
  /** The same count with thousands separators, as drawn. */
  triedText: string;
  /** Single-digit products long multiplication needs to rebuild n from its sides. */
  products: number;
}

interface CostStep extends Run {
  runs: Run[];
}

const DIGITS = [2, 4, 6, 8, 10, 12];

export const rsaCost: Scene<CostStep> = {
  id: 'rsa-cost',
  title: 'How the work grows',
  intro: ['rsa.cost.growth', 'rsa.cost.real'],
  notes: ['rsa.cost.note'],
  view: [480, 300],
  trace() {
    const runs: Run[] = DIGITS.map((digits) => {
      const { p, q, n } = semiprime(digits);
      const back = longMultiply(p, q);
      if (back.product !== n) throw new Error('long multiplication must rebuild n');
      const tried = trialDivide(n, 0).tried;
      return { digits, n, tried, triedText: tried.toLocaleString('en-GB'), products: back.products };
    });
    return runs.map((r, i) => ({ ...r, runs: runs.slice(0, i + 1) }));
  },
  draw(s) {
    const base = 230;
    const top = 40;
    const peak = Math.max(...s.runs.map((r) => r.tried));
    const bars = s.runs.flatMap((r, i): El[] => {
      const h = Math.round((r.tried / peak) * (base - top));
      const cx = 50 + i * 70;
      return [
        { key: `bar${r.digits}`, tag: 'rect', role: 'attacker', x: cx - 20, y: base - h, a: { width: 40, height: h } },
        { key: `tried${r.digits}`, tag: 'text', role: 'attacker', x: cx, y: base - h - 8, text: r.triedText, k: `runs.${i}.triedText`, a: { 'text-anchor': 'middle' } },
        { key: `digits${r.digits}`, tag: 'text', role: 'plain', x: cx, y: base + 18, text: r.digits, k: `runs.${i}.digits`, a: { 'text-anchor': 'middle' } },
      ];
    });
    return [
      ...bars,
      { key: 'mult-line', tag: 'line', role: 'public', x: 30, y: 280, a: { x1: 0, y1: 0, x2: 420, y2: 0 } },
      { key: 'mult', tag: 'text', role: 'public', x: 30, y: 268, text: s.products, k: 'products' },
      { key: 'mult-label', tag: 'text', role: 'plain', x: 60, y: 268, text: 'single-digit products to multiply back' },
    ];
  },
  caption(s) {
    return `A ${s.digits}-digit number: ${s.triedText} widths tried.` + ` Multiplying its sides back: ${s.products} single-digit products.`;
  },
  check: {
    label: 'Measure it',
    fields: [{ name: 'digits', label: 'Digits', value: '8' }],
    run(v) {
      const d = Number(v.digits);
      if (!Number.isInteger(d) || d < 2 || d > 12 || d % 2) return 'Use an even number of digits from 2 to 12.';
      const { p, q, n } = semiprime(d);
      const start = performance.now();
      const { tried } = trialDivide(n, 0);
      const ms = (performance.now() - start).toFixed(1);
      return `${tried} widths tried in ${ms} ms on this device.` + ` Multiplying back took ${longMultiply(p, q).products} single-digit products.`;
    },
  },
};

/** A whole number typed by the reader, or null. Capped in length so a long string cannot stall the page. */
function wholeInput(text: string): bigint | null {
  const t = text.trim();
  return /^\d{1,8}$/.test(t) ? BigInt(t) : null;
}

/** On a long walk the first few multiplications show how it goes. After that one stop on the way and the last two are enough. */
export const worthShowing = (count: bigint, total: bigint) => count <= 3n || count === (total + 1n) / 2n || count >= total - 1n;

const CLOCK = { cx: 210, cy: 172, r: 110 };

/** The clock's size, from the trace: how many positions it has. */
function clockSize(n: bigint): El[] {
  return [
    { key: 'clock-n', tag: 'text', role: 'public', x: 20, y: 24, text: n, k: 'n' },
    { key: 'clock-n-label', tag: 'text', role: 'plain', x: 50, y: 24, text: 'positions on the clock' },
  ];
}

/** The clock both loop-related scenes draw: one tick per position, position 0 at the top, clockwise. */
function clock(n: bigint) {
  const { cx, cy, r } = CLOCK;
  const at = (pos: bigint, radius = r) => {
    const turn = (Number(pos) / Number(n)) * 2 * Math.PI;
    return { x: cx + radius * Math.sin(turn), y: cy - radius * Math.cos(turn) };
  };
  const face: El = { key: 'face', tag: 'circle', role: 'plain', x: cx, y: cy, a: { r } };
  const ticks = Array.from({ length: Number(n) }, (_, i): El => ({ key: `t${i}`, tag: 'circle', role: 'plain', ...at(BigInt(i)), a: { r: 1.5 } }));
  return { face, ticks, at };
}

interface KeyStep {
  phase: 'rectangle' | 'trimmed' | 'pair' | 'lock' | 'unlocking';
  p: bigint;
  q: bigint;
  n: bigint;
  phi: bigint;
  e: bigint;
  d: bigint;
  m: bigint;
  count: bigint;
  value: bigint;
  shown: bigint;
  product: bigint;
  rowsOfPhi: bigint;
  over: bigint;
  /** The locked number, 0 until locking has finished. */
  locked: bigint;
  /** Everywhere the hand has been on the current walk. */
  walked: bigint[];
}

export const rsaKeys: Scene<KeyStep> = {
  id: 'rsa-keys',
  title: 'From the rectangle to the two keys',
  intro: ['rsa.keys.goal'],
  notes: ['rsa.multiply.size', 'rsa.keys.padding', 'rsa.keys.notproven'],
  view: [420, 420],
  parts: [
    { title: 'One number from the sides', say: 'rsa.keys.rect' },
    { title: 'Two partners', say: 'rsa.keys.pair' },
    { title: 'Lock', say: 'rsa.keys.clock' },
    { title: 'Open', say: 'rsa.keys.open' },
  ],
  partOf: (s) => ({ rectangle: 0, trimmed: 0, pair: 1, lock: 2, unlocking: 3 })[s.phase],
  trace() {
    const k = keygen(7n, 11n, 7n);
    const m = 2n;
    const base = { p: k.p, q: k.q, n: k.n, phi: k.phi, e: k.e, d: k.d, m, count: 0n, value: 0n, shown: 0n, product: 0n, rowsOfPhi: 0n, over: 0n, locked: 0n, walked: [] as bigint[] };
    const product = k.e * k.d;
    const over = product % k.phi;
    if (over !== 1n) throw new Error('e times d must leave one dot over in rows of phi');
    const steps: KeyStep[] = [
      { ...base, phase: 'rectangle', shown: k.n },
      { ...base, phase: 'trimmed', shown: k.phi },
      { ...base, phase: 'pair', shown: k.phi, product, rowsOfPhi: product / k.phi, over },
    ];
    let value = m;
    let walked: bigint[] = [];
    for (let count = 1n; count <= k.e; count++) {
      if (count > 1n) value = (value * m) % k.n;
      walked = [...walked, value];
      steps.push({ ...base, phase: 'lock', count, value, walked, shown: k.phi, locked: count === k.e ? value : 0n });
    }
    if (value !== encrypt(m, k)) throw new Error('the locked value must equal encrypt(m)');
    const c = value;
    walked = [];
    for (let j = 1n; j <= k.d; j++) {
      value = j === 1n ? c : (value * c) % k.n;
      walked = [...walked, value];
      if (worthShowing(j, k.d)) steps.push({ ...base, phase: 'unlocking', walked, count: j, value, shown: k.phi, locked: c });
    }
    if (value !== m || value !== decrypt(c, k)) throw new Error('the unlocked value must equal m');
    return steps;
  },
  draw(s) {
    return s.phase === 'lock' || s.phase === 'unlocking' ? keysClock(s) : keysGrid(s);
  },
  caption(s, i, all) {
    const skipped = s.count - (all[i - 1]?.phase === s.phase ? all[i - 1].count : 0n);
    switch (s.phase) {
      case 'rectangle':
        return `${s.n} dots: the published count.`;
      case 'trimmed':
        return `Remove one row and one column: ${s.phi} dots remain.`;
      case 'pair':
        return `${s.e} and ${s.d} are partners: ${s.product} dots make ${s.rowsOfPhi} rows of ${s.phi} with ${s.over} over.`;
      case 'lock':
        return s.count === s.e
          ? `After ${s.e} multiplications the hand is at ${s.value}. That is the locked number.`
          : `Locking: multiplied by ${s.m}, ${s.count} of ${s.e} times. The hand is at ${s.value}.`;
      case 'unlocking':
        if (s.count === s.d) return `After ${s.d} multiplications the hand is back at ${s.value}, the message.`;
        if (skipped > 1n) return `${skipped} more of the same: ${s.count} of ${s.d} done. The hand is at ${s.value}.`;
        return `Opening: multiplied by ${s.locked}, ${s.count} of ${s.d} times. The hand is at ${s.value}.`;
    }
  },
  check: {
    label: 'Lock and open',
    fields: [{ name: 'm', label: 'Message', value: '2' }],
    run(v) {
      const k = keygen(7n, 11n, 7n);
      const m = wholeInput(v.m);
      if (m === null || m >= k.n) return `Use a whole number from 0 to ${k.n - 1n}.`;
      const c = encrypt(m, k);
      return `${m} locks to ${c}. Unlocking ${c} gives ${decrypt(c, k)}.`;
    },
  },
};

function keysGrid(s: KeyStep): El[] {
  const p = Number(s.p);
  const q = Number(s.q);
  const trimmed = s.phase !== 'rectangle';
  const dots = Array.from({ length: p * q }, (_, i): El => {
    const plain = trimmed && (i < p || i % p === 0);
    return {
      key: `d${i}`,
      tag: 'circle',
      role: !trimmed ? 'public' : plain ? 'plain' : 'secret',
      x: 24 + (i % p) * 18,
      y: 24 + Math.floor(i / p) * 18,
      a: { r: 6 },
      n: plain ? undefined : 'shown',
    };
  });
  const texts: El[] = [
    { key: 'shown', tag: 'text', role: s.phase === 'rectangle' ? 'public' : 'secret', x: 150, y: 50, text: s.shown, k: 'shown' },
    { key: 'shown-label', tag: 'text', role: 'plain', x: 180, y: 50, text: s.phase === 'rectangle' ? 'dots' : 'dots remain' },
  ];
  if (trimmed) texts.push({ key: 'owner', tag: 'text', role: 'plain', x: 150, y: 72, text: 'kept secret by the owner' });
  if (s.phase === 'pair') {
    texts.push(
      { key: 'e', tag: 'text', role: 'public', x: 150, y: 102, text: s.e, k: 'e' },
      { key: 'e-label', tag: 'text', role: 'plain', x: 180, y: 102, text: 'public number' },
      { key: 'd', tag: 'text', role: 'secret', x: 150, y: 130, text: s.d, k: 'd' },
      { key: 'd-label', tag: 'text', role: 'plain', x: 180, y: 130, text: 'private number' },
      { key: 'over', tag: 'text', role: 'plain', x: 24, y: 240, text: s.over, k: 'over' },
      { key: 'over-label', tag: 'text', role: 'plain', x: 54, y: 240, text: `dot left over in rows of ${s.phi}` },
    );
  }
  return [...dots, ...texts];
}

function keysClock(s: KeyStep): El[] {
  const c = clock(s.n);
  const isLock = s.phase === 'lock';
  const message = s.value === s.m && (isLock ? s.count === 1n : s.count === s.d);
  const role: Role = message ? 'message' : 'public';
  return [
    ...clockSize(s.n),
    ...c.ticks,
    c.face,
    // The walk so far stays drawn, starting from 1. The message and, once made, the locked number keep their marks.
    ...trail([1n, ...s.walked].map((v) => c.at(v)), 'plain', 'count'),
    { key: 'm-mark', tag: 'circle', role: 'message', ...c.at(s.m, CLOCK.r + 14), a: { r: 5 } },
    { key: 'm-tag', tag: 'text', role: 'plain', x: c.at(s.m, CLOCK.r + 14).x + 10, y: c.at(s.m, CLOCK.r + 14).y + 5, text: 'message' },
    ...(s.locked ? [{ key: 'c-mark', tag: 'circle' as const, role: 'public' as const, ...c.at(s.locked, CLOCK.r + 14), a: { r: 5 } }, { key: 'c-tag', tag: 'text' as const, role: 'plain' as const, x: c.at(s.locked, CLOCK.r + 14).x + 10, y: c.at(s.locked, CLOCK.r + 14).y + 5, text: 'locked' }] : []),
    { key: 'hand', tag: 'circle', role, ...c.at(s.value), a: { r: 7 } },
    { key: 'value', tag: 'text', role, x: 40, y: 300, text: s.value, k: 'value' },
    { key: 'value-label', tag: 'text', role: 'plain', x: 70, y: 300, text: 'where the hand is' },
    { key: 'count', tag: 'text', role: 'plain', x: 40, y: 326, text: s.count, k: 'count' },
    { key: 'count-label', tag: 'text', role: 'plain', x: 70, y: 326, text: 'times multiplied' },
    { key: 'limit', tag: 'text', role: isLock ? 'public' : 'secret', x: 40, y: 352, text: isLock ? s.e : s.d, k: isLock ? 'e' : 'd' },
    { key: 'limit-label', tag: 'text', role: 'plain', x: 70, y: 352, text: isLock ? 'public number' : 'private number' },
    { key: 'm', tag: 'text', role: 'message', x: 40, y: 378, text: s.m, k: 'm' },
    { key: 'm-label', tag: 'text', role: 'plain', x: 70, y: 378, text: 'message' },
    ...(s.locked ? [{ key: 'locked', tag: 'text' as const, role: 'public' as const, x: 40, y: 404, text: s.locked, k: 'locked' }, { key: 'locked-label', tag: 'text' as const, role: 'plain' as const, x: 70, y: 404, text: 'locked number, sent' }] : []),
  ];
}

interface LoopStep {
  phase: 'walk' | 'length' | 'half' | 'sides';
  a: bigint;
  n: bigint;
  count: bigint;
  value: bigint;
  visited: bigint;
  /** Everywhere the hand has been, in order, starting from 1. */
  path: bigint[];
  r?: bigint;
  /** Where the hand was halfway round, and the numbers either side of it. */
  half?: bigint;
  below?: bigint;
  above?: bigint;
  sideA?: bigint;
  sideB?: bigint;
}

export const rsaLoop: Scene<LoopStep> = {
  id: 'rsa-loop',
  title: 'The loop a quantum computer finds',
  intro: ['rsa.loop.goal'],
  notes: ['rsa.loop.shor'],
  view: [420, 470],
  parts: [
    { title: 'Walk until back at 1', say: 'rsa.loop.walk' },
    { title: 'From the loop to the sides', say: 'rsa.loop.half' },
  ],
  partOf: (s) => (s.phase === 'walk' ? 0 : 1),
  trace() {
    const n = keygen(7n, 11n, 7n).n;
    const a = 2n;
    const r = loopLength(a, n);
    const steps: LoopStep[] = [];
    const path: bigint[] = [];
    let value = 1n;
    for (let count = 0n; count <= r; count++) {
      if (count > 0n) value = (value * a) % n;
      if (count > 0n && count < r && value === 1n) throw new Error('the walk returned to 1 before the loop length');
      if (count === r && value !== 1n) throw new Error('the walk must return to 1 at the loop length');
      path.push(value);
      if (count === 0n || worthShowing(count, r) || count === 7n) steps.push({ phase: 'walk', a, n, count, value, path: [...path], visited: BigInt(new Set(path).size) });
    }
    const sides = factorsFromLoop(a, r, n);
    if (!sides) throw new Error('this starting number does not give the sides');
    const [sideA, sideB] = sides;
    const half = modpow(a, r / 2n, n);
    const [below, above] = [half - 1n, half + 1n];
    if (half !== path[Number(r / 2n)]) throw new Error('halfway round must be a place the walk went through');
    if (gcd(below, n) !== sideA || gcd(above, n) !== sideB) throw new Error('the numbers either side of halfway must share the two sides');
    const end = { a, n, count: r, path, visited: r, r };
    steps.push({ ...end, phase: 'length', value: 1n });
    steps.push({ ...end, phase: 'half', count: r / 2n, value: half, half });
    steps.push({ ...end, phase: 'sides', count: r / 2n, value: half, half, below, above, sideA, sideB });
    return steps;
  },
  draw(s) {
    const c = clock(s.n);
    const positions = [...new Set(s.path)];
    const walk = trail(s.path.map((v) => c.at(v)), 'attacker');
    const dots = positions.map((pos): El => ({ key: `v${pos}`, tag: 'circle', role: 'attacker', ...c.at(pos, CLOCK.r - 18), a: { r: 3.5 }, n: 'visited' }));
    const texts: El[] = [
      { key: 'value', tag: 'text', role: 'attacker', x: 40, y: 300, text: s.value, k: 'value' },
      { key: 'value-label', tag: 'text', role: 'plain', x: 70, y: 300, text: 'where the hand is' },
      { key: 'count', tag: 'text', role: 'attacker', x: 40, y: 326, text: s.count, k: 'count' },
      { key: 'count-label', tag: 'text', role: 'plain', x: 70, y: 326, text: 'steps walked' },
    ];
    if (s.phase !== 'walk') {
      texts.push(
        { key: 'r', tag: 'text', role: 'attacker', x: 40, y: 352, text: s.r!, k: 'r' },
        { key: 'r-label', tag: 'text', role: 'plain', x: 70, y: 352, text: 'loop length' },
      );
    }
    if (s.half !== undefined) {
      texts.push(
        { key: 'half', tag: 'text', role: 'attacker', x: 40, y: 378, text: s.half, k: 'half' },
        { key: 'half-label', tag: 'text', role: 'plain', x: 70, y: 378, text: 'halfway round, after half the steps' },
      );
    }
    if (s.phase === 'sides') {
      const rows = [
        { key: 'below', value: s.below!, word: 'one below, shares', side: 'sideA', at: s.sideA! },
        { key: 'above', value: s.above!, word: 'one above, shares', side: 'sideB', at: s.sideB! },
      ];
      rows.forEach((r, i) =>
        texts.push(
          { key: r.key, tag: 'text', role: 'attacker', x: 40, y: 404 + 26 * i, text: r.value, k: r.key },
          { key: `${r.key}-label`, tag: 'text', role: 'plain', x: 70, y: 404 + 26 * i, text: r.word },
          { key: r.side, tag: 'text', role: 'ok', x: 240, y: 404 + 26 * i, text: r.at, k: r.side },
          { key: `${r.side}-label`, tag: 'text', role: 'plain', x: 268, y: 404 + 26 * i, text: 'a secret side' },
        ),
      );
    }
    // Sample of a visited position, styled as the visited dots above. It carries no 'visited' count.
    texts.push(
      { key: 'visited-sample', tag: 'circle', role: 'attacker', x: 40, y: 456, a: { r: 3.5 } },
      { key: 'visited-label', tag: 'text', role: 'plain', x: 60, y: 461, text: 'positions already visited' },
    );
    // The hand is drawn last so that it sits on top of the visited dots.
    return [...clockSize(s.n), ...c.ticks, c.face, ...walk, ...dots, ...texts, { key: 'hand', tag: 'circle', role: 'attacker', ...c.at(s.value), a: { r: 9 } }];
  },
  caption(s, i, all) {
    if (s.phase === 'sides') return `${s.below} shares ${s.sideA} with ${s.n}, and ${s.above} shares ${s.sideB}. Those are the secret sides.`;
    if (s.phase === 'half') return `Halfway round, after ${s.count} steps, the hand was at ${s.half}.`;
    if (s.phase === 'length') return `The loop length is ${s.r}. Everything else follows from this one number.`;
    if (s.count === 0n) return 'Start at 1. Nothing multiplied yet.';
    if (s.value === 1n) return `Back at 1 after ${s.count} steps. From here the walk would repeat.`;
    if (s.count - all[i - 1].count > 1n) return `Keep going. After ${s.count} steps the hand is at ${s.value}. Not back at 1 yet.`;
    return `Step ${s.count}: multiplied by ${s.a} again. The hand is at ${s.value}.`;
  },
  check: {
    label: 'Walk the loop',
    fields: [
      { name: 'n', label: 'Number', value: '77' },
      { name: 'a', label: 'Starting number', value: '2' },
    ],
    run(v) {
      const n = wholeInput(v.n);
      if (n === null || n < 3n || n > 1000000n) return 'Use a number from 3 to one million.';
      const a = wholeInput(v.a);
      if (a === null || a < 2n || a >= n) return `Use a starting number from 2 to ${n - 1n}.`;
      const g = gcd(a, n);
      if (g !== 1n) return `${a} and ${n} share the factor ${g}, so it already reveals a side.`;
      const r = loopLength(a, n);
      const sides = factorsFromLoop(a, r, n);
      return sides ? `Loop length ${r}. Sides ${sides[0]} and ${sides[1]}.` : `Loop length ${r}. This starting number does not give the sides. Try another.`;
    },
  },
};
