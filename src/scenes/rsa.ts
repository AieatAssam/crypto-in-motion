import { isPrime, keygen, longMultiply, semiprime, trialDivide } from '../crypto/rsa';
import { type El, type Scene } from '../engine/scene';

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
      { key: 'p', tag: 'text', role: 'secret', x: 200, y: 60, text: s.p, k: 'p' },
      { key: 'p-label', tag: 'text', role: 'plain', x: 230, y: 60, text: 'wide' },
      { key: 'rows', tag: 'text', role: 'secret', x: 200, y: 110, text: s.rows, k: 'rows' },
      { key: 'rows-label', tag: 'text', role: 'plain', x: 230, y: 110, text: 'rows so far' },
      { key: 'dots', tag: 'text', role, x: 200, y: 170, text: s.dots, k: 'dots' },
      { key: 'dots-label', tag: 'text', role: 'plain', x: 230, y: 170, text: 'dots in all' },
    ];
  },
  caption(s) {
    return s.done
      ? `${s.dots} dots. The count is published. The two sides stay secret.`
      : `${s.p} dots wide, ${s.rows} rows so far: ${s.dots} dots.`;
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
