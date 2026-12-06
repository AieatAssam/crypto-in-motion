import bench from '../generated/bench.json';
import { decrypt, encrypt, keygen, leftover, sampleToy, weight, type HqcParams } from '../crypto/hqc';
import { gridPoints, hashToPoint, toyBound, toyKeygen, toySign, verify } from '../crypto/falcon';
import { centred, type Ring } from '../crypto/mlkem';
import type { El, Role, Scene } from '../engine/scene';

// Shared drawing helpers. Position is always the x and y of an El, so text, circles and lines move the same way.
const TXT = 13;
function txt(key: string, x: number, y: number, text: string | number, role: Role = 'plain', k?: string, anchor?: 'end' | 'middle'): El {
  return { key, tag: 'text', role, x, y, text, k, a: { 'font-size': TXT, ...(anchor ? { 'text-anchor': anchor } : {}) } };
}
function seg(key: string, role: Role, [x1, y1]: [number, number], [x2, y2]: [number, number]): El {
  return { key, tag: 'line', role, a: { x1, y1, x2, y2 } };
}

// ---------- Scene 1: Falcon, one number per slot ----------

const enc = (s: string) => new TextEncoder().encode(s);
const R1: Ring = { n: 1, q: 97 };
const K = toyKeygen(97, 3, 8);
const BOUND = toyBound(K.secret);
const NONCE = new Uint8Array(40);
const MSG = 'pay Alice 5';
const GRID = gridPoints(K.q, K.h, 50);

/** One signing run at toy size: the hash, the secret signature and the attempt with the public basis. */
function sign(msg: string) {
  const c = hashToPoint(R1, NONCE, enc(msg))[0];
  const g = toySign(K.secret, K.q, c);
  const v = verify(R1, [K.h], [c], [g.s[1]], BOUND);
  if (v.s1[0] !== g.s[0]) throw new Error('the checker must recover the first number of the signature');
  const b = toySign(K.pub, K.q, c);
  const bv = verify(R1, [K.h], [c], [b.s[1]], BOUND);
  return { c, g, v, b, bv };
}
const say = (ok: boolean) => (ok ? 'accepted' : 'rejected');

interface FalconStep {
  /** 0 grid, 1 hash, 2 rounding, 3 sign, 4 verify, 5 public basis. Fields hold their full value from the start; the stage decides what is drawn. */
  stage: number;
  q: number;
  h: number;
  pub0: string;
  pub1: string;
  sec0: string;
  sec1: string;
  points: number;
  bound: number;
  msg: string;
  c: number;
  t1: number;
  t2: number;
  near: string;
  a1: string;
  a2: string;
  z1: number;
  z2: number;
  p1: number;
  p2: number;
  s1: number;
  s2: number;
  check1: number;
  norm: number;
  verdict: string;
  bp1: number;
  bp2: number;
  bs1: number;
  bs2: number;
  bnorm: number;
  bverdict: string;
}

export const pqFalcon: Scene<FalconStep> = {
  id: 'pq-falcon',
  title: 'Signing with a short secret basis',
  intro: ['pqothers.status', 'pqfalcon.grid', 'pqfalcon.bases', 'pqfalcon.sign', 'pqfalcon.verify'],
  notes: ['pqfalcon.public', 'pqfalcon.public-rate', 'pqfalcon.public-real', 'pqfalcon.flat', 'pqfalcon.dims', 'pqfalcon.leak', 'pqfalcon.leak-history', 'pqfalcon.random', 'pqfalcon.collide', 'pqfalcon.size'],
  view: [460, 470],
  trace() {
    const { c, g, v, b, bv } = sign(MSG);
    const fixed = {
      q: K.q,
      h: K.h,
      pub0: `(${K.pub[0][0]}, ${K.pub[0][1]})`,
      pub1: `(${K.pub[1][0]}, ${K.pub[1][1]})`,
      sec0: `(${K.secret[0][0]}, ${K.secret[0][1]})`,
      sec1: `(${K.secret[1][0]}, ${K.secret[1][1]})`,
      points: GRID.length,
      bound: BOUND,
      msg: MSG,
    };
    const run = {
      ...fixed,
      c,
      t1: centred(c, K.q),
      t2: 0,
      near: `(${g.point[0]}, ${g.point[1]})`,
      a1: (g.num[0] / g.det).toFixed(2),
      a2: (g.num[1] / g.det).toFixed(2),
      z1: g.z[0],
      z2: g.z[1],
      p1: g.point[0],
      p2: g.point[1],
      s1: g.s[0],
      s2: g.s[1],
      check1: v.s1[0],
      norm: v.norm,
      verdict: say(v.ok),
      bp1: b.point[0],
      bp2: b.point[1],
      bs1: b.s[0],
      bs2: b.s[1],
      bnorm: bv.norm,
      bverdict: say(bv.ok),
    };
    return [0, 1, 2, 3, 4, 5].map((stage) => ({ ...run, stage }));
  },
  draw(s) {
    const at = (x: number, y: number): [number, number] => [230 + 4 * x, 220 - 4 * y];
    const els: El[] = GRID.map(([x, y], i): El => {
      const [px, py] = at(x, y);
      return { key: `pt-${i}`, tag: 'circle', role: 'plain', x: px, y: py, a: { r: 2.5 }, n: 'points' };
    });
    els.push({ key: 'origin', tag: 'circle', role: 'plain', x: 230, y: 220, a: { r: 2 } });
    // Public basis: the long, slanted pair. The first arrow runs off the plot, so it is cut at the edge.
    els.push(seg('pub-a', 'public', at(0, 0), [430, 220]), txt('pub-a-label', 352, 236, s.pub0, 'public', 'pub0'), txt('pub-word-a', 352, 250, 'public steps', 'public'));
    els.push(seg('pub-b', 'public', at(0, 0), at(-35, 1)), txt('pub-b-label', 20, 200, s.pub1, 'public', 'pub1'), txt('pub-word-b', 20, 186, 'public steps', 'public'));
    // Secret basis: the short pair.
    els.push(seg('sec-a', 'secret', at(0, 0), at(8, -3)), txt('sec-a-label', 222, 242, s.sec0, 'secret', 'sec0', 'end'));
    els.push(seg('sec-b', 'secret', at(0, 0), at(3, 11)), txt('sec-b-label', 222, 160, s.sec1, 'secret', 'sec1', 'end'));
    els.push(txt('sec-word', 150, 300, 'secret steps', 'secret'));
    if (s.stage >= 1) {
      const [tx, ty] = at(s.t1, s.t2);
      els.push({ key: 'target', tag: 'circle', role: 'message', x: tx, y: ty, a: { r: 4 } }, txt('target-label', tx - 8, ty + 20, s.c, 'message', 'c', 'end'), txt('target-word', tx - 8, ty + 34, 'target', 'message', undefined, 'end'));
    }
    if (s.stage >= 2) {
      const [sx, sy] = at(0, 0);
      const [ax, ay] = at(8, -3);
      const [bx, by] = at(3, 11);
      const [cx, cy] = at(11, 8);
      els.push({ key: 'sec-box', tag: 'path', role: 'secret', a: { d: `M ${sx} ${sy} L ${ax} ${ay} L ${cx} ${cy} L ${bx} ${by} Z` } });
    }
    if (s.stage >= 2 && s.stage <= 4) {
      const [px, py] = at(s.p1, s.p2);
      els.push({ key: 'near', tag: 'circle', role: 'secret', x: px, y: py, a: { r: 4 } }, txt('near-label', px + 10, py - 4, s.near, 'secret', 'near'), txt('near-word', px + 10, py + 12, 'nearby point', 'secret'));
    }
    if (s.stage >= 3 && s.stage <= 4) {
      const [tx, ty] = at(s.t1, s.t2);
      const [px, py] = at(s.p1, s.p2);
      els.push(seg('diff', 'public', [px, py], [tx, ty]));
      els.push(txt('s1', 12, 440, s.s1, 'secret', 's1'), txt('s1-word', 40, 440, 'signature, first number'));
      els.push(txt('s2', 240, 440, s.s2, 'public', 's2'), txt('s2-word', 268, 440, 'second number'));
    }
    if (s.stage >= 4) els.push(txt('bound', 130, 462, s.bound, 'plain', 'bound'), txt('bound-word', 160, 462, 'limit'));
    if (s.stage === 4) {
      els.push(txt('norm', 12, 462, s.norm, 'ok', 'norm'), txt('norm-word', 40, 462, 'size'));
      els.push(txt('verdict', 250, 462, s.verdict, s.verdict === 'accepted' ? 'ok' : 'fail', 'verdict'));
    }
    if (s.stage === 5) {
      const [bx, by] = at(s.bp1, s.bp2);
      const [tx, ty] = at(s.t1, s.t2);
      els.push({ key: 'bnear', tag: 'circle', role: 'attacker', x: bx, y: by, a: { r: 6 } });
      els.push(seg('bdiff', 'attacker', [bx, by], [tx, ty]));
      els.push(txt('bnorm', 12, 462, s.bnorm, 'fail', 'bnorm'), txt('bnorm-word', 40, 462, 'size'));
      els.push(txt('bverdict', 250, 462, s.bverdict, s.bverdict === 'accepted' ? 'ok' : 'fail', 'bverdict'));
    }
    return els;
  },
  caption(s) {
    switch (s.stage) {
      case 0:
        return `Each dot is a pair where first plus ${s.h} times second lands on 0.`;
      case 1:
        return `The message ${s.msg} hashes to ${s.c}, so the target is (${s.t1}, ${s.t2}).`;
      case 2:
        return `In secret steps the target is ${s.a1} and ${s.a2}; rounded, ${s.z1} and ${s.z2}.`;
      case 3:
        return `The signature is the difference (${s.s1}, ${s.s2}). Only ${s.s2} is sent, with the nonce.`;
      case 4:
        return `From ${s.s2} and ${s.h} the checker gets ${s.check1}. Size ${s.norm} is within ${s.bound}: ${s.verdict}.`;
      default:
        return `Public steps only reach (${s.bp1}, ${s.bp2}). The difference is the hash, size ${s.bnorm}: ${s.bverdict}.`;
    }
  },
  check: {
    label: 'Sign and check',
    fields: [{ name: 'msg', label: 'Message', value: MSG }],
    run(v) {
      const msg = String(v.msg ?? '');
      if (msg.length < 1 || msg.length > 60) return 'Type a message of 1 to 60 characters.';
      const r = sign(msg);
      return `Hash ${r.c}. Secret steps give (${r.v.s1[0]}, ${r.g.s[1]}), size ${r.v.norm} of ${BOUND}: ${say(r.v.ok)}.` + ` Public steps give (${r.b.s[0]}, 0), size ${r.bv.norm}: ${say(r.bv.ok)}.`;
    },
  },
};

// ---------- Scene 2: HQC, switches under flips ----------

const HP: HqcParams = { n: 37, m: 3, mult: 4, w: 2, wr: 2, we: 2 };
const HSEED = 'crypto in motion';
const HMSG = [1, 0, 1, 1];
const ON = (bits: number[]) => bits.reduce((s, b) => s + b, 0);

interface HqcStep {
  stage: number;
  n: number;
  h: number[];
  x: number[];
  y: number[];
  s: number[];
  hOn: number;
  xOn: number;
  yOn: number;
  sOn: number;
  msg: string;
  codeword: number[];
  /** Switches in one copy of the code word, and the number of copies. */
  block: number;
  copies: number;
  r1: number[];
  r2: number[];
  e: number[];
  u: number[];
  uOn: number;
  v: number[];
  vOn: number;
  uy: number[];
  uyOn: number;
  received: number[];
  wrong: number[];
  flips: number;
  sums: number[];
  scores: number[];
  peak: number;
  got: string;
  right: boolean;
  result: string;
}

export const pqHqc: Scene<HqcStep> = {
  id: 'pq-hqc',
  title: 'Hiding four choices under flipped switches',
  intro: ['pqhqc.why', 'pqhqc.key', 'pqhqc.send', 'pqhqc.open'],
  notes: ['pqhqc.fail', 'pqhqc.fail-rate', 'pqhqc.fail-real', 'pqhqc.small', 'pqhqc.choices', 'pqhqc.real', 'pqhqc.reduced'],
  view: [470, 440],
  trace() {
    const d = sampleToy(HP, HSEED);
    const k = keygen(d.h, d.x, d.y);
    const c = encrypt(HP, k.h, k.s, HMSG, d.r1, d.r2, d.e);
    const o = decrypt(HP, d.y, c.u, c.v);
    const flips = leftover(HP, d.x, d.y, d.r1, d.r2, d.e);
    const wrong = o.received.flatMap((bit, i) => (bit !== c.codeword[i] ? [i] : []));
    if (wrong.length !== weight(flips) || wrong.some((i) => flips[i] !== 1)) throw new Error('the received word must be the codeword with the leftover flips');
    const right = o.msg.join('') === HMSG.join('');
    const base = {
      n: HP.n,
      h: k.h,
      x: d.x,
      y: d.y,
      s: k.s,
      hOn: ON(k.h),
      xOn: ON(d.x),
      yOn: ON(d.y),
      sOn: ON(k.s),
      msg: HMSG.join(''),
      codeword: c.codeword,
      block: 2 ** HP.m,
      copies: HP.mult,
      r1: d.r1,
      r2: d.r2,
      e: d.e,
      u: c.u,
      uOn: ON(c.u),
      v: c.v,
      vOn: ON(c.v),
      uy: o.uy,
      uyOn: ON(o.uy),
      received: o.received,
      wrong,
      flips: weight(flips),
      sums: o.sums,
      scores: o.scores,
      peak: o.peak,
      got: o.msg.join(''),
      right,
      result: right ? 'right' : 'wrong',
    };
    return [0, 1, 2, 3, 4, 5].map((stage) => ({ ...base, stage }));
  },
  draw(s) {
    const X0 = 40;
    const PITCH = 10;
    const els: El[] = [];
    /** A row of switches: on is a filled square, off a flat bar, both at the same place. */
    const row = (prefix: string, bits: number[], cy: number, role: Role, count?: string, small = false): El[] =>
      bits.map((b, i): El => {
        const w = small ? 5 : 8;
        return { key: `${prefix}-${i}`, tag: 'rect', role, x: X0 + i * PITCH, y: b ? cy - w / 2 : cy - 1, a: { width: w, height: b ? w : small ? 1 : 2 }, n: count && b ? count : undefined };
      });
    const label = (key: string, y: number, text: string, role: Role = 'plain') => txt(key, X0, y, text, role);
    els.push(label('lab-h', 14, 'public h'), ...row('h', s.h, 30, 'public', 'hOn'));
    els.push(label('lab-x', 48, 'secret x'), ...row('x', s.x, 64, 'secret'));
    els.push(label('lab-y', 82, 'secret y'), ...row('y', s.y, 98, 'secret'));
    els.push(label('lab-s', 116, 'public s'), ...row('s', s.s, 132, 'public', 'sOn'));
    if (s.stage >= 1) {
      els.push(label('lab-cw', 154, 'four copies', 'message'));
      s.codeword.forEach((b, i) => {
        const c = Math.floor(i / 8);
        const j = i % 8;
        els.push({ key: `cw-${c}-${j}`, tag: 'rect', role: 'message', x: X0 + j * PITCH, y: 172 + c * 12 - (b ? 4 : 1), a: { width: 8, height: b ? 8 : 2 } });
      });
    }
    if (s.stage >= 2) {
      els.push(label('lab-u', 224, 'sent u', 'public'), ...row('u', s.u, 240, 'public', 'uOn'));
      els.push(label('lab-v', 258, 'sent v', 'public'), ...row('v', s.v, 274, 'public', 'vOn'));
    }
    // The sender's own random switches: shown while they are being added, at step 2 only.
    if (s.stage === 2) {
      els.push(label('lab-r1', 296, 'random r1', 'noise'), ...row('r1', s.r1, 308, 'noise', undefined, true));
      els.push(label('lab-r2', 322, 'random r2', 'noise'), ...row('r2', s.r2, 334, 'noise', undefined, true));
      els.push(label('lab-e', 348, 'random error e', 'noise'), ...row('e', s.e, 360, 'noise', undefined, true));
    }
    if (s.stage >= 3) {
      els.push(label('lab-uy', 296, 'removed u times y'), ...row('uy', s.uy, 308, 'plain', 'uyOn'));
      els.push(label('lab-rec', 322, 'received, flips marked'), ...row('rec', s.received, 334, 'message'));
      s.wrong.forEach((i) => els.push({ key: `flip-${i}`, tag: 'rect', role: 'noise', x: X0 + i * PITCH, y: 334 - 4, a: { width: 8, height: 8 }, n: 'flips' }));
    }
    if (s.stage >= 4) {
      s.sums.forEach((v, j) => els.push(txt(`sum-${j}`, X0 + j * PITCH, 366, v, 'plain', `sums.${j}`)));
      els.push(txt('votes-word', 130, 366, 'copies on, out of four'));
    }
    if (s.stage === 5) {
      els.push(txt('msg-word', X0, 400, 'sent'), txt('msg', 90, 400, s.msg, 'message', 'msg'));
      els.push(txt('got-word', 160, 400, 'got'), txt('got', 210, 400, s.got, s.right ? 'ok' : 'fail', 'got'));
      els.push(txt('result', X0, 426, s.result, s.right ? 'ok' : 'fail', 'result'), txt('result-word', 110, 426, 'the closest pattern to the received word'));
    }
    return els;
  },
  caption(s) {
    switch (s.stage) {
      case 0:
        return `Public h has ${s.hOn} switches on. Secret x and y have ${s.xOn} and ${s.yOn}.`;
      case 1:
        return `The choices ${s.msg} become ${s.block} switches, written ${s.copies} times: ${s.codeword.length} in all.`;
      case 2:
        return `The sent rows u and v have ${s.uOn} and ${s.vOn} switches on.`;
      case 3:
        return `Taking away u times y leaves the pattern with ${s.flips} switches wrong.`;
      case 4:
        return `Copies on in each column: ${s.sums.join(', ')}.`;
      default:
        return `The closest pattern is ${s.got}, the choices sent: ${s.result}.`;
    }
  },
  check: {
    label: 'Send and open',
    fields: [
      { name: 'seed', label: 'Seed text', value: HSEED },
      { name: 'extra', label: 'Extra error switches', value: '0' },
    ],
    run(v) {
      const seed = String(v.seed ?? '');
      const extra = String(v.extra ?? '').trim();
      if (seed.length < 1 || seed.length > 40 || !/^\d{1,2}$/.test(extra) || Number(extra) > 20) return 'Use a seed of 1 to 40 characters and 0 to 20 extra switches.';
      const Q = { ...HP, we: HP.we + Number(extra) };
      const d = sampleToy(Q, seed);
      const k = keygen(d.h, d.x, d.y);
      const c = encrypt(Q, k.h, k.s, HMSG, d.r1, d.r2, d.e);
      const o = decrypt(Q, d.y, c.u, c.v);
      const f = weight(leftover(Q, d.x, d.y, d.r1, d.r2, d.e));
      const got = o.msg.join('');
      const result = got === HMSG.join('') ? 'right' : 'wrong';
      return `${f} switches came out wrong. Sent ${HMSG.join('')}, got ${got}: ${result}.`;
    },
  },
};

// ---------- Scene 3: the families, measured ----------

interface Bar {
  key: string;
  label: string;
  family: string;
  bytes: number;
}
interface FamiliesStep {
  bars: Bar[];
  count: number;
  newest: string;
  newestBytes: number;
}

/** Sizes from the benchmark. Every key the bars use must be there, so a missing one stops the page. */
function size(key: string): number {
  const v = (bench as Record<string, string | number>)[key];
  if (v === undefined) throw new Error(`no benchmark size "${key}"; run npm run bench`);
  return Number(v);
}

/** A bar before its size is read: the size is the benchmark key. */
interface Source {
  key: string;
  label: string;
  family: string;
  size: string;
}
/** Bars in the order the chapter adds them: one group per step. */
const GROUPS: { key: string; bars: Source[] }[] = [
  {
    key: 'curves',
    bars: [
      { key: 'x25519-pk', label: 'X25519 public key', family: 'curve', size: 'size.x25519.pk' },
      { key: 'ed25519-pk', label: 'Ed25519 public key', family: 'curve', size: 'size.ed25519.pk' },
      { key: 'ed25519-sig', label: 'Ed25519 signature', family: 'curve', size: 'size.ed25519.sig' },
    ],
  },
  {
    key: 'mlkem',
    bars: [
      { key: 'mlkem-ek', label: 'ML-KEM-768 public key', family: 'lattice', size: 'size.mlkem768.ek' },
      { key: 'mlkem-ct', label: 'ML-KEM-768 ciphertext', family: 'lattice', size: 'size.mlkem768.ct' },
    ],
  },
  {
    key: 'falcon',
    bars: [
      { key: 'falcon-pk', label: 'Falcon-512 public key', family: 'lattice', size: 'size.falcon512.pk' },
      { key: 'falcon-sig', label: 'Falcon-512 signature, average', family: 'lattice', size: 'size.falcon512.sigMean' },
    ],
  },
  {
    key: 'mldsa',
    bars: [
      { key: 'mldsa-pk', label: 'ML-DSA-44 public key', family: 'lattice', size: 'size.mldsa44.pk' },
      { key: 'mldsa-sig', label: 'ML-DSA-44 signature', family: 'lattice', size: 'size.mldsa44.sig' },
    ],
  },
  {
    key: 'slhdsa',
    bars: [
      { key: 'slh-pk', label: 'SLH-DSA-SHA2-128s public key', family: 'hash', size: 'size.slhdsa128s.pk' },
      { key: 'slh-sig', label: 'SLH-DSA-SHA2-128s signature', family: 'hash', size: 'size.slhdsa128s.sig' },
    ],
  },
];

const BAR_MAX = 7856;
/** The longest bar. Narrower than the spec's 260 so that label, bar and byte count all fit in the 470 view. */
const BAR_WIDTH = 110;
const BAR_X = 300;

export const pqFamilies: Scene<FamiliesStep> = {
  id: 'pq-families',
  title: 'Why keep more than one family',
  intro: ['pqfamilies.why', 'pqfamilies.measured'],
  notes: ['pqfamilies.falcon-vary', 'pqfamilies.mlkem', 'pqfamilies.mldsa', 'pqfamilies.falcon', 'pqfamilies.hqc', 'pqfamilies.slhdsa', 'pqhqc.real'],
  view: [470, 420],
  trace() {
    const bars: Bar[] = [];
    return GROUPS.map((g) => {
      for (const b of g.bars) bars.push({ key: b.key, label: b.label, family: b.family, bytes: size(b.size) });
      const newest = g.bars.reduce((a, b) => (size(b.size) > size(a.size) ? b : a));
      return { bars: [...bars], count: bars.length, newest: newest.label, newestBytes: size(newest.size) };
    });
  },
  draw(s) {
    const els: El[] = [];
    s.bars.forEach((b, i) => {
      const y = 40 + i * 30;
      // Labels are set smaller than the rest of the page so the longest one ends before the bars start.
      els.push({ key: b.key + '-label', tag: 'text', role: 'plain', x: 12, y, text: `${b.label} (${b.family})`, a: { 'font-size': 12 } });
      const w = Math.max(2, (b.bytes / BAR_MAX) * BAR_WIDTH);
      els.push({ key: b.key, tag: 'rect', role: 'public', x: BAR_X, y: y - 11, a: { width: w, height: 14 }, n: 'count' });
      els.push(txt(b.key + '-bytes', BAR_X + w + 8, y, b.bytes, 'public', `bars.${i}.bytes`));
    });
    return els;
  },
  caption(s) {
    // Bar indexes follow GROUPS: 0 to 2 curves, 3 and 4 ML-KEM, 5 and 6 Falcon, 7 and 8 ML-DSA, 9 and 10 SLH-DSA.
    const b = s.bars;
    switch (s.count) {
      case 3:
        return `Today's curve keys are ${b[0].bytes} bytes and an Ed25519 signature is ${b[2].bytes}.`;
      case 5:
        return `ML-KEM-768 sends a ${b[3].bytes}-byte key and a ${b[4].bytes}-byte ciphertext.`;
      case 7:
        return `Falcon-512: an ${b[5].bytes}-byte key, signatures averaging ${b[6].bytes} bytes.`;
      case 9:
        return `ML-DSA-44: a ${b[7].bytes}-byte key and a ${b[8].bytes}-byte signature.`;
      default:
        return `SLH-DSA rests on hashing only: a ${b[9].bytes}-byte key, a ${b[10].bytes}-byte signature.`;
    }
  },
  check: {
    label: 'Add up a chain',
    fields: [{ name: 'count', label: 'Signatures and keys in a chain', value: '3' }],
    run(v) {
      const n = Number(String(v.count ?? '').trim());
      if (!Number.isInteger(n) || n < 1 || n > 100) return 'Use a whole number from 1 to 100.';
      const pair = (sig: string, pk: string) => n * (size(sig) + size(pk));
      const ed = pair('size.ed25519.sig', 'size.ed25519.pk');
      const fa = pair('size.falcon512.sigMean', 'size.falcon512.pk');
      const ml = pair('size.mldsa44.sig', 'size.mldsa44.pk');
      const sl = pair('size.slhdsa128s.sig', 'size.slhdsa128s.pk');
      return `${n} signatures and ${n} public keys:` + ` Ed25519 ${ed} bytes, Falcon-512 ${fa}, ML-DSA-44 ${ml}, SLH-DSA ${sl}.`;
    },
  },
};
