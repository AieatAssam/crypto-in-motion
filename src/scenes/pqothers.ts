import bench from '../generated/bench.json';
import { decrypt, encrypt, keygen, leftover, sampleToy, weight, xor, type Bits, type HqcParams } from '../crypto/hqc';
import { corner, gridPoints, hashToPoint, toyBound, toyKeygen, toySign, verify, type Basis, type Vec } from '../crypto/falcon';
import type { Ring } from '../crypto/mlkem';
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
/** Grid points are listed with both numbers from -PLOT to PLOT; the plot shows exactly that square. */
const PLOT = 50;

/** One signing run at toy size: the hash, the secret signature and its check, and the attempt with the public steps only. */
function sign(msg: string) {
  const c = hashToPoint(R1, NONCE, enc(msg))[0];
  const g = toySign(K.secret, K.q, c);
  const v = verify(R1, [K.h], [c], [g.s[1]], BOUND);
  if (v.s1[0] !== g.s[0]) throw new Error('the checker must recover the first number of the signature');
  if (g.z.some((z, i) => z !== Math.round(g.counts[i]))) throw new Error('each count must round to the whole number used');
  const b = toySign(K.pub, K.q, c);
  const bv = verify(R1, [K.h], [c], [b.s[1]], BOUND);
  if (bv.s1[0] !== b.s[0]) throw new Error('the checker must recover the first number of the forged pair');
  return { c, g, v, b, bv };
}
const say = (ok: boolean) => (ok ? 'accepted' : 'rejected');
const forged = (ok: boolean) => (ok ? 'forgery accepted' : 'forgery rejected');
const pair = ([a, b]: Vec) => `(${a}, ${b})`;
/** A pair's size in words: each number times itself, added. verify() returns the total. */
const sizeWords = (a: number, b: number) => `${a} times ${a} plus ${b} times ${b}`;

interface FalconStep {
  /** 0 grid, 1 hash, 2 rounding, 3 sign, 4 check, 5 size, 6 forger. Fields hold their full value from the start; the stage decides what is drawn. */
  stage: number;
  h: number;
  grid: Vec[];
  points: number;
  sec: Basis;
  pub: Basis;
  corner: Vec;
  pub0: string;
  pub1: string;
  sec0: string;
  sec1: string;
  bound: number;
  msg: string;
  c: number;
  t1: number;
  t2: number;
  a1: string;
  a2: string;
  z1: number;
  z2: number;
  p1: number;
  p2: number;
  near: string;
  s1: number;
  s2: number;
  check1: number;
  sizeSum: string;
  norm: number;
  verdict: string;
  bp1: number;
  bp2: number;
  bs1: number;
  bs2: number;
  bSizeSum: string;
  bnorm: number;
  bok: boolean;
  bverdict: string;
}

export const pqFalcon: Scene<FalconStep> = {
  id: 'pq-falcon',
  title: 'Signing with short secret steps',
  intro: ['pqothers.status', 'pqfalcon.grid'],
  notes: ['pqfalcon.public-rate', 'pqfalcon.public-real', 'pqfalcon.flat', 'pqfalcon.dims', 'pqfalcon.leak', 'pqfalcon.leak-history', 'pqfalcon.random', 'pqfalcon.collide', 'pqfalcon.size'],
  view: [460, 506],
  parts: [
    { title: 'Two sets of steps', say: 'pqfalcon.bases' },
    { title: 'Sign', say: 'pqfalcon.sign' },
    { title: 'Check', say: 'pqfalcon.verify' },
    { title: 'With the public steps only', say: 'pqfalcon.public' },
  ],
  partOf: (s) => [0, 1, 1, 1, 2, 2, 3][s.stage],
  trace() {
    const { c, g, v, b, bv } = sign(MSG);
    const grid = gridPoints(K.q, K.h, PLOT);
    const run = {
      h: K.h,
      grid,
      points: grid.length,
      sec: K.secret,
      pub: K.pub,
      corner: corner(K.secret),
      pub0: pair(K.pub[0]),
      pub1: pair(K.pub[1]),
      sec0: pair(K.secret[0]),
      sec1: pair(K.secret[1]),
      bound: BOUND,
      msg: MSG,
      c,
      t1: g.target[0],
      t2: g.target[1],
      a1: g.counts[0].toFixed(2),
      a2: g.counts[1].toFixed(2),
      z1: g.z[0],
      z2: g.z[1],
      p1: g.point[0],
      p2: g.point[1],
      near: pair(g.point),
      s1: g.s[0],
      s2: g.s[1],
      check1: v.s1[0],
      sizeSum: sizeWords(v.s1[0], v.s2[0]),
      norm: v.norm,
      verdict: say(v.ok),
      bp1: b.point[0],
      bp2: b.point[1],
      bs1: b.s[0],
      bs2: b.s[1],
      bSizeSum: sizeWords(bv.s1[0], bv.s2[0]),
      bnorm: bv.norm,
      bok: bv.ok,
      bverdict: forged(bv.ok),
    };
    return [0, 1, 2, 3, 4, 5, 6].map((stage) => ({ ...run, stage }));
  },
  draw(s) {
    const [OX, OY, UNIT] = [230, 220, 4];
    const at = ([x, y]: Vec): [number, number] => [OX + UNIT * x, OY - UNIT * y];
    /** An arrow longer than the plot is cut where it leaves the plotted square. */
    const clip = ([x, y]: Vec): Vec => {
      const f = Math.min(1, PLOT / Math.max(Math.abs(x), Math.abs(y)));
      return [x * f, y * f];
    };
    const els: El[] = s.grid.map((p, i): El => {
      const [px, py] = at(p);
      return { key: `pt-${i}`, tag: 'circle', role: 'plain', x: px, y: py, a: { r: 2.5 }, n: 'points' };
    });
    els.push({ key: 'origin', tag: 'circle', role: 'plain', x: OX, y: OY, a: { r: 2 } });
    // Public steps: the long, slanted pair. Labels sit by the drawn end of each arrow.
    const [pa, pb] = [at(clip(s.pub[0])), at(clip(s.pub[1]))];
    els.push(seg('pub-a', 'public', [OX, OY], pa), txt('pub-a-label', pa[0], pa[1] + 16, s.pub0, 'public', 'pub0', 'end'), txt('pub-word-a', pa[0], pa[1] + 30, 'public steps', 'public', undefined, 'end'));
    if (pa[0] !== at(s.pub[0])[0]) els.push(txt('pub-cut', pa[0], pa[1] + 44, 'cut at the edge', 'plain', undefined, 'end'));
    els.push(seg('pub-b', 'public', [OX, OY], pb), txt('pub-b-label', pb[0] - 70, pb[1] - 16, s.pub1, 'public', 'pub1'), txt('pub-word-b', pb[0] - 70, pb[1] - 30, 'public steps', 'public'));
    // Secret steps: the short pair, labelled left of the origin, level with each arrow's end.
    const [sa, sb] = [at(s.sec[0]), at(s.sec[1])];
    els.push(seg('sec-a', 'secret', [OX, OY], sa), txt('sec-a-label', OX - 8, sa[1] + 10, s.sec0, 'secret', 'sec0', 'end'), txt('sec-word-a', OX - 8, sa[1] + 24, 'secret steps', 'secret', undefined, 'end'));
    els.push(seg('sec-b', 'secret', [OX, OY], sb), txt('sec-b-label', OX - 8, sb[1] + 10, s.sec1, 'secret', 'sec1', 'end'), txt('sec-word-b', OX - 8, sb[1] - 4, 'secret steps', 'secret', undefined, 'end'));
    const [tx, ty] = at([s.t1, s.t2]);
    if (s.stage >= 1) {
      els.push({ key: 'target', tag: 'circle', role: 'message', x: tx, y: ty, a: { r: 4 } }, txt('target-label', tx - 8, ty + 20, s.c, 'message', 'c', 'end'), txt('target-word', tx - 8, ty + 34, 'target', 'message', undefined, 'end'));
    }
    if (s.stage >= 2 && s.stage <= 5) {
      const [cx, cy] = at(s.corner);
      els.push({ key: 'sec-box', tag: 'path', role: 'secret', a: { d: `M ${OX} ${OY} L ${sa[0]} ${sa[1]} L ${cx} ${cy} L ${sb[0]} ${sb[1]} Z` } });
      const [px, py] = at([s.p1, s.p2]);
      // The point reached is target minus the signature, so anyone can work it out once the signature is out: plain, not secret.
      els.push({ key: 'near', tag: 'circle', role: 'plain', x: px, y: py, a: { r: 5 } }, txt('near-label', px + 10, py - 4, s.near, 'plain', 'near'), txt('near-word', px + 10, py + 12, 'nearby point'));
      // A plain dot is faint, so the point these steps work on also gets the ink outline.
      els.push({ key: 'cursor-near', tag: 'circle', role: 'plain', x: px, y: py, a: { r: 8 } });
      if (s.stage >= 3) els.push(seg('diff', 'plain', [px, py], [tx, ty]));
    }
    const ROW = [446, 470, 494];
    if (s.stage >= 3 && s.stage <= 5) {
      els.push(txt('s1', 12, ROW[0], s.s1, 'plain', 's1'), txt('s1-word', 40, ROW[0], 'first number, not sent'));
      els.push(txt('s2', 250, ROW[0], s.s2, 'public', 's2'), txt('s2-word', 278, ROW[0], 'second number, sent', 'public'));
    }
    if (s.stage === 4) els.push(txt('check1', 12, ROW[1], s.check1, 'plain', 'check1'), txt('check1-word', 40, ROW[1], 'first number, as the checker works it out'));
    if (s.stage === 5) {
      els.push(txt('size-word', 12, ROW[1], 'size'), txt('size-sum', 56, ROW[1], s.sizeSum, 'plain', 'sizeSum'), txt('size-is', 300, ROW[1], 'is'), txt('norm', 326, ROW[1], s.norm, 'plain', 'norm'));
      els.push(txt('verdict', 250, ROW[2], s.verdict, s.verdict === 'accepted' ? 'ok' : 'fail', 'verdict'));
    }
    if (s.stage >= 5) els.push(txt('bound-word', 12, ROW[2], 'limit'), txt('bound', 56, ROW[2], s.bound, 'plain', 'bound'));
    if (s.stage === 6) {
      const [bx, by] = at([s.bp1, s.bp2]);
      els.push({ key: 'bnear', tag: 'circle', role: 'attacker', x: bx, y: by, a: { r: 6 } }, txt('bnear-word', bx - 8, by - 14, "forger's point", 'attacker', undefined, 'end'));
      els.push(seg('bdiff', 'attacker', [bx, by], [tx, ty]));
      els.push(txt('bs-word', 12, ROW[0], "forger's difference", 'attacker'), txt('bs1', 190, ROW[0], s.bs1, 'attacker', 'bs1'), txt('bs2', 230, ROW[0], s.bs2, 'attacker', 'bs2'));
      els.push(txt('size-word', 12, ROW[1], 'size'), txt('bsize-sum', 56, ROW[1], s.bSizeSum, 'plain', 'bSizeSum'), txt('size-is', 300, ROW[1], 'is'), txt('bnorm', 326, ROW[1], s.bnorm, 'plain', 'bnorm'));
      // The checker is honest, so its rejection is a failed check. A forgery that gets through is the forger's success.
      els.push(txt('bverdict', 250, ROW[2], s.bverdict, s.bok ? 'attacker' : 'fail', 'bverdict'));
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
        return `The signature is the difference (${s.s1}, ${s.s2}). Only ${s.s2} is sent.`;
      case 4:
        return `From ${s.s2} and ${s.h} the checker works out the first number, ${s.check1}.`;
      case 5:
        return `Size is each number times itself, added: ${s.norm}. Limit ${s.bound}: ${s.verdict}.`;
      default:
        return `A forger with public steps only reaches (${s.bp1}, ${s.bp2}): size ${s.bnorm}, ${s.bverdict}.`;
    }
  },
  check: {
    label: 'Sign and check',
    fields: [{ name: 'msg', label: 'Message', value: MSG }],
    run(v) {
      const msg = String(v.msg ?? '');
      if (msg.length < 1 || msg.length > 60) return 'Type a message of 1 to 60 characters.';
      const r = sign(msg);
      return `Hash ${r.c}. Secret steps give (${r.v.s1[0]}, ${r.g.s[1]}), size ${r.v.norm} of ${BOUND}: ${say(r.v.ok)}.` + ` A forger with public steps gives (${r.b.s[0]}, ${r.b.s[1]}), size ${r.bv.norm}: ${forged(r.bv.ok)}.`;
    },
  },
};

// ---------- Scene 2: HQC, switches under flips ----------

const HP: HqcParams = { n: 37, m: 3, mult: 4, w: 2, wr: 2, we: 2 };
const HSEED = 'crypto in motion';
const HMSG = [1, 0, 1, 1];
const onAt = (bits: Bits) => bits.flatMap((b, i) => (b ? [i] : []));

interface HqcStep {
  /** 0 key, 1 pattern, 2 send, 3 take away, 4 vote, 5 result. */
  stage: number;
  h: Bits;
  x: Bits;
  y: Bits;
  s: Bits;
  hOn: number;
  xOn: number;
  yOn: number;
  sOn: number;
  msg: string;
  codeword: Bits;
  /** Switches in one copy of the pattern, and the number of copies. */
  block: number;
  copies: number;
  r1: Bits;
  r2: Bits;
  e: Bits;
  u: Bits;
  uOn: number;
  v: Bits;
  vOn: number;
  uy: Bits;
  uyOn: number;
  received: Bits;
  wrong: number[];
  flips: number;
  sums: number[];
  got: string;
  right: boolean;
  result: string;
}

export const pqHqc: Scene<HqcStep> = {
  id: 'pq-hqc',
  title: 'Hiding four choices under flipped switches',
  intro: ['pqhqc.why'],
  notes: ['pqhqc.fail', 'pqhqc.fail-rate', 'pqhqc.fail-real', 'pqhqc.small', 'pqhqc.choices', 'pqhqc.real', 'pqhqc.chain', 'pqhqc.reduced'],
  view: [460, 380],
  parts: [
    { title: 'Make the key', say: 'pqhqc.key' },
    { title: 'Send four choices', say: 'pqhqc.send' },
    { title: 'Read them back', say: 'pqhqc.open' },
  ],
  partOf: (s) => [0, 1, 1, 2, 2, 2][s.stage],
  trace() {
    const d = sampleToy(HP, HSEED);
    const k = keygen(d.h, d.x, d.y);
    const c = encrypt(HP, k.h, k.s, HMSG, d.r1, d.r2, d.e);
    const o = decrypt(HP, d.y, c.u, c.v);
    const flips = leftover(HP, d.x, d.y, d.r1, d.r2, d.e);
    const diff = xor(o.received, c.codeword);
    if (diff.join('') !== flips.join('')) throw new Error('the received word must be the pattern with the leftover flips');
    const right = o.msg.join('') === HMSG.join('');
    const base = {
      h: k.h,
      x: d.x,
      y: d.y,
      s: k.s,
      hOn: weight(k.h),
      xOn: weight(d.x),
      yOn: weight(d.y),
      sOn: weight(k.s),
      msg: HMSG.join(''),
      codeword: c.codeword,
      block: 2 ** HP.m,
      copies: HP.mult,
      r1: d.r1,
      r2: d.r2,
      e: d.e,
      u: c.u,
      uOn: weight(c.u),
      v: c.v,
      vOn: weight(c.v),
      uy: o.uy,
      uyOn: weight(o.uy),
      received: o.received,
      wrong: onAt(diff),
      flips: weight(flips),
      sums: o.sums,
      got: o.msg.join(''),
      right,
      result: right ? 'right' : 'wrong',
    };
    return [0, 1, 2, 3, 4, 5].map((stage) => ({ ...base, stage }));
  },
  draw(s) {
    const X0 = 30;
    const PITCH = 11;
    const SQ = 9;
    const els: El[] = [];
    /** A row of switches with its label above: on is a filled square, off a flat bar, both at the same place. */
    let y = 20;
    const row = (name: string, text: string, bits: Bits, role: Role, count?: string) => {
      els.push(txt(`lab-${name}`, X0, y, text, role));
      const cy = y + 14;
      // Noise is drawn as an outline, which is too thin to read as a flat bar: its switches that are on are rings on a plain line.
      if (role === 'noise') {
        els.push(seg(`${name}-line`, 'plain', [X0, cy], [X0 + (bits.length - 1) * PITCH + SQ, cy]));
        bits.forEach((b, i) => b && els.push({ key: `${name}-${i}`, tag: 'circle', role, x: X0 + i * PITCH + SQ / 2, y: cy, a: { r: SQ / 2 } }));
        y += 34;
        return;
      }
      bits.forEach((b, i) =>
        els.push({ key: `${name}-${i}`, tag: 'rect', role, x: X0 + i * PITCH, y: b ? cy - SQ / 2 : cy - 1, a: { width: SQ, height: b ? SQ : 2 }, n: count && b ? count : undefined }),
      );
      y += 34;
    };
    const st = s.stage;
    if (st <= 2) row('h', 'public h', s.h, 'public', 'hOn');
    if (st <= 1) row('x', 'secret x', s.x, 'secret', 'xOn');
    if (st <= 1 || st === 3) row('y', 'secret y', s.y, 'secret', 'yOn');
    if (st <= 2) row('s', 'public s', s.s, 'public', 'sOn');
    // The sender's own random switches: shown only on the step that uses them.
    if (st === 2) {
      row('r1', 'sender random r1', s.r1, 'noise');
      row('r2', 'sender random r2', s.r2, 'noise');
      row('e', 'sender random e', s.e, 'noise');
    }
    if (st === 2 || st === 3) {
      row('u', 'sent u', s.u, 'public', 'uOn');
      row('v', 'sent v', s.v, 'public', 'vOn');
    }
    if (st === 3) row('uy', 'u times secret y, taken away from v', s.uy, 'secret', 'uyOn');
    if (st === 0) return els;

    // The pattern, and later what the receiver is left with, as copies under each other so columns line up.
    const GP = 26;
    const GR = 24;
    const GSQ = 10;
    const top = y + 16;
    const grid = (name: string, bits: Bits, x0: number) =>
      bits.forEach((b, i) => {
        const [c, j] = [Math.floor(i / s.block), i % s.block];
        els.push({ key: `${name}-${i}`, tag: 'rect', role: 'message', x: x0 + j * GP, y: top + c * GR + (b ? 0 : GSQ / 2 - 1), a: { width: GSQ, height: b ? GSQ : 2 } });
      });
    const GX1 = 250;
    els.push(txt('lab-cw', X0, y, `pattern sent, ${s.copies} copies`, 'message'));
    grid('cw', s.codeword, X0);
    if (st >= 3) {
      els.push(txt('lab-rec', GX1, y, 'receiver is left with', 'message'));
      grid('rec', s.received, GX1);
      // Each wrong switch gets a small ring below it, in the gap before the next copy.
      s.wrong.forEach((i) => {
        const [c, j] = [Math.floor(i / s.block), i % s.block];
        els.push({ key: `flip-${i}`, tag: 'circle', role: 'noise', x: GX1 + j * GP + GSQ / 2, y: top + c * GR + GSQ + 6, a: { r: 2.5 }, n: 'flips' });
      });
    }
    const below = top + s.copies * GR + 14;
    if (st >= 3) {
      // The key to the rings, on every step that draws them, below whatever else that step adds.
      const ky = below + [0, 30, 82][st - 3];
      els.push({ key: 'flip-key', tag: 'circle', role: 'noise', x: X0 + 4, y: ky - 4, a: { r: 2.5 } }, txt('flip-word', X0 + 14, ky, 'ring under a switch: that switch is wrong', 'noise'));
    }
    if (st >= 4) {
      s.sums.forEach((v, j) => els.push(txt(`sum-${j}`, GX1 + j * GP + GSQ / 2, below + 4, v, 'plain', `sums.${j}`, 'middle')));
      els.push(txt('votes-word', GX1 - 16, below + 4, 'copies on, per column', 'plain', undefined, 'end'));
    }
    if (st === 5) {
      els.push(txt('msg-word', X0, below + 34, 'choices sent'), txt('msg', X0 + 110, below + 34, s.msg, 'message', 'msg'));
      els.push(txt('got-word', GX1, below + 34, 'choices got'), txt('got', GX1 + 100, below + 34, s.got, 'message', 'got'));
      els.push(txt('result', X0, below + 58, s.result, s.right ? 'ok' : 'fail', 'result'), txt('result-word', X0 + 50, below + 58, 'choices got compared with those sent'));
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
  /** The largest size on any step: the full bar width. Fixed across steps so bars keep their length. */
  max: number;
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
      { key: 'mlkem-ek', label: 'ML-KEM-768 public key', family: 'grid', size: 'size.mlkem768.ek' },
      { key: 'mlkem-ct', label: 'ML-KEM-768 ciphertext', family: 'grid', size: 'size.mlkem768.ct' },
    ],
  },
  {
    key: 'falcon',
    bars: [
      { key: 'falcon-pk', label: 'Falcon-512 public key', family: 'grid', size: 'size.falcon512.pk' },
      { key: 'falcon-sig', label: 'Falcon-512 signature, average', family: 'grid', size: 'size.falcon512.sigMean' },
    ],
  },
  {
    key: 'mldsa',
    bars: [
      { key: 'mldsa-pk', label: 'ML-DSA-44 public key', family: 'grid', size: 'size.mldsa44.pk' },
      { key: 'mldsa-sig', label: 'ML-DSA-44 signature', family: 'grid', size: 'size.mldsa44.sig' },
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

/** The longest bar, in view units. Labels sit above the bars so the bars can use the full width. */
const BAR_WIDTH = 380;
const BAR_X = 12;
/** Thinnest bar drawn; a bar that would be thinner is drawn this wide and the picture says so. */
const BAR_MIN = 2;

export const pqFamilies: Scene<FamiliesStep> = {
  id: 'pq-families',
  title: 'Why keep more than one family',
  intro: ['pqfamilies.why', 'pqfamilies.measured'],
  notes: ['pqfamilies.falcon-vary', 'pqfamilies.mlkem', 'pqfamilies.mldsa', 'pqfamilies.falcon', 'pqfamilies.hqc', 'pqfamilies.slhdsa', 'pqhqc.real'],
  view: [470, 420],
  trace() {
    const all = GROUPS.flatMap((g) => g.bars.map((b): Bar => ({ key: b.key, label: b.label, family: b.family, bytes: size(b.size) })));
    const max = Math.max(...all.map((b) => b.bytes));
    let shown = 0;
    return GROUPS.map((g) => {
      shown += g.bars.length;
      return { bars: all.slice(0, shown), count: shown, max };
    });
  },
  draw(s) {
    const els: El[] = [];
    let widened = false;
    s.bars.forEach((b, i) => {
      const y = 22 + i * 34;
      els.push({ key: b.key + '-label', tag: 'text', role: 'plain', x: BAR_X, y, text: `${b.label}, ${b.family} family`, a: { 'font-size': TXT } });
      const scaled = (b.bytes / s.max) * BAR_WIDTH;
      widened ||= scaled < BAR_MIN;
      const w = Math.max(BAR_MIN, scaled);
      els.push({ key: b.key, tag: 'rect', role: 'public', x: BAR_X, y: y + 6, a: { width: w, height: 12 }, n: 'count' });
      els.push(txt(b.key + '-bytes', BAR_X + w + 6, y + 17, b.bytes, 'public', `bars.${i}.bytes`));
    });
    if (widened) els.push(txt('widened', BAR_X, 22 + s.bars.length * 34, 'The shortest bars are widened to show.'));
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
