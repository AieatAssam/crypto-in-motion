import { keygen } from '../crypto/rsa';
import { ED25519, TOY, TOY_ED, checkChain, ecdsaFingerprint, ecdsaSign, ecdsaVerify, edKey, edSign, edVerify, issueCert, rsaCheck, rsaSign, rsaToyFingerprint, walkHops, type Hop, type ToyCert, type LinkCheck } from '../crypto/signatures';
import { addPoints, lift, times, type Point } from '../crypto/trust';
import { worthShowing } from './rsa';
import { trail, type El, type Role, type Scene } from '../engine/scene';

const MSG = 'Pay Bob 50';
const MSG2 = 'Pay Bob 500';
const utf8 = (s: string) => new TextEncoder().encode(s);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (s: string) => Uint8Array.from(s.match(/../g)!.map((x) => parseInt(x, 16)));

const txt = (key: string, x: number, y: number, text: string | number | bigint, role: Role = 'plain', k?: string, anchor = 'start'): El => ({ key, tag: 'text', role, x, y, text, k, a: { 'font-size': 14, 'text-anchor': anchor } });
const dot = (key: string, x: number, y: number, r: number, role: Role, n?: string): El => ({ key, tag: 'circle', role, x, y, a: { r }, n });
const seg = (key: string, from: { x: number; y: number }, to: { x: number; y: number }, role: Role, n?: string): El => ({ key, tag: 'line', role, x: from.x, y: from.y, a: { x1: 0, y1: 0, x2: to.x - from.x, y2: to.y - from.y }, n });
const diamond = (key: string, at: { x: number; y: number }, r: number, role: Role): El => ({ key, tag: 'path', role, x: at.x, y: at.y, a: { d: `M0 ${-r}L${r} 0L0 ${r}L${-r} 0Z` } });
const real = (e: El): El => ({ ...e, real: true });
/** Long values are read in the view, so any input too long is refused before it reaches the crypto code. */
const tooLong = (s: string) => (s.length > 200 ? 'Use messages up to 200 characters.' : null);
const need = (p: Point, what: string): [bigint, bigint] => {
  if (!p) throw new Error(`${what} must not be the point at infinity`);
  return p;
};

// ---------- 1. sig-rsa ----------

const RING = { cx: 110, cy: 150, r: 85 };
const onRing = (pos: bigint, size: bigint, r = RING.r) => {
  const turn = (Number(pos) / Number(size)) * 2 * Math.PI;
  return { x: RING.cx + r * Math.sin(turn), y: RING.cy - r * Math.cos(turn) };
};

interface RsaSigStep {
  phase: 'message' | 'sign' | 'send' | 'check' | 'tamper';
  /** Multiplications done so far in the current walk, and where the hand is. */
  count: bigint | null;
  value: bigint;
  msg: string;
  msg2: string;
  z: bigint;
  z2: bigint;
  d: bigint;
  e: bigint;
  size: bigint;
  /** Known once signing has finished. */
  sig: bigint | null;
  /** Known once checking has finished. */
  back: bigint | null;
  ok: boolean | null;
  /** Everywhere the hand has been on the current walk. */
  walked: bigint[];
}

export const sigRsa: Scene<RsaSigStep> = {
  id: 'sig-rsa',
  title: 'Signing with the private number',
  intro: ['sig.rsa.reverse'],
  notes: ['sig.rsa.toy', 'sig.rsa.pss', 'sig.rsa.pss-test'],
  view: [480, 330],
  parts: [
    { title: 'Fingerprint', say: 'sig.rsa.fingerprint' },
    { title: 'Sign', say: 'sig.rsa.sign' },
    { title: 'Check', say: 'sig.rsa.check' },
    { title: 'Change the message', say: 'sig.rsa.tamper' },
  ],
  partOf: (s) => ({ message: 0, sign: 1, send: 2, check: 2, tamper: 3 })[s.phase],
  trace() {
    const k = keygen(7n, 11n, 7n);
    const z = rsaToyFingerprint(utf8(MSG), k.n);
    const z2 = rsaToyFingerprint(utf8(MSG2), k.n);
    const base = { msg: MSG, msg2: MSG2, z, z2, d: k.d, e: k.e, size: k.n, walked: [] as bigint[] };
    let walked: bigint[] = [];
    const steps: RsaSigStep[] = [{ ...base, phase: 'message', count: null, value: z, sig: null, back: null, ok: null }];
    // Signing: start at one and multiply by the fingerprint, one multiplication per step, the private number of times.
    let value = z;
    for (let count = 1n; count <= k.d; count++) {
      if (count > 1n) value = (value * z) % k.n;
      walked = [...walked, value];
      if (worthShowing(count, k.d)) steps.push({ ...base, walked, phase: 'sign', count, value, sig: count === k.d ? value : null, back: null, ok: null });
    }
    const sig = value;
    if (sig !== rsaSign(z, k)) throw new Error('the walk must end on rsaSign');
    steps.push({ ...base, phase: 'send', count: null, value: sig, sig, back: null, ok: null });
    // Checking: multiply the signature by itself the public number of times.
    walked = [];
    for (let count = 1n; count <= k.e; count++) {
      value = count === 1n ? sig : (value * sig) % k.n;
      const done = count === k.e;
      walked = [...walked, value];
      steps.push({ ...base, walked, phase: 'check', count, value, sig, back: done ? value : null, ok: done ? value === z : null });
    }
    const back = value;
    if (back !== rsaCheck(sig, k) || back !== z) throw new Error('checking must bring back the fingerprint');
    if (back === z2) throw new Error('the changed message must not check');
    steps.push({ ...base, phase: 'tamper', count: null, value: back, sig, back, ok: back === z2 });
    return steps;
  },
  draw(s) {
    const ticks = Array.from({ length: Number(s.size) }, (_, p): El => dot(`pos${p}`, onRing(BigInt(p), s.size).x, onRing(BigInt(p), s.size).y, 1.5, 'plain', 'size'));
    const mark = (key: string, p: bigint, role: Role, r = 6): El => ({ key, tag: 'circle', role, ...onRing(p, s.size), a: { r } });
    const tamper = s.phase === 'tamper';
    const checked = s.phase === 'check' && s.ok !== null;
    const els: El[] = [{ key: 'rim', tag: 'circle', role: 'plain', x: RING.cx, y: RING.cy, a: { r: RING.r } }, ...ticks];
    // The current walk stays drawn, starting from 1.
    if (s.walked.length) els.push(...trail([1n, ...s.walked].map((v) => onRing(v, s.size)), s.phase === 'sign' ? 'secret' : 'public', 'count'));
    els.push(mark(tamper ? 'fp2' : 'fp', tamper ? s.z2 : s.z, 'message'));
    if (s.sig !== null) els.push(mark('sig-dot', s.sig, 'public'));
    // The landing point takes the outcome colour only at the step where the check is made.
    if (checked) els.push(mark('landed', s.value, s.ok ? 'ok' : 'fail', 7));
    if (tamper) els.push(mark('landed', s.value, s.ok ? 'ok' : 'fail', 7));
    els.push({ key: 'cursor', tag: 'circle', role: 'plain', ...onRing(s.value, s.size), a: { r: 11 } });

    const X = 214;
    const L = 244;
    els.push(txt('msg-text', X, 30, tamper ? s.msg2 : s.msg, 'message', tamper ? 'msg2' : 'msg'), txt('msg-label', 316, 30, tamper ? 'changed message' : 'message'));
    els.push(tamper ? txt('z2', X, 54, s.z2, 'message', 'z2') : txt('z', X, 54, s.z, 'message', 'z'), txt('fp-label', L, 54, 'fingerprint'));
    if (s.sig !== null) els.push(txt('sig', X, 78, s.sig, 'public', 'sig'), txt('sig-label', L, 78, 'signature'));
    if (s.phase === 'sign') els.push(txt('d', X, 102, s.d, 'secret', 'd'), txt('d-label', L, 102, 'private number'));
    if (s.phase === 'check' || tamper) els.push(txt('e', X, 102, s.e, 'public', 'e'), txt('e-label', L, 102, 'public number'));
    if (s.count !== null) els.push(txt('count', X, 126, s.count, 'plain', 'count'), txt('count-label', L, 126, 'multiplications done'));
    els.push(txt('value', X, 150, s.value, 'plain', 'value'), txt('value-label', L, 150, 'the hand is here'));
    if (checked) els.push(txt('verdict', X, 180, 'lands on the fingerprint: good', s.ok ? 'ok' : 'fail'));
    if (tamper) els.push(txt('verdict', X, 180, 'not this fingerprint: no match', s.ok ? 'ok' : 'fail'));
    els.push(txt('key-hand', 20, 268, 'ringed: the hand'), dot('key-fp', 26, 288, 6, 'message'), txt('key-fp-label', 40, 293, 'fingerprint'));
    if (s.sig !== null) els.push(dot('key-sig', 170, 288, 6, 'public'), txt('key-sig-label', 184, 293, 'signature'));
    if (s.sig !== null) els.push(real(txt('real-sign', 20, 318, `${s.z}^${s.d} mod ${s.size} = ${s.sig}`)));
    if (s.back !== null) els.push(real(txt('real-check', 250, 318, `${s.sig}^${s.e} mod ${s.size} = ${s.back}`)));
    return els;
  },
  caption(s, i, all) {
    if (s.phase === 'message') return `The message has fingerprint ${s.z}. The owner signs that number.`;
    if (s.phase === 'sign' && s.count === s.d) return `After ${s.d} multiplications the hand is at ${s.sig}: the signature.`;
    const skipped = s.count === null ? 0n : s.count - (all[i - 1].count ?? 0n);
    if (s.phase === 'sign' && skipped > 1n) return `${skipped} more of the same: ${s.count} of ${s.d} done. The hand is at ${s.value}.`;
    if (s.phase === 'sign') return `Signing: multiplied by ${s.z}, ${s.count} of ${s.d} times. The hand is at ${s.value}.`;
    if (s.phase === 'send') return 'The message and the signature are now public. Anyone can read both.';
    if (s.phase === 'check' && s.ok !== null) return `After ${s.e} multiplications the hand is back on ${s.back}, the fingerprint. Good.`;
    if (s.phase === 'check') return `Anyone checks: multiplied by ${s.sig}, ${s.count} of ${s.e} times. The hand is at ${s.value}.`;
    return `The changed message has fingerprint ${s.z2}. The signature still lands on ${s.back}. No match.`;
  },
  check: {
    label: 'Sign and check',
    fields: [
      { name: 'msg', label: 'Message', value: MSG },
      { name: 'other', label: 'Message to check', value: MSG2 },
    ],
    run(v) {
      const long = tooLong(v.msg) ?? tooLong(v.other);
      if (long) return long;
      const k = keygen(7n, 11n, 7n);
      const z = rsaToyFingerprint(utf8(v.msg), k.n);
      const sig = rsaSign(z, k);
      const back = rsaCheck(sig, k);
      const z2 = rsaToyFingerprint(utf8(v.other), k.n);
      const verdict = z2 === back ? 'it matches' : 'no match';
      return `Fingerprint ${z}, signature ${sig}. The message to check has fingerprint ${z2}: ${verdict}.`;
    },
  },
};

// ---------- 2. sig-ecdsa ----------

type Walk = 'key' | 'sign' | 'start' | 'pub' | 'tamper';
const EC_D = 23n;
/** Every point of the toy curve that has a position: each x with its y and its mirror image. */
function curvePoints(): [bigint, bigint][] {
  const out: [bigint, bigint][] = [];
  for (let x = 0n; x < TOY.C.p; x++) {
    const p = lift(TOY.C, x);
    if (!p) continue;
    out.push(p);
    if (p[1] !== 0n) out.push([x, TOY.C.p - p[1]]);
  }
  return out;
}
const GRID = { x: 40, y: 12, s: 4 };

interface EcStep {
  phase: 'walk' | 'fingerprint' | 'first' | 'second' | 'counts' | 'join' | 'match' | 'tamper-counts' | 'tamper-walk' | 'tamper';
  /** The walk under way at this step, if any, its steps so far and its full count. */
  walk: Walk | null;
  count: bigint | null;
  total: bigint | null;
  /** How many hops of each walk are drawn now. */
  keyHops: number;
  signHops: number;
  startHops: number;
  pubHops: number;
  tamperHops: number;
  walks: Record<Walk, Hop[]>;
  points: [bigint, bigint][];
  pointCount: number;
  order: bigint;
  top: bigint;
  G: [bigint, bigint];
  Q: [bigint, bigint] | null;
  d: bigint;
  msg: string;
  msg2: string;
  z: bigint | null;
  z2: bigint;
  k: bigint;
  R: [bigint, bigint];
  r: bigint;
  s: bigint;
  u1: bigint;
  u2: bigint;
  u1b: bigint;
  X: [bigint, bigint];
  X2: [bigint, bigint];
  ok: boolean;
  ok2: boolean;
}

export const sigEcdsa: Scene<EcStep> = {
  id: 'sig-ecdsa',
  title: 'Signing on a curve',
  intro: ['sig.ecdsa.goal'],
  notes: ['sig.ecdsa.replay', 'sig.ecdsa.size', 'sig.ecdsa.fresh'],
  view: [480, 700],
  parts: [
    { title: 'The two keys', say: 'sig.ecdsa.key' },
    { title: 'Sign', say: 'sig.ecdsa.sign' },
    { title: 'Check', say: 'sig.ecdsa.verify' },
    { title: 'Change the message', say: 'sig.ecdsa.tamper' },
  ],
  partOf: (s) => (s.phase.startsWith('tamper') ? 3 : s.walk === 'key' ? 0 : s.walk === 'sign' || s.phase === 'fingerprint' || s.phase === 'first' || s.phase === 'second' ? 1 : 2),
  trace() {
    const { C, G } = TOY;
    const g = need(G, 'the starting point');
    const points = curvePoints();
    if (points.length !== Number(C.order) - 1) throw new Error('all but the empty point must have a position');
    const Q = need(times(C, EC_D, G), 'the public key');
    const sig = ecdsaSign(C, G, EC_D, utf8(MSG));
    const R = need(sig.R, 'the signing point');
    // The first-half line is drawn at R's left-right position, so that position must be the first half itself.
    if (R[0] !== sig.r) throw new Error('the first half must equal the left-right position here');
    const v = ecdsaVerify(C, G, Q, sig.z, sig);
    const X = need(v.X, 'the checking point');
    if (!v.ok || X[0] !== R[0] || X[1] !== R[1]) throw new Error('the checker must land on the signer point');
    const z2 = ecdsaFingerprint(C, utf8(MSG2));
    const v2 = ecdsaVerify(C, G, Q, z2, sig);
    const X2 = need(v2.X, 'the checking point for the changed message');
    if (v2.ok || v2.u2 !== v.u2) throw new Error('a changed message must not check, and only the count from the start changes');
    const walks: Record<Walk, Hop[]> = {
      key: walkHops(C, EC_D, G),
      sign: walkHops(C, sig.k, G),
      start: walkHops(C, v.u1, G),
      pub: walkHops(C, v.u2, Q),
      tamper: walkHops(C, v2.u1, G),
    };
    const join = (a: [bigint, bigint], b: [bigint, bigint]) => need(addPoints(C, a, b), 'the joined point');
    if (join(walks.start.at(-1)!.at, walks.pub.at(-1)!.at).join() !== X.join()) throw new Error('the two walks must join at the checking point');
    if (join(walks.tamper.at(-1)!.at, walks.pub.at(-1)!.at).join() !== X2.join()) throw new Error('the changed walks must join at the second checking point');

    const none = { keyHops: 0, signHops: 0, startHops: 0, pubHops: 0, tamperHops: 0 };
    const base = { walks, points, pointCount: points.length, order: C.order, top: C.p - 1n, G: g, d: EC_D, msg: MSG, msg2: MSG2, z2, k: sig.k, R, r: sig.r, s: sig.s, u1: v.u1, u2: v.u2, u1b: v2.u1, X, X2, ok: v.ok, ok2: v2.ok };
    const steps: EcStep[] = [];
    const still = (phase: EcStep['phase'], hops: Partial<typeof none>, z: bigint | null = sig.z) =>
      steps.push({ ...base, ...none, ...hops, phase, walk: null, count: null, total: null, Q, z });
    const walkSteps = (walk: Walk, field: keyof typeof none, keep: Partial<typeof none>, z: bigint | null) =>
      walks[walk].forEach((h, i) => {
        // The first walk goes hop by hop. The others move the same way, so they show where they start and where they end.
        if (walk !== 'key' && i > 0 && i < walks[walk].length - 1) return;
        steps.push({ ...base, ...none, ...keep, [field]: i, phase: 'walk', walk, count: h.count, total: walks[walk].at(-1)!.count, Q: walk === 'key' && i < walks.key.length - 1 ? null : Q, z });
      });
    walkSteps('key', 'keyHops', {}, null);
    still('fingerprint', {});
    walkSteps('sign', 'signHops', {}, sig.z);
    still('first', { signHops: walks.sign.length - 1 });
    still('second', { signHops: walks.sign.length - 1 });
    still('counts', {});
    walkSteps('start', 'startHops', {}, sig.z);
    walkSteps('pub', 'pubHops', {}, sig.z);
    still('join', {});
    still('match', {});
    still('tamper-counts', {});
    still('tamper-walk', { tamperHops: walks.tamper.length - 1 });
    still('tamper', {});
    return steps;
  },
  draw(s) {
    const top = Number(s.top);
    const plot = (p: [bigint, bigint]) => ({ x: GRID.x + Number(p[0]) * GRID.s, y: GRID.y + (top - Number(p[1])) * GRID.s });
    const bottom = GRID.y + top * GRID.s;
    const tamper = s.phase.startsWith('tamper');
    const els: El[] = s.points.map((p): El => ({ key: `pt-${p[0]}-${p[1]}`, tag: 'circle', role: 'plain', ...plot(p), a: { r: 3.2 }, n: 'pointCount' }));

    // The first half, once published, is a line across the grid at that left-right position.
    const firstOn = ['first', 'second', 'counts', 'join', 'match'].includes(s.phase) || tamper || (s.walk === 'start' || s.walk === 'pub');
    if (firstOn) {
      const at = plot([s.r, 0n]);
      els.push({ key: 'r-line', tag: 'line', role: 'public', x: at.x, y: GRID.y, a: { x1: 0, y1: 0, x2: 0, y2: bottom - GRID.y } });
      els.push(txt('r-mark', at.x, bottom + 18, s.r, 'public', 'r', 'middle'));
    }
    els.push(txt('axis', 470, bottom + 18, 'left-right position', 'plain', undefined, 'end'));

    // Walks: one line per hop, ending in a small ring on the point it lands on. Only the walk under way is drawn.
    // The owner's walks are secret (they give the count away), the checker's are public.
    const paths: [Walk, number, Role][] = [
      ['key', s.keyHops, 'secret'],
      ['sign', s.signHops, 'secret'],
      ['start', s.startHops, 'public'],
      ['pub', s.pubHops, 'public'],
      ['tamper', s.tamperHops, 'public'],
    ];
    for (const [walk, hops, role] of paths) {
      const field = `${walk}Hops`;
      for (let i = 1; i <= hops; i++) {
        const [a, b] = [plot(s.walks[walk][i - 1].at), plot(s.walks[walk][i].at)];
        const [dx, dy] = [b.x - a.x, b.y - a.y];
        els.push({ key: `${walk}-hop-${i}`, tag: 'path', role, x: a.x, y: a.y, n: field, a: { d: `M0 0L${dx} ${dy}M${dx + 3.5} ${dy}a3.5 3.5 0 1 0 -7 0a3.5 3.5 0 1 0 7 0` } });
      }
    }
    // Joining the checker's two walks: a line from each end point to the point they add up to.
    if (s.phase === 'join' || s.phase === 'match' || s.phase === 'tamper') {
      const end = s.phase === 'tamper' ? s.X2 : s.X;
      const from = s.phase === 'tamper' ? s.walks.tamper.at(-1)!.at : s.walks.start.at(-1)!.at;
      els.push(seg('join-a', plot(from), plot(end), 'public'), seg('join-b', plot(s.walks.pub.at(-1)!.at), plot(end), 'public'));
    }

    els.push({ key: 'G', tag: 'circle', role: 'public', ...plot(s.G), a: { r: 6 } });
    if (s.Q) {
      const q = plot(s.Q);
      els.push({ key: 'Q', tag: 'rect', role: 'public', x: q.x - 6, y: q.y - 6, a: { width: 12, height: 12 } });
    }
    // Where the walks meet: a diamond, public when joined, in the outcome colour only at the step where the check is made.
    const meet: Role | null = s.phase === 'join' ? 'public' : s.phase === 'match' ? (s.ok ? 'ok' : 'fail') : s.phase === 'tamper' ? (s.ok2 ? 'ok' : 'fail') : null;
    if (meet) els.push(diamond('landed', plot(s.phase === 'tamper' ? s.X2 : s.X), 9, meet));
    if (s.walk) {
      const h = s.walks[s.walk][s[`${s.walk}Hops` as const]];
      els.push({ key: `cursor-${s.walk}`, tag: 'circle', role: 'plain', ...plot(h.at), a: { r: 9 } });
    }
    if (s.phase === 'first' || s.phase === 'second') els.push({ key: 'cursor-sign', tag: 'circle', role: 'plain', ...plot(s.R), a: { r: 9 } });
    // A finished checker walk keeps its ring where it ended, ready to be joined.
    const rest = (walk: Walk, when: boolean) => when && els.push({ key: `cursor-${walk}`, tag: 'circle', role: 'plain', ...plot(s.walks[walk].at(-1)!.at), a: { r: 9 } });
    rest('start', s.walk === 'pub' || s.phase === 'join' || s.phase === 'match');
    rest('pub', s.phase === 'join' || s.phase === 'match' || s.phase === 'tamper-walk' || s.phase === 'tamper');
    rest('tamper', s.phase === 'tamper-walk' || s.phase === 'tamper');

    // Words under the grid.
    const L = 16;
    const R = 250;
    const y0 = bottom + 46;
    const row = (i: number) => y0 + 24 * i;
    els.push(dot('G-swatch', L + 6, row(0) - 5, 6, 'public'), txt('G-label', L + 20, row(0), 'starting point'));
    if (s.Q) els.push({ key: 'Q-swatch', tag: 'rect', role: 'public', x: R, y: row(0) - 11, a: { width: 12, height: 12 } }, txt('Q-label', R + 20, row(0), 'public key'));
    els.push(txt('d', L, row(1), s.d, 'secret', 'd'), txt('d-label', L + 36, row(1), 'private count'));
    if (s.z !== null && !tamper) els.push(txt('z', R, row(1), s.z, 'message', 'z'), txt('z-label', R + 36, row(1), 'fingerprint'));
    if (tamper) els.push(txt('z2', R, row(1), s.z2, 'message', 'z2'), txt('z-label', R + 36, row(1), 'fingerprint'));
    if (s.z !== null) els.push(txt('msg-text', L, row(2), tamper ? s.msg2 : s.msg, 'message', tamper ? 'msg2' : 'msg'), txt('msg-label', L + 104, row(2), tamper ? 'changed' : 'message'));
    if (s.walk === 'sign' || s.phase === 'first' || s.phase === 'second') els.push(txt('k', R, row(2), s.k, 'secret', 'k'), txt('k-label', R + 36, row(2), 'second secret count'));
    if (firstOn) els.push({ key: 'r-swatch', tag: 'line', role: 'public', x: L + 6, y: row(3) - 12, a: { x1: 0, y1: 0, x2: 0, y2: 14 } }, txt('r-label', L + 20, row(3), 'first half, published'));
    if (s.phase === 'second' || s.phase === 'counts' || s.walk === 'start' || s.walk === 'pub' || s.phase === 'join' || s.phase === 'match' || tamper)
      els.push(txt('s', R, row(3), s.s, 'public', 's'), txt('s-label', R + 36, row(3), 'second half'));
    if (s.phase === 'counts' || s.walk === 'start' || s.walk === 'pub' || s.phase === 'join' || s.phase === 'match') {
      els.push(txt('u1', L, row(4), s.u1, 'public', 'u1'), txt('u1-label', L + 36, row(4), 'count from the start'));
      els.push(txt('u2', R, row(4), s.u2, 'public', 'u2'), txt('u2-label', R + 36, row(4), 'count from public key'));
    }
    if (tamper) {
      els.push(txt('u1b', L, row(4), s.u1b, 'public', 'u1b'), txt('u1-label', L + 36, row(4), 'count from the start'));
      els.push(txt('u2', R, row(4), s.u2, 'public', 'u2'), txt('u2-label', R + 36, row(4), 'count from public key'));
    }
    // Any walk line on the grid gets its words: the owner's are secret, the checker's (and the join) public.
    const secretLines = s.keyHops + s.signHops > 0;
    const publicLines = s.startHops + s.pubHops + s.tamperHops > 0 || meet !== null;
    if (secretLines || publicLines) {
      const role: Role = secretLines ? 'secret' : 'public';
      els.push(seg('walk-swatch', { x: L, y: row(5) - 5 }, { x: L + 20, y: row(5) - 5 }, role));
      els.push(txt('walk-label', L + 28, row(5), role === 'secret' ? "owner's walk, secret" : "checker's walk, public"));
    }
    if (s.walk) els.push(txt('count', 300, row(5), s.count!, 'plain', 'count', 'end'), txt('of', 308, row(5), 'of'), txt('total', 334, row(5), s.total!, 'plain', 'total'), txt('steps', 368, row(5), 'steps'));
    if (meet) {
      const X = s.phase === 'tamper' ? s.X2 : s.X;
      els.push(diamond('X-swatch', { x: L + 6, y: row(6) - 5 }, 7, meet), txt('X0', L + 20, row(6), X[0], 'public', s.phase === 'tamper' ? 'X2.0' : 'X.0'), txt('X-label', L + 56, row(6), 'left-right position where walks meet'));
    }
    if (s.phase === 'match') els.push(txt('verdict', L, row(7), 'on the first-half line: good', s.ok ? 'ok' : 'fail'));
    if (s.phase === 'tamper') els.push(txt('verdict', L, row(7), 'off the first-half line: no match', s.ok2 ? 'ok' : 'fail'));
    if (s.walk) {
      const h = s.walks[s.walk][s[`${s.walk}Hops` as const]];
      const from = s.walk === 'pub' ? 'Q' : 'G';
      els.push(real(txt('real-walk', L, row(8), `${h.count}·${from} = (${h.at[0]}, ${h.at[1]})`)));
    }
    if (s.phase === 'second') els.push(real(txt('real-s', L, row(8), `s = ${s.k}⁻¹(${s.z} + ${s.r}·${s.d}) mod ${s.order} = ${s.s}`)));
    if (s.phase === 'join' || s.phase === 'match') els.push(real(txt('real-x', L, row(8), `${s.u1}·G + ${s.u2}·Q = (${s.X[0]}, ${s.X[1]})`)));
    if (s.phase === 'tamper') els.push(real(txt('real-x', L, row(8), `${s.u1b}·G + ${s.u2}·Q = (${s.X2[0]}, ${s.X2[1]})`)));
    return els;
  },
  caption(s) {
    const [rx, ry] = s.R;
    if (s.walk) {
      const h = s.walks[s.walk][s[`${s.walk}Hops` as const]];
      const first = s.count === 1n;
      const last = s.count === s.total;
      if (s.walk === 'key' && first) return `The owner will walk ${s.d} steps, the private count, from the starting point.`;
      if (s.walk === 'key' && last) return `After ${s.d} steps the owner lands here. This point is the public key.`;
      if (s.walk === 'sign' && first) return `The owner now walks a second secret count, ${s.k} steps, from the starting point.`;
      if (s.walk === 'sign' && last) return `The hops double as before. After ${s.k} steps the signer lands at ${rx}, ${ry}.`;
      if (s.walk === 'start' && first) return `The checker walks ${s.u1} steps from the starting point.`;
      if (s.walk === 'start' && last) return `After ${s.u1} steps the checker is at ${h.at[0]}, ${h.at[1]}.`;
      if (s.walk === 'pub' && first) return `Second walk: ${s.u2} steps, starting at the public key and stepping by it.`;
      if (s.walk === 'pub' && last) return `After ${s.u2} steps of the public key the checker is at ${h.at[0]}, ${h.at[1]}.`;
      const how = s.count! % 2n ? 'Double the steps so far and add one' : 'Double the steps so far';
      return `${how}: now ${s.count} of ${s.total}.`;
    }
    if (s.phase === 'fingerprint') return `The message has fingerprint ${s.z}. Signing covers that number.`;
    if (s.phase === 'first') return `The first half is the left-right position of that point: ${s.r}.`;
    if (s.phase === 'second') return `The second half, ${s.s}, joins the fingerprint, the first half and both secret counts.`;
    if (s.phase === 'counts') return `The checker works out two counts, ${s.u1} and ${s.u2}, from public values only.`;
    if (s.phase === 'join') return `The checker adds the two end points. They meet at ${s.X[0]}, ${s.X[1]}.`;
    if (s.phase === 'match') return `That left-right position, ${s.X[0]}, is the first half. The signature is good.`;
    if (s.phase === 'tamper-counts') return `Changed message: fingerprint ${s.z2}. The checker's counts become ${s.u1b} and ${s.u2}.`;
    if (s.phase === 'tamper-walk') return `Only the walk from the start changes: now ${s.u1b} steps.`;
    return `The walks meet at ${s.X2[0]}, ${s.X2[1]}, off the first-half line. No match.`;
  },
  check: {
    label: 'Sign and check',
    fields: [
      { name: 'd', label: 'Private count', value: '23' },
      { name: 'msg', label: 'Message', value: MSG },
    ],
    run(v) {
      const d = /^\d{1,3}$/.test(v.d) ? BigInt(v.d) : null;
      if (d === null || d < 1n || d > 100n) return 'Use a private count from 1 to 100.';
      const long = tooLong(v.msg);
      if (long) return long;
      const { C, G } = TOY;
      const Q = need(times(C, d, G), 'the public key');
      const sig = ecdsaSign(C, G, d, utf8(v.msg));
      const ok = ecdsaVerify(C, G, Q, sig.z, sig).ok;
      const verdict = ok ? 'good' : 'not good';
      return `First half ${sig.r}, second half ${sig.s}. Checked with the public key: ${verdict}.`;
    },
  },
};

// ---------- 3. sig-ed ----------

/** The published RFC 8032 section 7.1 test 1 secret key, for the full-size check only. */
const ED_TEST_KEY = fromHex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
const ED_RING = { cx: 240, cy: 300, r: 96 };
const edRing = (pos: bigint, size: bigint, r = ED_RING.r) => {
  const turn = (Number(pos) / Number(size)) * 2 * Math.PI;
  return { x: ED_RING.cx + r * Math.sin(turn), y: ED_RING.cy - r * Math.cos(turn) };
};
/** Where the inputs sit on their cards, inside the fingerprint box, and where the count leaves the box. */
const ED_AT = { prefixCard: { x: 24, y: 58 }, msgCard: { x: 260, y: 58 }, prefixBox: { x: 158, y: 156 }, msgBox: { x: 212, y: 156 }, out: { x: 240, y: 170 } };

interface EdRun {
  /** Trace field names of this run's message and count, for the drawn texts. */
  msgField: 'msg' | 'msg2';
  countField: 'r' | 'r2' | 'r3';
  msg: string;
  count: bigint;
}
interface EdStep {
  phase: 'inputs' | 'feed' | 'out' | 'sign' | 'check';
  /** The run (1 to 3) being fed or coming out at this step. */
  run: number | null;
  prefix: string;
  msg: string;
  msg2: string;
  /** How many counts are possible: the number of points in the group the signatures use. */
  L: bigint;
  r: bigint;
  r2: bigint;
  r3: bigint;
  runs: EdRun[];
  R: [bigint, bigint];
  S: bigint;
  pubHex: string;
  sigHex: string;
  ok: boolean | null;
}

export const sigEd: Scene<EdStep> = {
  id: 'sig-ed',
  title: 'A signature with no random draw',
  intro: ['sig.ed.derived'],
  notes: ['sig.ed.why', 'sig.ed.toy', 'sig.ed.rfc', 'sig.ed.ecdsa'],
  view: [480, 590],
  parts: [
    { title: 'Make the count', say: 'sig.ed.mix' },
    { title: 'Same message again', say: 'sig.ed.same' },
    { title: 'Another message', say: 'sig.ed.other' },
    { title: 'Use it', say: 'sig.ed.use' },
  ],
  partOf: (s) => (s.run === null ? 3 : s.run - 1),
  trace() {
    const secret = utf8('k1');
    const key = edKey(TOY_ED, secret);
    const a = edSign(TOY_ED, secret, utf8(MSG));
    const again = edSign(TOY_ED, secret, utf8(MSG));
    if (again.r !== a.r || hex(again.sig) !== hex(a.sig)) throw new Error('the same message must give the same signature');
    const other = edSign(TOY_ED, secret, utf8(MSG2));
    if (other.r === a.r) throw new Error('the picture needs the changed message to give another count');
    const ok = edVerify(TOY_ED, key.pub, utf8(MSG), a.sig);
    if (!ok) throw new Error('the signature must check with the public key');
    const runs: EdRun[] = [
      { msgField: 'msg', countField: 'r', msg: MSG, count: a.r },
      { msgField: 'msg', countField: 'r2', msg: MSG, count: again.r },
      { msgField: 'msg2', countField: 'r3', msg: MSG2, count: other.r },
    ];
    const base = { prefix: hex(key.prefix), msg: MSG, msg2: MSG2, L: TOY_ED.L, r: a.r, r2: again.r, r3: other.r, runs, R: a.R, S: a.S, pubHex: hex(key.pub), sigHex: hex(a.sig) };
    return [
      { ...base, phase: 'inputs', run: 1, ok: null },
      ...[1, 2, 3].flatMap((run): EdStep[] => [
        { ...base, phase: 'feed', run, ok: null },
        { ...base, phase: 'out', run, ok: null },
      ]),
      { ...base, phase: 'sign', run: null, ok: null },
      { ...base, phase: 'check', run: null, ok },
    ];
  },
  draw(s, i) {
    const els: El[] = [];
    // Cards for the two inputs, the fingerprint box, and the ring of every possible count.
    els.push({ key: 'card-prefix', tag: 'rect', role: 'plain', x: 12, y: 12, a: { width: 220, height: 60 } }, txt('prefix-label', 24, 34, 'secret part of the key'));
    els.push({ key: 'card-msg', tag: 'rect', role: 'plain', x: 248, y: 12, a: { width: 220, height: 60 } }, txt('msg-label', 260, 34, 'message'));
    els.push(seg('feed-a', { x: 122, y: 72 }, { x: 200, y: 100 }, 'plain'), seg('feed-b', { x: 358, y: 72 }, { x: 280, y: 100 }, 'plain'), seg('feed-out', ED_AT.out, { x: 240, y: 204 }, 'plain'));
    els.push({ key: 'box', tag: 'rect', role: 'plain', x: 140, y: 100, a: { width: 200, height: 70 } }, txt('box-label', 240, 124, 'fingerprint', 'plain', undefined, 'middle'));
    els.push({ key: 'ring', tag: 'circle', role: 'plain', x: ED_RING.cx, y: ED_RING.cy, a: { r: ED_RING.r } });
    for (let p = 0n; p < s.L; p++) els.push(dot(`tick${p}`, edRing(p, s.L).x, edRing(p, s.L).y, 1.8, 'plain', 'L'));
    els.push(txt('L', 16, 226, s.L, 'plain', 'L'), txt('L-label', 44, 226, 'possible counts'));

    // Each run: its two inputs wait on the cards, slide into the box, and the count slides out onto the ring.
    s.runs.forEach((run, j) => {
      const n = j + 1;
      const waiting = i === 2 * n - 2;
      const inBox = i === 2 * n - 1;
      if (waiting || inBox) {
        els.push(txt(`prefix-${n}`, (inBox ? ED_AT.prefixBox : ED_AT.prefixCard).x, (inBox ? ED_AT.prefixBox : ED_AT.prefixCard).y, s.prefix, 'secret', 'prefix'));
        els.push(txt(`msg-${n}`, (inBox ? ED_AT.msgBox : ED_AT.msgCard).x, (inBox ? ED_AT.msgBox : ED_AT.msgCard).y, run.msg, 'message', run.msgField));
      }
      if (inBox) els.push(dot(`count-${n}`, ED_AT.out.x, ED_AT.out.y, 0, 'secret'));
      if (i >= 2 * n) {
        const at = edRing(run.count, s.L);
        els.push(dot(`count-${n}`, at.x, at.y, 7, 'secret'));
        // The second run lands on the first run's place, so only runs 1 and 3 are labelled on the ring.
        if (n !== 2) {
          const lab = edRing(run.count, s.L, ED_RING.r + 20);
          els.push(txt(`ring-label-${n}`, lab.x + (lab.x >= ED_RING.cx ? 4 : -4), lab.y + 5, run.count, 'secret', run.countField, lab.x >= ED_RING.cx ? 'start' : 'end'));
        }
        const y = 450 + 24 * j;
        els.push(txt(`row-msg-${n}`, 16, y, run.msg, 'message', run.msgField), txt(`row-gives-${n}`, 124, y, 'gives count'), txt(`row-count-${n}`, 232, y, run.count, 'secret', run.countField));
        if (n === 2) els.push(txt('row-same', 268, y, 'the same', 'plain'));
      }
    });
    if (s.phase === 'out' && s.run === 2) els.push({ key: 'cursor', tag: 'circle', role: 'plain', ...edRing(s.r2, s.L), a: { r: 12 } });
    els.push(dot('count-swatch', 346, 221, 7, 'secret'), txt('count-swatch-label', 360, 226, 'count, secret'));

    els.push(txt('pub', 16, 530, s.pubHex, 'public', 'pubHex'), txt('pub-label', 68, 530, 'public key'));
    if (s.phase === 'sign' || s.phase === 'check') els.push(txt('sig', 16, 554, s.sigHex, 'public', 'sigHex'), txt('sig-label', 100, 554, 'signature, sent with'), txt('sig-msg', 276, 554, s.msg, 'message', 'msg'));
    if (s.phase === 'check') els.push(txt('verdict', 16, 578, s.ok ? 'checks with the public key: good' : 'does not check', s.ok ? 'ok' : 'fail'));
    if (s.phase === 'out') {
      const run = s.runs[s.run! - 1];
      els.push(real(txt('real-r', 16, 192, `H(${s.prefix} ‖ ${run.msg}) mod ${s.L} = ${run.count}`)));
    }
    if (s.phase === 'sign') els.push(real(txt('real-r', 16, 192, `R = ${s.r}·B = (${s.R[0]}, ${s.R[1]}), S = ${s.S}`)));
    return els;
  },
  caption(s) {
    if (s.phase === 'inputs') return `Two inputs: the secret part of the key, ${s.prefix}, and the message.`;
    if (s.phase === 'feed' && s.run === 1) return 'Both inputs go into one fingerprint.';
    if (s.phase === 'out' && s.run === 1) return `Out comes the count, ${s.r}, one of ${s.L} possible values.`;
    if (s.phase === 'feed' && s.run === 2) return 'Sign the same message again: the same two inputs go in.';
    if (s.phase === 'out' && s.run === 2) return `Out comes ${s.r2} again. Nothing was drawn at random.`;
    if (s.phase === 'feed') return `Now the message is ${s.msg2}. The secret part stays the same.`;
    if (s.phase === 'out') return `A different message gives a different count: ${s.r3}.`;
    if (s.phase === 'sign') return `The signature on ${s.msg} is made with count ${s.r}: ${s.sigHex}.`;
    return `Anyone checks it with the public key ${s.pubHex}: ${s.ok ? 'good' : 'not good'}.`;
  },
  check: {
    label: 'Sign twice',
    fields: [{ name: 'msg', label: 'Message', value: MSG }],
    run(v) {
      const long = tooLong(v.msg);
      if (long) return long;
      const m = utf8(v.msg);
      const a = edSign(ED25519, ED_TEST_KEY, m);
      const b = edSign(ED25519, ED_TEST_KEY, m);
      const same = hex(a.sig) === hex(b.sig) ? 'yes' : 'no';
      const checks = edVerify(ED25519, edKey(ED25519, ED_TEST_KEY).pub, m, a.sig) ? 'yes' : 'no';
      return `Both signatures begin ${hex(a.sig).slice(0, 16)}. Same both times: ${same}. Checks: ${checks}.`;
    },
  },
};

// ---------- 4. sig-chain ----------

/** The three toy keys, each private count written once: the root the browser trusts, an issuer, and a site. */
const CHAIN = { root: { name: 'Toy Root', d: 23n }, mid: { name: 'Toy Issuer', d: 58n }, site: { name: 'example.com', d: 77n } };
const TAMPERED = 'examp1e.com';

function chainKeys() {
  const pub = (d: bigint) => need(times(TOY.C, d, TOY.G), 'a public key');
  const root = { name: CHAIN.root.name, key: pub(CHAIN.root.d) };
  const mid = issueCert(CHAIN.mid.name, pub(CHAIN.mid.d), root.name, CHAIN.root.d);
  const site = issueCert(CHAIN.site.name, pub(CHAIN.site.d), mid.name, CHAIN.mid.d);
  return { root, mid, site };
}

const CHAIN_PHASES = ['root', 'issue1', 'issue2', 'check1', 'check2', 'tamper'] as const;
interface ChainStep {
  phase: (typeof CHAIN_PHASES)[number];
  rootName: string;
  rootKey: [bigint, bigint];
  mid: ToyCert;
  site: ToyCert;
  siteName: string;
  /** Who signs at this step, and the private count it signs with. Only at the two issue steps. */
  signer: string | null;
  signerD: bigint | null;
  links: LinkCheck[];
  bad: LinkCheck[];
}

/** Card tops: the root (what the browser holds), the issuer certificate, the site certificate. */
const CARD = { x: 8, w: 300, root: 4, mid: 124, site: 262 };

export const sigChain: Scene<ChainStep> = {
  id: 'sig-chain',
  title: 'A chain of signatures',
  intro: ['sig.chain.goal'],
  notes: ['sig.chain.toy', 'sig.chain.real'],
  view: [480, 372],
  parts: [
    { title: 'What the browser holds', say: 'sig.chain.held' },
    { title: 'Two certificates', say: 'sig.chain.cert' },
    { title: 'Check upwards', say: 'sig.chain.root' },
    { title: 'A changed name', say: 'sig.chain.tamper' },
  ],
  partOf: (s) => ({ root: 0, issue1: 1, issue2: 1, check1: 2, check2: 2, tamper: 3 })[s.phase],
  trace() {
    const { root, mid, site } = chainKeys();
    const rootKey = need(root.key, 'root key');
    const links = checkChain([site, mid], root);
    if (!links.every((l) => l.ok)) throw new Error('the honest chain must check');
    const bad = checkChain([{ ...site, name: TAMPERED }, mid], root);
    if (bad[0].ok || !bad[1].ok) throw new Error('a changed name must fail its own link only');
    const signers: Partial<Record<ChainStep['phase'], { name: string; d: bigint }>> = { issue1: CHAIN.root, issue2: CHAIN.mid };
    return CHAIN_PHASES.map((phase): ChainStep => ({
      phase,
      rootName: root.name,
      rootKey,
      mid,
      site,
      siteName: phase === 'tamper' ? TAMPERED : site.name,
      signer: signers[phase]?.name ?? null,
      signerD: signers[phase]?.d ?? null,
      links,
      bad,
    }));
  },
  draw(s) {
    const at = CHAIN_PHASES.indexOf(s.phase);
    const tamper = s.phase === 'tamper';
    const X = CARD.x + 12;
    const V = 132;
    const els: El[] = [];
    // The browser's own copy of the root: a name and a public key, nothing private.
    els.push({ key: 'card-root', tag: 'rect', role: 'plain', x: CARD.x, y: CARD.root, a: { width: CARD.w, height: 76 } });
    els.push(txt('root-name', X, CARD.root + 20, s.rootName, 'public', 'rootName'), txt('root-held', X, CARD.root + 40, 'held by the browser'));
    els.push(txt('root-key-label', X, CARD.root + 60, 'public key'), txt('root-key-0', V, CARD.root + 60, s.rootKey[0], 'public', 'rootKey.0'), txt('root-key-comma', V + 17, CARD.root + 60, ','), txt('root-key-1', V + 30, CARD.root + 60, s.rootKey[1], 'public', 'rootKey.1'));

    const card = (id: 'mid' | 'site', top: number, cert: ToyCert, name: El) => {
      els.push({ key: `card-${id}`, tag: 'rect', role: 'plain', x: CARD.x, y: top, a: { width: CARD.w, height: 100 } });
      els.push(name, txt(`${id}-signed`, X, top + 38, 'signed by'), txt(`${id}-issuer`, X + 88, top + 38, cert.issuer, 'plain', `${id}.issuer`));
      els.push(txt(`${id}-key-label`, X, top + 56, 'public key'), txt(`${id}-key-0`, V, top + 56, cert.key![0], 'public', `${id}.key.0`), txt(`${id}-key-comma`, V + 17, top + 56, ','), txt(`${id}-key-1`, V + 30, top + 56, cert.key![1], 'public', `${id}.key.1`));
      els.push(txt(`${id}-r-label`, X, top + 74, 'first half'), txt(`${id}-r`, V, top + 74, cert.sig.r, 'public', `${id}.sig.r`));
      els.push(txt(`${id}-s-label`, X, top + 92, 'second half'), txt(`${id}-s`, V, top + 92, cert.sig.s, 'public', `${id}.sig.s`));
    };
    if (at >= 1) card('mid', CARD.mid, s.mid, txt('mid-name', X, CARD.mid + 20, s.mid.name, 'message', 'mid.name'));
    if (at >= 2) card('site', CARD.site, s.site, txt('site-name', X, CARD.site + 20, s.siteName, tamper ? 'attacker' : 'message', 'siteName'));

    // The signer's own desk, beside the certificate it signs: its private count is used here and never leaves it.
    const panel = (top: number, key: string, role: Role) => els.push({ key: `panel-${key}`, tag: 'rect', role, x: 318, y: top, a: { width: 158, height: 100 } });
    if (s.signer !== null && s.signerD !== null) {
      const top = s.phase === 'issue1' ? CARD.mid : CARD.site;
      panel(top, s.phase, 'plain');
      els.push(txt('signer', 326, top + 20, s.signer, 'plain', 'signer'), txt('signer-uses', 326, top + 40, 'signs with its'), txt('signer-own', 326, top + 58, 'own private count'));
      els.push(txt('signer-d', 326, top + 84, s.signerD, 'secret', 'signerD'));
    }
    if (tamper) {
      panel(CARD.site, 'tamper', 'attacker');
      els.push(txt('tamper-1', 326, CARD.site + 20, 'someone on the'), txt('tamper-2', 326, CARD.site + 40, 'way changed'), txt('tamper-3', 326, CARD.site + 58, 'the site name'));
    }

    // Links: plain while unchecked; ok or fail at the step where the browser checks them.
    const link = (key: string, top: number, bottom: number, check: LinkCheck | null) => {
      els.push({ key, tag: 'line', role: check ? (check.ok ? 'ok' : 'fail') : 'plain', x: 150, y: top, a: { x1: 0, y1: 0, x2: 0, y2: bottom - top } });
      if (check) els.push(txt(`${key}-label`, 160, (top + bottom) / 2 + 5, check.ok ? 'checks' : 'fails', check.ok ? 'ok' : 'fail'));
    };
    const checkUp = at >= 4 ? (tamper ? s.bad[1] : s.links[1]) : null;
    const checkDown = at >= 3 ? (tamper ? s.bad[0] : s.links[0]) : null;
    if (at >= 1) link('link-1', CARD.root + 76, CARD.mid, checkUp);
    if (at >= 2) link('link-2', CARD.mid + 100, CARD.site, checkDown);
    return els;
  },
  caption(s) {
    if (s.phase === 'root') return `The browser already holds the root name ${s.rootName} and its public key.`;
    if (s.phase === 'issue1') return `${s.signer} signs the issuer's name and key with its own private count.`;
    if (s.phase === 'issue2') return `${s.signer} signs the site's name and key with its own private count.`;
    if (s.phase === 'check1') return `The site certificate checks with the issuer key. Fingerprint ${s.links[0].z}.`;
    if (s.phase === 'check2') return 'The issuer certificate checks with the root key the browser already holds.';
    return `On the way, someone changes the name to ${s.bad[0].name}. Fingerprint ${s.bad[0].z}: the link fails.`;
  },
  check: {
    label: 'Check the chain',
    fields: [{ name: 'name', label: 'Site name in the certificate', value: TAMPERED }],
    run(v) {
      if (v.name.length < 1 || v.name.length > 60) return 'Use a name of 1 to 60 characters.';
      const { root, mid, site } = chainKeys();
      const [a, b] = checkChain([{ ...site, name: v.name }, mid], root);
      return `Site link: ${a.ok ? 'checks' : 'fails'}. Issuer link: ${b.ok ? 'checks' : 'fails'}.`;
    },
  },
};
