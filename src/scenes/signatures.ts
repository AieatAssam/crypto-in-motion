import { keygen } from '../crypto/rsa';
import { ED25519, TOY, TOY_ED, checkChain, ecdsaFingerprint, ecdsaSign, ecdsaVerify, edKey, edSign, edVerify, issueCert, rsaCheck, rsaSign, rsaToyFingerprint, type ToyCert, type LinkCheck } from '../crypto/signatures';
import { lift, times, type Point } from '../crypto/trust';
import { type El, type Role, type Scene } from '../engine/scene';

const MSG = 'Pay Bob 50';
const MSG2 = 'Pay Bob 500';
const utf8 = (s: string) => new TextEncoder().encode(s);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (s: string) => Uint8Array.from(s.match(/../g)!.map((x) => parseInt(x, 16)));

const txt = (key: string, x: number, y: number, text: string | number | bigint, role: Role = 'plain', k?: string): El => ({ key, tag: 'text', role, x, y, text, k, a: { 'font-size': 14 } });
const dot = (key: string, x: number, y: number, r: number, role: Role): El => ({ key, tag: 'circle', role, x, y, a: { r } });
/** Long values are read in the view, so any input too long is refused before it reaches the crypto code. */
const tooLong = (s: string) => (s.length > 200 ? 'Use messages up to 200 characters.' : null);

// ---------- 1. sig-rsa ----------

const RING = { cx: 110, cy: 150, r: 85 };
const onRing = (pos: bigint, size: bigint, r: number) => {
  const turn = (Number(pos) / Number(size)) * 2 * Math.PI;
  return { x: RING.cx + r * Math.sin(turn), y: RING.cy - r * Math.cos(turn) };
};

const RSA_PHASES = ['message', 'sign', 'send', 'check', 'tamper'] as const;
interface RsaSigStep {
  phase: (typeof RSA_PHASES)[number];
  msg: string;
  msg2: string;
  z: bigint;
  z2: bigint;
  d: bigint;
  e: bigint;
  size: bigint;
  sig: bigint;
  back: bigint;
  ok2: boolean;
}

export const sigRsa: Scene<RsaSigStep> = {
  id: 'sig-rsa',
  title: 'Signing with the private number',
  intro: ['sig.rsa.reverse', 'sig.rsa.fingerprint'],
  notes: ['sig.rsa.toy', 'sig.rsa.pss', 'sig.rsa.pss-test'],
  view: [480, 320],
  trace() {
    const k = keygen(7n, 11n, 7n);
    const z = rsaToyFingerprint(utf8(MSG), k.n);
    const sig = rsaSign(z, k);
    const back = rsaCheck(sig, k);
    if (back !== z) throw new Error('checking must bring back the fingerprint');
    const z2 = rsaToyFingerprint(utf8(MSG2), k.n);
    const ok2 = back === z2;
    if (ok2) throw new Error('a changed message must not check');
    const base = { msg: MSG, msg2: MSG2, z, z2, d: k.d, e: k.e, size: k.n, sig, back, ok2 };
    return RSA_PHASES.map((phase): RsaSigStep => ({ ...base, phase }));
  },
  draw(s) {
    const at = RSA_PHASES.indexOf(s.phase);
    const pos = s.phase === 'message' ? s.z : s.phase === 'tamper' ? s.z2 : s.phase === 'check' ? s.back : s.sig;
    const ticks = Array.from({ length: Number(s.size) }, (_, p): El => ({ key: `pos${p}`, tag: 'circle', role: 'plain', ...onRing(BigInt(p), s.size, RING.r), a: { r: 1.5 } }));
    const mark = (key: string, p: bigint, role: Role, r = 6): El => ({ key, tag: 'circle', role, ...onRing(p, s.size, RING.r), a: { r } });
    const els: El[] = [
      { key: 'rim', tag: 'circle', role: 'plain', x: RING.cx, y: RING.cy, a: { r: RING.r } },
      ...ticks,
      { key: 'cursor', tag: 'circle', role: 'plain', ...onRing(pos, s.size, RING.r), a: { r: 11 } },
      mark('fp', s.z, 'message'),
    ];
    if (at >= 1) els.push(mark('sig-dot', s.sig, 'public'));
    if (at >= 3) els.push(mark('back', s.back, 'ok'));
    if (at === 4) els.push(mark('fp2', s.z2, 'fail'));
    els.push(txt('msg-text', 214, 40, at === 4 ? s.msg2 : s.msg, 'message', at === 4 ? 'msg2' : 'msg'), txt('msg-label', 316, 40, 'message'));
    els.push(txt('z', 214, 66, s.z, 'message', 'z'), txt('fp-label', 240, 66, 'fingerprint'));
    if (at >= 1) els.push(txt('sig', 214, 92, s.sig, 'public', 'sig'), txt('sig-label', 240, 92, 'signature'));
    if (at === 1) els.push(txt('d', 214, 118, s.d, 'secret', 'd'), txt('priv', 240, 118, 'private number'));
    if (at >= 3) els.push(txt('pub', 214, 144, s.e, 'public', 'e'), txt('pub-label', 240, 144, 'public number'));
    if (at >= 3) els.push(txt('back-value', 214, 170, s.back, 'ok', 'back'), txt('back-label', 240, 170, 'back to the fingerprint'));
    if (at === 4) els.push(txt('z2', 214, 196, s.z2, 'fail', 'z2'), txt('z2-label', 240, 196, 'fingerprint of the'), txt('z2-label-2', 240, 214, 'changed message'));
    if (at >= 1) els.push(txt('real-sign', 20, 300, `${s.z}^${s.d} mod ${s.size} = ${s.sig}`, 'plain'));
    return els.map((e) => (e.key === 'real-sign' ? { ...e, real: true } : e));
  },
  caption(s) {
    if (s.phase === 'message') return `The message has fingerprint ${s.z}. The owner signs that number.`;
    if (s.phase === 'sign') return `The owner moves fingerprint ${s.z} with the private number ${s.d}. It lands on ${s.sig}.`;
    if (s.phase === 'send') return 'The message and the signature are now public. Anyone can read both.';
    if (s.phase === 'check') return `Anyone moves ${s.sig} with the public number ${s.e}. It lands on ${s.back}, the fingerprint.`;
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

const EC_PHASES = ['keys', 'fingerprint', 'walk', 'first', 'second', 'counts', 'point', 'tamper'] as const;
interface EcStep {
  phase: (typeof EC_PHASES)[number];
  msg: string;
  msg2: string;
  d: bigint;
  Q: [bigint, bigint];
  z: bigint;
  z2: bigint;
  k: bigint;
  R: [bigint, bigint];
  r: bigint;
  kInv: bigint;
  s: bigint;
  w: bigint;
  u1: bigint;
  u2: bigint;
  X: [bigint, bigint];
  X2: [bigint, bigint];
  ok: boolean;
  ok2: boolean;
}

const EC_D = 23n;
/** Every affine point of the toy curve: each x with its y and its mirror image. */
const CURVE_POINTS = (() => {
  const out: [bigint, bigint][] = [];
  for (let x = 0n; x < TOY.C.p; x++) {
    const p = lift(TOY.C, x);
    if (!p) continue;
    out.push(p);
    if (p[1] !== 0n) out.push([x, TOY.C.p - p[1]]);
  }
  if (out.length !== Number(TOY.C.order) - 1) throw new Error('the toy curve must have order minus one affine points');
  return out;
})();
const EC_GRID = { x: 12, y: 24, s: 2.0, top: Number(TOY.C.p) - 1 };
const plot = (p: [bigint, bigint]) => ({ x: EC_GRID.x + Number(p[0]) * EC_GRID.s, y: EC_GRID.y + (EC_GRID.top - Number(p[1])) * EC_GRID.s });
const need = (p: Point, what: string): [bigint, bigint] => {
  if (!p) throw new Error(`${what} must not be the point at infinity`);
  return p;
};

export const sigEcdsa: Scene<EcStep> = {
  id: 'sig-ecdsa',
  title: 'Signing on a curve',
  intro: ['sig.ecdsa.sign', 'sig.ecdsa.verify'],
  notes: ['sig.ecdsa.replay', 'sig.ecdsa.size', 'sig.ecdsa.fresh'],
  view: [480, 400],
  trace() {
    const { C, G } = TOY;
    const Q = need(times(C, EC_D, G), 'the public key');
    const sig = ecdsaSign(C, G, EC_D, utf8(MSG));
    const R = need(sig.R, 'the signing point');
    const v = ecdsaVerify(C, G, Q, sig.z, sig);
    const X = need(v.X, 'the checking point');
    if (!v.ok || X[0] !== R[0] || X[1] !== R[1]) throw new Error('the checker must land on the signer point');
    const z2 = ecdsaFingerprint(C, utf8(MSG2));
    const v2 = ecdsaVerify(C, G, Q, z2, sig);
    if (v2.ok) throw new Error('a changed message must not check');
    const X2 = need(v2.X, 'the checking point for the changed message');
    const base = { msg: MSG, msg2: MSG2, d: EC_D, Q, z: sig.z, z2, k: sig.k, R, r: sig.r, kInv: sig.kInv, s: sig.s, w: v.w, u1: v.u1, u2: v.u2, X, X2, ok: v.ok, ok2: v2.ok };
    return EC_PHASES.map((phase): EcStep => ({ ...base, phase }));
  },
  draw(s) {
    const at = EC_PHASES.indexOf(s.phase);
    const els: El[] = CURVE_POINTS.map(([x, y]): El => ({ key: `pt-${x}-${y}`, tag: 'circle', role: 'plain', ...plot([x, y]), a: { r: 2 } }));
    els.push({ key: 'G', tag: 'circle', role: 'public', ...plot(TOY.G!), a: { r: 4 } });
    els.push({ key: 'Q', tag: 'circle', role: 'public', ...plot(s.Q), a: { r: 4 } });
    if (at >= 2) els.push({ key: 'R', tag: 'circle', role: at >= 3 ? 'public' : 'secret', ...plot(s.R), a: { r: 4 } });
    if (at === 3 || at === 4) {
      const bottom = EC_GRID.y + EC_GRID.top * EC_GRID.s;
      const p = plot(s.R);
      els.push({ key: 'r-line', tag: 'line', role: 'public', x: p.x, y: p.y, a: { x1: 0, y1: 0, x2: 0, y2: bottom - p.y } });
    }
    if (at === 5 || at === 6) els.push({ key: 'X', tag: 'circle', role: 'ok', ...plot(s.X), a: { r: 5 } });
    if (at === 7) els.push({ key: 'X2', tag: 'circle', role: 'fail', ...plot(s.X2), a: { r: 5 } });

    els.push(dot('G-swatch', 240,44, 4, 'public'), txt('G-label', 264,48, 'starting point'));
    els.push(dot('Q-swatch', 240,68, 4, 'public'), txt('Q-label', 264,72, 'public key'));
    els.push(txt('d', 240,96, s.d, 'secret', 'd'), txt('d-label', 264,96, 'private count'));
    els.push(txt('msg-text', 240,120, at === 7 ? s.msg2 : s.msg, 'message', at === 7 ? 'msg2' : 'msg'), txt('msg-label', 340, 120, 'message'));
    if (at >= 1) els.push(txt('z', 240,144, at === 7 ? s.z2 : s.z, at === 7 ? 'fail' : 'message', at === 7 ? 'z2' : 'z'), txt('z-label', 264,144, 'fingerprint'));
    if (at >= 2) els.push(txt('k', 240,168, s.k, 'secret', 'k'), txt('k-label', 264,168, 'fresh count walked'));
    if (at >= 3) els.push(txt('r', 240,192, s.r, 'public', 'r'), txt('r-label', 264,192, 'first half'));
    if (at >= 4) {
      els.push(txt('kInv', 240,216, s.kInv, 'secret', 'kInv'), txt('kInv-label', 264,216, 'inverse of the count'));
      els.push(txt('s', 240,240, s.s, 'public', 's'), txt('s-label', 264,240, 'second half'));
    }
    if (at >= 5) {
      els.push(txt('u1', 240,264, s.u1, 'public', 'u1'), txt('u1-label', 264,264, 'count from the start'));
      els.push(txt('u2', 240,288, s.u2, 'public', 'u2'), txt('u2-label', 264,288, 'count from the public key'));
    }
    if (at === 5 || at === 6) els.push(dot('X-swatch', 240,312, 5, 'ok'), txt('X-label', 264,316, at === 6 ? 'checker lands here' : 'checker walks', 'ok'));
    if (at === 7) {
      els.push(dot('X2-swatch', 240,312, 5, 'fail'), txt('X2-label', 264,316, 'changed message', 'fail'));
      els.push(txt('X2-label-2', 264,336, 'lands elsewhere', 'fail'));
    }
    if (at >= 4) els.push(txt('real-s', 12, 300, `s = k⁻¹(z + r·d) mod ${TOY.C.order} = ${s.s}`, 'plain'));
    if (at >= 5) els.push(txt('real-x', 12, 322, `X = u1·G + u2·Q = ${s.X[0]}, ${s.X[1]}`, 'plain'));
    return els.map((e) => (e.key === 'real-s' || e.key === 'real-x' ? { ...e, real: true } : e));
  },
  caption(s) {
    const [rx, ry] = s.R;
    if (s.phase === 'keys') return `The private count ${s.d} walks the starting point to the public key.`;
    if (s.phase === 'fingerprint') return `The message has fingerprint ${s.z}. Signing covers that number.`;
    if (s.phase === 'walk') return `A secret count for this signature alone, ${s.k}. Walking it lands at ${rx}, ${ry}.`;
    if (s.phase === 'first') return `The first half is where that point lands on the clock: ${s.r}.`;
    if (s.phase === 'second') return `The second half, ${s.s}, ties the fingerprint ${s.z} to both secret counts.`;
    if (s.phase === 'counts') return `The checker works out two counts, ${s.u1} and ${s.u2}, from public values only.`;
    if (s.phase === 'point') return `The checker walks ${s.u1} from the start and ${s.u2} from the public key. Same point.`;
    return `Changed message: fingerprint ${s.z2}. The checker lands on ${s.X2[0]}, ${s.X2[1]}. No match.`;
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
const ED_PHASES = ['key', 'count', 'point', 'halves', 'again', 'other', 'check'] as const;
const ED_COLS = 20;
const ED_CELL = 22;
interface EdStep {
  phase: (typeof ED_PHASES)[number];
  prefix: string;
  msg: string;
  msg2: string;
  r: bigint;
  R: [bigint, bigint];
  kk: bigint;
  S: bigint;
  r2: bigint;
  r3: bigint;
  ok: boolean;
}

export const sigEd: Scene<EdStep> = {
  id: 'sig-ed',
  title: 'A signature with no random draw',
  intro: ['sig.ed.derived', 'sig.ed.same'],
  notes: ['sig.ed.why', 'sig.ed.toy', 'sig.ed.rfc', 'sig.ed.ecdsa'],
  view: [480, 380],
  trace() {
    const secret = utf8('k1');
    const key = edKey(TOY_ED, secret);
    const a = edSign(TOY_ED, secret, utf8(MSG));
    const again = edSign(TOY_ED, secret, utf8(MSG));
    if (again.r !== a.r || hex(again.sig) !== hex(a.sig)) throw new Error('the same message must give the same signature');
    const other = edSign(TOY_ED, secret, utf8(MSG2));
    if (!edVerify(TOY_ED, key.pub, utf8(MSG), a.sig)) throw new Error('the signature must check with the public key');
    const base = { prefix: hex(key.prefix), msg: MSG, msg2: MSG2, r: a.r, R: a.R, kk: a.k, S: a.S, r2: again.r, r3: other.r, ok: true };
    return ED_PHASES.map((phase): EdStep => ({ ...base, phase }));
  },
  draw(s) {
    const at = ED_PHASES.indexOf(s.phase);
    const els: El[] = [];
    els.push(txt('prefix', 20, 30, s.prefix, 'secret', 'prefix'), txt('prefix-label', 80, 30, 'secret part of the key'));
    els.push(txt('msg-text', 20, 54, at === 5 ? s.msg2 : s.msg, 'message', at === 5 ? 'msg2' : 'msg'), txt('msg-label', 120, 54, 'message'));
    els.push({ key: 'hash-box', tag: 'rect', role: 'plain', x: 20, y: 70, a: { width: 440, height: 28 } }, txt('hash-box-text', 30, 89, 'fingerprint of secret part and message'));
    const cell = (p: number) => ({ x: 20 + (p % ED_COLS) * ED_CELL, y: 120 + Math.floor(p / ED_COLS) * ED_CELL });
    for (let p = 0; p < 97; p++) {
      const c = cell(p);
      const role: Role = (at >= 1 && at <= 3 && p === Number(s.r)) || (at === 5 && p === Number(s.r3)) ? 'secret' : 'plain';
      els.push({ key: `c${p}`, tag: 'rect', role, x: c.x, y: c.y, a: { width: 18, height: 18 } });
    }
    if (at === 4) {
      const c = cell(Number(s.r));
      els.push({ key: 'again', tag: 'rect', role: 'ok', x: c.x - 3, y: c.y - 3, a: { width: 24, height: 24 } });
    }
    if (at >= 1 && at <= 3) els.push(txt('r', 20, 250, s.r, 'secret', 'r'), txt('count-label', 60, 250, 'count'));
    if (at === 4) els.push(txt('r2', 20, 250, s.r2, 'ok', 'r2'), txt('again-label', 60, 250, 'same message, same count'));
    if (at === 5) els.push(txt('r3', 20, 250, s.r3, 'secret', 'r3'), txt('other-label', 60, 250, 'another message, another count'));
    if (at >= 3 && at <= 4) els.push(txt('kk', 20, 274, s.kk, 'secret', 'kk'), txt('kk-label', 60, 274, 'mixing number'));
    if (at >= 3 && at <= 4) els.push(txt('S', 20, 298, s.S, 'public', 'S'), txt('S-label', 60, 298, 'second half'));
    if (at === 6) els.push(txt('ok-text', 20, 322, 'checked with the public key', 'ok'));
    if (at >= 1) els.push(txt('real-r', 20, 350, `r = H(prefix, M) mod 97 = ${s.r}`, 'plain'));
    return els.map((e) => (e.key === 'real-r' ? { ...e, real: true } : e));
  },
  caption(s) {
    const [rx, ry] = s.R;
    if (s.phase === 'key') return `The secret key gives a secret part, ${s.prefix}, and a public key.`;
    if (s.phase === 'count') return `The count comes from a fingerprint of the secret part and the message: ${s.r}.`;
    if (s.phase === 'point') return `Walking the count from the base point lands at ${rx}, ${ry}.`;
    if (s.phase === 'halves') return `The second half, ${s.S}, uses the mixing number ${s.kk} and the count.`;
    if (s.phase === 'again') return `Signing the same message again gives the same count, ${s.r2}. Nothing was drawn at random.`;
    if (s.phase === 'other') return `A different message gives a different count, ${s.r3}.`;
    return `Checked with the public key: ${s.ok ? 'good' : 'not good'}.`;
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

/** Three toy keys: the root the browser holds, an issuer it vouches for, and a site. */
function chainKeys() {
  const root = { name: 'Toy Root', key: need(times(TOY.C, 23n, TOY.G), 'root key') };
  const mid = issueCert('Toy Issuer', need(times(TOY.C, 58n, TOY.G), 'issuer key'), root.name, 23n);
  const site = issueCert('example.com', need(times(TOY.C, 77n, TOY.G), 'site key'), mid.name, 58n);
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
  issuerD: bigint | null;
  links: LinkCheck[];
  bad: LinkCheck[];
}

export const sigChain: Scene<ChainStep> = {
  id: 'sig-chain',
  title: 'A chain of signatures',
  intro: ['sig.chain.cert', 'sig.chain.root'],
  notes: ['sig.chain.tamper', 'sig.chain.toy', 'sig.chain.real'],
  view: [480, 400],
  trace() {
    const { root, mid, site } = chainKeys();
    const rootKey = need(root.key, 'root key');
    const links = checkChain([site, mid], root);
    if (!links.every((l) => l.ok)) throw new Error('the honest chain must check');
    const bad = checkChain([{ ...site, name: 'examp1e.com' }, mid], root);
    if (bad[0].ok || !bad[1].ok) throw new Error('a changed name must fail its own link only');
    const issuerD = [23n, 58n, null, null, null, null];
    return CHAIN_PHASES.map((phase, i): ChainStep => ({
      phase,
      rootName: root.name,
      rootKey,
      mid,
      site,
      siteName: phase === 'tamper' ? 'examp1e.com' : site.name,
      issuerD: i === 1 ? issuerD[0] : i === 2 ? issuerD[1] : null,
      links,
      bad,
    }));
  },
  draw(s) {
    const at = CHAIN_PHASES.indexOf(s.phase);
    const els: El[] = [];
    // Cards: the root always; the issuer from the first issue step; the site from the second.
    els.push({ key: 'card-root', tag: 'rect', role: 'plain', x: 80, y: 4, a: { width: 380, height: 104 } });
    els.push(txt('root-name', 96, 24, s.rootName, 'public', 'rootName'), txt('root-held', 250, 24, 'held by the browser'));
    els.push(txt('root-key-label', 96, 42, 'public key'), txt('root-key-0', 224,42, s.rootKey[0], 'public', 'rootKey.0'), txt('root-key-comma', 244,42, ','), txt('root-key-1', 252,42, s.rootKey[1], 'public', 'rootKey.1'));
    if (at >= 1) {
      els.push({ key: 'card-mid', tag: 'rect', role: 'plain', x: 80, y: 144, a: { width: 380, height: 104 } });
      els.push(txt('mid-name', 96, 164, s.mid.name, 'message', 'mid.name'), txt('mid-signed', 250, 164, 'signed by'), txt('mid-issuer', 336, 164, s.mid.issuer, 'plain', 'mid.issuer'));
      els.push(txt('mid-key-label', 96, 182, 'public key'), txt('mid-key-0', 224,182, s.mid.key![0], 'public', 'mid.key.0'), txt('mid-key-comma', 244,182, ','), txt('mid-key-1', 252,182, s.mid.key![1], 'public', 'mid.key.1'));
      els.push(txt('mid-r-label', 96, 200, 'first half'), txt('mid-r', 224, 200, s.mid.sig.r, 'public', 'mid.sig.r'));
      els.push(txt('mid-s-label', 96, 218, 'second half'), txt('mid-s', 224, 218, s.mid.sig.s, 'public', 'mid.sig.s'));
    }
    if (at >= 2) {
      els.push({ key: 'card-site', tag: 'rect', role: 'plain', x: 80, y: 284, a: { width: 380, height: 104 } });
      els.push(txt('site-name', 96, 304, s.siteName, at === 5 ? 'attacker' : 'message', 'siteName'), txt('site-signed', 250, 304, 'signed by'), txt('site-issuer', 336, 304, s.site.issuer, 'plain', 'site.issuer'));
      els.push(txt('site-key-label', 96, 322, 'public key'), txt('site-key-0', 224,322, s.site.key![0], 'public', 'site.key.0'), txt('site-key-comma', 244,322, ','), txt('site-key-1', 252,322, s.site.key![1], 'public', 'site.key.1'));
      els.push(txt('site-r-label', 96, 340, 'first half'), txt('site-r', 224,340, s.site.sig.r, 'public', 'site.sig.r'));
      els.push(txt('site-s-label', 96, 358, 'second half'), txt('site-s', 224,358, s.site.sig.s, 'public', 'site.sig.s'));
    }
    if (at === 5) els.push(txt('changed-name', 130, 270, 'changed name', 'attacker'));
    // Private counts: on the root card at the first issue step, on the issuer card at the second.
    // Separate keys per card, so the count appears in place rather than sliding across the next card.
    if (at === 1) els.push(txt('root-issuer-label', 96, 96, 'private count', 'secret'), txt('root-issuer-d', 224, 96, s.issuerD!, 'secret', 'issuerD'));
    if (at === 2) els.push(txt('mid-issuer-label', 96, 236, 'private count', 'secret'), txt('mid-issuer-d', 224, 236, s.issuerD!, 'secret', 'issuerD'));
    // Links: the issuer link of the site checks at step 4, the issuer link of the issuer at step 5. A changed name fails the first.
    if (at >= 1) els.push({ key: 'link-1', tag: 'line', role: at >= 4 ? 'ok' : 'plain', x: 60, y: 108, a: { x1: 0, y1: 0, x2: 0, y2: 36 } });
    if (at >= 3) els.push({ key: 'link-2', tag: 'line', role: at === 5 ? 'fail' : 'ok', x: 60, y: 248, a: { x1: 0, y1: 0, x2: 0, y2: 36 } });
    if (at >= 4) els.push(txt('link-1-label', 68, 130, 'checks', 'ok'));
    if (at >= 3) els.push(at === 5 ? txt('link-2-label', 68, 270, 'fails', 'fail') : txt('link-2-label', 68, 270, 'checks', 'ok'));
    return els;
  },
  caption(s) {
    if (s.phase === 'root') return `The browser already holds the root name ${s.rootName} and its key.`;
    if (s.phase === 'issue1') return `Toy Root signs the issuer key with its private count ${s.issuerD}.`;
    if (s.phase === 'issue2') return `The issuer signs the site key with its private count ${s.issuerD}.`;
    if (s.phase === 'check1') return `The site certificate checks with the issuer key. Fingerprint ${s.links[0].z}.`;
    if (s.phase === 'check2') return 'The issuer certificate checks with the root key the browser already holds.';
    return `Name changed to ${s.bad[0].name}. Fingerprint ${s.bad[0].z}, and the issuer signature no longer fits.`;
  },
  check: {
    label: 'Check the chain',
    fields: [{ name: 'name', label: 'Site name in the certificate', value: 'example.com' }],
    run(v) {
      if (v.name.length < 1 || v.name.length > 60) return 'Use a name of 1 to 60 characters.';
      const { root, mid, site } = chainKeys();
      const [a, b] = checkChain([{ ...site, name: v.name }, mid], root);
      return `Site link: ${a.ok ? 'checks' : 'fails'}. Issuer link: ${b.ok ? 'checks' : 'fails'}.`;
    },
  },
};
