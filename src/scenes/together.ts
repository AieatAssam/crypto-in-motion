import { x25519 } from '../crypto/dh';
import { hkdfExtract } from '../crypto/kdf';
import * as rfc from '../crypto/rfc8448';
import { initAlice, initBob, kdfCk, keyPair, ratchetDecrypt, ratchetEncrypt, seededKeys, type Header, type KeyPair, type RatchetEvent, type State } from '../crypto/ratchet';
import { sha256 } from '../crypto/sha2';
import { deriveSecret, finished, fromHex, hybridClient, hybridClientFinish, hybridServer, keySchedule, rfc8448, toHex, type KeyNode } from '../crypto/tls';
import type { El, Role, Scene } from '../engine/scene';

// Every value below comes from src/crypto. Scenes only lay out what the trace says.

const tls = rfc8448();
const enc = new TextEncoder();
const dec = new TextDecoder();

function assert(ok: boolean, what: string): asserts ok {
  if (!ok) throw new Error(`together: ${what}`);
}
const cat = (...parts: ArrayLike<number>[]) => Uint8Array.from(parts.flatMap((p) => Array.from(p)));
const short = (hex: string) => hex.slice(0, 8);
const cap = (t: string) => t[0].toUpperCase() + t.slice(1);

// ---------- Drawing helpers ----------

interface Opt {
  role?: Role;
  size?: number;
  at?: 'start' | 'middle' | 'end';
  k?: string;
  n?: string;
  real?: boolean;
}
const T = (key: string, x: number, y: number, text: string | number, o: Opt = {}): El => ({
  key,
  tag: 'text',
  x,
  y,
  text,
  role: o.role ?? 'plain',
  k: o.k,
  n: o.n,
  real: o.real,
  a: { 'font-size': o.size ?? 12, 'text-anchor': o.at ?? 'start' },
});
const R = (key: string, x: number, y: number, w: number, h: number, role: Role = 'plain'): El => ({ key, tag: 'rect', x, y, role, a: { width: w, height: h } });
/** A straight line from (x, y) by (dx, dy). */
const L = (key: string, x: number, y: number, dx: number, dy: number, role: Role = 'plain'): El => ({ key, tag: 'line', x, y, role, a: { x1: 0, y1: 0, x2: dx, y2: dy } });
const P = (key: string, d: string, role: Role = 'plain'): El => ({ key, tag: 'path', role, a: { d } });

// ---------- Scene 1: who sends what, in order ----------

const NAMES = ['ClientHello', 'ServerHello', 'EncryptedExtensions', 'Certificate', 'CertificateVerify', 'Finished', 'Finished', 'NewSessionTicket', 'application data', 'application data', 'closing alert', 'closing alert'];
const PIECE = ['key share', 'key share', 'settings', 'certificate', 'signature', 'closing check', 'closing check', 'ticket for next time', 'page data', 'page data', 'goodbye', 'goodbye'];

interface S1 {
  i: number;
  from: 'client' | 'server';
  name: string;
  piece: string;
  bytes: number;
  scrambled: boolean;
  recordBytes: number;
  clientWire: number;
  serverWire: number;
}

function order(): S1[] {
  const sent = tls.sent;
  assert(sent.length === 12 && sent.every((m, i) => m.name === NAMES[i]), 'message order');
  assert(tls.shared === toHex(x25519(fromHex(rfc.clientPrivate), fromHex(tls.serverShare))), 'shared secret');
  const wire = { client: 0, server: 0 };
  const seen = { client: new Set<string>(), server: new Set<string>() };
  return sent.map((m, i) => {
    // A record is counted once, however many messages it holds. A message with no record counts alone.
    const rec = m.recordIndex < 0 ? `message ${i}` : `record ${m.recordIndex}`;
    if (!seen[m.from].has(rec)) {
      seen[m.from].add(rec);
      wire[m.from] += m.recordBytes;
    }
    return { i, from: m.from, name: m.name, piece: PIECE[i], bytes: m.bytes, scrambled: m.scrambled, recordBytes: m.recordBytes, clientWire: wire.client, serverWire: wire.server };
  });
}
const STEPS1 = order();

export const togetherOrder: Scene<S1> = {
  id: 'together-order',
  title: 'Who sends what, in order',
  intro: ['together.order.source', 'together.order.sequence', 'together.order.scrambled'],
  notes: ['together.order.sizes', 'together.order.note'],
  view: [480, 460],
  trace: () => STEPS1,
  draw(s, i, all) {
    const els: El[] = [T('head-browser', 40, 20, 'browser', { size: 13 }), T('head-server', 320, 20, 'server', { size: 13 })];
    for (let j = 0; j <= s.i; j++) {
      const m = all[j];
      const y = 50 + 32 * j;
      const fromX = m.from === 'client' ? 40 : 320;
      const toX = m.from === 'client' ? 320 : 40;
      els.push(L(`arrow-${j}`, fromX, y, toX - fromX, 0, m.scrambled ? 'message' : 'public'));
      els.push(T(`name-${j}`, 180, y - 6, m.name, { size: 12, at: 'middle' }));
      els.push(T(`bytes-${j}`, 74, y + 12, m.bytes, { size: 11, at: 'end', k: j === i ? 'bytes' : undefined }));
      els.push(T(`unit-${j}`, 77, y + 12, ' bytes', { size: 11 }));
      els.push(T(`state-${j}`, 124, y + 12, m.scrambled ? 'scrambled' : 'in the clear', { size: 11 }));
      els.push(T(`piece-${j}`, 214, y + 12, m.piece, { size: 11 }));
    }
    if (i >= 5) {
      // Messages 2 to 5 share one record, so the bracket and its size are drawn once.
      els.push(P('record-0', 'M 336 108 H 344 V 216 H 336'));
      els.push(T('record-a', 352, 150, 'one record of', { size: 11 }));
      els.push(T('record-n', 352, 166, all[5].recordBytes, { size: 11, k: i === 5 ? 'recordBytes' : undefined }));
      els.push(T('record-b', 352, 182, 'bytes', { size: 11 }));
    }
    els.push(T('cw', 40, 432, 'browser has sent', { size: 12 }));
    els.push(T('cw-n', 176, 432, s.clientWire, { size: 12, k: 'clientWire' }));
    els.push(T('cw-u', 214, 432, 'bytes', { size: 12 }));
    els.push(T('sw', 40, 452, 'server has sent', { size: 12 }));
    els.push(T('sw-n', 176, 452, s.serverWire, { size: 12, k: 'serverWire' }));
    els.push(T('sw-u', 214, 452, 'bytes', { size: 12 }));
    return els;
  },
  caption(s) {
    if (s.i === 0) return `The browser sends ${s.name}: ${s.bytes} bytes, in the clear, carrying its key share.`;
    if (s.i === 3) return `The server sends ${s.name}: ${s.bytes} bytes, scrambled, inside a ${s.recordBytes}-byte record.`;
    if (s.i === 6) return `The browser sends ${s.name}: ${s.bytes} bytes, in a ${s.recordBytes}-byte record. The handshake is done.`;
    const who = s.from === 'client' ? 'browser' : 'server';
    return s.scrambled ? `The ${who} sends ${s.name}: ${s.bytes} bytes, scrambled.` : `The ${who} sends ${s.name}: ${s.bytes} bytes, in the clear.`;
  },
  check: {
    label: 'Look up a message',
    fields: [{ name: 'n', label: 'Message number, 1 to 12', value: '5' }],
    run(v) {
      const raw = String(v.n ?? '').trim();
      if (!/^\d+$/.test(raw) || +raw < 1 || +raw > 12) return 'Type a whole number from 1 to 12.';
      const m = tls.sent[+raw - 1];
      const who = m.from === 'client' ? 'browser' : 'server';
      const how = m.scrambled ? 'scrambled' : 'in the clear';
      return `${m.name}, sent by the ${who}: ${m.bytes} bytes, ` + `${how}, in a record of ${m.recordBytes} bytes.`;
    },
  },
};

// ---------- Scene 2: one secret, many keys ----------

const POS: Record<string, [number, number]> = {
  early: [20, 40],
  derived1: [20, 90],
  handshake: [20, 140],
  sHsTraffic: [120, 190],
  sHsKey: [230, 190],
  sHsIv: [320, 190],
  sFinishedKey: [400, 190],
  cHsTraffic: [120, 240],
  cHsKey: [230, 240],
  cHsIv: [320, 240],
  cFinishedKey: [400, 240],
  derived2: [20, 290],
  master: [20, 340],
  sApTraffic: [120, 390],
  sApKey: [230, 390],
  sApIv: [320, 390],
  cApTraffic: [120, 440],
  cApKey: [230, 440],
  cApIv: [320, 440],
  expMaster: [120, 490],
  resMaster: [230, 490],
  resumption: [320, 490],
};
const LABEL: Record<string, string> = {
  early: 'start',
  derived1: 'step',
  derived2: 'step',
  handshake: 'handshake secret',
  master: 'main secret',
  sHsTraffic: 'server handshake',
  cHsTraffic: 'browser handshake',
  sApTraffic: 'server page',
  cApTraffic: 'browser page',
  sHsKey: 'key',
  sHsIv: 'start value',
  cHsKey: 'key',
  cHsIv: 'start value',
  sFinishedKey: 'check key',
  cFinishedKey: 'check key',
  sApKey: 'key',
  sApIv: 'start value',
  cApKey: 'key',
  cApIv: 'start value',
  expMaster: 'for exporting',
  resMaster: 'for resuming',
  resumption: 'ticket key',
};
const NAME: Record<string, string> = {
  early: 'early secret',
  derived1: 'derived secret',
  derived2: 'derived secret',
  handshake: 'handshake secret',
  master: 'main secret',
  sHsTraffic: 'server handshake',
  cHsTraffic: 'browser handshake',
  sApTraffic: 'server page',
  cApTraffic: 'browser page',
  sHsKey: 'server handshake key',
  sHsIv: 'server handshake start value',
  cHsKey: 'browser handshake key',
  cHsIv: 'browser handshake start value',
  sFinishedKey: 'server check key',
  cFinishedKey: 'browser check key',
  sApKey: 'server page key',
  sApIv: 'server page start value',
  cApKey: 'browser page key',
  cApIv: 'browser page start value',
  expMaster: 'exporter secret',
  resMaster: 'resumption secret',
  resumption: 'ticket key',
};

interface S2 {
  i: number;
  id: string;
  label: string;
  op: KeyNode['op'];
  mixedIn: string;
  bytes: number;
  short: string;
  value: string;
  parent: string;
  from: string[];
  shown: Record<string, string>;
  made: number;
}

function schedule(): S2[] {
  const nodes = tls.schedule.nodes;
  assert(nodes.length === 22, 'there are 22 values');
  assert(tls.schedule.value.handshake === toHex(hkdfExtract(fromHex(tls.schedule.value.derived1), fromHex(tls.shared))), 'handshake secret');
  let shown: Record<string, string> = {};
  return nodes.map((n, i) => {
    shown = { ...shown, [n.id]: n.short };
    return {
      i,
      id: n.id,
      label: n.label,
      op: n.op,
      mixedIn: n.mixedIn,
      bytes: n.bytes,
      short: n.short,
      value: n.value,
      parent: n.from.length ? shown[n.from[0]] : '',
      from: n.from,
      shown,
      made: i + 1,
    };
  });
}
const STEPS2 = schedule();

export const togetherSchedule: Scene<S2> = {
  id: 'together-schedule',
  title: 'One secret, many keys',
  intro: ['together.schedule.tree', 'together.schedule.label', 'together.schedule.stages'],
  notes: ['together.schedule.rfc', 'together.schedule.short'],
  view: [480, 572],
  trace: () => STEPS2,
  draw(s, i, all) {
    const els: El[] = [];
    for (const n of all.slice(0, i + 1)) {
      const [x, y] = POS[n.id];
      if (n.from.length) {
        const [px, py] = POS[n.from[0]];
        // Same row: run under the parent's value, then up to the child. Other rows: drop left of the column, across the gap, down to the child.
        const d = py === y ? `M ${px + 72} ${py + 8} H ${x - 6} V ${y - 20}` : `M ${px - 4} ${py + 8} V ${y - 30} H ${x - 6} V ${y - 20}`;
        els.push(P(`e-${n.id}`, d));
      }
      els.push(T(`l-${n.id}`, x, y - 13, LABEL[n.id], { size: 10 }));
      els.push(T(`v-${n.id}`, x, y, n.short, { role: 'secret', size: 14, k: `shown.${n.id}` }));
    }
    const [cx, cy] = POS[s.id];
    els.push(R('cursor', cx - 6, cy - 22, 78, 34));
    if (i >= 2) els.push(T('in-shared', 110, 140, 'shared secret', { role: 'secret', size: 11 }));
    if (s.mixedIn.startsWith('ClientHello')) els.push(T('in-hash', cx, cy + 22, `hash of ${s.mixedIn}`, { role: 'public', size: 10 }));
    els.push(T('made', 20, 542, s.made, { size: 13, k: 'made' }));
    els.push(T('made-txt', 42, 542, 'of 22 values', { size: 13 }));
    els.push(T('real', 20, 562, s.value, { size: 10, k: 'value', real: true }));
    return els;
  },
  caption(s) {
    if (s.i === 0) return `Early secret ${s.short}: the first step, with no earlier value.`;
    if (s.op === 'extract') return `${cap(NAME[s.id])} ${s.short}: the ${s.mixedIn} mixed into the step value ${s.parent}.`;
    if (s.mixedIn.startsWith('ClientHello')) return `Label ${s.label} and the hash of ${s.mixedIn} give ${NAME[s.id]} ${s.short}.`;
    if (['key', 'iv', 'finished'].includes(s.label)) return `The ${NAME[s.id]} is ${s.short}, ${s.bytes} bytes, made from ${NAME[s.from[0]]} ${s.parent}.`;
    return `Label ${s.label} and ${s.mixedIn} give ${NAME[s.id]} ${s.short}.`;
  },
  check: {
    label: 'Try a label',
    fields: [{ name: 'label', label: 'Label', value: 'c hs traffic' }],
    run(v) {
      const label = String(v.label ?? '').trim();
      if (!label || label.length > 40 || !/^[A-Za-z0-9 ]+$/.test(label)) return 'Type a label of up to 40 letters, digits or spaces.';
      const out = deriveSecret(fromHex(tls.schedule.value.handshake), label, cat(tls.messages.clientHello, tls.messages.serverHello));
      return `Label "${label}" turns handshake secret ${short(tls.schedule.value.handshake)} into ${short(toHex(out))}.`;
    },
  },
};

// ---------- Scene 3: the closing check ----------

interface S3 {
  phase: string;
  position: number;
  transcriptBytes: number;
  parts: number[];
  hash?: string;
  hashFull?: string;
  key?: string;
  keyFull?: string;
  serverMac?: string;
  serverMacFull?: string;
  browserMac?: string;
  browserMacFull?: string;
  match?: boolean;
  before?: string;
  after?: string;
  serverHash?: string;
  browserHash?: string;
}

const T3 = tls.schedule.transcriptToVerify;
const SK3 = fromHex(tls.schedule.value.sHsTraffic);
const GOOD = finished(SK3, T3);
assert(GOOD.mac === toHex(tls.schedule.serverFinished.slice(4)), 'closing check value');
const BAD = Uint8Array.from(T3);
BAD[6] ^= 1;
const FORGED = finished(SK3, BAD);

function closingSteps(): S3[] {
  const parts = tls.sent.slice(0, 5).map((m) => m.bytes);
  assert(parts.reduce((a, b) => a + b, 0) === T3.length, 'parts add up to the transcript');
  const base = { position: 6, transcriptBytes: T3.length, parts };
  const s0: S3 = { ...base, phase: 'messages' };
  const s1: S3 = { ...s0, phase: 'hash', hash: short(GOOD.hash), hashFull: GOOD.hash };
  const s2: S3 = { ...s1, phase: 'key', key: short(GOOD.key), keyFull: GOOD.key };
  const s3: S3 = { ...s2, phase: 'send', serverMac: short(GOOD.mac), serverMacFull: GOOD.mac };
  const s4: S3 = { ...s3, phase: 'compare', browserMac: short(GOOD.mac), browserMacFull: GOOD.mac, match: true };
  const s5: S3 = { ...s4, phase: 'tamper', before: toHex([T3[6]]), after: toHex([BAD[6]]) };
  const s6: S3 = { ...s5, phase: 'rehash', serverHash: short(FORGED.hash), browserHash: short(GOOD.hash) };
  const s7: S3 = { ...s6, phase: 'result', serverMac: short(FORGED.mac), serverMacFull: FORGED.mac, match: false };
  return [s0, s1, s2, s3, s4, s5, s6, s7];
}
const STEPS3 = closingSteps();
const NAMES5 = tls.sent.slice(0, 5).map((m) => m.name);
const HALVES = (hex: string) => [hex.slice(0, 32), hex.slice(32)];

export const togetherFinished: Scene<S3> = {
  id: 'together-finished',
  title: 'The closing check',
  intro: ['together.finished.mac', 'together.finished.tamper', 'together.finished.abort'],
  notes: ['together.finished.note', 'together.finished.key', 'together.finished.order'],
  view: [480, 370],
  trace: () => STEPS3,
  draw(s, i) {
    const els: El[] = [];
    let x = 20;
    s.parts.forEach((p, j) => {
      const w = (p * 440) / 907;
      els.push(R(`part-${j}`, x, 40, w, 30, 'public'));
      if (j > 0) els.push(L(`edge-${j}`, x, 40, 0, 30));
      x += w;
    });
    NAMES5.forEach((name, j) => {
      els.push(T(`row-${j}`, 20, 92 + 16 * j, name, { size: 11 }));
      els.push(T(`bytes-${j}`, 200, 92 + 16 * j, s.parts[j], { size: 11, at: 'end', k: `parts.${j}` }));
      els.push(T(`unit-${j}`, 204, 92 + 16 * j, 'bytes', { size: 11 }));
    });
    els.push(T('tb-n', 260, 92, s.transcriptBytes, { size: 14, k: 'transcriptBytes' }));
    els.push(T('tb-u', 296, 92, 'bytes in all', { size: 11 }));
    if (i >= 1) {
      els.push(T('hash-l', 20, 190, 'hash of all of it', { size: 11 }));
      els.push(T('hash-v', 150, 190, s.hash ?? '', { size: 14, k: 'hash' }));
      HALVES(s.hashFull ?? '').forEach((h, j) => els.push(T(`hash-r${j}`, 20, 202 + 10 * j, h, { size: 8, real: true })));
    }
    if (i >= 2) {
      els.push(T('key-l', 20, 222, 'check key, from the server handshake secret', { size: 11 }));
      els.push(T('key-v', 20, 240, s.key ?? '', { role: 'secret', size: 14, k: 'key' }));
      HALVES(s.keyFull ?? '').forEach((h, j) => els.push(T(`key-r${j}`, 20, 252 + 10 * j, h, { size: 8, real: true })));
    }
    if (i >= 3) {
      els.push(T('sv-l', 20, 272, "server's value", { size: 11 }));
      els.push(T('sv', 20, 290, s.serverMac ?? '', { role: 'public', size: 14, k: 'serverMac' }));
      HALVES(s.serverMacFull ?? '').forEach((h, j) => els.push(T(`sv-r${j}`, 20, 302 + 10 * j, h, { size: 8, real: true })));
      if (s.browserMac !== undefined) {
        els.push(T('bv-l', 250, 272, "browser's value", { size: 11 }));
        els.push(T('bv', 250, 290, s.browserMac, { role: 'public', size: 14, k: 'browserMac' }));
        HALVES(s.browserMacFull ?? '').forEach((h, j) => els.push(T(`bv-r${j}`, 250, 302 + 10 * j, h, { size: 8, real: true })));
      }
    }
    if (s.phase === 'compare') els.push(T('match', 20, 336, 'match', { role: 'ok', size: 14 }));
    if (s.phase === 'result') els.push(T('nomatch', 20, 336, 'no match: connection ends', { role: 'fail', size: 14 }));
    if (i >= 6) {
      els.push(T('sh-l', 250, 190, "server's hash", { size: 11 }));
      els.push(T('sh-v', 340, 190, s.serverHash ?? '', { size: 14, k: 'serverHash' }));
    }
    if (i >= 5) {
      els.push(R('pos', 20 + (6 * 440) / 907, 34, 3, 42, 'attacker'));
      els.push(T('before', 20, 356, s.before ?? '', { role: 'attacker', size: 13, k: 'before' }));
      els.push(T('became', 58, 356, 'became', { size: 12 }));
      els.push(T('after', 124, 356, s.after ?? '', { role: 'attacker', size: 13, k: 'after' }));
      els.push(T('byte-l', 160, 356, `byte ${s.position} of ClientHello`, { size: 11 }));
    }
    return els;
  },
  caption(s) {
    if (s.phase === 'messages') return `The same five messages, ${s.transcriptBytes} bytes in all, are checked.`;
    if (s.phase === 'hash') return `Both sides hash all ${s.transcriptBytes} bytes said so far. The hash starts ${s.hash}.`;
    if (s.phase === 'key') return `Both sides make a check key from the server handshake secret: ${s.key}.`;
    if (s.phase === 'send') return `The server sends check value ${s.serverMac}, made with a key only both sides hold.`;
    if (s.phase === 'compare') return `The browser makes its own check value, ${s.browserMac}, and the two match.`;
    if (s.phase === 'tamper') return `The copies differ: byte ${s.position} is ${s.before} in one and ${s.after} in the other.`;
    if (s.phase === 'rehash') return `The server hashes its copy again and gets ${s.serverHash}, not ${s.browserHash}.`;
    return `One byte differs: the server's value is ${s.serverMac}, the browser expects ${s.browserMac}.`;
  },
  check: {
    label: 'Change one byte',
    fields: [
      { name: 'pos', label: 'Byte position, 0 to 906', value: '6' },
      { name: 'val', label: 'New value, 0 to 255', value: '202' },
    ],
    run(v) {
      const p = String(v.pos ?? '').trim();
      const q = String(v.val ?? '').trim();
      const ok = /^\d+$/.test(p) && /^\d+$/.test(q) && +p <= 906 && +q <= 255;
      if (!ok) return 'Type a position from 0 to 906 and a value from 0 to 255.';
      const pos = +p;
      const val = +q;
      const copy = Uint8Array.from(T3);
      copy[pos] = val;
      const mac = finished(SK3, copy).mac.slice(0, 8);
      if (val === T3[pos]) {
        return `Byte ${pos} is already ${toHex([T3[pos]])}. ` + `The value is ${mac}, which matches. The check passes.`;
      }
      return `Byte ${pos} changed from ${toHex([T3[pos]])} to ${toHex([val])}. ` + `The value is ${mac}, not ${short(GOOD.mac)}. The check fails.`;
    },
  },
};

// ---------- The Double Ratchet: one shared run for scenes 4 and 5 ----------

const AD = enc.encode('alice and bob');
const SK = sha256(enc.encode('shared secret from the first key agreement'));
type Root = Extract<RatchetEvent, { kind: 'root' }>;
type Chain = Extract<RatchetEvent, { kind: 'chain' }>;
type Skip = Extract<RatchetEvent, { kind: 'skip' }>;
type Reused = Extract<RatchetEvent, { kind: 'used-skipped' }>;

const rootOf = (ev: RatchetEvent[], chain: 'send' | 'receive'): Root => {
  const e = ev.find((x): x is Root => x.kind === 'root' && x.chain === chain);
  assert(!!e, `root ${chain} event`);
  return e;
};
const chainOf = (ev: RatchetEvent[], chain: 'send' | 'receive'): Chain => {
  const e = ev.find((x): x is Chain => x.kind === 'chain' && x.chain === chain);
  assert(!!e, `chain ${chain} event`);
  return e;
};

interface Sealed {
  header: Header;
  ciphertext: Uint8Array;
  ev: RatchetEvent[];
}
interface Chat {
  aliceInit: RatchetEvent[];
  one: Sealed;
  two: Sealed;
  three: Sealed;
  rOne: { pt: string; ev: RatchetEvent[] };
  rThree: { pt: string; ev: RatchetEvent[] };
  rTwo: { pt: string; ev: RatchetEvent[] };
  four: Sealed;
  stolen: State;
  rFour: { pt: string; ev: RatchetEvent[] };
  five: Sealed;
  rFive: { pt: string; ev: RatchetEvent[] };
  bob: State;
}

/** Alice sends one, two, three; Bob receives one, three, two; Bob sends four; Alice receives it and sends five; Bob receives five. */
function chat(): Chat {
  const aliceKeys = seededKeys('alice');
  const bobKeys = seededKeys('bob');
  const bobFirst = bobKeys();
  const bob = initBob(SK, bobFirst);
  const aliceInit: RatchetEvent[] = [];
  const alice = initAlice(SK, bobFirst.pub, aliceKeys(), (e) => aliceInit.push(e));
  const sendTo = (s: State, text: string): Sealed => {
    const ev: RatchetEvent[] = [];
    return { ...ratchetEncrypt(s, enc.encode(text), AD, (e) => ev.push(e)), ev };
  };
  const recvTo = (s: State, m: Sealed, next: () => KeyPair, want: string) => {
    const ev: RatchetEvent[] = [];
    const pt = dec.decode(ratchetDecrypt(s, m.header, m.ciphertext, AD, next, (e) => ev.push(e)));
    assert(pt === want, `opened ${want}`);
    return { pt, ev };
  };
  const one = sendTo(alice, 'one');
  const two = sendTo(alice, 'two');
  const three = sendTo(alice, 'three');
  const rOne = recvTo(bob, one, bobKeys, 'one');
  const rThree = recvTo(bob, three, bobKeys, 'three');
  const rTwo = recvTo(bob, two, bobKeys, 'two');
  const four = sendTo(bob, 'four');
  const stolen: State = { ...alice, skipped: new Map(alice.skipped) };
  const rFour = recvTo(alice, four, aliceKeys, 'four');
  const five = sendTo(alice, 'five');
  const rFive = recvTo(bob, five, bobKeys, 'five');
  return { aliceInit, one, two, three, rOne, rThree, rTwo, four, stolen, rFour, five, rFive, bob };
}
const CHAT = chat();

// ---------- Scene 4: a chain that only turns forward ----------

interface S4 {
  phase: string;
  chain: string;
  chainFull: string;
  cur: number;
  keys: Record<string, string>;
  held: number;
  opened: string;
  n?: number;
  mk?: string;
  skipped?: string;
  stolen?: string;
  next?: string;
  earlier?: string[];
}

function chainSteps(): { steps: S4[]; boxes: string[]; stolenFull: string } {
  const c = CHAT;
  const start = rootOf(c.aliceInit, 'send').ck;
  const sends = [c.one, c.two, c.three].map((s) => chainOf(s.ev, 'send'));
  const boxes = [start, ...sends.map((s) => s.ck)];
  const rcvOne = chainOf(c.rOne.ev, 'receive');
  const rcvThree = chainOf(c.rThree.ev, 'receive');
  const skipped = c.rThree.ev.find((x): x is Skip => x.kind === 'skip');
  const reused = c.rTwo.ev.find((x): x is Reused => x.kind === 'used-skipped');
  assert(!!skipped && !!reused, 'skipped and reused key events');
  const mk0 = rcvOne.mk;
  const mk1 = skipped.mk;
  const mk2 = rcvThree.mk;
  assert(reused.mk === mk1, 'the reused key is the skipped one');
  const stolenFull = rcvThree.ck;
  const nextKey = toHex(kdfCk(fromHex(stolenFull))[1]);
  const steps: S4[] = [];
  steps.push({ phase: 'start', chain: short(start), chainFull: start, cur: 0, keys: {}, held: 0, opened: '' });
  sends.forEach((s, n) => {
    const keys = Object.fromEntries(sends.slice(0, n + 1).map((x, j) => [String(j), short(x.mk)]));
    steps.push({ phase: 'send', n, chain: short(s.ck), chainFull: s.ck, cur: n + 1, mk: short(s.mk), keys, held: 0, opened: '' });
  });
  steps.push({ phase: 'receive', chain: short(rcvOne.ck), chainFull: rcvOne.ck, cur: 1, mk: short(mk0), keys: { 0: short(mk0) }, held: 0, opened: '0' });
  steps.push({ phase: 'skip', chain: short(rcvThree.ck), chainFull: rcvThree.ck, cur: 3, mk: short(mk2), skipped: short(mk1), keys: { 0: short(mk0), 2: short(mk2) }, held: 1, opened: '0 2' });
  steps.push({ phase: 'late', chain: short(rcvThree.ck), chainFull: rcvThree.ck, cur: 3, mk: short(mk1), keys: { 0: short(mk0), 1: short(mk1), 2: short(mk2) }, held: 0, opened: '0 2 1' });
  steps.push({
    phase: 'steal',
    chain: short(rcvThree.ck),
    chainFull: rcvThree.ck,
    cur: 3,
    keys: { 0: short(mk0), 1: short(mk1), 2: short(mk2) },
    held: 0,
    opened: '0 2 1',
    stolen: short(stolenFull),
    next: short(nextKey),
    earlier: [short(mk0), short(mk1), short(mk2)],
  });
  assert(steps[7].next === short(toHex(kdfCk(fromHex(stolenFull))[1])), 'next key');
  return { steps, boxes: boxes.map(short), stolenFull: boxes[3] };
}
const CHAIN = chainSteps();
const CHAIN_STEPS = CHAIN.steps;
const BOX_X = (j: number) => 20 + 115 * j;
/** Drawn under the chain box of the same index. Message 2 is drawn at its own index too. */
const ARRIVE: Record<number, number> = { 0: 4, 2: 5, 1: 6 };
const ARRIVAL_SLOT: Record<number, number> = { 0: 0, 2: 1, 1: 2 };
const EACH = ['one', 'two', 'three'];

export const togetherChain: Scene<S4> = {
  id: 'together-chain',
  title: 'A chain that only turns forward',
  intro: ['together.chain.context', 'together.chain.step', 'together.chain.back'],
  notes: ['together.chain.order', 'together.chain.vectors'],
  view: [480, 420],
  trace: () => CHAIN_STEPS,
  draw(s, i) {
    const els: El[] = [];
    for (let j = 0; j <= s.cur; j++) {
      const x = BOX_X(j);
      const live = j === s.cur;
      els.push(R(`ck-${j}`, x, 40, 100, 50, live ? 'secret' : 'plain'));
      els.push(T(`ckv-${j}`, x + 8, 60, CHAIN.boxes[j], { size: 12, k: live ? 'chain' : undefined }));
      els.push(T(`ckl-${j}`, x + 8, 80, live ? 'chain key' : 'deleted', { size: 10 }));
      if (j >= 1) {
        els.push(L(`ca-${j}`, x - 15, 65, 15, 0, 'secret'));
        els.push(T(`hm2-${j}`, x - 57, 30, 'HMAC with byte 2', { size: 10, at: 'middle' }));
      }
    }
    for (const key of Object.keys(s.keys)) {
      const j = +key;
      const x = BOX_X(j);
      els.push(L(`ma-${j}`, x + 50, 90, 0, 30));
      els.push(T(`hm1-${j}`, x + 56, 110, 'HMAC with byte 1', { size: 10 }));
      els.push(R(`mk-${j}`, x, 120, 100, 40, 'secret'));
      els.push(T(`mkv-${j}`, x + 8, 140, s.keys[key], { size: 12 }));
      els.push(T(`mkl-${j}`, x + 8, 154, 'message key', { size: 10 }));
    }
    for (let j = 0; j < 3; j++) {
      if (i <= j) continue;
      const arrived = i >= ARRIVE[j];
      const x = arrived ? 320 : 20;
      const y = 196 + 32 * (arrived ? ARRIVAL_SLOT[j] : j);
      els.push(R(`msg-${j}`, x, y, 100, 26, 'message'));
      els.push(T(`msg-t-${j}`, x + 8, y + 17, EACH[j], { size: 12 }));
    }
    if (i >= 1) {
      els.push(T('sent-l', 20, 182, 'sent by Alice', { size: 11 }));
      els.push(T('got-l', 320, 182, 'received by Bob', { size: 11 }));
    }
    if (s.held === 1) {
      els.push({ ...R('held', 320, 292, 150, 26, 'secret'), n: 'held' });
      els.push(T('held-t', 328, 309, 'kept for message 1', { size: 11 }));
    }
    if (s.phase === 'steal') {
      els.push(R('thief', 20, 300, 170, 52, 'attacker'));
      els.push(T('thief-t', 28, 318, 'thief has', { size: 11 }));
      els.push(T('stolen', 28, 338, s.stolen ?? '', { role: 'attacker', size: 12, k: 'stolen' }));
      els.push(L('can-make', 190, 326, 70, 0, 'attacker'));
      els.push(T('can-make-t', 196, 318, 'can make', { role: 'attacker', size: 10 }));
      els.push(R('next-box', 270, 300, 150, 52, 'attacker'));
      els.push(T('next-t', 278, 318, 'next key', { size: 11 }));
      els.push(T('next-val', 278, 338, s.next ?? '', { role: 'attacker', size: 12, k: 'next' }));
      els.push(T('back-t', 20, 370, 'cannot go back to these', { role: 'fail', size: 11 }));
      (s.earlier ?? []).forEach((e, j) => {
        els.push(R(`earlier-${j}`, 20 + 120 * j, 378, 110, 22, 'fail'));
        els.push(T(`earlier-t-${j}`, 28 + 120 * j, 393, e, { role: 'fail', size: 11 }));
      });
    }
    els.push(T('real', 20, 414, s.chainFull, { size: 9, real: true }));
    return els;
  },
  caption(s, i, all) {
    if (s.phase === 'start') return `Alice starts with chain key ${s.chain}. Bob reaches the same value.`;
    if (s.phase === 'send') {
      const prev = all[i - 1].chain;
      return `Chain key ${prev} gives message key ${s.mk} for message ${EACH[s.n ?? 0]}, then is deleted.`;
    }
    if (s.phase === 'receive') return `Bob opens message one with key ${s.mk}, and the chain moves on to ${s.chain}.`;
    if (s.phase === 'skip') return `Message three arrives before two. Bob makes key ${s.skipped} for two and keeps it.`;
    if (s.phase === 'late') return `Message two arrives last. Bob opens it with the kept key ${s.mk}.`;
    return `A thief with chain key ${s.stolen} can make ${s.next} next, but not the earlier keys.`;
  },
  check: {
    label: 'Steal and run forward',
    fields: [{ name: 'steps', label: 'Steps forward, 1 to 2000', value: '2000' }],
    run(v) {
      const raw = String(v.steps ?? '').trim();
      if (!/^\d+$/.test(raw) || +raw < 1 || +raw > 2000) return 'Type a whole number from 1 to 2000.';
      const steps = +raw;
      const earlier = new Set(CHAT_EARLIER);
      let ck: Uint8Array = fromHex(CHAIN.stolenFull);
      let found = 0;
      for (let k = 0; k < steps; k++) {
        const [next, mk] = kdfCk(ck);
        ck = next;
        if (earlier.has(toHex(mk))) found++;
      }
      return `${steps} steps forward made ${steps} new keys. ` + `Earlier keys found among them: ${found} of 3.`;
    },
  },
};
const CHAT_EARLIER = [chainOf(CHAT.rOne.ev, 'receive').mk, (CHAT.rTwo.ev.find((x): x is Reused => x.kind === 'used-skipped') as Reused).mk, chainOf(CHAT.rThree.ev, 'receive').mk];

// ---------- Scene 5: a fresh key agreement on every reply ----------

interface S5 {
  phase: string;
  root: string;
  alicePub: string;
  bobPub: string;
  dh?: string;
  dhFull?: string;
  chain?: string;
  mk?: string;
  mkFull?: string;
  headerKey?: string;
  thiefDh?: string;
  thiefOpens?: string;
  thiefMisses?: string;
  reachable?: boolean;
  full?: string;
}

function replySteps(): S5[] {
  const c = CHAT;
  const init = rootOf(c.aliceInit, 'send');
  const bobSend = rootOf(c.rOne.ev, 'send');
  const bobRecv = rootOf(c.rOne.ev, 'receive');
  const fourSend = chainOf(c.four.ev, 'send');
  const aliceRecv = rootOf(c.rFour.ev, 'receive');
  const aliceRecvChain = chainOf(c.rFour.ev, 'receive');
  const aliceSend = rootOf(c.rFour.ev, 'send');
  const fiveSend = chainOf(c.five.ev, 'send');
  assert(bobRecv.rk !== bobSend.rk, 'bob ratchet step');
  assert(c.four.header.dh.length === 32 && toHex(c.four.header.dh) === bobSend.myPub, 'four is sent with bob new key');
  assert(toHex(c.five.header.dh) === aliceSend.myPub, 'five is sent with alice new key');
  assert(aliceRecv.dhOut === bobSend.dhOut, 'both sides agree on the fresh result');

  // The thief holds a copy of Alice's state from before she received four.
  const stolen = c.stolen;
  const thiefDh = toHex(x25519(stolen.DHs.priv, fromHex(aliceRecv.theirPub)));
  assert(thiefDh === bobSend.dhOut, 'the thief can redo the agreement she already had');
  const thief: State = { ...stolen, skipped: new Map(stolen.skipped) };
  const guess = () => keyPair(sha256(enc.encode('a guess')));
  const opened: RatchetEvent[] = [];
  const pt = dec.decode(ratchetDecrypt(thief, c.four.header, c.four.ciphertext, AD, guess, (e) => opened.push(e)));
  assert(pt === 'four', 'the thief opens four');
  const thiefOpens = chainOf(opened, 'receive').mk;
  assert(thiefOpens === aliceRecvChain.mk, 'the thief makes the same key as Alice');
  let locked = false;
  try {
    ratchetDecrypt(thief, c.five.header, c.five.ciphertext, AD, guess);
  } catch {
    locked = true;
  }
  assert(locked, 'the thief cannot open five');
  assert(toHex(x25519(stolen.DHs.priv, fromHex(aliceSend.myPub))) !== aliceSend.dhOut, 'the thief cannot redo the new agreement');

  const base = { root: short(init.rk), alicePub: short(init.myPub), bobPub: short(init.theirPub) };
  const s0: S5 = { ...base, phase: 'start' };
  const s1: S5 = { ...s0, phase: 'bobNew', root: short(bobSend.rk), bobPub: short(bobSend.myPub), dh: short(bobSend.dhOut), dhFull: bobSend.dhOut, chain: short(bobSend.ck), full: bobSend.dhOut };
  const s2: S5 = { ...s1, phase: 'bobSends', mk: short(fourSend.mk), mkFull: fourSend.mk, headerKey: short(toHex(c.four.header.dh)), full: fourSend.mk, dh: undefined, dhFull: undefined, chain: undefined };
  const s3: S5 = { ...s2, phase: 'aliceReceives', root: short(aliceRecv.rk), dh: short(aliceRecv.dhOut), dhFull: aliceRecv.dhOut, chain: undefined, headerKey: undefined, mk: short(aliceRecvChain.mk), mkFull: aliceRecvChain.mk, full: aliceRecv.dhOut };
  const s4: S5 = { ...s3, phase: 'aliceNew', root: short(aliceSend.rk), alicePub: short(aliceSend.myPub), dh: short(aliceSend.dhOut), dhFull: aliceSend.dhOut, chain: short(aliceSend.ck), mk: undefined, mkFull: undefined, full: aliceSend.dhOut };
  const s5: S5 = { ...s4, phase: 'aliceSends', mk: short(fiveSend.mk), mkFull: fiveSend.mk, headerKey: short(toHex(c.five.header.dh)), dh: undefined, dhFull: undefined, chain: undefined, full: fiveSend.mk };
  const s6: S5 = { ...s5, phase: 'thief', mk: undefined, mkFull: undefined, headerKey: undefined, full: undefined, thiefDh: short(thiefDh), thiefOpens: short(thiefOpens), thiefMisses: short(fiveSend.mk), reachable: false };
  return [s0, s1, s2, s3, s4, s5, s6];
}
const REPLY_STEPS = replySteps();

/** Bob's reply after receiving five. Used by the check, which reruns the whole run. */
function bobReply(text: string) {
  const c = chat();
  const ev: RatchetEvent[] = [];
  const out = ratchetEncrypt(c.bob, enc.encode(text), AD, (e) => ev.push(e));
  return { header: out.header, ciphertext: out.ciphertext, mk: chainOf(ev, 'send').mk };
}

export const togetherReply: Scene<S5> = {
  id: 'together-reply',
  title: 'A fresh key agreement on every reply',
  intro: ['together.reply.dh', 'together.reply.heal'],
  notes: ['together.reply.limit'],
  view: [480, 400],
  trace: () => REPLY_STEPS,
  draw(s) {
    const els: El[] = [
      T('head-alice', 40, 20, 'Alice', { size: 14 }),
      T('head-bob', 360, 20, 'Bob', { size: 14 }),
      T('pub-a-l', 40, 44, 'public key', { size: 11 }),
      T('pub-b-l', 360, 44, 'public key', { size: 11 }),
      T('alicePub', 40, 62, s.alicePub, { role: 'public', size: 14, k: 'alicePub' }),
      T('bobPub', 360, 62, s.bobPub, { role: 'public', size: 14, k: 'bobPub' }),
      R('priv-a', 40, 80, 110, 24),
      T('priv-a-t', 50, 97, 'private', { role: 'secret', size: 11 }),
      R('priv-b', 360, 80, 110, 24),
      T('priv-b-t', 370, 97, 'private', { role: 'secret', size: 11 }),
      R('root-box', 150, 150, 150, 46, 'secret'),
      T('root-l', 160, 166, 'root key', { size: 11 }),
      T('root-v', 160, 186, s.root, { size: 14, k: 'root' }),
    ];
    if (s.dh !== undefined) {
      els.push(L('dh-in-a', 95, 104, 55, 122));
      els.push(L('dh-in-b', 400, 104, -100, 122));
      els.push(R('dh-box', 150, 226, 150, 44, 'secret'));
      els.push(T('dh-l', 158, 240, 'fresh key agreement', { size: 10 }));
      els.push(T('dh-v', 158, 262, s.dh, { size: 14, k: 'dh' }));
      els.push(L('dh-up', 225, 226, 0, -30));
      if (s.chain !== undefined) {
        els.push(R('chain-box', 150, 300, 150, 44, 'secret'));
        els.push(T('chain-l', 158, 314, 'new chain', { size: 10 }));
        els.push(T('chain-v', 158, 334, s.chain, { size: 14, k: 'chain' }));
        els.push(L('dh-down', 225, 270, 0, 30));
      }
    }
    if (s.headerKey !== undefined) {
      const body = s.phase === 'bobSends' ? 'four' : 'five';
      els.push(R('envelope', 150, 236, 110, 28, 'message'));
      els.push(T('envelope-t', 160, 255, body, { size: 13 }));
      els.push(T('header-l', 150, 284, 'header key', { size: 11 }));
      els.push(T('headerKey', 150, 302, s.headerKey, { role: 'public', size: 14, k: 'headerKey' }));
    }
    if (s.mk !== undefined) {
      els.push(T('mk-l', 320, 236, 'message key', { size: 11 }));
      els.push(T('mk', 320, 254, s.mk, { role: 'secret', size: 14, k: 'mk' }));
    }
    if (s.phase === 'thief') {
      els.push(R('thief', 20, 240, 120, 64, 'attacker'));
      els.push(T('thief-l1', 28, 256, 'copy of', { size: 11 }));
      els.push(T('thief-l2', 28, 270, "Alice's state", { size: 11 }));
      els.push(R('four-box', 300, 236, 110, 26, 'message'));
      els.push(T('four-t', 312, 254, 'four', { size: 13 }));
      els.push(R('five-box', 300, 290, 110, 26, 'message'));
      els.push(T('five-t', 312, 308, 'five', { size: 13 }));
      els.push(L('opens', 140, 262, 160, -13, 'attacker'));
      els.push(T('opens-t', 180, 246, 'opens', { role: 'attacker', size: 11 }));
      els.push(L('locked', 140, 284, 160, 19, 'fail'));
      els.push(T('locked-t', 200, 320, 'locked out', { role: 'fail', size: 11 }));
    }
    if (s.full !== undefined) els.push(T('real', 20, 380, s.full, { size: 9, real: true }));
    return els;
  },
  caption(s) {
    if (s.phase === 'start') return `Both sides start from root key ${s.root}, with their first public keys.`;
    if (s.phase === 'bobNew') return `Bob makes a new key pair, public part ${s.bobPub}, and agrees ${s.dh} with Alice.`;
    if (s.phase === 'bobSends') return `Bob seals four with message key ${s.mk} and sends it with header key ${s.headerKey}.`;
    if (s.phase === 'aliceReceives') return `Alice opens four: a fresh agreement ${s.dh} gives her chain key and message key ${s.mk}.`;
    if (s.phase === 'aliceNew') return `Alice makes new key pair ${s.alicePub}. Fresh result ${s.dh} starts her new chain.`;
    if (s.phase === 'aliceSends') return `Alice seals five with message key ${s.mk}, under her new public key ${s.headerKey}.`;
    return "The thief's copy opens four, not five: Alice's new private key was never copied.";
  },
  check: {
    label: 'Send a reply',
    fields: [{ name: 'text', label: "Bob's reply", value: 'four' }],
    run(v) {
      const text = String(v.text ?? '').trim();
      if (!text || text.length > 40) return 'Type a reply of up to 40 characters.';
      const r = bobReply(text);
      return `Bob's reply is sealed into ${r.ciphertext.length} bytes ` + `with a new public key ${short(toHex(r.header.dh))} and message key ${short(r.mk)}.`;
    },
  },
};

// ---------- Scene 6: two key agreements side by side ----------

interface S6 {
  phase: string;
  clientBytes: number;
  clientKem: number;
  clientX: number;
  serverBytes: number;
  serverKem: number;
  serverX: number;
  ek?: string;
  xPub?: string;
  ct?: string;
  sPub?: string;
  kem?: string;
  ecdh?: string;
  agree?: boolean;
  joined?: number;
  first?: string;
  second?: string;
  handshake?: string;
  known?: string;
  unknown?: number;
  reachable?: boolean;
  full?: string;
}

function hybridSteps(): S6[] {
  const seed = (l: string) => sha256(enc.encode(l));
  const client = hybridClient(seed('hybrid d'), seed('hybrid z'), seed('hybrid client x25519'));
  const server = hybridServer(client.share, seed('hybrid m'), seed('hybrid server x25519'));
  const done = hybridClientFinish(client, server.share);
  assert(toHex(done.secret) === toHex(server.secret), 'both sides get the same secret');
  const hs = keySchedule(server.secret, tls.messages).value.handshake;
  const clientKem = client.share.slice(0, 1184).length;
  const clientX = client.share.slice(1184).length;
  const serverKem = server.share.slice(0, 1088).length;
  const serverX = server.share.slice(1088).length;
  const agree = toHex(done.secret) === toHex(server.secret);
  // A listener who knows the X25519 half, and guesses the ML-KEM half as zeros, gets a different handshake secret.
  const guess = keySchedule(cat(new Uint8Array(32), server.ecdh), tls.messages).value.handshake;
  const base = { clientBytes: client.share.length, clientKem, clientX, serverBytes: server.share.length, serverKem, serverX };
  const s0: S6 = { ...base, phase: 'browserShare', ek: toHex(client.share.slice(0, 4)), xPub: toHex(client.share.slice(1184, 1188)) };
  const s1: S6 = { ...s0, phase: 'serverShare', ct: toHex(server.share.slice(0, 4)), sPub: toHex(server.share.slice(1088, 1092)), kem: short(toHex(server.kem)), ecdh: short(toHex(server.ecdh)), full: toHex(server.kem) };
  const s2: S6 = { ...s1, phase: 'browserOpens', kem: short(toHex(done.kem)), ecdh: short(toHex(done.ecdh)), agree, full: toHex(done.kem) };
  const s3: S6 = { ...s2, phase: 'join', joined: done.secret.length, first: short(toHex(done.kem)), second: short(toHex(done.ecdh)), handshake: short(hs), full: toHex(done.secret) };
  const s4: S6 = { ...s3, phase: 'quantum', known: short(toHex(server.ecdh)), unknown: server.kem.length, reachable: guess === hs, full: toHex(server.ecdh) };
  assert(!s4.reachable, 'the listener cannot reach the handshake secret');
  return [s0, s1, s2, s3, s4];
}
const HYBRID = hybridSteps();

export const togetherHybrid: Scene<S6> = {
  id: 'together-hybrid',
  title: 'Two key agreements side by side',
  intro: ['together.hybrid.forward', 'together.hybrid.std', 'together.hybrid.shares', 'together.hybrid.join'],
  notes: ['together.hybrid.either', 'together.hybrid.quantum', 'together.hybrid.half', 'together.hybrid.checked'],
  view: [480, 412],
  trace: () => HYBRID,
  draw(s, i) {
    const els: El[] = [
      T('browser-l', 20, 22, 'browser sends', { size: 12 }),
      T('cb-kem-l', 20, 40, 'ML-KEM', { size: 10 }),
      T('cb-x-l', 408, 40, 'X25519', { size: 10 }),
      R('cb-kem', 20, 46, 426.24, 26, 'public'),
      R('cb-x', 446.24, 46, 11.52, 26, 'public'),
      T('cb-kem-k', 20, 90, 'ML-KEM key', { size: 11 }),
      T('clientKem', 110, 90, s.clientKem, { size: 11, k: 'clientKem' }),
      T('cb-kem-u', 140, 90, 'bytes', { size: 11 }),
      T('cb-x-k', 20, 108, 'X25519 key', { size: 11 }),
      T('clientX', 110, 108, s.clientX, { size: 11, k: 'clientX' }),
      T('cb-x-u', 140, 108, 'bytes', { size: 11 }),
      T('server-l', 20, 150, 'server answers', { size: 12 }),
      T('sv-kem-l', 20, 166, 'ML-KEM', { size: 10 }),
      T('sv-x-l', 408, 166, 'X25519', { size: 10 }),
      R('sv-kem', 20, 172, 391.68, 26, 'public'),
      R('sv-x', 411.68, 172, 11.52, 26, 'public'),
      T('sv-kem-k', 20, 216, 'ML-KEM key', { size: 11 }),
      T('serverKem', 110, 216, s.serverKem, { size: 11, k: 'serverKem' }),
      T('sv-kem-u', 140, 216, 'bytes', { size: 11 }),
      T('sv-x-k', 20, 234, 'X25519 key', { size: 11 }),
      T('serverX', 110, 234, s.serverX, { size: 11, k: 'serverX' }),
      T('sv-u', 140, 234, 'bytes', { size: 11 }),
    ];
    if (i >= 1) {
      els.push(R('sv-half-kem', 200, 210, 120, 34, 'secret'));
      els.push(T('sv-half-kem-l', 206, 224, 'ML-KEM half', { size: 10 }));
      els.push(T('sv-half-kem-v', 206, 238, s.kem ?? '', { size: 12, k: 'kem' }));
      els.push(R('sv-half-x', 330, 210, 120, 34, 'secret'));
      els.push(T('sv-half-x-l', 336, 224, 'X25519 half', { size: 10 }));
      els.push(T('sv-half-x-v', 336, 238, s.ecdh ?? '', { size: 12, k: 'ecdh' }));
    }
    if (i >= 2) {
      els.push(R('cb-half-kem', 200, 84, 120, 34, 'secret'));
      els.push(T('cb-half-kem-l', 206, 98, 'ML-KEM half', { size: 10 }));
      els.push(T('cb-half-kem-v', 206, 112, s.kem ?? '', { size: 12, k: 'kem' }));
      els.push(R('cb-half-x', 330, 84, 120, 34, 'secret'));
      els.push(T('cb-half-x-l', 336, 98, 'X25519 half', { size: 10 }));
      els.push(T('cb-half-x-v', 336, 112, s.ecdh ?? '', { size: 12, k: 'ecdh' }));
      els.push(T('same', 200, 262, 'same on both sides', { role: 'ok', size: 12 }));
    }
    if (i === 3) {
      els.push(R('joined-box', 20, 280, 300, 30, 'secret'));
      els.push(T('joined-l', 28, 300, 'joined secret,', { size: 11 }));
      els.push(T('joined-v', 140, 300, s.joined ?? 0, { size: 11, k: 'joined' }));
      els.push(T('joined-u', 164, 300, 'bytes', { size: 11 }));
      els.push(L('to-key', 60, 310, 0, 24));
      els.push(T('hs-l', 20, 346, 'handshake secret', { size: 11 }));
      els.push(T('handshake', 20, 364, s.handshake ?? '', { size: 14, k: 'handshake' }));
      els.push(T('hs-note', 150, 364, 'key schedule, as in scene 2', { size: 11 }));
    }
    if (i === 4) {
      els.push(R('listener', 20, 280, 200, 46, 'attacker'));
      els.push(T('listener-l', 28, 298, 'listener has', { size: 11 }));
      els.push(T('known', 28, 316, s.known ?? '', { size: 12, k: 'known' }));
      els.push(R('unknown-box', 240, 280, 220, 46, 'fail'));
      els.push(T('unknown-l', 248, 298, 'ML-KEM half', { role: 'fail', size: 11 }));
      els.push(T('unknown-t', 248, 316, 'unknown,', { role: 'fail', size: 11 }));
      els.push(T('unknown-v', 318, 316, s.unknown ?? 0, { role: 'fail', size: 11, k: 'unknown' }));
      els.push(T('unknown-u', 344, 316, 'bytes', { role: 'fail', size: 11 }));
      els.push(T('out-of-reach', 20, 346, 'handshake secret out of reach', { role: 'fail', size: 11 }));
    }
    if (s.full !== undefined) {
      // One half is 64 hex characters; the joined 64 bytes are 128, so they take two lines.
      const a = s.full.slice(0, 64);
      const b = s.full.slice(64);
      els.push(T('real-a', 20, 392, a, { size: 9, real: true }));
      if (b) els.push(T('real-b', 20, 404, b, { size: 9, real: true }));
    }
    return els;
  },
  caption(s) {
    if (s.phase === 'browserShare') return `The browser sends ${s.clientBytes} bytes: a ${s.clientKem}-byte ML-KEM key, then a ${s.clientX}-byte X25519 key.`;
    if (s.phase === 'serverShare') return `The server answers with ${s.serverBytes} bytes and gets two halves, ${s.kem} and ${s.ecdh}.`;
    if (s.phase === 'browserOpens') return 'The browser opens the server share and gets the same two halves.';
    if (s.phase === 'join') return `Joined, the halves make ${s.joined} bytes for the key schedule.`;
    return 'A quantum listener could find the X25519 half, but not the ML-KEM half.';
  },
  check: {
    label: 'Run both',
    fields: [{ name: 'seed', label: 'Any word', value: 'hello' }],
    run(v) {
      const seed = String(v.seed ?? '').trim().slice(0, 40);
      if (!seed) return 'Type a word first.';
      try {
        const s = (l: string) => sha256(enc.encode(l));
        const client = hybridClient(s(`${seed} d`), s(`${seed} z`), s(`${seed} client`));
        const server = hybridServer(client.share, s(`${seed} m`), s(`${seed} server`));
        const done = hybridClientFinish(client, server.share);
        const agreeWord = toHex(done.secret) === toHex(server.secret) ? 'yes' : 'no';
        const joined = done.secret.length;
        return `ML-KEM half ${short(toHex(server.kem))}, X25519 half ${short(toHex(server.ecdh))}. ` + `Joined: ${joined} bytes. Both sides agree: ${agreeWord}.`;
      } catch (err) {
        return `Could not run: ${(err as Error).message}.`;
      }
    },
  },
};
