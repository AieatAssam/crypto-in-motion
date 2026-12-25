import { x25519 } from '../crypto/dh';
import { hkdfExtract } from '../crypto/kdf';
import { flip } from '../crypto/fingerprints';
import * as rfc from '../crypto/rfc8448';
import { initAlice, initBob, kdfCk, keyPair, ratchetDecrypt, ratchetEncrypt, seededKeys, type Header, type KeyPair, type RatchetEvent, type State } from '../crypto/ratchet';
import { sha256 } from '../crypto/sha2';
import { CT, EK, deriveSecret, finished, fromHex, hybridClient, hybridClientFinish, hybridServer, keySchedule, rfc8448, toHex, type KeyNode } from '../crypto/tls';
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
/** A 32-byte value written as two lines of 32 characters, so each line fits beside the other half. */
const HALVES = (hex: string) => [hex.slice(0, 32), hex.slice(32)];
/** A value written as lines of 64 characters, for the full-size line at the bottom of a step. */
const LINES = (hex: string) => (hex.match(/.{1,64}/g) ?? []) as string[];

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
  /** Message bytes the browser has sent up to and including this message. */
  clientSent: number;
  serverSent: number;
  /** Rows of the messages that share one record (the first and the last). */
  recFirst: number;
  recLast: number;
}

function order(): S1[] {
  const sent = tls.sent;
  assert(sent.length === 12 && sent.every((m, i) => m.name === NAMES[i]), 'message order');
  assert(tls.shared === toHex(x25519(fromHex(rfc.clientPrivate), fromHex(tls.serverShare))), 'shared secret');
  const sums = { client: 0, server: 0 };
  const recFirst = sent.findIndex((m) => m.recordIndex === 0);
  const recLast = sent.length - 1 - [...sent].reverse().findIndex((m) => m.recordIndex === 0);
  return sent.map((m, i) => {
    // Each message adds its own bytes as it is drawn. The record it travelled in is shown separately.
    sums[m.from] += m.bytes;
    return { i, from: m.from, name: m.name, piece: PIECE[i], bytes: m.bytes, scrambled: m.scrambled, recordBytes: m.recordBytes, clientSent: sums.client, serverSent: sums.server, recFirst, recLast };
  });
}
const STEPS1 = order();
const COUNT1 = STEPS1.length;

export const togetherOrder: Scene<S1> = {
  id: 'together-order',
  title: 'Who sends what, in order',
  intro: ['together.order.goal'],
  notes: ['together.order.source', 'together.order.sizes', 'together.order.record', 'together.order.note'],
  view: [480, 536],
  parts: [
    { title: 'Two hellos, in the clear', say: 'together.order.sequence' },
    { title: 'The server shows who it is', say: 'together.order.scrambled' },
    { title: 'Finish, then the page', say: 'together.order.data' },
  ],
  partOf: (s) => (s.i < 2 ? 0 : s.i < 6 ? 1 : 2),
  trace: () => STEPS1,
  draw(s, i, all) {
    const els: El[] = [T('head-browser', 40, 20, 'browser', { size: 13 }), T('head-server', 320, 20, 'server', { size: 13 })];
    for (let j = 0; j <= s.i; j++) {
      const m = all[j];
      const y = 56 + 36 * j;
      const [x0, x1] = m.from === 'client' ? [40, 320] : [320, 40];
      const role: Role = m.scrambled ? 'message' : 'public';
      els.push(L(`arrow-${j}`, x0, y, x1 - x0, 0, role));
      // The arrowhead at the receiver's end, so every row shows its direction.
      els.push(P(`head-${j}`, m.from === 'client' ? `M 314 ${y - 4} L 320 ${y} L 314 ${y + 4}` : `M 46 ${y - 4} L 40 ${y} L 46 ${y + 4}`, role));
      els.push(T(`name-${j}`, 180, y - 8, m.name, { size: 12, at: 'middle' }));
      els.push(T(`bytes-${j}`, 58, y + 14, m.bytes, { size: 11, at: 'end', k: j === i ? 'bytes' : undefined }));
      els.push(T(`unit-${j}`, 62, y + 14, ' bytes', { size: 11 }));
      els.push(T(`state-${j}`, 110, y + 14, m.scrambled ? 'scrambled' : 'in the clear', { size: 11 }));
      els.push(T(`piece-${j}`, 225, y + 14, m.piece, { size: 11 }));
      els.push(T(`from-${j}`, 370, y + 14, `from ${m.from === 'client' ? 'browser' : 'server'}`, { size: 11 }));
    }
    if (i >= s.recLast && s.recLast > s.recFirst) {
      els.push(T('record-a', 20, 486, 'the scrambled messages share one record of', { size: 11 }));
      els.push(T('record-n', 306, 486, all[s.recFirst].recordBytes, { size: 11, k: i === s.recLast ? 'recordBytes' : undefined }));
      els.push(T('record-b', 340, 486, 'bytes', { size: 11 }));
    }
    els.push(T('cw', 40, 508, 'browser has sent', { size: 12 }));
    els.push(T('cw-n', 176, 508, s.clientSent, { size: 12, k: 'clientSent' }));
    els.push(T('cw-u', 212, 508, 'bytes of messages', { size: 12 }));
    els.push(T('sw', 40, 528, 'server has sent', { size: 12 }));
    els.push(T('sw-n', 176, 528, s.serverSent, { size: 12, k: 'serverSent' }));
    els.push(T('sw-u', 212, 528, 'bytes of messages', { size: 12 }));
    return els;
  },
  caption(s) {
    const who = s.from === 'client' ? 'browser' : 'server';
    if (s.i === 0) return `The browser sends ${s.name}, its opening message: ${s.bytes} bytes, in the clear.`;
    if (s.i === 3) return `The server sends ${s.name}: ${s.bytes} bytes, scrambled, in a ${s.recordBytes}-byte record.`;
    if (s.i === 6) return `The browser sends ${s.name}: ${s.bytes} bytes, in a ${s.recordBytes}-byte record. The handshake is done.`;
    return s.scrambled ? `The ${who} sends ${s.name}: ${s.bytes} bytes, scrambled.` : `The ${who} sends ${s.name}: ${s.bytes} bytes, in the clear.`;
  },
  check: {
    label: 'Look up a message',
    fields: [{ name: 'n', label: `Message number, 1 to ${COUNT1}`, value: '5' }],
    run(v) {
      const raw = String(v.n ?? '').trim();
      if (!/^\d+$/.test(raw) || +raw < 1 || +raw > COUNT1) return `Type a whole number from 1 to ${COUNT1}.`;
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
  sHsTraffic: [96, 190],
  sHsKey: [216, 190],
  sHsIv: [316, 190],
  sFinishedKey: [400, 190],
  cHsTraffic: [96, 240],
  cHsKey: [216, 240],
  cHsIv: [316, 240],
  cFinishedKey: [400, 240],
  derived2: [20, 290],
  master: [20, 340],
  sApTraffic: [96, 390],
  sApKey: [216, 390],
  sApIv: [316, 390],
  cApTraffic: [96, 440],
  cApKey: [216, 440],
  cApIv: [316, 440],
  expMaster: [96, 490],
  resMaster: [216, 490],
  resumption: [340, 490],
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
  expMaster: 'for other uses',
  resMaster: 'for reconnecting',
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
  expMaster: 'secret for other uses',
  resMaster: 'secret for reconnecting',
  resumption: 'ticket key',
};
/** The messages a value is bound to, in words a reader can follow. */
const MIX: Record<string, string> = {
  'ClientHello to ServerHello': 'the hash of both hellos',
  'ClientHello to server Finished': 'the hash of the messages so far',
  'ClientHello to client Finished': 'the hash of the messages so far',
  'ticket number': 'the ticket number',
};

interface S2 {
  i: number;
  stage: number;
  id: string;
  /** The last value this step makes. The same as id when it makes one. */
  last: string;
  /** Every value made so far, in order. */
  drawn: { id: string; parentId: string; short: string }[];
  parentId: string;
  label: string;
  op: KeyNode['op'];
  mixed: string;
  bytes: number;
  short: string;
  value: string;
  parent: string;
  shown: Record<string, string>;
  made: number;
  total: number;
}

/** The values each step makes, by stage. The server row goes one value at a time. The other rows repeat it, so each is one step. */
const PLAN = [
  [['early'], ['derived1'], ['handshake']],
  [['sHsTraffic'], ['sHsKey'], ['sHsIv'], ['sFinishedKey'], ['cHsTraffic', 'cHsKey', 'cHsIv', 'cFinishedKey']],
  [['derived2'], ['master'], ['sApTraffic', 'sApKey', 'sApIv'], ['cApTraffic', 'cApKey', 'cApIv']],
  [['expMaster', 'resMaster', 'resumption']],
];
/** What a step that makes a whole row says. */
const ROW_SAYS: Record<string, string> = {
  cHsTraffic: 'The browser gets a row of its own, made the same way with other labels.',
  sApTraffic: 'The server gets a new key and starting value for the page itself.',
  cApTraffic: 'So does the browser. From here on the page travels under these keys.',
  expMaster: 'The last three values: one for other programs, and two for reconnecting later.',
};

function schedule(): S2[] {
  const nodes = tls.schedule.nodes;
  assert(nodes.length === 22, 'there are 22 values');
  assert(tls.schedule.value.handshake === toHex(hkdfExtract(fromHex(tls.schedule.value.derived1), fromHex(tls.shared))), 'handshake secret');
  const short = Object.fromEntries(nodes.map((n) => [n.id, n.short]));
  let drawn: S2['drawn'] = [];
  const steps = PLAN.flatMap((groups, stage) => groups.map((ids) => ({ stage, ids })));
  assert(steps.flatMap((s) => s.ids).sort().join() === nodes.map((n) => n.id).sort().join(), 'every value is made once');
  return steps.map(({ stage, ids }, i) => {
    const made = ids.map((id) => nodes.find((n) => n.id === id)!);
    for (const n of made) {
      assert(!n.from.length || drawn.some((d) => d.id === n.from[0]), `${n.id} must come after the value it is made from`);
      drawn = [...drawn, { id: n.id, parentId: n.from[0] ?? '', short: n.short }];
    }
    const n = made[0];
    return {
      i,
      stage,
      id: n.id,
      last: ids.at(-1)!,
      drawn,
      parentId: n.from[0] ?? '',
      label: n.label,
      op: n.op,
      mixed: n.mixedIn === 'no messages' || n.mixedIn === 'nothing' ? '' : (MIX[n.mixedIn] ?? n.mixedIn),
      bytes: n.bytes,
      short: n.short,
      value: n.value,
      parent: n.from.length ? short[n.from[0]] : '',
      shown: Object.fromEntries(drawn.map((d) => [d.id, d.short])),
      made: drawn.length,
      total: nodes.length,
    };
  });
}
const STEPS2 = schedule();

export const togetherSchedule: Scene<S2> = {
  id: 'together-schedule',
  title: 'One secret, many keys',
  intro: ['together.schedule.goal'],
  notes: ['together.schedule.rfc', 'together.schedule.short'],
  view: [480, 574],
  parts: [
    { title: 'Mix in the shared secret', say: 'together.schedule.tree' },
    { title: 'Keys for the handshake', say: 'together.schedule.label' },
    { title: 'Keys for the page', say: 'together.schedule.stages' },
    { title: 'For later', say: 'together.schedule.others' },
  ],
  partOf: (s) => s.stage,
  trace: () => STEPS2,
  draw(s) {
    const els: El[] = [];
    for (const n of s.drawn) {
      const [x, y] = POS[n.id];
      if (n.parentId) {
        const [px, py] = POS[n.parentId];
        // Same row: run under the parent's value, then up to the child. Other rows: drop left of the column, across the gap, down to the child.
        const d = py === y ? `M ${px + 72} ${py + 8} H ${x - 6} V ${y - 20}` : `M ${px - 4} ${py + 8} V ${y - 30} H ${x - 6} V ${y - 20}`;
        els.push(P(`e-${n.id}`, d));
      }
      els.push(T(`l-${n.id}`, x, y - 16, LABEL[n.id], { size: 11 }));
      els.push(T(`v-${n.id}`, x, y, n.short, { role: 'secret', size: 14, k: `shown.${n.id}` }));
    }
    const [cx, cy] = POS[s.id];
    // One value has a box round it, or the whole row when a step makes a row.
    els.push(R('cursor', cx - 6, cy - 28, s.last === s.id ? Math.max(80, 7 * LABEL[s.id].length + 10) : POS[s.last][0] - cx + 80, 36));
    if (s.shown.handshake) els.push(T('in-shared', 100, 140, 'shared secret', { role: 'secret', size: 11 }));
    if (s.mixed) els.push(T('in-hash', cx, cy + 22, s.mixed, { size: 11 }));
    els.push(T('made', 20, 538, s.made, { size: 13, k: 'made' }));
    els.push(T('made-txt', 42, 538, `of ${s.total} values`, { size: 13 }));
    els.push(T('real', 20, 560, s.value, { size: 11, real: true, k: 'value' }));
    return els;
  },
  caption(s) {
    if (s.i === 0) return `Early secret ${s.short}: a fixed first step, the same for every connection of this kind.`;
    if (s.last !== s.id) return ROW_SAYS[s.id];
    const parent = NAME[s.parentId];
    if (s.op === 'extract') return `${cap(NAME[s.id])} ${s.short}: ${s.mixed} mixed into ${parent} ${s.parent}.`;
    if (['key', 'iv', 'finished'].includes(s.label)) return `The ${NAME[s.id]} is ${s.short}, ${s.bytes} bytes, made from ${parent} ${s.parent}.`;
    if (!s.mixed) return `${cap(NAME[s.id])} ${s.short}, made from ${parent} ${s.parent}.`;
    return `${cap(NAME[s.id])} ${s.short}, from ${parent} ${s.parent} and ${s.mixed}.`;
  },
  check: {
    label: 'Work out a key from a label',
    fields: [{ name: 'label', label: 'Label to try, letters or digits', value: 'browser' }],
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
  serverHash: string;
  serverHashFull: string;
  browserHash: string;
  browserHashFull: string;
  key?: string;
  keyFull?: string;
  serverMac?: string;
  serverMacFull?: string;
  browserMac?: string;
  browserMacFull?: string;
  before?: string;
  after?: string;
}

const T3 = tls.schedule.transcriptToVerify;
const SK3 = fromHex(tls.schedule.value.sHsTraffic);
const GOOD = finished(SK3, T3);
assert(GOOD.mac === toHex(tls.schedule.serverFinished.slice(4)), 'closing check value');
/** Byte 6 is the first byte of the ClientHello random. flip() turns its lowest bit, as the tests do. */
const AT = 6;
const BAD = flip(T3, AT * 8 + 7);
assert(BAD[AT] === (T3[AT] ^ 1), 'one bit changed');
const FORGED = finished(SK3, BAD);
const LAST3 = T3.length - 1;

function closingSteps(): S3[] {
  const parts = tls.sent.slice(0, 5).map((m) => m.bytes);
  assert(parts.reduce((a, b) => a + b, 0) === T3.length, 'parts add up to the transcript');
  const base = { position: AT, transcriptBytes: T3.length, parts, serverHash: '', serverHashFull: '', browserHash: '', browserHashFull: '' };
  const s0: S3 = { ...base, phase: 'messages' };
  const s1: S3 = { ...s0, phase: 'hash', serverHash: short(GOOD.hash), serverHashFull: GOOD.hash, browserHash: short(GOOD.hash), browserHashFull: GOOD.hash };
  const s2: S3 = { ...s1, phase: 'key', key: short(GOOD.key), keyFull: GOOD.key };
  const s3: S3 = { ...s2, phase: 'send', serverMac: short(GOOD.mac), serverMacFull: GOOD.mac };
  const s4: S3 = { ...s3, phase: 'compare', browserMac: short(GOOD.mac), browserMacFull: GOOD.mac };
  const s5: S3 = { ...s4, phase: 'tamper', before: toHex([T3[AT]]), after: toHex([BAD[AT]]) };
  const s6: S3 = { ...s5, phase: 'rehash', serverHash: short(FORGED.hash), serverHashFull: FORGED.hash };
  const s7: S3 = { ...s6, phase: 'result', serverMac: short(FORGED.mac), serverMacFull: FORGED.mac };
  return [s0, s1, s2, s3, s4, s5, s6, s7];
}
const STEPS3 = closingSteps();
const NAMES5 = tls.sent.slice(0, 5).map((m) => m.name);

export const togetherFinished: Scene<S3> = {
  id: 'together-finished',
  title: 'The closing check',
  intro: ['together.finished.goal'],
  notes: ['together.finished.abort', 'together.finished.note', 'together.finished.key', 'together.finished.order'],
  view: [480, 440],
  parts: [
    { title: 'The server makes its check', say: 'together.finished.mac' },
    { title: 'The browser compares', say: 'together.finished.compare' },
    { title: 'One byte changed on the way', say: 'together.finished.tamper' },
  ],
  partOf: (s) => (s.phase === 'compare' ? 1 : ['messages', 'hash', 'key', 'send'].includes(s.phase) ? 0 : 2),
  trace: () => STEPS3,
  draw(s, i) {
    const els: El[] = [];
    let x = 20;
    s.parts.forEach((p, j) => {
      const w = (p * 440) / s.transcriptBytes;
      els.push(R(`part-${j}`, x, 30, w, 28, 'public'));
      x += w;
    });
    NAMES5.forEach((name, j) => {
      const y = 84 + 18 * j;
      els.push(T(`row-${j}`, 20, y, name, { size: 11 }));
      els.push(T(`bytes-${j}`, 170, y, s.parts[j], { size: 11, at: 'end', k: `parts.${j}` }));
      els.push(T(`unit-${j}`, 174, y, 'bytes', { size: 11 }));
    });
    els.push(T('tb-n', 250, 96, s.transcriptBytes, { size: 14, k: 'transcriptBytes' }));
    els.push(T('tb-u', 282, 96, 'bytes in all', { size: 11 }));
    if (s.phase !== 'messages') {
      els.push(T('sh-l', 20, 188, "server's hash", { size: 11 }));
      els.push(T('sh-v', 20, 206, s.serverHash, { size: 14, k: 'serverHash' }));
      HALVES(s.serverHashFull).forEach((h, j) => els.push(T(`sh-r${j}`, 20, 222 + 12 * j, h, { size: 11, real: true })));
      els.push(T('bh-l', 250, 188, "browser's hash", { size: 11 }));
      els.push(T('bh-v', 250, 206, s.browserHash, { size: 14, k: 'browserHash' }));
      HALVES(s.browserHashFull).forEach((h, j) => els.push(T(`bh-r${j}`, 250, 222 + 12 * j, h, { size: 11, real: true })));
    }
    if (s.key !== undefined) {
      els.push(T('key-l', 20, 256, 'check key, from the server handshake secret', { size: 11 }));
      els.push(T('key-v', 20, 274, s.key, { role: 'secret', size: 14, k: 'key' }));
      HALVES(s.keyFull ?? '').forEach((h, j) => els.push(T(`key-r${j}`, 20, 290 + 12 * j, h, { size: 11, real: true })));
    }
    if (s.serverMac !== undefined) {
      els.push(T('sv-l', 20, 322, "server's check value, sent", { size: 11 }));
      els.push(T('sv', 20, 340, s.serverMac, { role: 'public', size: 14, k: 'serverMac' }));
      HALVES(s.serverMacFull ?? '').forEach((h, j) => els.push(T(`sv-r${j}`, 20, 356 + 12 * j, h, { size: 11, real: true })));
    }
    if (s.browserMac !== undefined) {
      els.push(T('bv-l', 250, 322, "browser's check value, its own", { size: 11 }));
      els.push(T('bv', 250, 340, s.browserMac, { size: 14, k: 'browserMac' }));
      HALVES(s.browserMacFull ?? '').forEach((h, j) => els.push(T(`bv-r${j}`, 250, 356 + 12 * j, h, { size: 11, real: true })));
    }
    if (s.phase === 'compare') els.push(T('match', 20, 386, 'match', { role: 'ok', size: 14 }));
    if (s.phase === 'result') els.push(T('nomatch', 20, 386, 'no match: connection ends', { role: 'fail', size: 14 }));
    if (i >= 5) {
      const x0 = 20 + (s.position * 440) / s.transcriptBytes;
      els.push(R('pos', x0, 26, 3, 36, 'attacker'));
      els.push(T('before', 20, 408, s.before ?? '', { size: 13, k: 'before' }));
      els.push(T('became', 52, 408, 'became', { size: 11 }));
      els.push(T('after', 118, 408, s.after ?? '', { size: 13, k: 'after' }));
      els.push(T('byte-l', 150, 408, `byte ${s.position} of ClientHello`, { size: 11 }));
    }
    els.push(T('short-note', 20, 432, 'Short values are their first 4 bytes, 8 characters.', { size: 11 }));
    return els;
  },
  caption(s) {
    if (s.phase === 'messages') return `The messages so far, ${s.transcriptBytes} bytes in all, are checked.`;
    if (s.phase === 'hash') return `Each side hashes all ${s.transcriptBytes} bytes said so far. Both hashes start ${s.serverHash}.`;
    if (s.phase === 'key') return `Both sides make the check key from the server handshake secret: ${s.key}.`;
    if (s.phase === 'send') return `The server sends check value ${s.serverMac}, made with the check key.`;
    if (s.phase === 'compare') return `The browser makes its own check value, ${s.browserMac}, and the two match.`;
    if (s.phase === 'tamper') return `Someone in the middle changes byte ${s.position}: ${s.before} becomes ${s.after}, so the copies differ.`;
    if (s.phase === 'rehash') return `The server hashes its copy again and gets ${s.serverHash}, not ${s.browserHash}.`;
    return `One byte differs: the server's value is ${s.serverMac}, the browser expects ${s.browserMac}.`;
  },
  check: {
    label: 'Change one byte and run the check',
    fields: [
      { name: 'pos', label: `Byte position, 0 to ${LAST3}`, value: String(AT) },
      { name: 'val', label: 'New value, 0 to 255', value: String(BAD[AT]) },
    ],
    run(v) {
      const p = String(v.pos ?? '').trim();
      const q = String(v.val ?? '').trim();
      const ok = /^\d+$/.test(p) && /^\d+$/.test(q) && +p <= LAST3 && +q <= 255;
      if (!ok) return `Type a position from 0 to ${LAST3} and a value from 0 to 255.`;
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

const WORDS = ['one', 'two', 'three'];
const STEAL_CAP = 2000;

interface S4 {
  phase: string;
  words: string[];
  /** The message this step makes or opens, as a word ('' if none). */
  word: string;
  /** Messages Alice has sent so far. */
  sent: number;
  /** Message numbers (indexes into words) Bob has opened so far. */
  opened: number[];
  /** Alice's live chain key, and how many of her chain boxes are drawn (the live one is the last). */
  alice: string;
  aliceBoxes: number;
  /** Bob's live chain key, and how many of his chain boxes are drawn. */
  bob: string;
  bobBoxes: number;
  /** The message key made or used in this step, and which message it is for. */
  mk: string;
  mkWord: string;
  /** A key Bob kept for a message that has not arrived yet. */
  kept: string;
  keptWord: string;
  held: number;
  /** The full live chain key, for the line at the bottom. */
  full: string;
  stolen: string;
  next: string;
  /** How many of the earlier message keys are drawn as deleted. */
  earlier: number;
}

function chainSteps(): S4[] {
  const c = CHAT;
  const start = rootOf(c.aliceInit, 'send').ck;
  // Bob's first chain key is the one Alice started with: both sides derive it from the same shared secret.
  assert(rootOf(c.rOne.ev, 'receive').ck === start, 'both sides start the chain at the same key');
  const sends = [c.one, c.two, c.three].map((s) => chainOf(s.ev, 'send'));
  const rcvOne = chainOf(c.rOne.ev, 'receive');
  const rcvThree = chainOf(c.rThree.ev, 'receive');
  const skipped = c.rThree.ev.find((x): x is Skip => x.kind === 'skip');
  const reused = c.rTwo.ev.find((x): x is Reused => x.kind === 'used-skipped');
  assert(!!skipped && !!reused, 'skipped and reused key events');
  const mk0 = rcvOne.mk;
  const mk1 = skipped.mk;
  const mk2 = rcvThree.mk;
  assert(reused.mk === mk1, 'the reused key is the skipped one');
  assert(sends[0].mk === mk0, 'Bob and Alice make the same first message key');
  const stolenFull = rcvThree.ck;
  const next = toHex(kdfCk(fromHex(stolenFull))[1]);
  const base = { words: WORDS, sent: 0, opened: [] as number[], alice: '', aliceBoxes: 0, bob: '', bobBoxes: 0, mk: '', mkWord: '', kept: '', keptWord: '', held: 0, full: '', stolen: '', next: '', earlier: 0 };
  const steps: S4[] = [];
  steps.push({ ...base, phase: 'start', word: '', alice: short(start), aliceBoxes: 1, full: start });
  sends.forEach((s, n) => {
    steps.push({ ...base, phase: 'send', word: WORDS[n], sent: n + 1, alice: short(s.ck), aliceBoxes: n + 2, mk: short(s.mk), mkWord: WORDS[n], full: s.ck });
  });
  const sentAll = { ...base, sent: 3, alice: short(sends[2].ck), aliceBoxes: 4 };
  steps.push({ ...sentAll, phase: 'receive', word: WORDS[0], opened: [0], bob: short(rcvOne.ck), bobBoxes: 1, mk: short(mk0), mkWord: WORDS[0], full: rcvOne.ck });
  steps.push({ ...sentAll, phase: 'skip', word: WORDS[2], opened: [0, 2], bob: short(rcvThree.ck), bobBoxes: 2, mk: short(mk2), mkWord: WORDS[2], kept: short(mk1), keptWord: WORDS[1], held: 1, full: rcvThree.ck });
  steps.push({ ...sentAll, phase: 'late', word: WORDS[1], opened: [0, 2, 1], bob: short(rcvThree.ck), bobBoxes: 2, mk: short(mk1), mkWord: WORDS[1], full: rcvThree.ck });
  steps.push({ ...sentAll, phase: 'steal', word: '', opened: [0, 2, 1], bob: short(rcvThree.ck), bobBoxes: 2, stolen: short(stolenFull), next: short(toHex(kdfCk(fromHex(stolenFull))[1])), earlier: 3, full: stolenFull });
  assert(steps[7].next === short(next), 'next key');
  return steps;
}
const CHAIN_STEPS = chainSteps();
const EARLIER = [chainOf(CHAT.rOne.ev, 'receive').mk, (CHAT.rTwo.ev.find((x): x is Reused => x.kind === 'used-skipped') as Reused).mk, chainOf(CHAT.rThree.ev, 'receive').mk];

export const togetherChain: Scene<S4> = {
  id: 'together-chain',
  title: 'A chain that only turns forward',
  intro: ['together.chain.context'],
  notes: ['together.chain.back', 'together.chain.vectors'],
  view: [480, 440],
  parts: [
    { title: 'One key per message', say: 'together.chain.step' },
    { title: 'Messages out of order', say: 'together.chain.order' },
    { title: 'A stolen chain key', say: 'together.chain.thief' },
  ],
  partOf: (s) => (s.phase === 'start' || s.phase === 'send' ? 0 : ['receive', 'skip', 'late'].includes(s.phase) ? 1 : 2),
  trace: () => CHAIN_STEPS,
  draw(s) {
    const els: El[] = [];
    // Alice's row: each chain key is drawn once. Only the live one shows its value; older ones are marked deleted.
    els.push(T('alice-title', 20, 16, "Alice's sending chain", { size: 12 }));
    for (let j = 0; j < s.aliceBoxes; j++) {
      const x = 20 + 116 * j;
      const live = j === s.aliceBoxes - 1;
      els.push(R(`ak-${j}`, x, 24, 100, 40));
      if (live) els.push(T(`ak-v-${j}`, x + 6, 41, s.alice, { role: 'secret', size: 12, k: 'alice' }));
      els.push(T(`ak-l-${j}`, x + 6, 58, live ? 'chain key' : 'deleted', { size: 11 }));
    }
    if (s.mk) {
      els.push(R('mk', 20, 84, 220, 40));
      els.push(T('mk-l', 26, 100, `message key for ${s.mkWord}`, { size: 11 }));
      els.push(T('mk-v', 26, 116, s.mk, { role: 'secret', size: 12, k: 'mk' }));
    }
    if (s.held) {
      els.push({ ...R('held', 260, 84, 200, 40), n: 'held' });
      els.push(T('held-l', 266, 100, `kept for message ${s.keptWord}`, { size: 11 }));
      els.push(T('held-v', 266, 116, s.kept, { role: 'secret', size: 12 }));
    }
    // Messages: sent on Alice's side, moved to Bob's side when opened.
    for (let j = 0; j < s.sent; j++) {
      const got = s.opened.includes(j);
      const x = got ? 300 : 20;
      const y = 150 + 24 * j;
      els.push(R(`msg-${j}`, x, y, 14, 14, 'message'));
      els.push(T(`msg-t-${j}`, x + 22, y + 12, `message ${s.words[j]}, ${got ? 'arrived' : 'sent'}`, { size: 11 }));
    }
    els.push(T('bob-title', 20, 236, "Bob's receiving chain", { size: 12 }));
    for (let j = 0; j < s.bobBoxes; j++) {
      const x = 20 + 116 * j;
      const live = j === s.bobBoxes - 1;
      els.push(R(`bk-${j}`, x, 244, 100, 40));
      if (live) els.push(T(`bk-v-${j}`, x + 6, 261, s.bob, { role: 'secret', size: 12 }));
      els.push(T(`bk-l-${j}`, x + 6, 278, live ? 'chain key' : 'deleted', { size: 11 }));
    }
    if (s.phase === 'steal') {
      els.push(R('thief', 20, 304, 210, 52));
      els.push(T('thief-t', 28, 321, 'thief has this chain key', { size: 11 }));
      els.push(T('stolen', 28, 344, s.stolen, { role: 'attacker', size: 12, k: 'stolen' }));
      els.push(L('can-make', 230, 330, 60, 0, 'attacker'));
      els.push(T('can-make-t', 236, 322, 'can make', { role: 'attacker', size: 11 }));
      els.push(R('next-box', 296, 304, 170, 52));
      els.push(T('next-t', 304, 321, 'next message key', { size: 11 }));
      els.push(T('next-val', 304, 344, s.next, { role: 'attacker', size: 12, k: 'next' }));
      els.push(T('back-t', 20, 376, 'thief cannot go back to these', { role: 'attacker', size: 11 }));
      for (let j = 0; j < s.earlier; j++) {
        els.push(R(`earlier-${j}`, 20 + 116 * j, 384, 100, 26));
        els.push(T(`earlier-t-${j}`, 26 + 116 * j, 401, 'deleted key', { size: 11 }));
      }
    }
    // The cursor marks the box the step works on. Same key every step, so it slides.
    if (s.phase === 'steal') els.push(R('cursor', 16, 300, 218, 60));
    else if (s.bobBoxes > 0 && s.phase !== 'send') els.push(R('cursor', 20 + 116 * (s.bobBoxes - 1) - 4, 240, 112, 48));
    else els.push(R('cursor', 20 + 116 * (s.aliceBoxes - 1) - 4, 20, 108, 48));
    els.push(T('real', 20, 428, s.full, { size: 11, real: true }));
    return els;
  },
  caption(s, i, all) {
    if (s.phase === 'start') return `Alice starts with chain key ${s.alice}. Bob reaches the same key.`;
    if (s.phase === 'send') return `Chain key ${all[i - 1].alice} gives message key ${s.mk} for ${s.mkWord}, then is thrown away.`;
    if (s.phase === 'receive') return `Bob opens message ${s.word} with key ${s.mk}, and his chain moves on to ${s.bob}.`;
    if (s.phase === 'skip') return `Message ${s.word} arrives before ${s.keptWord}. Bob makes key ${s.kept} for ${s.keptWord} and keeps it.`;
    if (s.phase === 'late') return `Message ${s.word} arrives last. Bob opens it with the kept key ${s.mk}.`;
    return `A thief with chain key ${s.stolen} makes ${s.next} next. No known way gives earlier keys.`;
  },
  check: {
    label: "Run the thief's copy forward",
    fields: [{ name: 'steps', label: `Steps forward, 1 to ${STEAL_CAP}`, value: String(STEAL_CAP) }],
    run(v) {
      const raw = String(v.steps ?? '').trim();
      if (!/^\d+$/.test(raw) || +raw < 1 || +raw > STEAL_CAP) return `Type a whole number from 1 to ${STEAL_CAP}.`;
      const steps = +raw;
      const earlier = new Set(EARLIER);
      let ck: Uint8Array = fromHex(CHAT_STOLEN_FULL);
      let found = 0;
      for (let k = 0; k < steps; k++) {
        const [next, mk] = kdfCk(ck);
        ck = next;
        if (earlier.has(toHex(mk))) found++;
      }
      return `${steps} steps forward made ${steps} new keys. ` + `Earlier keys found among them: ${found} of ${EARLIER.length}.`;
    },
  },
};
const CHAT_STOLEN_FULL = chainOf(CHAT.rThree.ev, 'receive').ck;

// ---------- Scene 5: a fresh key agreement on every reply ----------

interface S5 {
  phase: string;
  root: string;
  alicePub: string;
  bobPub: string;
  dh?: string;
  chain?: string;
  mk?: string;
  /** The sender's new public key, sent with the message. */
  sentKey?: string;
  body?: string;
  bodyFour: string;
  bodyFive: string;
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
  assert(chainOf(opened, 'receive').mk === aliceRecvChain.mk, 'the thief makes the same key as Alice');
  let locked = false;
  try {
    ratchetDecrypt(thief, c.five.header, c.five.ciphertext, AD, guess);
  } catch {
    locked = true;
  }
  assert(locked, 'the thief cannot open five');
  assert(toHex(x25519(stolen.DHs.priv, fromHex(aliceSend.myPub))) !== aliceSend.dhOut, 'the thief cannot redo the new agreement');

  const bodyFour = c.rFour.pt;
  const bodyFive = c.rFive.pt;
  const base = { root: short(init.rk), alicePub: short(init.myPub), bobPub: short(init.theirPub), bodyFour, bodyFive };
  const s0: S5 = { ...base, phase: 'start' };
  const s1: S5 = { ...s0, phase: 'bobNew', root: short(bobSend.rk), bobPub: short(bobSend.myPub), dh: short(bobSend.dhOut), chain: short(bobSend.ck), full: bobSend.dhOut };
  const s2: S5 = { ...s1, phase: 'bobSends', body: c.rFour.pt, mk: short(fourSend.mk), sentKey: short(toHex(c.four.header.dh)), dh: undefined, chain: undefined, full: fourSend.mk };
  const s3: S5 = { ...s2, phase: 'aliceReceives', body: c.rFour.pt, root: short(aliceRecv.rk), dh: short(aliceRecv.dhOut), chain: undefined, mk: short(aliceRecvChain.mk), sentKey: undefined, full: aliceRecv.dhOut };
  const s4: S5 = { ...s3, phase: 'aliceNew', root: short(aliceSend.rk), alicePub: short(aliceSend.myPub), dh: short(aliceSend.dhOut), chain: short(aliceSend.ck), mk: undefined, body: undefined, full: aliceSend.dhOut };
  const s5: S5 = { ...s4, phase: 'aliceSends', body: c.rFive.pt, mk: short(fiveSend.mk), sentKey: short(toHex(c.five.header.dh)), dh: undefined, chain: undefined, full: fiveSend.mk };
  const s6: S5 = { ...s5, phase: 'thief', mk: undefined, body: undefined, sentKey: undefined, full: undefined };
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
  intro: ['together.reply.goal'],
  notes: ['together.reply.limit'],
  view: [480, 410],
  parts: [
    { title: 'Bob replies with a new key', say: 'together.reply.dh' },
    { title: 'Alice does the same', say: 'together.reply.turn' },
    { title: 'A thief with an old copy', say: 'together.reply.heal' },
  ],
  partOf: (s) => (['start', 'bobNew', 'bobSends', 'aliceReceives'].includes(s.phase) ? 0 : s.phase.startsWith('alice') ? 1 : 2),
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
      T('priv-a-t', 48, 97, 'private key', { size: 11 }),
      R('priv-b', 360, 80, 110, 24),
      T('priv-b-t', 368, 97, 'private key', { size: 11 }),
      R('root-box', 150, 150, 150, 50),
      T('root-l', 158, 166, 'root key', { size: 11 }),
      T('root-v', 158, 188, s.root, { role: 'secret', size: 14, k: 'root' }),
    ];
    if (s.dh !== undefined) {
      els.push(L('dh-in-a', 95, 104, 55, 122));
      els.push(L('dh-in-b', 400, 104, -100, 122));
      els.push(R('dh-box', 150, 226, 150, 44));
      els.push(T('dh-l', 158, 240, 'fresh key agreement', { size: 11 }));
      els.push(T('dh-v', 158, 262, s.dh, { role: 'secret', size: 14, k: 'dh' }));
      els.push(L('dh-up', 225, 226, 0, -26));
      if (s.chain !== undefined) {
        els.push(R('chain-box', 150, 300, 150, 44));
        els.push(T('chain-l', 158, 314, 'new chain', { size: 11 }));
        els.push(T('chain-v', 158, 334, s.chain, { role: 'secret', size: 14, k: 'chain' }));
        els.push(L('dh-down', 225, 270, 0, 30));
      }
    }
    if (s.sentKey !== undefined) {
      els.push(R('envelope', 40, 236, 22, 14, 'message'));
      els.push(T('envelope-t', 68, 248, s.body ?? '', { size: 13, k: undefined }));
      els.push(T('header-l', 40, 272, 'public key sent with it', { size: 11 }));
      els.push(T('sentKey', 40, 290, s.sentKey, { role: 'public', size: 14, k: 'sentKey' }));
    }
    if (s.mk !== undefined) {
      els.push(T('mk-l', 320, 236, 'message key', { size: 11 }));
      els.push(T('mk', 320, 254, s.mk, { role: 'secret', size: 14, k: 'mk' }));
    }
    if (s.phase === 'thief') {
      els.push(R('thief', 20, 240, 120, 64));
      els.push(T('thief-l1', 28, 258, 'copy of', { role: 'attacker', size: 11 }));
      els.push(T('thief-l2', 28, 274, "Alice's state", { role: 'attacker', size: 11 }));
      els.push(R('four-box', 300, 236, 20, 14, 'message'));
      els.push(T('four-t', 328, 248, s.bodyFour, { size: 13 }));
      els.push(R('five-box', 300, 290, 20, 14, 'message'));
      els.push(T('five-t', 328, 302, s.bodyFive, { size: 13 }));
      els.push(L('opens', 140, 262, 160, -14, 'attacker'));
      els.push(T('opens-t', 170, 236, 'opens', { role: 'attacker', size: 11 }));
      els.push(L('locked', 140, 296, 160, 0, 'attacker'));
      els.push(T('locked-t', 170, 318, 'locked out', { role: 'attacker', size: 11 }));
    }
    if (s.full !== undefined) els.push(T('real', 20, 380, s.full, { size: 11, real: true }));
    return els;
  },
  caption(s) {
    if (s.phase === 'start') return `Both sides start from root key ${s.root}, with their first public keys.`;
    if (s.phase === 'bobNew') return `Bob makes a new key pair, public part ${s.bobPub}, and agrees ${s.dh} with Alice.`;
    if (s.phase === 'bobSends') return `Bob encrypts ${s.body} with key ${s.mk} and sends it with public key ${s.sentKey}.`;
    if (s.phase === 'aliceReceives') return `Alice opens ${s.body}. Her old key and Bob's new one give ${s.dh}, message key ${s.mk}.`;
    if (s.phase === 'aliceNew') return `Alice makes new key pair ${s.alicePub}. Fresh result ${s.dh} starts her new chain.`;
    if (s.phase === 'aliceSends') return `Alice encrypts ${s.body} with key ${s.mk} and sends it with public key ${s.sentKey}.`;
    return `The thief's copy opens ${s.bodyFour}, but not ${s.bodyFive}: Alice's new private key was never copied.`;
  },
  check: {
    label: 'Send a reply after five',
    fields: [{ name: 'text', label: "Bob's reply, up to 40 characters", value: 'four' }],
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
  kem?: string;
  ecdh?: string;
  joined?: number;
  handshake?: string;
  known?: string;
  unknown?: number;
  full?: string;
}

function hybridSteps(): S6[] {
  const seed = (l: string) => sha256(enc.encode(l));
  const client = hybridClient(seed('hybrid d'), seed('hybrid z'), seed('hybrid client x25519'));
  const server = hybridServer(client.share, seed('hybrid m'), seed('hybrid server x25519'));
  const done = hybridClientFinish(client, server.share);
  assert(toHex(done.secret) === toHex(server.secret), 'both sides get the same secret');
  const hs = keySchedule(server.secret, tls.messages).value.handshake;
  const clientKem = client.share.slice(0, EK).length;
  const clientX = client.share.slice(EK).length;
  const serverKem = server.share.slice(0, CT).length;
  const serverX = server.share.slice(CT).length;
  const guess = keySchedule(cat(new Uint8Array(32), server.ecdh), tls.messages).value.handshake;
  assert(guess !== hs, 'a guessed ML-KEM half gives another handshake secret');
  const base = { clientBytes: client.share.length, clientKem, clientX, serverBytes: server.share.length, serverKem, serverX };
  const s0: S6 = { ...base, phase: 'browserShare' };
  const s1: S6 = { ...base, phase: 'serverShare', kem: short(toHex(server.kem)), ecdh: short(toHex(server.ecdh)), full: toHex(server.kem) };
  const s2: S6 = { ...base, phase: 'browserOpens', kem: short(toHex(done.kem)), ecdh: short(toHex(done.ecdh)), full: toHex(done.kem) };
  const s3: S6 = { ...base, phase: 'join', kem: s2.kem, ecdh: s2.ecdh, joined: done.secret.length, handshake: short(hs), full: toHex(done.secret) };
  const s4: S6 = { ...s3, phase: 'quantum', known: short(toHex(server.ecdh)), unknown: server.kem.length, full: toHex(server.ecdh) };
  return [s0, s1, s2, s3, s4];
}
const HYBRID = hybridSteps();

export const togetherHybrid: Scene<S6> = {
  id: 'together-hybrid',
  title: 'Two key agreements side by side',
  intro: ['together.hybrid.goal'],
  notes: ['together.hybrid.forward', 'together.hybrid.std', 'together.hybrid.either', 'together.hybrid.half', 'together.hybrid.checked'],
  view: [480, 536],
  parts: [
    { title: 'Two public keys, two answers', say: 'together.hybrid.shares' },
    { title: 'Join the halves', say: 'together.hybrid.join' },
    { title: 'If X25519 is broken', say: 'together.hybrid.quantum' },
  ],
  partOf: (s) => (s.phase === 'join' ? 1 : ['browserShare', 'serverShare', 'browserOpens'].includes(s.phase) ? 0 : 2),
  trace: () => HYBRID,
  draw(s, i) {
    const W = (n: number, total: number) => (n * 440) / total;
    const els: El[] = [
      T('browser-l', 20, 16, "browser's key share", { size: 12 }),
      T('cb-kem-l', 20, 28, 'ML-KEM', { size: 11 }),
      T('cb-x-l', 460, 28, 'X25519', { size: 11, at: 'end' }),
      R('cb-kem', 20, 32, W(s.clientKem, s.clientBytes), 22, 'public'),
      R('cb-x', 20 + W(s.clientKem, s.clientBytes), 32, W(s.clientX, s.clientBytes), 22, 'public'),
      T('cb-kem-k', 20, 72, 'ML-KEM key,', { size: 11 }),
      T('clientKem', 110, 72, s.clientKem, { size: 11, k: 'clientKem' }),
      T('cb-kem-u', 150, 72, 'bytes', { size: 11 }),
      T('cb-x-k', 20, 90, 'X25519 key,', { size: 11 }),
      T('clientX', 110, 90, s.clientX, { size: 11, k: 'clientX' }),
      T('cb-x-u', 150, 90, 'bytes', { size: 11 }),
      T('server-l', 20, 118, 'server answers', { size: 12 }),
      T('sv-kem-l', 20, 130, 'ML-KEM', { size: 11 }),
      T('sv-x-l', 460, 130, 'X25519', { size: 11, at: 'end' }),
      R('sv-kem', 20, 134, W(s.serverKem, s.serverBytes), 22, 'public'),
      R('sv-x', 20 + W(s.serverKem, s.serverBytes), 134, W(s.serverX, s.serverBytes), 22, 'public'),
      T('sv-kem-k', 20, 174, 'ML-KEM answer,', { size: 11 }),
      T('serverKem', 130, 174, s.serverKem, { size: 11, k: 'serverKem' }),
      T('sv-kem-u', 170, 174, 'bytes', { size: 11 }),
      T('sv-x-k', 20, 192, 'X25519 key,', { size: 11 }),
      T('serverX', 130, 192, s.serverX, { size: 11, k: 'serverX' }),
      T('sv-u', 170, 192, 'bytes', { size: 11 }),
    ];
    // Each half is a plain box with its label and value beside it, so the value text is never inside a coloured box.
    const halves = (y: number, kem: string, ecdh: string) => [
      R(`${y}-kem-box`, 20, y, 210, 46),
      T(`${y}-kem-l`, 28, y + 16, 'ML-KEM half', { size: 11 }),
      T(`${y}-kem-v`, 28, y + 36, kem, { role: 'secret', size: 14, k: 'kem' }),
      R(`${y}-x-box`, 250, y, 210, 46),
      T(`${y}-x-l`, 258, y + 16, 'X25519 half', { size: 11 }),
      T(`${y}-x-v`, 258, y + 36, ecdh, { role: 'secret', size: 14, k: 'ecdh' }),
    ];
    if (i >= 1) els.push(...halves(212, s.kem ?? '', s.ecdh ?? ''));
    if (i >= 2) {
      els.push(...halves(286, s.kem ?? '', s.ecdh ?? ''));
      els.push(T('same', 20, 348, 'same on both sides', { role: 'ok', size: 12 }));
    }
    // Full values: under the server halves at steps 1 and 2, under the joined secret at step 3, under the listener half at step 4.
    const realAt = i <= 2 ? 270 : i === 3 ? 392 : 522;
    if (s.full !== undefined && i >= 1) LINES(s.full).forEach((line, j) => els.push(T(`real-${j}`, 20, realAt + 12 * j, line, { size: 11, real: true })));
    if (i >= 3) {
      els.push(T('joined-l', 20, 380, 'joined secret,', { size: 11 }));
      els.push(T('joined-v', 124, 380, s.joined ?? 0, { role: 'secret', size: 11, k: 'joined' }));
      els.push(T('joined-u', 148, 380, 'bytes, ML-KEM half first', { size: 11 }));
      els.push(T('handshake-l', 20, 434, 'handshake secret', { size: 11 }));
      els.push(T('handshake', 130, 434, s.handshake ?? '', { role: 'secret', size: 14, k: 'handshake' }));
      els.push(T('hs-note', 20, 456, "key schedule, from 'One secret, many keys'", { size: 11 }));
    }
    if (i >= 4) {
      els.push(T('out-of-reach', 250, 434, 'out of reach for the listener', { role: 'attacker', size: 11 }));
      els.push(R('listener', 20, 470, 210, 40));
      els.push(T('listener-l', 28, 486, 'listener has', { role: 'attacker', size: 11 }));
      els.push(T('known', 28, 504, s.known ?? '', { role: 'attacker', size: 12, k: 'known' }));
      els.push(R('unknown-box', 250, 470, 210, 40));
      els.push(T('unknown-l', 258, 486, 'ML-KEM half, unknown:', { role: 'attacker', size: 11 }));
      els.push(T('unknown-v', 258, 504, s.unknown ?? 0, { role: 'attacker', size: 12, k: 'unknown' }));
      els.push(T('unknown-u', 300, 504, 'bytes', { role: 'attacker', size: 11 }));
    }
    els.push(T('short-note', 200, 16, 'Short values: first 4 bytes, 8 characters.', { size: 11 }));
    return els;
  },
  caption(s) {
    if (s.phase === 'browserShare') return `The browser sends ${s.clientBytes} bytes: a ${s.clientKem}-byte ML-KEM key, then a ${s.clientX}-byte X25519 key.`;
    if (s.phase === 'serverShare') return `The server answers with ${s.serverBytes} bytes and gets two halves, ${s.kem} and ${s.ecdh}.`;
    if (s.phase === 'browserOpens') return 'The browser opens the server answer and gets the same two halves.';
    if (s.phase === 'join') return `Joined, the halves make ${s.joined} bytes for the key schedule.`;
    return 'A quantum listener could find the X25519 half. No known method finds the ML-KEM half.';
  },
  check: {
    label: 'Run both key agreements with this word',
    fields: [{ name: 'seed', label: 'Word to seed the test keys', value: 'hello' }],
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
