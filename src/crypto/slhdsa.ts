// SLH-DSA (FIPS 205) with SHAKE. Security rests on the hash function alone. Every function takes the parameter
// set, so the page's toy (one-byte fingerprints, chains of four, trees of four leaves) and SLH-DSA-SHAKE-128s/128f
// run the same code with the same hash.
import { shake256 } from './keccak';

export interface Params {
  /** Bytes per fingerprint. */
  n: number;
  /** Total tree height, number of layers, height of each layer's tree. */
  h: number;
  d: number;
  hp: number;
  /** Few-time (FORS) trees: k trees of height a. */
  a: number;
  k: number;
  /** Bits per chain digit: chains have 2^lgw positions. */
  lgw: number;
  /** Bytes of message fingerprint used. */
  m: number;
}
export const SHAKE_128S: Params = { n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, lgw: 4, m: 30 };
export const SHAKE_128F: Params = { n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, lgw: 4, m: 34 };
/** The page's toy: one-byte fingerprints, chains of four positions, two layers of four-leaf trees. */
export const TOY: Params = { n: 1, h: 4, d: 2, hp: 2, a: 2, k: 3, lgw: 2, m: 3 };

const cat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let at = 0;
  for (const p of parts) out.set(p, (at += p.length) - p.length);
  return out;
};
const range = (n: number) => Array.from({ length: n }, (_, i) => i);

export const wots = (P: Params) => {
  const w = 2 ** P.lgw;
  const len1 = Math.ceil((8 * P.n) / P.lgw);
  const len2 = Math.floor(Math.log2(len1 * (w - 1)) / P.lgw) + 1;
  return { w, len1, len2, len: len1 + len2 };
};

// ---------- Addresses: 32 bytes saying which hash this is, so no two hashes in a key share an input ----------

export const Type = { WotsHash: 0, WotsPk: 1, Tree: 2, ForsTree: 3, ForsRoots: 4, WotsPrf: 5, ForsPrf: 6 } as const;
const word = (a: Uint8Array, at: number, v: number) => new DataView(a.buffer).setUint32(at, v);
export class Adrs {
  b = new Uint8Array(32);
  copy() {
    const c = new Adrs();
    c.b.set(this.b);
    return c;
  }
  layer(v: number) {
    word(this.b, 0, v);
    return this;
  }
  tree(v: bigint) {
    word(this.b, 4, 0);
    word(this.b, 8, Number(v >> 32n));
    word(this.b, 12, Number(v & 0xffffffffn));
    return this;
  }
  type(t: number) {
    word(this.b, 16, t);
    this.b.fill(0, 20);
    return this;
  }
  keyPair(v: number) {
    word(this.b, 20, v);
    return this;
  }
  get keyPairAt() {
    return new DataView(this.b.buffer).getUint32(20);
  }
  /** Chain address, or tree height. */
  height(v: number) {
    word(this.b, 24, v);
    return this;
  }
  /** Hash address, or tree index. */
  index(v: number) {
    word(this.b, 28, v);
    return this;
  }
  get indexAt() {
    return new DataView(this.b.buffer).getUint32(28);
  }
}

// ---------- The hash functions, all SHAKE256 ----------

export interface Ctx {
  P: Params;
  pkSeed: Uint8Array;
  skSeed: Uint8Array;
}
/** One fingerprint of an addressed input. */
const T = (c: Ctx, adrs: Adrs, ...m: Uint8Array[]) => shake256(cat(c.pkSeed, adrs.b, ...m), c.P.n);
const PRF = (c: Ctx, adrs: Adrs) => shake256(cat(c.pkSeed, adrs.b, c.skSeed), c.P.n);

/** Split bytes into out_len digits of b bits each, most significant first. */
export function base2b(x: Uint8Array, b: number, outLen: number) {
  let [at, bits, total] = [0, 0, 0];
  return range(outLen).map(() => {
    while (bits < b) {
      total = (total << 8) | x[at++];
      bits += 8;
    }
    bits -= b;
    return (total >> bits) & (2 ** b - 1);
  });
}

// ---------- One-time signatures (WOTS+): reveal a point part way along each hash chain ----------

/** Hash `steps` times from position `start`. Returns every value passed, start included. */
export function chain(c: Ctx, x: Uint8Array, start: number, steps: number, adrs: Adrs) {
  const out = [x];
  for (let j = start; j < start + steps; j++) out.push(T(c, adrs.index(j), out[out.length - 1]));
  return out;
}
/** The message digits, then checksum digits that go down when any message digit goes up. */
export function digits(P: Params, msg: Uint8Array) {
  const { w, len1, len2 } = wots(P);
  const m = base2b(msg, P.lgw, len1);
  let csum = m.reduce((a, x) => a + (w - 1 - x), 0);
  csum <<= (8 - ((len2 * P.lgw) % 8)) % 8;
  const bytes = Math.ceil((len2 * P.lgw) / 8);
  const cs = Uint8Array.from(range(bytes).map((i) => (csum >> (8 * (bytes - 1 - i))) & 255));
  return { message: m, checksum: base2b(cs, P.lgw, len2), all: [...m, ...base2b(cs, P.lgw, len2)] };
}
const chainStart = (c: Ctx, adrs: Adrs, i: number) => PRF(c, adrs.copy().type(Type.WotsPrf).keyPair(adrs.keyPairAt).height(i));

export function wotsPkGen(c: Ctx, adrs: Adrs) {
  const { w, len } = wots(c.P);
  const chains = range(len).map((i) => chain(c, chainStart(c, adrs, i), 0, w - 1, adrs.height(i)));
  return { chains, pk: T(c, adrs.copy().type(Type.WotsPk).keyPair(adrs.keyPairAt), ...chains.map((ch) => ch[w - 1])) };
}
export function wotsSign(c: Ctx, msg: Uint8Array, adrs: Adrs) {
  return digits(c.P, msg).all.map((d, i) => chain(c, chainStart(c, adrs, i), 0, d, adrs.height(i))[d]);
}
/** Finish every chain from the revealed point, then fingerprint the chain ends into a public key. */
export function wotsPkFromSig(c: Ctx, sig: Uint8Array[], msg: Uint8Array, adrs: Adrs) {
  const { w } = wots(c.P);
  const dg = digits(c.P, msg).all;
  const chains = dg.map((d, i) => chain(c, sig[i], d, w - 1 - d, adrs.height(i)));
  return { digits: dg, chains, pk: T(c, adrs.copy().type(Type.WotsPk).keyPair(adrs.keyPairAt), ...chains.map((ch) => ch[ch.length - 1])) };
}

// ---------- Merkle trees: many one-time keys under one root ----------

export function xmssNode(c: Ctx, i: number, z: number, adrs: Adrs): Uint8Array {
  if (z === 0) return wotsPkGen(c, adrs.type(Type.WotsHash).keyPair(i)).pk;
  const l = xmssNode(c, 2 * i, z - 1, adrs);
  const r = xmssNode(c, 2 * i + 1, z - 1, adrs);
  return T(c, adrs.type(Type.Tree).height(z).index(i), l, r);
}
export function xmssSign(c: Ctx, msg: Uint8Array, idx: number, adrs: Adrs) {
  const auth = range(c.P.hp).map((j) => xmssNode(c, (idx >> j) ^ 1, j, adrs));
  return { wots: wotsSign(c, msg, adrs.type(Type.WotsHash).keyPair(idx)), auth };
}
/** Rebuild the root: the leaf's public key, then one fingerprint per level with the sibling from the path. */
export function xmssPkFromSig(c: Ctx, idx: number, sig: { wots: Uint8Array[]; auth: Uint8Array[] }, msg: Uint8Array, adrs: Adrs) {
  const leaf = wotsPkFromSig(c, sig.wots, msg, adrs.type(Type.WotsHash).keyPair(idx));
  const path = [leaf.pk];
  adrs.type(Type.Tree).index(idx);
  for (let k = 0; k < c.P.hp; k++) {
    const left = ((idx >> k) & 1) === 0;
    adrs.height(k + 1).index(left ? adrs.indexAt / 2 : (adrs.indexAt - 1) / 2);
    const node = path[k];
    path.push(left ? T(c, adrs, node, sig.auth[k]) : T(c, adrs, sig.auth[k], node));
  }
  return { leaf, path, root: path[c.P.hp] };
}

// ---------- Layers of trees (hypertree) ----------

type XmssSig = ReturnType<typeof xmssSign>;
function htSign(c: Ctx, msg: Uint8Array, tree: bigint, leaf: number) {
  const sigs: XmssSig[] = [];
  let root = msg;
  for (let j = 0; j < c.P.d; j++) {
    const adrs = new Adrs().layer(j).tree(tree);
    sigs.push(xmssSign(c, root, leaf, adrs));
    if (j < c.P.d - 1) root = xmssPkFromSig(c, leaf, sigs[j], root, new Adrs().layer(j).tree(tree)).root;
    leaf = Number(tree & BigInt(2 ** c.P.hp - 1));
    tree >>= BigInt(c.P.hp);
  }
  return sigs;
}
function htVerify(c: Ctx, msg: Uint8Array, sigs: XmssSig[], tree: bigint, leaf: number) {
  let node = msg;
  for (let j = 0; j < c.P.d; j++) {
    node = xmssPkFromSig(c, leaf, sigs[j], node, new Adrs().layer(j).tree(tree)).root;
    leaf = Number(tree & BigInt(2 ** c.P.hp - 1));
    tree >>= BigInt(c.P.hp);
  }
  return node;
}

// ---------- Few-time signatures (FORS): the bottom one-time key signs these, and these sign the message ----------

const forsSk = (c: Ctx, adrs: Adrs, idx: number) => PRF(c, adrs.copy().type(Type.ForsPrf).keyPair(adrs.keyPairAt).index(idx));
function forsNode(c: Ctx, i: number, z: number, adrs: Adrs): Uint8Array {
  if (z === 0) return T(c, adrs.height(0).index(i), forsSk(c, adrs, i));
  const l = forsNode(c, 2 * i, z - 1, adrs);
  const r = forsNode(c, 2 * i + 1, z - 1, adrs);
  return T(c, adrs.height(z).index(i), l, r);
}
function forsSign(c: Ctx, md: Uint8Array, adrs: Adrs) {
  const { a, k } = c.P;
  return base2b(md, a, k).map((x, i) => ({ sk: forsSk(c, adrs, i * 2 ** a + x), auth: range(a).map((j) => forsNode(c, i * 2 ** (a - j) + ((x >> j) ^ 1), j, adrs)) }));
}
function forsPkFromSig(c: Ctx, sig: { sk: Uint8Array; auth: Uint8Array[] }[], md: Uint8Array, adrs: Adrs) {
  const { a, k } = c.P;
  const roots = base2b(md, a, k).map((x, i) => {
    let node = T(c, adrs.height(0).index(i * 2 ** a + x), sig[i].sk);
    for (let j = 0; j < a; j++) {
      const left = ((x >> j) & 1) === 0;
      adrs.height(j + 1).index(left ? adrs.indexAt / 2 : (adrs.indexAt - 1) / 2);
      node = left ? T(c, adrs, node, sig[i].auth[j]) : T(c, adrs, sig[i].auth[j], node);
    }
    return node;
  });
  return T(c, adrs.copy().type(Type.ForsRoots).keyPair(adrs.keyPairAt), ...roots);
}

// ---------- Keys and signatures as bytes ----------

export function keygen(P: Params, skSeed: Uint8Array, skPrf: Uint8Array, pkSeed: Uint8Array) {
  const root = xmssNode({ P, pkSeed, skSeed }, 0, P.hp, new Adrs().layer(P.d - 1));
  return { pk: cat(pkSeed, root), sk: cat(skSeed, skPrf, pkSeed, root) };
}

function digest(P: Params, r: Uint8Array, pk: Uint8Array, msg: Uint8Array) {
  const dg = shake256(cat(r, pk, msg), P.m);
  const mdLen = Math.ceil((P.k * P.a) / 8);
  const treeLen = Math.ceil((P.h - P.hp) / 8);
  const toInt = (b: Uint8Array) => b.reduce((acc, x) => (acc << 8n) | BigInt(x), 0n);
  const tree = toInt(dg.slice(mdLen, mdLen + treeLen)) & ((1n << BigInt(P.h - P.hp)) - 1n);
  const leaf = Number(toInt(dg.slice(mdLen + treeLen)) & BigInt(2 ** P.hp - 1));
  return { md: dg.slice(0, mdLen), tree, leaf };
}
const formatted = (msg: Uint8Array, ctx: Uint8Array) => cat(Uint8Array.of(0, ctx.length), ctx, msg);

/** Deterministic signing uses the public seed as the extra randomness, as the standard allows. */
export function sign(P: Params, sk: Uint8Array, msg: Uint8Array, opts: { ctx?: Uint8Array; addrnd?: Uint8Array } = {}) {
  const [skSeed, skPrf, pkSeed, root] = [0, 1, 2, 3].map((i) => sk.slice(i * P.n, (i + 1) * P.n));
  const c: Ctx = { P, pkSeed, skSeed };
  const M = formatted(msg, opts.ctx ?? new Uint8Array());
  const r = shake256(cat(skPrf, opts.addrnd ?? pkSeed, M), P.n);
  const { md, tree, leaf } = digest(P, r, cat(pkSeed, root), M);
  const forsAdrs = () => new Adrs().tree(tree).type(Type.ForsTree).keyPair(leaf);
  const fors = forsSign(c, md, forsAdrs());
  const ht = htSign(c, forsPkFromSig(c, fors, md, forsAdrs()), tree, leaf);
  return cat(r, ...fors.flatMap((f) => [f.sk, ...f.auth]), ...ht.flatMap((x) => [...x.wots, ...x.auth]));
}

export function verify(P: Params, pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx = new Uint8Array()) {
  if (pk.length !== 2 * P.n || sig.length !== sizes(P).sig) return false;
  const c: Ctx = { P, pkSeed: pk.slice(0, P.n), skSeed: new Uint8Array() };
  let at = 0;
  const take = () => sig.slice(at, (at += P.n));
  const r = take();
  const fors = range(P.k).map(() => ({ sk: take(), auth: range(P.a).map(take) }));
  const ht = range(P.d).map(() => ({ wots: range(wots(P).len).map(take), auth: range(P.hp).map(take) }));
  const { md, tree, leaf } = digest(P, r, pk, formatted(msg, ctx));
  const forsPk = forsPkFromSig(c, fors, md, new Adrs().tree(tree).type(Type.ForsTree).keyPair(leaf));
  const root = htVerify(c, forsPk, ht, tree, leaf);
  return root.every((x, i) => x === pk[P.n + i]);
}

export const sizes = (P: Params) => ({ pk: 2 * P.n, sk: 4 * P.n, sig: P.n * (1 + P.k * (1 + P.a) + P.d * (wots(P).len + P.hp)) });
