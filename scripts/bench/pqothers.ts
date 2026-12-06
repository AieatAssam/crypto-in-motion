import { generateKeyPairSync, sign } from 'node:crypto';
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { falcon512Verify, toyBound, toyKeygen, toySign, verify } from '../../src/crypto/falcon';
import { decrypt, encrypt, keygen, sampleToy, type HqcParams } from '../../src/crypto/hqc';
import { mlkem768 } from '../../src/crypto/mlkem';

const out: Record<string, string | number> = {};
const fmt = (n: number) => n.toLocaleString('en-GB');
const bytes = (i: number, len: number) => Uint8Array.from({ length: len }, (_, j) => (i * 31 + j * 7) & 255);

// Falcon toy: how many of the 97 possible hashes the no-secret signature (hash, 0) gets past the bound.
const K = toyKeygen(97, 3, 8);
const bound = toyBound(K.secret);
let trivial = 0;
for (let c = 0; c < K.q; c++) if (verify({ n: 1, q: K.q }, [K.h], [c], [toySign(K.pub, K.q, c).s[1]], bound).ok) trivial++;
out['falcon.toy.q'] = K.q;
out['falcon.toy.trivialPass'] = trivial;

// Sizes in bytes of what this repository generates, kept as plain numbers so a scene can draw them. Fixed seeds, so every run gives the same bytes.
const SIGS = 50;
const fk = falcon512.keygen(bytes(0, 48));
const fsig = Array.from({ length: SIGS }, (_, i) => falcon512.sign(bytes(i, 32), fk.secretKey, { extraEntropy: bytes(i + 100, 48) }));
if (!fsig.every((s, i) => falcon512Verify(fk.publicKey, s, bytes(i, 32))?.ok)) throw new Error('a Falcon signature did not verify');
out['size.falcon512.pk'] = fk.publicKey.length;
out['size.falcon512.sigRuns'] = SIGS;
out['size.falcon512.sigMean'] = Math.round(fsig.reduce((a, s) => a + s.length, 0) / SIGS);
out['size.falcon512.sigMax'] = Math.max(...fsig.map((s) => s.length));
const mk = mlkem768.keygen(bytes(1, 32), bytes(2, 32));
out['size.mlkem768.ek'] = mk.ek.length;
out['size.mlkem768.ct'] = mlkem768.encaps(mk.ek, bytes(3, 32)).c.length;
const dk = ml_dsa44.keygen(bytes(4, 32));
out['size.mldsa44.pk'] = dk.publicKey.length;
out['size.mldsa44.sig'] = ml_dsa44.sign(bytes(5, 32), dk.secretKey, { extraEntropy: false }).length;
const sk = slh_dsa_sha2_128s.keygen(bytes(6, 48));
out['size.slhdsa128s.pk'] = sk.publicKey.length;
out['size.slhdsa128s.sig'] = slh_dsa_sha2_128s.sign(bytes(7, 32), sk.secretKey, { extraEntropy: false }).length;
// For scale: today's curve keys and signatures.
const raw = (k: { export(o: { format: 'jwk' }): { x?: string } }) => Buffer.from(k.export({ format: 'jwk' }).x!, 'base64url').length;
out['size.x25519.pk'] = raw(generateKeyPairSync('x25519').publicKey);
const ed = generateKeyPairSync('ed25519');
out['size.ed25519.pk'] = raw(ed.publicKey);
out['size.ed25519.sig'] = sign(null, bytes(8, 32), ed.privateKey).length;

// HQC toy: failed decryptions in a fixed set of runs.
const P: HqcParams = { n: 37, m: 3, mult: 4, w: 2, wr: 2, we: 2 };
const RUNS = 10000;
let fails = 0;
for (let i = 0; i < RUNS; i++) {
  const d = sampleToy(P, `seed ${i}`);
  const k = keygen(d.h, d.x, d.y);
  const msg = [0, 1, 2, 3].map((b) => (i >> b) & 1);
  const c = encrypt(P, k.h, k.s, msg, d.r1, d.r2, d.e);
  if (decrypt(P, d.y, c.u, c.v).msg.join() !== msg.join()) fails++;
}
out['hqc.toy.runs'] = fmt(RUNS);
out['hqc.toy.fails'] = fails;
out['hqc.toy.pairs'] = (P.n * (P.n - 1)) / 2;
// Number of ways to place 67 switches among 17669 (HQC-1, v5.1 Table 8), counted in digits.
let log10 = 0;
for (let i = 0; i < 67; i++) log10 += Math.log10(17669 - i) - Math.log10(i + 1);
out['hqc.real.choicesDigits'] = Math.floor(log10) + 1;

export default out;
