// Real key and signature sizes in bytes, measured from signatures generated here with fixed seeds.
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { slh_dsa_shake_128s } from '@noble/post-quantum/slh-dsa.js';
import { keygen, ML_DSA_65, sign } from '../../src/crypto/mldsa';

// Names carry digits, which a measurement claim may not type, so they are bench values too.
const out: Record<string, string | number> = { 'pqsign.mldsa.name': 'ML-DSA-65', 'pqsign.slhdsa.name': 'SLH-DSA-SHAKE-128s', 'pqsign.ed25519.name': 'Ed25519', 'pqsign.rsa.name': 'RSA-2048' };
const fmt = (n: number) => n.toLocaleString('en-GB');
const msg = new TextEncoder().encode('crypto in motion');

const ml = keygen(ML_DSA_65, new Uint8Array(32));
out['pqsign.mldsa.pk'] = fmt(ml.pk.length);
out['pqsign.mldsa.sig'] = fmt(sign(ML_DSA_65, ml.sk, msg).sig.length);

// Our SLH-DSA code is tested for 128s key generation and verification only; signing at 128s takes minutes in pure
// TypeScript, so the signature measured here comes from the library (whose 128f signatures our code matches byte for byte).
const slh = slh_dsa_shake_128s.keygen(new Uint8Array(48));
const slhSig = slh_dsa_shake_128s.sign(msg, slh.secretKey, { extraEntropy: false }).length;
out['pqsign.slhdsa.pk'] = fmt(slh.publicKey.length);
out['pqsign.slhdsa.sig'] = fmt(slhSig);

const ed = generateKeyPairSync('ed25519');
const edSig = nodeSign(null, msg, ed.privateKey).length;
out['pqsign.ed25519.pk'] = fmt(Buffer.from(ed.publicKey.export({ format: 'jwk' }).x!, 'base64url').length);
out['pqsign.ed25519.sig'] = fmt(edSig);

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
// The RSA public key's main part is its 2048-bit number; the small exponent is left out.
out['pqsign.rsa.pk'] = fmt(Buffer.from(rsa.publicKey.export({ format: 'jwk' }).n!, 'base64url').length);
out['pqsign.rsa.sig'] = fmt(nodeSign('sha256', msg, rsa.privateKey).length);

// How many Ed25519 signatures fit in the space of one SLH-DSA-SHAKE-128s signature.
out['pqsign.slhdsa.edRatio'] = Math.round(slhSig / edSig);

export default out;
