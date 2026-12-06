import { TOY, checkChain, issueCert } from '../../src/crypto/signatures';
import { times } from '../../src/crypto/trust';

const out: Record<string, string | number> = {};
const pub = (d: bigint) => times(TOY.C, d, TOY.G);

// Toy certificate chain (the one in specs/identity-2.md): change the site name and count how many changed names still pass.
const site = issueCert('example.com', pub(77n), 'Toy Issuer', 58n);
const mid = issueCert('Toy Issuer', pub(58n), 'Toy Root', 23n);
const root = { name: 'Toy Root', key: pub(23n) };
const TRIES = 1000;
let passed = 0;
for (let i = 0; i < TRIES; i++) if (checkChain([{ ...site, name: `site${i}.com` }, mid], root)[0].ok) passed++;
out['sig.cert.tried'] = TRIES.toLocaleString('en-GB');
out['sig.cert.passed'] = passed;

export default out;
