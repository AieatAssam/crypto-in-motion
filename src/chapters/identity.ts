import type { Chapter } from '../journey';
import { rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop } from '../scenes/rsa';
import { sigRsa, sigEcdsa, sigEd, sigChain } from '../scenes/signatures';

const chapter: Chapter = { id: 'identity', order: 20, title: 'Proving identity', moment: 'identity.moment', tab: 'Identity', scenes: [rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop, sigRsa, sigEcdsa, sigEd, sigChain] };
export default chapter;
