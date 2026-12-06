import type { Chapter } from '../journey';
import { rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop } from '../scenes/rsa';

const chapter: Chapter = { id: 'identity', order: 20, title: 'Proving identity', moment: 'identity.moment', scenes: [rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop] };
export default chapter;
