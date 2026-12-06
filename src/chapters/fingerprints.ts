import type { Chapter } from '../journey';
import { fpWhat, fpSha2, fpSha3, fpCollide, fpExtend, fpHmac, fpPassword } from '../scenes/fingerprints';

const chapter: Chapter = { id: 'fingerprints', order: 15, title: 'Fingerprints', moment: 'fingerprints.moment', scenes: [fpWhat, fpSha2, fpSha3, fpCollide, fpExtend, fpHmac, fpPassword] };
export default chapter;
