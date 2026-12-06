import type { Chapter } from '../journey';
import { randDrbg, randRepeat, randClock } from '../scenes/randomness';

const chapter: Chapter = { id: 'randomness', order: 40, title: 'Where secret numbers come from', moment: 'randomness.moment', scenes: [randDrbg, randRepeat, randClock] };
export default chapter;
