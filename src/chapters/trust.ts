import type { Chapter } from '../journey';
import { trustRoots, trustSeeds, trustDualEc, trustSmallest } from '../scenes/trust';

const chapter: Chapter = { id: 'trust', order: 70, title: 'Who chose the numbers', moment: 'trust.moment', tab: 'Chosen numbers', scenes: [trustRoots, trustSeeds, trustDualEc, trustSmallest] };
export default chapter;
