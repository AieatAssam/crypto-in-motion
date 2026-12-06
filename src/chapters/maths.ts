import type { Chapter } from '../journey';
import { mathsRemainder, mathsPowers, mathsSwap, mathsEuclid, mathsUndo, mathsXor, mathsDoubling, mathsNoise } from '../scenes/maths';

// Not a stop on the way: the arithmetic the stops rely on, after the last of them.
const chapter: Chapter = { id: 'maths', order: 90, title: 'The maths, step by step', moment: 'maths.moment', aside: true, scenes: [mathsRemainder, mathsPowers, mathsSwap, mathsEuclid, mathsUndo, mathsXor, mathsDoubling, mathsNoise] };
export default chapter;
