import type { Chapter } from '../journey';
import { mathsRemainder, mathsPowers, mathsSwap, mathsEuclid, mathsUndo, mathsXor, mathsDoubling, mathsNoise, mathsCurve, mathsMixing } from '../scenes/maths';

// Not a stop on the way: the arithmetic the stops rely on, after the last of them.
const chapter: Chapter = { id: 'maths', order: 90, title: 'The maths, step by step', moment: 'maths.moment', aside: true, tab: 'Maths lessons', scenes: [mathsRemainder, mathsPowers, mathsSwap, mathsEuclid, mathsUndo, mathsXor, mathsDoubling, mathsNoise, mathsCurve, mathsMixing] };
export default chapter;

/** Each lesson and the scenes that rely on it. The page links them both ways. */
export const usedIn: Record<string, string[]> = {
  'maths-remainder': ['dh-clock', 'rsa-keys'],
  'maths-powers': ['dh-clock', 'dh-listener', 'rsa-loop', 'sig-rsa'],
  'maths-swap': ['dh-clock', 'together-reply'],
  'maths-euclid': ['rsa-keys'],
  'maths-undo': ['rsa-keys', 'sig-rsa'],
  'maths-xor': ['aes-key', 'modes-counter', 'modes-chacha'],
  'maths-doubling': ['fp-collide', 'rand-clock'],
  'maths-noise': ['mlkem-key', 'mlkem-send', 'mlkem-open'],
  'maths-curve': ['curve-ladder', 'sig-ecdsa'],
  'maths-mixing': ['fp-what', 'fp-sha2'],
};
