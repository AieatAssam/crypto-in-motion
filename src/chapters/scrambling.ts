import type { Chapter } from '../journey';
import { aesKey, aesSwap, aesMove, aesRounds } from '../scenes/aes';
import { modesChacha, modesRepeat, modesCounter, modesTamper } from '../scenes/modes';

const chapter: Chapter = { id: 'scrambling', order: 30, title: 'Scrambling the page', moment: 'scrambling.moment', tab: 'Scrambling', scenes: [aesKey, aesSwap, aesMove, aesRounds, modesChacha, modesRepeat, modesCounter, modesTamper] };
export default chapter;
