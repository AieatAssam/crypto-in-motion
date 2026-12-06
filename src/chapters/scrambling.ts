import type { Chapter } from '../journey';
import { aesKey, aesSwap, aesMove, aesRounds } from '../scenes/aes';

const chapter: Chapter = { id: 'scrambling', order: 30, title: 'Scrambling the page', moment: 'scrambling.moment', scenes: [aesKey, aesSwap, aesMove, aesRounds] };
export default chapter;
