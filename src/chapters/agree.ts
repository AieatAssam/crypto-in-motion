import type { Chapter } from '../journey';
import { dhClock, dhListener, curveLadder } from '../scenes/exchange';

const chapter: Chapter = { id: 'agree', order: 10, title: 'Agreeing on a secret', moment: 'agree.moment', tab: 'Shared secret', scenes: [dhClock, dhListener, curveLadder] };
export default chapter;
