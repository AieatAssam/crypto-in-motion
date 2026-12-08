import type { Chapter } from '../journey';
import { togetherOrder, togetherSchedule, togetherFinished, togetherChain, togetherReply, togetherHybrid } from '../scenes/together';

const chapter: Chapter = { id: 'together', order: 50, title: 'Putting it together', moment: 'together.moment', tab: 'All together', scenes: [togetherOrder, togetherSchedule, togetherFinished, togetherChain, togetherReply, togetherHybrid] };
export default chapter;
