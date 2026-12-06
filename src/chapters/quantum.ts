import type { Chapter } from '../journey';
import { mlkemKey, mlkemSend, mlkemOpen } from '../scenes/mlkem';

const chapter: Chapter = { id: 'quantum', order: 60, title: 'The quantum problem', moment: 'quantum.moment', scenes: [mlkemKey, mlkemSend, mlkemOpen] };
export default chapter;
