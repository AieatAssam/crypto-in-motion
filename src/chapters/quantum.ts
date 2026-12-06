import type { Chapter } from '../journey';
import { mlkemKey, mlkemSend, mlkemOpen } from '../scenes/mlkem';
import { pqFalcon, pqHqc, pqFamilies } from '../scenes/pqothers';

const chapter: Chapter = { id: 'quantum', order: 60, title: 'The quantum problem', moment: 'quantum.moment', scenes: [mlkemKey, mlkemSend, mlkemOpen, pqFalcon, pqHqc, pqFamilies] };
export default chapter;
