import type { Chapter } from '../journey';
import { mlkemKey, mlkemSend, mlkemOpen } from '../scenes/mlkem';
import { mldsaReject, mldsaSign, mldsaVerify, pqSizes, slhChains, slhTree } from '../scenes/pqsign';

const chapter: Chapter = {
  id: 'quantum',
  order: 60,
  title: 'The quantum problem',
  moment: 'quantum.moment',
  scenes: [mlkemKey, mlkemSend, mlkemOpen, mldsaSign, mldsaReject, mldsaVerify, slhChains, slhTree, pqSizes],
};
export default chapter;
