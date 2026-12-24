import type { Chapter } from '../journey';
import { mlkemKey, mlkemSend, mlkemOpen } from '../scenes/mlkem';
import { pqFalcon, pqHqc, pqFamilies } from '../scenes/pqothers';
import { mldsaReject, mldsaSign, mldsaVerify, pqSizes, slhChains, slhTree } from '../scenes/pqsign';

const chapter: Chapter = {
  id: 'quantum',
  order: 60,
  title: 'The quantum problem',
  moment: 'quantum.moment', tab: 'Quantum',
  scenes: [mlkemKey, mlkemSend, mlkemOpen, mldsaSign, mldsaReject, mldsaVerify, slhChains, slhTree, pqSizes, pqFalcon, pqHqc, pqFamilies],
};
export default chapter;
