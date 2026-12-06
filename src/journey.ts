import type { Scene } from './engine/scene';
import { rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop } from './scenes/rsa';
import { aesKey, aesSwap, aesMove, aesRounds } from './scenes/aes';
import { mlkemKey, mlkemSend, mlkemOpen } from './scenes/mlkem';
import { dhClock, dhListener, curveLadder } from './scenes/exchange';
import { trustRoots, trustSeeds, trustDualEc, trustSmallest } from './scenes/trust';

export interface Chapter {
  id: string;
  title: string;
  /** Claim ID: what the browser is doing at this moment of the page load. */
  moment: string;
  scenes: Scene[];
}

/** The spine: one page load, in order. Each algorithm appears at the moment it is used. */
export const chapters: Chapter[] = [
  { id: 'agree', title: 'Agreeing on a secret', moment: 'agree.moment', scenes: [dhClock, dhListener, curveLadder] },
  { id: 'identity', title: 'Proving identity', moment: 'identity.moment', scenes: [rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop] },
  { id: 'scrambling', title: 'Scrambling the page', moment: 'scrambling.moment', scenes: [aesKey, aesSwap, aesMove, aesRounds] },
  { id: 'quantum', title: 'The quantum problem', moment: 'quantum.moment', scenes: [mlkemKey, mlkemSend, mlkemOpen] },
  { id: 'trust', title: 'Who chose the numbers', moment: 'trust.moment', scenes: [trustRoots, trustSeeds, trustDualEc, trustSmallest] },
];
