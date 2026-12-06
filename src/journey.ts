import type { Scene } from './engine/scene';
import { rsaMultiply, rsaFactor, rsaCost } from './scenes/rsa';
import { dhClock, dhListener, curveLadder } from './scenes/exchange';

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
  { id: 'identity', title: 'Proving identity', moment: 'identity.moment', scenes: [rsaMultiply, rsaFactor, rsaCost] },
];
