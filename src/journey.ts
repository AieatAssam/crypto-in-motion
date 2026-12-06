import type { Scene } from './engine/scene';
import { rsaMultiply, rsaFactor, rsaCost } from './scenes/rsa';
import { mlkemKey, mlkemSend, mlkemOpen } from './scenes/mlkem';

export interface Chapter {
  id: string;
  title: string;
  /** Claim ID: what the browser is doing at this moment of the page load. */
  moment: string;
  scenes: Scene[];
}

/** The spine: one page load, in order. Each algorithm appears at the moment it is used. */
export const chapters: Chapter[] = [
  { id: 'identity', title: 'Proving identity', moment: 'identity.moment', scenes: [rsaMultiply, rsaFactor, rsaCost] },
  { id: 'quantum', title: 'The quantum problem', moment: 'quantum.moment', scenes: [mlkemKey, mlkemSend, mlkemOpen] },
];
