import type { Scene } from './engine/scene';
import { rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop } from './scenes/rsa';

export interface Chapter {
  id: string;
  title: string;
  /** Claim ID: what the browser is doing at this moment of the page load. */
  moment: string;
  scenes: Scene[];
}

/** The spine: one page load, in order. Each algorithm appears at the moment it is used. */
export const chapters: Chapter[] = [
  { id: 'identity', title: 'Proving identity', moment: 'identity.moment', scenes: [rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop] },
];
