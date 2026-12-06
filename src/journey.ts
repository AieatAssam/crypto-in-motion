import type { Scene } from './engine/scene';
import { rsaMultiply, rsaFactor, rsaCost } from './scenes/rsa';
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
  { id: 'identity', title: 'Proving identity', moment: 'identity.moment', scenes: [rsaMultiply, rsaFactor, rsaCost] },
  { id: 'trust', title: 'Who chose the numbers', moment: 'trust.moment', scenes: [trustRoots, trustSeeds, trustDualEc, trustSmallest] },
];
