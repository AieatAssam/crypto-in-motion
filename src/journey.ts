import type { Scene } from './engine/scene';

export interface Chapter {
  id: string;
  /** Position on the spine. Chapters are shown in ascending order. */
  order: number;
  title: string;
  /** Claim ID: what the browser is doing at this moment of the page load. */
  moment: string;
  scenes: Scene[];
  /** Not a stop of the page load: set apart at the end of the row of tabs. */
  aside?: boolean;
  /** A shorter name for the row of tabs. */
  tab?: string;
}

/** The spine: one page load, in order. Each file in src/chapters adds one stop, so parallel work never edits a shared list. */
const found = import.meta.glob<{ default: Chapter }>('./chapters/*.ts', { eager: true });
export const chapters: Chapter[] = Object.values(found)
  .map((m) => m.default)
  .sort((a, b) => a.order - b.order);
