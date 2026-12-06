import entries from '../claims.yaml';
import bench from './generated/bench.json';

export interface Claim {
  id: string;
  text: string;
  evidence: 'test' | 'measurement' | 'citation';
  pointer: string;
}

const REPO = 'https://github.com/AieatAssam/crypto-in-motion/blob/main/';
const all = new Map((entries as Claim[]).map((c) => [c.id, c]));

/** Resolve a claim by ID. Numbers written as {bench:key} come from the benchmark output. */
export function claim(id: string): Claim & { href: string } {
  const c = all.get(id);
  if (!c) throw new Error(`No claims.yaml entry for "${id}"`);
  const text = c.text.replace(/\{bench:([\w.]+)\}/g, (_, k: string) => {
    const v = (bench as Record<string, string | number>)[k];
    if (v === undefined) throw new Error(`Claim "${id}" needs benchmark value "${k}"`);
    return String(v);
  });
  return { ...c, text, href: c.pointer.startsWith('http') ? c.pointer : REPO + c.pointer };
}

export function claimP(id: string, cls = ''): HTMLParagraphElement {
  const c = claim(id);
  const p = document.createElement('p');
  p.dataset.claim = id;
  p.className = cls;
  p.textContent = c.text;
  const a = document.createElement('a');
  a.className = 'evidence';
  a.href = c.href;
  a.textContent = `[${c.evidence}]`;
  a.setAttribute('aria-label', `Evidence for this statement: ${c.evidence}`);
  p.append(a);
  return p;
}
