import { claimP } from '../claims';

export type Role = 'plain' | 'secret' | 'public' | 'message' | 'noise' | 'attacker' | 'working' | 'ok' | 'fail';

/** One drawn object. Elements keep their identity across steps by `key`, so movement is a transition. */
export interface El {
  key: string;
  tag: 'circle' | 'rect' | 'text' | 'line' | 'path';
  role?: Role;
  x?: number;
  y?: number;
  text?: string | number | bigint;
  /** Trace field (dotted path) whose value this element's text shows. Asserted by Playwright. */
  k?: string;
  /** Trace field whose value equals the number of elements carrying this tag. Asserted by Playwright. */
  n?: string;
  /** Only visible with "show the real numbers" on. */
  real?: boolean;
  a?: Record<string, string | number>;
}

/** One stage of a scene: what it is called and the one claim that explains it. */
export interface Part {
  title: string;
  /** Claim ID, shown next to the picture while the stage is on. */
  say: string;
}

export interface Scene<S = any> {
  id: string;
  title: string;
  /** Claim IDs shown as prose above the picture. */
  intro: string[];
  /** Claim IDs for where the picture would mislead. */
  notes?: string[];
  view: [number, number];
  /** The stages of the run, in order. Each explains itself beside the picture, so nothing has to be remembered from the top of the page. */
  parts?: Part[];
  /** Which stage a step belongs to, counted from 0. Needed when there are `parts`. */
  partOf?(step: S, i: number): number;
  /** A recorded run of the real algorithm at toy size. One entry per step. */
  trace(): S[];
  draw(step: S, i: number, all: S[]): El[];
  caption(step: S, i: number, all: S[]): string;
  check: {
    label: string;
    fields: { name: string; label: string; value: string }[];
    run(v: Record<string, string>): string;
  };
}

/**
 * A walk kept on the picture so that any step shows how it got here: one line per move and a dot where each landed.
 * `pts[0]` is where the walk starts. Earlier moves are faint, the newest is solid.
 * `tiedTo` names the trace field the number of lines equals.
 */
export function trail(pts: { x: number; y: number }[], role: Role, tiedTo?: string, key = 'hop'): El[] {
  return pts.slice(1).flatMap((to, i): El[] => {
    const from = pts[i];
    const opacity = i === pts.length - 2 ? 1 : 0.4;
    return [
      { key: `${key}${i}`, tag: 'line', role, a: { x1: from.x, y1: from.y, x2: to.x, y2: to.y, opacity }, n: tiedTo },
      { key: `${key}-at${i}`, tag: 'circle', role, ...to, a: { r: 4, opacity } },
    ];
  });
}

/** Things the current stage does not use, drawn faint so that the eye goes to the rest. Pass `inUse` at every step, so that they come back. */
export const quiet = (els: El[], inUse: boolean): El[] => els.map((e) => ({ ...e, a: { ...e.a, opacity: inUse ? 1 : 0.3 } }));

/** Low-particle tier: scenes may pick smaller toy sizes when this is true. */
export const lite = typeof navigator !== 'undefined' && (navigator.hardwareConcurrency ?? 8) <= 4;

const NS = 'http://www.w3.org/2000/svg';
const SIZED = new Set(['width', 'height', 'r']);

function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...kids: (Node | string)[]): HTMLElementTagNameMap[K] {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
}

const still = typeof matchMedia === 'function' ? matchMedia('(prefers-reduced-motion: reduce)') : { matches: true };
const live = (n: Element | null): Element | null => (n?.hasAttribute('data-gone') ? live(n.nextElementSibling) : n);
/** A small bump on something whose value changed with the step. It never runs unless the trace moved. */
const bump = (n: Element, by = 1.28) => n.animate({ scale: [1, by, 1] }, { duration: 380, easing: 'ease-out' });

function reconcile(svg: SVGSVGElement, els: El[]) {
  // Motion only where someone can see it: hidden scenes, and readers who asked for none, get the end state at once.
  const moving = !still.matches && svg.getClientRects().length > 0;
  const old = new Map([...svg.children].filter((c) => !c.hasAttribute('data-gone')).map((c) => [c.getAttribute('data-key'), c as SVGElement]));
  const changed: SVGElement[] = [];
  let ref = live(svg.firstElementChild);
  for (const e of els) {
    let n = old.get(e.key);
    const fresh = !n || n.tagName !== e.tag;
    if (fresh) {
      n?.remove();
      n = document.createElementNS(NS, e.tag);
      n.setAttribute('data-key', e.key);
    }
    old.delete(e.key);
    n!.setAttribute('class', (e.role ?? 'plain') + (e.real ? ' real' : ''));
    const to = `translate(${e.x ?? 0}px, ${e.y ?? 0}px)`;
    if (fresh || n!.style.transform !== to) changed.push(n!);
    n!.style.transform = to;
    // Sizes go through CSS so that a change of size is a transition, like a change of place.
    for (const [k, v] of Object.entries(e.a ?? {})) SIZED.has(k) ? n!.style.setProperty(k, `${v}px`) : n!.setAttribute(k, String(v));
    if (e.text !== undefined && n!.textContent !== String(e.text)) {
      if (moving && !fresh) bump(n!);
      n!.textContent = String(e.text);
    }
    for (const [attr, v] of [['data-k', e.k], ['data-n', e.n]] as const) v ? n!.setAttribute(attr, v) : n!.removeAttribute(attr);
    // Later in the list means drawn on top. Only move a node when its place changed, so running transitions are kept.
    if (n === ref) ref = live(n!.nextElementSibling);
    else svg.insertBefore(n!, ref);
  }
  // What the step dropped fades and shrinks away where it stood, and no longer counts as drawn.
  const wait = moving && old.size ? parseFloat(getComputedStyle(svg).getPropertyValue('--step')) || 0 : 0;
  old.forEach((n) => {
    if (!moving || !wait) return n.remove();
    for (const a of ['data-key', 'data-k', 'data-n']) n.removeAttribute(a);
    n.setAttribute('data-gone', '');
    n.style.transitionDelay = '0ms';
    setTimeout(() => n.remove(), wait);
  });
  // Things that move in the same step set off one after another, a ripple no longer than a fifth of a second.
  const gap = Math.min(22, 200 / Math.max(1, changed.length));
  changed.forEach((n, i) => (n.style.transitionDelay = `${moving ? Math.round(i * gap) : 0}ms`));
}

/** How long Play rests on a step: time to read its caption, but a long run never takes more than about a minute. */
const dwell = (caption: string, steps: number) => Math.max(1250, Math.min(caption.length * 55, 60_000 / steps));

/** The row of stages above the picture, and the claim that explains the current one. */
function partsOf(scene: Scene, steps: unknown[], go: (i: number) => void) {
  const { parts, partOf } = scene;
  if (!parts || !partOf) return;
  const at = steps.map((s, i) => partOf(s, i));
  if (at.some((p, i) => p !== (at[i - 1] ?? 0) && p !== at[i - 1] + 1) || at.at(-1) !== parts.length - 1) throw new Error(`${scene.id}: its stages must run in order`);
  const tabs = parts.map((p, i) => h('button', { type: 'button', textContent: `${i + 1}. ${p.title}`, onclick: () => go(at.indexOf(i)) }));
  // All the explanations share one cell, so the picture does not jump when a longer one comes up.
  const says = parts.map((p) => claimP(p.say));
  const node = h('div', { className: 'parts' }, h('div', { className: 'part-row' }, ...tabs), h('div', { className: 'part-say' }, ...says));
  const show = (i: number) =>
    parts.forEach((_, j) => {
      j === at[i] ? tabs[j].setAttribute('aria-current', 'step') : tabs[j].removeAttribute('aria-current');
      says[j].classList.toggle('off', j !== at[i]);
    });
  return { node, show };
}

declare global {
  interface Window {
    __traces: Record<string, unknown[]>;
  }
}

export function mount(scene: Scene, root: HTMLElement) {
  const steps = scene.trace();
  // Exposed so the rendering tests can compare what is drawn against the trace.
  (window.__traces ??= {})[scene.id] = JSON.parse(JSON.stringify(steps, (_, v) => (typeof v === 'bigint' ? v.toString() : v)));

  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${scene.view[0]} ${scene.view[1]}`);
  svg.setAttribute('role', 'img');
  const parts = partsOf(scene, steps, (i) => {
    stop();
    show(i);
  });
  const caption = h('p', { className: 'caption' });
  caption.setAttribute('aria-live', 'polite');
  svg.setAttribute('aria-labelledby', (caption.id = `${scene.id}-caption`));

  const range = h('input', { type: 'range', min: '0', max: String(steps.length - 1), value: '0', step: '1' });
  range.setAttribute('aria-label', `Step through: ${scene.title}`);
  const count = h('span');
  const play = h('button', { type: 'button', textContent: 'Play' });
  const back = h('button', { type: 'button', textContent: 'Step back', className: 'quiet' });
  const on = h('button', { type: 'button', textContent: 'Step on', className: 'quiet' });
  let timer = 0;
  const stop = () => {
    clearTimeout(timer);
    timer = 0;
    play.textContent = 'Play';
    play.removeAttribute('aria-pressed');
  };
  const show = (i: number) => {
    range.value = String(i);
    reconcile(svg, scene.draw(steps[i], i, steps));
    const says = scene.caption(steps[i], i, steps);
    if (says !== caption.textContent) {
      caption.textContent = says;
      if (!still.matches && caption.getClientRects().length) caption.animate({ opacity: [0.25, 1], translate: ['0 6px', '0 0'] }, { duration: 320, easing: 'ease-out' });
    }
    range.style.setProperty('--at', String(steps.length > 1 ? i / (steps.length - 1) : 1));
    count.textContent = `step ${i + 1} of ${steps.length}`;
    back.disabled = i === 0;
    on.disabled = i === steps.length - 1;
    parts?.show(i);
  };
  back.onclick = () => (stop(), show(+range.value - 1));
  on.onclick = () => (stop(), show(+range.value + 1));
  range.oninput = () => show(+range.value);
  play.onclick = () => {
    if (timer) return stop();
    if (+range.value >= steps.length - 1) show(0);
    play.textContent = 'Pause';
    play.setAttribute('aria-pressed', 'true');
    const next = () => {
      if (+range.value >= steps.length - 1) return stop();
      show(+range.value + 1);
      timer = window.setTimeout(next, dwell(caption.textContent!, steps.length));
    };
    timer = window.setTimeout(next, dwell(caption.textContent!, steps.length));
  };

  const out = h('output');
  const inputs = scene.check.fields.map((f) => {
    const input = h('input', { name: f.name, value: f.value, inputMode: /^\d+$/.test(f.value) ? 'numeric' : 'text' });
    return h('label', {}, f.label + ' ', input);
  });
  const form = h('form', { className: 'check' }, ...inputs, h('button', { type: 'submit', textContent: scene.check.label }), out);
  form.onsubmit = (ev) => {
    ev.preventDefault();
    const v = Object.fromEntries([...new FormData(form)].map(([k, x]) => [k, String(x)]));
    try {
      out.textContent = scene.check.run(v);
    } catch (err) {
      out.textContent = `Could not run: ${(err as Error).message}`;
    }
  };

  // Words on one side, the picture and its controls on the other. On a narrow screen they stack.
  const text = h(
    'div',
    { className: 'text' },
    h('h3', { textContent: scene.title }),
    ...scene.intro.map((id) => claimP(id, parts ? 'goal' : '')),
    h('h4', { textContent: 'Check it yourself' }),
    form,
    ...(scene.notes ?? []).map((id) => claimP(id, 'note')),
  );
  const stage = h('div', { className: 'stage' }, ...(parts ? [parts.node] : []), svg, caption, h('div', { className: 'controls' }, back, play, on, range, count));
  const section = h('section', { className: 'scene', id: scene.id }, text, stage);
  section.dataset.scene = scene.id;
  root.append(section);
  show(0);
}
