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

/** Low-particle tier: scenes may pick smaller toy sizes when this is true. */
export const lite = typeof navigator !== 'undefined' && (navigator.hardwareConcurrency ?? 8) <= 4;

const NS = 'http://www.w3.org/2000/svg';
const SIZED = new Set(['width', 'height', 'r']);

function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...kids: (Node | string)[]): HTMLElementTagNameMap[K] {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
}

function reconcile(svg: SVGSVGElement, els: El[]) {
  const old = new Map([...svg.children].map((c) => [c.getAttribute('data-key'), c as SVGElement]));
  els.forEach((e, at) => {
    let n = old.get(e.key);
    if (!n || n.tagName !== e.tag) {
      n?.remove();
      n = document.createElementNS(NS, e.tag);
      n.setAttribute('data-key', e.key);
    }
    old.delete(e.key);
    n.setAttribute('class', (e.role ?? 'plain') + (e.real ? ' real' : ''));
    n.style.transform = `translate(${e.x ?? 0}px, ${e.y ?? 0}px)`;
    // Sizes go through CSS so that a change of size is a transition, like a change of place.
    for (const [k, v] of Object.entries(e.a ?? {})) SIZED.has(k) ? n.style.setProperty(k, `${v}px`) : n.setAttribute(k, String(v));
    if (e.text !== undefined) n.textContent = String(e.text);
    for (const [attr, v] of [['data-k', e.k], ['data-n', e.n]] as const) v ? n.setAttribute(attr, v) : n.removeAttribute(attr);
    // Later in the list means drawn on top. Only move a node when its place changed, so running transitions are kept.
    if (svg.children[at] !== n) svg.insertBefore(n, svg.children[at] ?? null);
  });
  old.forEach((n) => n.remove());
}

/** How long Play rests on a step: time to read its caption, but a long run never takes more than about a minute. */
const dwell = (caption: string, steps: number) => Math.max(900, Math.min(caption.length * 55, 60_000 / steps));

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
  const back = h('button', { type: 'button', textContent: 'Step back' });
  const on = h('button', { type: 'button', textContent: 'Step on' });
  let timer = 0;
  const stop = () => {
    clearTimeout(timer);
    timer = 0;
    play.textContent = 'Play';
  };
  const show = (i: number) => {
    range.value = String(i);
    reconcile(svg, scene.draw(steps[i], i, steps));
    caption.textContent = scene.caption(steps[i], i, steps);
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

  const section = h(
    'section',
    { className: 'scene', id: scene.id },
    h('h3', { textContent: scene.title }),
    ...scene.intro.map((id) => claimP(id)),
    ...(parts ? [parts.node] : []),
    svg,
    caption,
    h('div', { className: 'controls' }, back, play, on, range, count),
    h('h4', { textContent: 'Check it yourself' }),
    form,
    ...(scene.notes ?? []).map((id) => claimP(id, 'note')),
  );
  section.dataset.scene = scene.id;
  root.append(section);
  show(0);
}
