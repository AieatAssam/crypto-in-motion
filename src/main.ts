import './style.css';
import { claimP } from './claims';
import { mount, type Role } from './engine/scene';
import { usedIn } from './chapters/maths';
import { chapters } from './journey';

const app = document.getElementById('app')!;
const el = (tag: string, text = '', cls = '') => Object.assign(document.createElement(tag), { textContent: text, className: cls });

const hero = el('header', '', 'hero');
const lede = el('div');
lede.append(claimP('journey.intro'), claimP('journey.toy'));
hero.append(el('h1', 'Cryptography in motion'), lede);
app.append(hero);

const legend = el('div', '', 'legend');
const roles: [Role, string][] = [
  ['secret', 'secret'],
  ['public', 'public'],
  ['message', 'the message'],
  ['noise', 'noise or error'],
  ['attacker', 'what an attacker sees'],
  ['working', 'a value on the way'],
  ['ok', 'verified'],
  ['fail', 'failed'],
];
for (const [role, label] of roles) {
  const s = el('span');
  s.innerHTML = `<svg viewBox="0 0 16 16" aria-hidden="true"><circle class="${role}" cx="8" cy="8" r="6"/></svg>`;
  s.append(label);
  legend.append(s);
}

const toggle = el('label', '', 'toggles');
const box = Object.assign(document.createElement('input'), { type: 'checkbox', id: 'real' });
box.onchange = () => document.body.classList.toggle('real', box.checked);
toggle.append(box, 'Show the real numbers');
// The key to the colours travels with the picture: it sits under whichever scene is showing.
const key = el('div', '', 'key');
key.append(legend, toggle);

// The spine: the stops of one page load, in order. One stop and one scene show at a time; the address after # says which.
const nav = el('nav', '', 'stops');
nav.setAttribute('aria-label', 'Stops on the way');
const marker = el('span', '', 'marker');
nav.append(marker);
app.append(nav);

const pager = () => {
  const p = el('div', '', 'pager');
  p.append(el('a', '', 'prev'), el('span'), el('a', '', 'next'));
  return p;
};
const pagers = [pager(), pager()];
pagers[0].classList.add('top');
app.append(pagers[0]);

const flat = chapters.flatMap((ch) => ch.scenes.map((scene) => ({ ch, scene })));
for (const ch of chapters) {
  nav.append(Object.assign(el('a', ch.tab ?? ch.title, ch.aside ? 'aside' : ''), { href: `#${ch.id}`, title: ch.title }));
  const sec = el('section');
  sec.id = ch.id;
  sec.append(el('h2', ch.title), claimP(ch.moment, 'moment'));
  app.append(sec);
  for (const scene of ch.scenes) mount(scene, sec);
}
app.append(pagers[1]);

// Lessons and the scenes that rely on them link to each other, and a lesson links back to the scene the reader came from.
const titles = new Map(flat.map((f) => [f.scene.id, f.scene.title]));
const links = (label: string, ids: string[]) => {
  const d = el('div', label, 'links');
  for (const id of ids) {
    if (!titles.has(id)) throw new Error(`no scene "${id}" to link to`);
    d.append(Object.assign(el('a', titles.get(id)), { href: `#${id}` }));
  }
  return d;
};
// Every stop lists its scenes under its heading. A stop's scenes are numbered, because they run in order; lessons are a shelf to pick from.
for (const ch of chapters) {
  const index = el('div', '', ch.aside ? 'links index shelf' : 'links index');
  index.setAttribute('aria-label', ch.aside ? 'Lessons' : 'Scenes at this stop');
  ch.scenes.forEach((s, i) => {
    const a = Object.assign(el('a'), { href: `#${s.id}`, title: s.title });
    a.append(el('b', String(i + 1)), el('span', s.title));
    index.append(a);
  });
  document.getElementById(ch.id)!.querySelector('h2')!.after(index);
}
const under = (id: string, node: Element) => document.getElementById(id)!.querySelector('h2, h3')!.after(node);
const lessonsOf = new Map<string, string[]>();
for (const [lesson, scenes] of Object.entries(usedIn)) {
  under(lesson, links('Used in', scenes));
  for (const id of scenes) lessonsOf.set(id, [...(lessonsOf.get(id) ?? []), lesson]);
}
for (const [id, lessons] of lessonsOf) under(id, links('The maths behind this', lessons));
const back = el('a', '', 'back');
const aside = chapters.find((c) => c.aside)!;
under(aside.id, back);
let cameFrom = '';

// The mark on the route slides to the current stop. The lessons tab is not on the route, so the mark leaves.
function place() {
  const tab = nav.querySelector<HTMLElement>('[aria-current]');
  if (!tab) return;
  marker.style.opacity = tab.classList.contains('aside') ? '0' : '1';
  if (!tab.classList.contains('aside')) marker.style.transform = `translateX(${tab.offsetLeft}px) scaleX(${tab.offsetWidth / 100})`;
  document.documentElement.style.setProperty('--bar', `${nav.offsetHeight}px`);
}
window.addEventListener('resize', place);

let at = 0;
function show() {
  const id = location.hash.slice(1);
  const was = at;
  // A stop's own address opens its first scene. An unknown address opens the first scene of all.
  at = Math.max(0, flat.findIndex((f) => f.scene.id === id || (f.ch.id === id && f.scene === f.ch.scenes[0])));
  const { ch, scene } = flat[at];
  // The new scene comes in from the side it lies on.
  app.style.setProperty('--dir', at < was ? '-1' : '1');
  document.body.classList.toggle('lessons', !!ch.aside);
  if (!ch.aside) cameFrom = scene.id;
  back.hidden = !cameFrom;
  if (cameFrom) Object.assign(back, { href: `#${cameFrom}`, textContent: `Back to: ${titles.get(cameFrom)}` });
  for (const c of chapters) document.getElementById(c.id)!.hidden = c !== ch;
  for (const f of flat) document.getElementById(f.scene.id)!.hidden = f.scene !== scene;
  document.getElementById(scene.id)!.querySelector('.stage')!.append(key);
  for (const a of app.querySelectorAll('.index a')) a.getAttribute('href') === `#${scene.id}` ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current');
  for (const a of nav.querySelectorAll('a')) a.getAttribute('href') === `#${ch.id}` ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current');
  for (const p of pagers) {
    const [prev, where, next] = p.children as unknown as [HTMLAnchorElement, HTMLElement, HTMLAnchorElement];
    for (const [link, to, text] of [[prev, flat[at - 1], 'Back'], [next, flat[at + 1], 'Next']] as const) {
      link.hidden = !to;
      if (!to) continue;
      // On a narrow screen only the word shows; the name of the scene is still read out.
      link.href = `#${to.scene.id}`;
      link.replaceChildren(text, el('span', `: ${to.scene.title}`));
    }
    where.textContent = `${ch.scenes.indexOf(scene) + 1} of ${ch.scenes.length}`;
  }
  // The row of stops stays at the top of the window. Arriving at another stop brings its heading up under that row; within a stop the scene itself comes up.
  const target = document.getElementById(ch !== flat[was].ch ? ch.id : scene.id)!;
  const top = target.getBoundingClientRect().top;
  if (id && (ch !== flat[was].ch || top < nav.offsetHeight || top > innerHeight / 2)) target.scrollIntoView();
  // On a narrow screen the row scrolls sideways: keep the current stop in sight.
  const tab = nav.querySelector<HTMLElement>('[aria-current]')!;
  nav.scrollLeft = tab.offsetLeft - (nav.clientWidth - tab.offsetWidth) / 2;
  place();
}
const step = (by: number) => flat[at + by] && (location.hash = flat[at + by].scene.id);
window.addEventListener('hashchange', show);
show();
// A page opened at a scene's address starts at the heading of its stop.
window.addEventListener('load', () => location.hash && document.getElementById(flat[at].ch.id)!.scrollIntoView());

// Left and right arrow keys, and a sideways swipe, move between scenes. Sliders and form fields keep their own keys and drags. So does the row of tabs, which scrolls sideways.
const busy = (t: EventTarget | null) => t instanceof Element && !!t.closest('input, button, form, nav');
window.addEventListener('keydown', (e) => !busy(e.target) && (e.key === 'ArrowRight' ? step(1) : e.key === 'ArrowLeft' && step(-1)));
let from: Touch | null = null;
window.addEventListener('touchstart', (e) => (from = busy(e.target) ? null : e.touches[0]), { passive: true });
window.addEventListener('touchend', (e) => {
  if (!from) return;
  const [dx, dy] = [e.changedTouches[0].clientX - from.clientX, e.changedTouches[0].clientY - from.clientY];
  if (Math.abs(dx) > 60 && Math.abs(dx) > 2 * Math.abs(dy)) step(dx < 0 ? 1 : -1);
});
