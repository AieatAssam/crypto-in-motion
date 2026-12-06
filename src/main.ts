import './style.css';
import { claimP } from './claims';
import { mount, type Role } from './engine/scene';
import { chapters } from './journey';

const app = document.getElementById('app')!;
const el = (tag: string, text = '', cls = '') => Object.assign(document.createElement(tag), { textContent: text, className: cls });

app.append(el('h1', 'Cryptography in motion'), claimP('journey.intro'), claimP('journey.toy'));

const legend = el('div', '', 'legend');
const roles: [Role, string][] = [
  ['secret', 'secret'],
  ['public', 'public'],
  ['message', 'the message'],
  ['noise', 'noise or error'],
  ['attacker', 'what an attacker sees'],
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
app.append(legend, toggle);

// The spine: the stops of one page load, in order. One stop and one scene show at a time; the address after # says which.
const nav = el('nav', '', 'stops');
nav.setAttribute('aria-label', 'Stops on the way');
app.append(nav);

const pager = () => {
  const p = el('div', '', 'pager');
  p.append(el('a', '', 'prev'), el('span'), el('a', '', 'next'));
  return p;
};
const pagers = [pager(), pager()];
app.append(pagers[0]);

const flat = chapters.flatMap((ch) => ch.scenes.map((scene) => ({ ch, scene })));
for (const ch of chapters) {
  nav.append(Object.assign(el('a', ch.title, ch.aside ? 'aside' : ''), { href: `#${ch.id}` }));
  const sec = el('section');
  sec.id = ch.id;
  sec.append(el('h2', ch.title), claimP(ch.moment, 'moment'));
  app.append(sec);
  for (const scene of ch.scenes) mount(scene, sec);
}
app.append(pagers[1]);

let at = 0;
function show() {
  const id = location.hash.slice(1);
  // A stop's own address opens its first scene. An unknown address opens the first scene of all.
  at = Math.max(0, flat.findIndex((f) => f.scene.id === id || (f.ch.id === id && f.scene === f.ch.scenes[0])));
  const { ch, scene } = flat[at];
  for (const c of chapters) document.getElementById(c.id)!.hidden = c !== ch;
  for (const f of flat) document.getElementById(f.scene.id)!.hidden = f.scene !== scene;
  for (const a of nav.querySelectorAll('a')) a.getAttribute('href') === `#${ch.id}` ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current');
  for (const p of pagers) {
    const [prev, where, next] = p.children as unknown as [HTMLAnchorElement, HTMLElement, HTMLAnchorElement];
    for (const [link, to, text] of [[prev, flat[at - 1], 'Back'], [next, flat[at + 1], 'Next']] as const) {
      link.hidden = !to;
      if (to) Object.assign(link, { href: `#${to.scene.id}`, textContent: `${text}: ${to.scene.title}` });
    }
    where.textContent = `${ch.scenes.indexOf(scene) + 1} of ${ch.scenes.length}`;
  }
  if (id && nav.getBoundingClientRect().top < 0) nav.scrollIntoView();
  // On a narrow screen the row of tabs scrolls sideways: keep the current one in sight.
  const tab = nav.querySelector<HTMLElement>('[aria-current]')!;
  nav.scrollLeft = tab.offsetLeft - nav.offsetLeft - (nav.clientWidth - tab.offsetWidth) / 2;
}
const step = (by: number) => flat[at + by] && (location.hash = flat[at + by].scene.id);
window.addEventListener('hashchange', show);
show();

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
