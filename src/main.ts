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

// The spine: the stops of one page load, in order.
const nav = el('nav');
nav.setAttribute('aria-label', 'Stops on the way');
const stops = el('ol');
for (const ch of chapters) {
  const a = Object.assign(el('a', ch.title), { href: `#${ch.id}` });
  const li = el('li');
  li.append(a);
  stops.append(li);
}
nav.append(stops);
app.append(nav);

for (const ch of chapters) {
  const sec = el('section');
  sec.id = ch.id;
  sec.append(el('h2', ch.title), claimP(ch.moment, 'moment'));
  app.append(sec);
  for (const scene of ch.scenes) mount(scene, sec);
}
