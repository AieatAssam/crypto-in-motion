// The anti-slop gate. `npm run gate` runs tsc (dead code via noUnused*) and then this file.
// Each rule is mechanical. What cannot be mechanised is on the review checklist in REVIEW.md.
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';

const read = (f) => readFileSync(f, 'utf8');
const walk = (d) => (existsSync(d) ? readdirSync(d, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name)) : []);
const list = (f) => read(f).split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));

const errors = [];
const fail = (rule, where, msg) => errors.push(`[${rule}] ${where}: ${msg}`);
const eachLine = (file, fn) => read(file).split('\n').forEach((line, i) => fn(line, `${file}:${i + 1}`));

const src = walk('src').filter((f) => /\.(ts|css)$/.test(f));
const code = [...src, ...walk('scripts'), ...walk('tests')].filter((f) => /\.(ts|mjs|css)$/.test(f) && !f.endsWith('gate.mjs'));
const TOKENS = join('src', 'tokens.css');
const claims = parse(read('claims.yaml'));
const banned = list('gate/banned.txt');
const proper = new Set(list('gate/proper.txt'));

// --- Colour, visual ---
const NAMED = 'white|black|red|green|blue|yellow|orange|purple|pink|gr[ae]y|cyan|magenta|teal|navy|gold|silver';
const rawColour = new RegExp(`#[0-9a-fA-F]{3,8}\\b|\\b(rgba?|hsla?|oklch|oklab|lab|lch|color-mix)\\(|(fill|stroke|color|background)["']?\\s*[:=,]\\s*["']?(${NAMED})\\b`);
for (const f of [...src, 'index.html'].filter((f) => f !== TOKENS)) {
  eachLine(f, (line, at) => {
    if (rawColour.test(line)) fail('colour', at, 'raw colour outside src/tokens.css');
    if (/gradient\(/.test(line)) fail('visual', at, 'gradient');
    if (/(box|text)-shadow|drop-shadow|\bfilter\s*:|blur\(/.test(line)) fail('visual', at, 'glow or shadow');
    if (/@keyframes|\banimation(-name)?\s*:/.test(line)) fail('visual', at, 'free-running animation: motion must be a transition between trace steps');
    if (f.endsWith('.css')) {
      const m = line.match(/^\s*(font-size|margin[-\w]*|padding[-\w]*|gap)\s*:\s*([^;]+);/);
      if (m && /\d(px|rem|em)/.test(m[2])) fail('visual', at, `${m[1]} must use a spacing or type token`);
    }
  });
}

// --- Writing ---
const literals = (text) => [...text.matchAll(/(['"`])((?:(?!\1)[^\\\n]|\\.)*)\1/g)].map((m) => m[2]);
const copy = [
  ...claims.map((c) => [`claims.yaml#${c.id}`, String(c.text ?? '')]),
  ...src.filter((f) => f.endsWith('.ts')).flatMap((f) => literals(read(f)).map((s) => [f, s])),
  ['index.html', read('index.html').replace(/<[^>]+>/g, ' ')],
];
for (const [at, text] of copy) {
  for (const b of banned) {
    if (new RegExp(`(^|[^\\w-])${b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}($|[^\\w-])`, 'i').test(text)) fail('writing', at, `banned phrase "${b}"`);
  }
  if (/![\s"')]|!$/.test(text)) fail('writing', at, 'exclamation mark');
  if (/\p{Extended_Pictographic}/u.test(text)) fail('writing', at, 'emoji');
  if (/[\u2013\u2014\u2026]/.test(text)) fail('writing', at, 'long dash or ellipsis character');
  if (!at.startsWith('claims') && at.endsWith('.ts') && text.split(/\s+/).length >= 16 && /[a-z]{3}/.test(text)) fail('content', at, `prose belongs in claims.yaml: "${text.slice(0, 40)}..."`);
}
for (const f of src.filter((f) => f.endsWith('.ts'))) {
  for (const m of read(f).matchAll(/\b(?:title|label)\s*:\s*(['"`])(.*?)\1/g)) {
    const t = m[2];
    if (/\?\s*$/.test(t)) fail('writing', f, `question as heading: "${t}"`);
    const caps = t.split(/\s+/).slice(1).filter((w) => /^[A-Z][a-z]+/.test(w) && !/\d/.test(w) && !proper.has(w.replace(/[^\w-]/g, '')));
    if (caps.length) fail('writing', f, `title case in "${t}" (${caps.join(', ')}); add proper nouns to gate/proper.txt`);
  }
}

// --- Claims registry ---
const ids = new Set();
for (const c of claims) {
  const at = `claims.yaml#${c.id}`;
  if (!c.id || ids.has(c.id)) fail('claims', at, 'missing or duplicate id');
  ids.add(c.id);
  if (!c.text) fail('claims', at, 'missing text');
  if (!['test', 'measurement', 'citation'].includes(c.evidence)) fail('claims', at, 'evidence must be test, measurement or citation');
  const p = String(c.pointer ?? '');
  if (c.evidence === 'citation' ? !/^https:\/\//.test(p) : !existsSync(p.split('#')[0])) fail('claims', at, `pointer does not resolve: "${p}"`);
  if (c.evidence === 'measurement' && /\d/.test(String(c.text).replace(/\{bench:[\w.]+\}/g, ''))) fail('content', at, 'measured numbers must be {bench:key}, not typed');
}
const bench = JSON.parse(read('src/generated/bench.json'));
for (const c of claims) for (const m of String(c.text).matchAll(/\{bench:([\w.]+)\}/g)) if (!(m[1] in bench)) fail('content', `claims.yaml#${c.id}`, `no benchmark value "${m[1]}"; run npm run bench`);
// Every claim ID referenced in src must exist; every entry must be used.
const srcText = src.filter((f) => f.endsWith('.ts')).map(read).join('\n');
const used = new Set([...srcText.matchAll(/['"]([a-z0-9]+(?:\.[a-z0-9-]+)+)['"]/g)].map((m) => m[1]));
for (const id of ids) if (!used.has(id)) fail('claims', `claims.yaml#${id}`, 'entry is not shown on the site');
for (const f of src.filter((f) => f.endsWith('.ts'))) {
  for (const m of read(f).matchAll(/\b(?:intro|notes)\s*:\s*\[([^\]]*)\]|\b(?:moment\s*:\s*|claimP?\()(['"][^'"]+['"])/g)) {
    for (const q of (m[1] ?? m[2]).matchAll(/['"]([^'"]+)['"]/g)) if (!ids.has(q[1])) fail('claims', f, `on-page claim "${q[1]}" has no claims.yaml entry`);
  }
  if (/<p[\s>]|createElement\(['"]p['"]\)|h\('p'/.test(read(f)) && !/(claims|engine[\\/]scene)\.ts$/.test(f)) fail('content', f, 'paragraphs must be rendered from claims.yaml via claimP');
}

// --- Code ---
for (const f of code) {
  eachLine(f, (line, at) => {
    if (/\b(TODO|FIXME|XXX|HACK)\b/.test(line)) fail('code', at, 'unfinished marker');
    if (/\b(lorem ipsum|placeholder|mock(ed|s|Data)?|dummy|fake)\b/i.test(line)) fail('code', at, 'placeholder or mock data');
    if (/^\s*\/\/\s*(const|let|var|import|export|function|if|for|return|await)\b.*[;{(]/.test(line) || /^\s*\/\/.*;\s*$/.test(line)) fail('code', at, 'commented-out code');
  });
}
const pkg = JSON.parse(read('package.json'));
const haystack = [...code, ...walk('.github'), 'vite.config.ts', 'playwright.config.ts', 'tsconfig.json'].map(read).join('\n') + JSON.stringify(pkg.scripts);
for (const dep of Object.keys({ ...pkg.dependencies, ...pkg.devDependencies })) {
  const bin = { '@playwright/test': 'playwright', typescript: 'tsc', '@types/node': '"node"' }[dep] ?? dep;
  if (!haystack.includes(bin)) fail('code', 'package.json', `unused dependency ${dep}`);
}
// Scene logic that belongs in the engine: scenes may not touch the DOM.
for (const f of src.filter((f) => f.includes(join('src', 'scenes')))) {
  if (/\bdocument\.|\bwindow\.|createElement|innerHTML|setInterval|requestAnimationFrame/.test(read(f))) fail('code', f, 'scenes return El[] and never touch the DOM; put shared behaviour in src/engine');
}

if (errors.length) {
  console.error(errors.join('\n'));
  console.error(`\ngate: ${errors.length} failure(s)`);
  process.exit(1);
}
console.log(`gate: clean (${claims.length} claims, ${src.length} source files)`);
