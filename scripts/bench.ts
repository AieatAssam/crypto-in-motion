// Measures every scaling and cost number shown on the site and writes src/generated/bench.json.
// Each file in scripts/bench/ default-exports a record of keys. Only deterministic values (counts, not times) are kept.
import { writeFileSync } from 'node:fs';

const parts = import.meta.glob<{ default: Record<string, string | number> }>('./bench/*.ts', { eager: true });
const out = Object.assign({}, ...Object.keys(parts).sort().map((k) => parts[k].default));
writeFileSync(new URL('../src/generated/bench.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log(out);
