import { parse } from 'yaml';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  base: './',
  // claims.yaml is parsed at build time, so the page ships no YAML parser.
  plugins: [{ name: 'yaml', transform: (code, id) => (id.endsWith('.yaml') ? { code: `export default ${JSON.stringify(parse(code))}`, moduleType: 'js' } : null) }],
  test: { include: ['tests/*.test.ts'], testTimeout: 60_000 },
});
