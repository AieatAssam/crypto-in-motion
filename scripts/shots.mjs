// Screenshot every scene at five points of its run, for visual review. Usage: node scripts/shots.mjs <outDir> [sceneIdPrefix]
import { chromium } from '@playwright/test';
import { preview } from 'vite';

const [out, prefix = ''] = process.argv.slice(2);
// Port 0: any free port, so several reviewers can run this at once.
const server = await preview({ preview: { port: 0 } });
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 420, height: 800 } });
await page.goto(server.resolvedUrls.local[0]);
for (const id of await page.locator('section[data-scene]').evaluateAll((els) => els.map((e) => e.id))) {
  if (!id.startsWith(prefix)) continue;
  const sec = page.locator(`#${id}`);
  const max = +(await sec.locator('input[type=range]').getAttribute('max'));
  for (const [name, step] of [['0-start', 0], ['1-quarter', Math.floor(max / 4)], ['2-mid', Math.floor(max / 2)], ['3-late', Math.floor((3 * max) / 4)], ['4-end', max]]) {
    await sec.locator('input[type=range]').fill(String(step));
    await page.waitForTimeout(1000);
    await sec.locator('svg').screenshot({ path: `${out}/${id}-${name}.png` });
  }
  await sec.screenshot({ path: `${out}/${id}-whole.png` });
}
await browser.close();
await server.close();
