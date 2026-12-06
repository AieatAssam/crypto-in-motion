// Screenshot every scene at its middle and last step, for visual review. Usage: node scripts/shots.mjs <outDir> [sceneIdPrefix]
import { chromium } from '@playwright/test';
import { preview } from 'vite';

const [out, prefix = ''] = process.argv.slice(2);
const server = await preview({ preview: { port: 4174 } });
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 420, height: 800 } });
await page.goto('http://localhost:4174/');
for (const id of await page.locator('section[data-scene]').evaluateAll((els) => els.map((e) => e.id))) {
  if (!id.startsWith(prefix)) continue;
  const sec = page.locator(`#${id}`);
  const max = +(await sec.locator('input[type=range]').getAttribute('max'));
  for (const [name, step] of [['mid', Math.floor(max / 2)], ['end', max]]) {
    await sec.locator('input[type=range]').fill(String(step));
    await page.waitForTimeout(600);
    await sec.screenshot({ path: `${out}/${id}-${name}.png` });
  }
}
await browser.close();
await server.close();
