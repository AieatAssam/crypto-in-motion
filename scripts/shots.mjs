// Screenshot every scene at five points of its run, for visual review. Usage: node scripts/shots.mjs <outDir> [sceneIdPrefix]
import { chromium } from '@playwright/test';
import { preview } from 'vite';

const [out, prefix = ''] = process.argv.slice(2);
// Port 0: any free port, so several reviewers can run this at once.
const server = await preview({ preview: { port: 0 } });
const url = server.resolvedUrls.local[0];
const browser = await chromium.launch();
// Reduced motion: each step is drawn at once, so there is no transition to wait for.
const context = await browser.newContext({ viewport: { width: 420, height: 800 }, reducedMotion: 'reduce' });
const open = async () => {
  const page = await context.newPage();
  await page.goto(url);
  return page;
};
const pages = await Promise.all([open(), open(), open(), open()]);
const ids = (await pages[0].locator('section[data-scene]').evaluateAll((els) => els.map((e) => e.id))).filter((id) => id.startsWith(prefix));

async function shoot(page, id) {
  // One scene shows at a time; the address after # says which.
  await page.evaluate((to) => (location.hash = to), id);
  const sec = page.locator(`#${id}`);
  await sec.waitFor();
  const max = +(await sec.locator('input[type=range]').getAttribute('max'));
  for (const [name, step] of [['0-start', 0], ['1-quarter', Math.floor(max / 4)], ['2-mid', Math.floor(max / 2)], ['3-late', Math.floor((3 * max) / 4)], ['4-end', max]]) {
    await sec.locator('input[type=range]').fill(String(step));
    await sec.locator('.stage > svg').screenshot({ path: `${out}/${id}-${name}.png` });
  }
  await sec.screenshot({ path: `${out}/${id}-whole.png` });
}
await Promise.all(
  pages.map(async (page) => {
    for (let id = ids.shift(); id; id = ids.shift()) await shoot(page, id);
  }),
);
await browser.close();
await server.close();
