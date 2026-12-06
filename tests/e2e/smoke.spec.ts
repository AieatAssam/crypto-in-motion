import { test, expect } from '@playwright/test';

// Runs against the local build, or against a deployed site when BASE_URL is set.
test('page loads, every scene steps and every live check runs', async ({ page }) => {
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(e.message));
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()));
  await page.goto('./');
  await expect(page.locator('h1')).toHaveText('Cryptography in motion');
  await expect(page.locator('[data-claim="journey.intro"]')).toBeVisible();
  // journey.intro: the stops come in the order of one page load, in the list and on the page.
  // After the last stop comes the maths tab (maths.moment), which is not a stop.
  const order = ['agree', 'fingerprints', 'identity', 'scrambling', 'randomness', 'together', 'quantum', 'trust', 'maths'];
  expect(await page.locator('nav a').evaluateAll((as) => as.map((a) => a.getAttribute('href')))).toEqual(order.map((id) => `#${id}`));
  expect(await page.locator('section[id]:has(> h2)').evaluateAll((ss) => ss.map((s) => s.id))).toEqual(order);
  // trust.moment: three scenes that recompute a choice and one that shows what a choice can hide.
  await expect(page.locator('#trust section[data-scene]')).toHaveCount(4);

  // One scene shows at a time; Next walks through all of them in order.
  const ids = await page.locator('section[data-scene]').evaluateAll((ss) => ss.map((x) => x.id));
  for (const [i, id] of ids.entries()) {
    const sec = page.locator(`#${id}`);
    await expect(page.locator('section[data-scene]:visible')).toHaveCount(1);
    await expect(sec).toBeVisible();
    if (i) await expect(page.locator('.pager .prev').first()).toHaveAttribute('href', `#${ids[i - 1]}`);
    const range = sec.locator('input[type=range]');
    await range.focus();
    await page.keyboard.press('End');
    await expect(sec.locator('.controls span')).toHaveText(/^step (\d+) of \1$/);
    await sec.locator('form button').click();
    await expect(sec.locator('output')).not.toBeEmpty();
    if (i < ids.length - 1) await page.locator('.pager .next').last().click();
  }
  // No sideways scroll at this viewport.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  expect(problems).toEqual([]);
});

// A sideways drag on the row of tabs scrolls the tabs. It must not also change the scene, which would snap the row back.
test('swiping the row of tabs does not change the scene', async ({ page }) => {
  await page.goto('./');
  const swipe = (sel: string) =>
    page.locator(sel).evaluate((el) => {
      const touch = (x: number) => new Touch({ identifier: 1, target: el, clientX: x, clientY: 10 });
      el.dispatchEvent(new TouchEvent('touchstart', { bubbles: true, touches: [touch(300)] }));
      el.dispatchEvent(new TouchEvent('touchend', { bubbles: true, changedTouches: [touch(100)] }));
    });
  await swipe('nav a >> nth=0');
  expect(new URL(page.url()).hash).toBe('');
  await swipe('h1');
  expect(new URL(page.url()).hash).not.toBe('');
});

// A scene links to its maths lesson, and the lesson links back to that scene.
test('a scene leads to its lesson and the lesson leads back', async ({ page }) => {
  await page.goto('./#rsa-keys');
  await page.locator('#rsa-keys .links a', { hasText: 'The largest number' }).click();
  await expect(page.locator('#maths-euclid')).toBeVisible();
  await expect(page.locator('#maths-euclid .links a')).toHaveAttribute('href', '#rsa-keys');
  await expect(page.locator('#maths > .links a')).toHaveCount(8);
  await page.locator('#maths .back').click();
  await expect(page.locator('#rsa-keys')).toBeVisible();
  // The maths tab stays in sight at the end of the row of tabs.
  await expect(page.locator('nav a.aside')).toBeInViewport();
});
