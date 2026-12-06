import { test, expect } from '@playwright/test';

// Runs against the local build, or against a deployed site when BASE_URL is set.
test('page loads, every scene steps and every live check runs', async ({ page }) => {
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(e.message));
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()));
  await page.goto('./');
  await expect(page.locator('h1')).toHaveText('Cryptography in motion');
  await expect(page.locator('[data-claim="journey.intro"]')).toBeVisible();

  for (const sec of await page.locator('section[data-scene]').all()) {
    const range = sec.locator('input[type=range]');
    await range.focus();
    await page.keyboard.press('End');
    await expect(sec.locator('.controls span')).toHaveText(/^step (\d+) of \1$/);
    await sec.locator('form button').click();
    await expect(sec.locator('output')).not.toBeEmpty();
  }
  // No sideways scroll at this viewport.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  expect(problems).toEqual([]);
});
