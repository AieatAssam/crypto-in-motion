import { test, expect } from '@playwright/test';

// Rendering claims: at every step of every scene, what is drawn equals the trace.
// data-k="path": the element's text equals trace[step].path
// data-n="path": the number of elements carrying it equals trace[step].path
test('values drawn at every step equal the trace values', async ({ page }) => {
  await page.goto('./');
  const { checked, mismatches } = await page.evaluate(() => {
    const get = (o: any, path: string) => path.split('.').reduce((x, k) => x?.[k], o);
    const mismatches: string[] = [];
    let checked = 0;
    for (const sec of document.querySelectorAll<HTMLElement>('section[data-scene]')) {
      const id = sec.dataset.scene!;
      const steps = window.__traces[id];
      const range = sec.querySelector<HTMLInputElement>('input[type=range]')!;
      steps.forEach((step, i) => {
        range.value = String(i);
        range.dispatchEvent(new Event('input'));
        const counts = new Map<string, number>();
        for (const el of sec.querySelectorAll('svg [data-k]')) {
          const k = el.getAttribute('data-k')!;
          checked++;
          if (el.textContent !== String(get(step, k))) mismatches.push(`${id} step ${i}: ${k} drawn "${el.textContent}", trace "${get(step, k)}"`);
        }
        for (const el of sec.querySelectorAll('svg [data-n]')) counts.set(el.getAttribute('data-n')!, (counts.get(el.getAttribute('data-n')!) ?? 0) + 1);
        for (const [k, n] of counts) {
          checked++;
          if (String(n) !== String(get(step, k))) mismatches.push(`${id} step ${i}: ${n} "${k}" objects drawn, trace says ${get(step, k)}`);
        }
      });
      if (!sec.querySelector('svg [data-k], svg [data-n]')) mismatches.push(`${id}: draws nothing tied to its trace`);
    }
    return { checked, mismatches };
  });
  expect(mismatches).toEqual([]);
  const scenes = await page.locator('section[data-scene]').count();
  expect(checked).toBeGreaterThanOrEqual(scenes);
});
