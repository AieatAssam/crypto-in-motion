import { expect, test } from 'vitest';
import { claim } from '../src/claims';
import { chapters } from '../src/journey';

test('every claim a scene or chapter shows resolves, including its benchmark numbers', () => {
  const ids = chapters.flatMap((c) => [c.moment, ...c.scenes.flatMap((s) => [...s.intro, ...(s.parts ?? []).map((p) => p.say), ...(s.notes ?? [])])]);
  for (const id of ['journey.intro', 'journey.toy', ...ids]) expect(claim(id).text).not.toMatch(/\{bench:/);
});

test('every scene has a trace and a live check', () => {
  for (const s of chapters.flatMap((c) => c.scenes)) {
    expect(s.trace().length, s.id).toBeGreaterThan(1);
    expect(s.check.run(Object.fromEntries(s.check.fields.map((f) => [f.name, f.value]))), s.id).toBeTruthy();
  }
});

test('a staged scene runs through its stages in order, and leaves none out', () => {
  for (const s of chapters.flatMap((c) => c.scenes)) {
    if (!s.parts) continue;
    const order = s.trace().map((step, i) => s.partOf!(step, i));
    expect(order[0], s.id).toBe(0);
    expect(order.at(-1), s.id).toBe(s.parts.length - 1);
    order.slice(1).forEach((p, i) => expect([0, 1], `${s.id} step ${i + 1}`).toContain(p - order[i]));
  }
});
