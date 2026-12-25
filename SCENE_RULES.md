# Rules for writing a scene

Read first: `README.md` ("How to add a scene"), `DECISIONS.md`, `src/engine/scene.ts`, `src/scenes/rsa.ts` (a reviewed example), `src/style.css` (role classes), `scripts/gate.mjs`, `tests/e2e/trace.spec.ts`.

## Hard rules

- A scene is a plain object of type `Scene`. It never touches the DOM. `draw()` returns `El[]`.
- Every value drawn comes from `trace()`, and the trace comes from calling the functions in `src/crypto/`. Nothing in `draw()` is hand-typed except layout geometry. If the trace walks an operation one step at a time, assert inside `trace()` that the end result equals what the `src/crypto` function returns, and throw if not.
- Give each `El` a stable `key` across steps so the engine moves it instead of redrawing it.
- Tie drawn things to the trace: `k: 'field'` on a text `El` whose text is `String(step.field)`; `n: 'field'` on every `El` of a set whose size equals `step.field`. Dotted paths work (`runs.2.tried`). Trace steps are plain objects; bigint is fine.
- Colour only through `role`: `plain | secret | public | message | noise | attacker | working | ok | fail`. Secret values are `secret`. Anything sent or published is `public`. The message being protected is `message`. Random error terms are `noise`. A listener's own working is `attacker`. A value on the way that is none of these is `working`, drawn solid; `plain` is for frames, empty places and labels. `ok` and `fail` are outcomes only. Every coloured thing also has a plain-word text label beside it.
- To show which object the current step works on, draw a `rect` or `circle` outline with role `plain` and a key starting with `cursor`; the stylesheet draws it in ink. Give it the same key every step so it slides.
- Tell the run in stages: give the scene `parts`, each with a short title and one claim ID, and `partOf(step)`. Keep `intro` to the one thing the scene is for. A stage shows one idea, and its claim names what is moving on the picture. When a walk repeats, show the first few steps, then jump, and let the caption say where in the run it has got to. A row that a stage does not use goes faint (`quiet`).
- Say what changed and why it matters in the caption, not only the new number. Skip steps that repeat what the reader has already seen.
- A text on a filled shape gets a key starting `on-fill`, which draws it in the page colour.
- Prose paragraphs come only from `claims.yaml` by ID (`intro`, `notes`, chapter `moment`). Use the wording you were given exactly.
- Captions: plain words, each string literal under 16 words, built from trace values. No symbols such as `mod`, `^`, `×`, `≡` outside an `El` with `real: true`. No exclamation marks, no emoji. Titles and labels in sentence case. Nothing from `gate/banned.txt` (this includes "just", "very", "simply", "actually", "really", "of course", "clearly").
- `check.run` must return a readable sentence for bad input, never throw, and never hang: cap input sizes.
- Keep every label inside the `view` box; nothing may overlap at any step. The page is 420 px wide on a phone, so keep `view` width at or under 480 and text large enough to read.
- Do not edit `src/engine/`, `src/crypto/`, `src/style.css`, `src/tokens.css`, `src/main.ts`, `src/journey.ts`, `scripts/`, `gate/`, `tests/` or `package.json`. If you think one of them needs to change, stop and say so in your report.

## Acceptance (all must pass)

```
npm install
npm run gate
npm test
npm run build
npx playwright install chromium
npm run e2e
node scripts/shots.mjs <some temp dir> <your scene id prefix>
```

Open the screenshots that the last command writes and look at them. Fix anything that overlaps, is cut off, or is too small to read.

Commit on your branch. Do not push or merge. Report: branch, commit, the tail of each command's output, and every deviation from the spec.
