# Decisions

Calls made without asking, newest last.

1. **No framework.** Vanilla TypeScript and SVG. A scene is a plain object; the engine is one file (`src/engine/scene.ts`).
2. **Scenes are data, not DOM code.** A scene returns a trace (`trace()`) and a list of drawn objects per step (`draw()`). The engine owns the DOM, the scrubber, playback, the live check and transitions. The gate rejects scenes that touch the DOM, which is how "duplicated scene logic belongs in the engine" is enforced.
3. **Scrubber drives time, not scroll.** The spec allows either. A native `<input type="range">` is keyboard accessible for free and works in both directions. Scroll-jacking was skipped.
4. **Motion only happens between two trace steps.** The gate bans `@keyframes` and `animation`, so nothing can move unless the trace changed. Reduced motion sets the transition time token to zero. (Extended below: "Motion between steps".)
5. **All prose comes from `claims.yaml`.** The engine can only render a paragraph by claim ID, and the build throws on an unknown ID. That makes "on-page claim without an entry" impossible by construction, and the gate checks it statically as well. Captions under a picture are short templates filled with trace values and are covered by the rendering tests instead.
6. **Measured numbers are `{bench:key}` placeholders** filled from `src/generated/bench.json`, written by `npm run bench`. The gate rejects digits typed into a measurement claim.
7. **Rendering proof convention.** Drawn elements carry `data-k` (text equals a trace field) or `data-n` (count of such elements equals a trace field). One generic Playwright test walks every step of every scene.
8. **`claims.yaml` is compiled to JSON at build time** by a five-line Vite plugin, so the page ships no YAML parser.
9. **Colour roles also carry a second signal** (solid, hollow, dashed, dotted) defined once in `src/style.css`; a legend sits at the top of the page.
10. **Dark theme follows the system setting.** No manual switch.
11. **"Sentences that say nothing checkable" and "comprehension" are not mechanisable.** They live on the reviewer checklist (`REVIEW.md`), not in the gate script.
12. **Low-particle tier** is the exported `lite` flag (four or fewer cores); scenes use it to choose smaller toy sizes.

## 13. Phase 2 reference gaps, stated on the page rather than hidden

- The HQC picture is a reduced model (inner code only, no KEM layer) and the `pqhqc.reduced` claim says so. The full HQC-1 KEM (specification v5.1) is in `src/crypto/hqc.ts`, shares its samplers, inner code and PKE with the toy, and matches the official known-answer and Reed-Solomon vectors (https://gitlab.com/pqc-hqc/hqc, tag v5.1.0; entries in `tests/fixtures/hqc1-kat.json`). It is not constant-time.
- Falcon-512 verification is checked against the official round 3 answer file (`falcon512-KAT.rsp` from https://falcon-sign.info/falcon-round3.zip, first three entries in `tests/fixtures/falcon512-kat.json`), downloaded at the user's request, and against `@noble/post-quantum`.
- The joined X25519MLKEM768 secret has no published test values (RFC 10024 has none); each half is checked against a library and the page says exactly that. Re-checked 2026-12-06: the RFC still has none, and OpenSSL 3.5 cannot export a hybrid key to check against.
- SLH-DSA-SHAKE-128s signing with our code takes about two minutes, so that test runs only with `SLOW=1 npm test`; it is byte-identical to `@noble/post-quantum` (last run 2026-12-06). The default run checks our verifier on the library's 128s signatures and our signer at 128f.
- Claims dropped for lack of a readable primary source: PS3 repeated-number story, "guidance prefers memory-hard hashing", "SHA-3 resists length extension".
- HMAC-SHA256 exists once (`src/crypto/fingerprints.ts`); three reference tasks each wrote one and two were removed at merge.

## The maths tab is a chapter, not a new kind of page

The school-level lessons use the same scene engine, claims registry and tests as the stops, as one more chapter flagged `aside`. A separate page type would have needed its own rendering and its own checks for no gain. Each lesson reuses the numbers of the scene it supports where it can (7, 11, 60 and 43 from RSA; 3329 from ML-KEM).

## Wide layout: words beside the picture

On a wide screen a scene is two columns, the words on the left and the picture with its controls on the right, and the picture stays in sight while the words scroll. The row of stops is a numbered route that stays at the top of the window. Each stop lists its scenes as numbered steps, because they run in order. The colour key sits under whichever picture is showing instead of at the top of the page. On a narrow screen everything stacks in reading order.

## Lessons look different from stops

The maths tab has no number on the route, a different shape, and its own paper colour. Its lessons are a shelf of named cards with no numbers, since a reader picks one instead of walking them in order. The way back to the scene the reader left is a button beside the heading.

## Motion between steps

Still nothing moves unless the trace moved, but a step change now does more than slide:

- Things a step adds grow in (`@starting-style`), and things it drops shrink away. A dropped element loses its `data-key`, `data-k` and `data-n` at once, so it never counts as drawn.
- Places settle with a small overshoot; sizes, fades and colour changes ease out without one.
- Things that move in the same step start one after another, within a fifth of a second.
- A number whose value changed, and the caption, get a short bump through the Web Animations API, fired only by a step change.
- Play gives each step 1.25 seconds: the move, then time to read.
- Hidden scenes and reduced motion skip all of it.

## Hallmark audit, polish pass

An audit with the Hallmark design skill (app scope) found two things worth fixing and two we keep on purpose.

- Fixed: stop names wrapped to several lines in the route, so each stop has a short `tab` name and the full title as its tooltip. Back and Next wrapped on a phone, so a narrow screen shows the word alone. On a narrow screen the picture now comes straight after the heading, ahead of the words about it.
- Kept: drawn shapes animate their size (decision 2 and "Motion between steps"); the audit's rule against animating width and height is for page layout, and these are marks inside one SVG.
- Kept: labels inside a picture stay in the monospace face. Scenes place words and numbers side by side by counting character cells, so a proportional face would open uneven gaps.

## Scenes told in stages

The words about a scene used to sit together above or beside it while the run went on for up to 68 steps. A scene can now name its stages (`parts`). The current stage and its one claim show directly above the picture, and a press on a stage goes to its first step. Every scene with more than one idea uses this. Long repeated runs are cut to the steps that teach something, and the caption says where in the run it has got to. For example the RSA key scene went from 53 steps to 16. Every value is still computed, and the checks in `trace()` still run over the full walk. Scenes with one idea, such as the size charts and the smaller lessons, have no stages. On a narrow screen the goal of a staged scene comes before the picture.

- Play rests on a step for as long as its caption takes to read, but at least 1.25 seconds. This replaces the fixed 1.25 seconds above.
- Values on the way had the same faint outline as frames. They now have their own role, `working`, drawn solid.
- The key agreement scene uses the counts 7 and 3 instead of 6 and 15, so that no two numbers on the picture are the same and the walk is short.
