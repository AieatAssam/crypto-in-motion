# Cryptography in motion

An animated explainer of the cryptography in everyday use. Every picture is a recorded run of the real algorithm at small size.

Live: https://aieatassam.github.io/crypto-in-motion/

## Commands

| Command | What it does |
| --- | --- |
| `npm run dev` | Local dev server |
| `npm run gate` | Type check and the anti-slop gate |
| `npm test` | Unit tests and test vectors |
| `npm run bench` | Run benchmarks and write `src/generated/bench.json` |
| `npm run build && npm run e2e` | Build, then rendering and smoke tests |
| `BASE_URL=https://.../ npm run e2e` | Smoke-test a deployed site |

## How to add a scene

1. **Algorithm.** Put the implementation in `src/crypto/`, written so the toy size and the full size run the same code. Test the full size against official vectors and an established library in `tests/`.
2. **Claims.** Add each sentence the scene will show to `claims.yaml` with an ID, evidence type and pointer. Measured numbers are written `{bench:key}` and produced by a file in `scripts/bench/`.
3. **Scene.** Add `src/scenes/<name>.ts` exporting a `Scene` (see `src/engine/scene.ts`):
   - `trace()` runs the algorithm and returns one record per step.
   - `draw(step)` returns the objects to draw. Give each a stable `key` so it moves instead of being redrawn, a `role` for its colour, and `k` or `n` to tie it to a trace field.
   - `caption(step)` describes the operation in plain words.
   - `check` runs the experiment live with the reader's own numbers.
   - Scenes never touch the DOM.
4. **Journey.** Add the scene to its chapter file in `src/chapters/`, or add a new chapter file there with an `order` that places it on the spine.
5. **Verify.** Run the gate, tests, build and e2e. Then get a review from a session that did not write it, using `REVIEW.md`.

## Rules the gate enforces

See `scripts/gate.mjs` and `gate/banned.txt`. Colours, spacing and type sizes live only in `src/tokens.css`.
