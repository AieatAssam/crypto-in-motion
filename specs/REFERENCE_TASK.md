# Reference implementation and spec task (one per chapter)

You produce the foundations for one chapter. A different, less capable session will build the scenes from what you write, so the spec must leave it no decisions about the mechanism.

Read first: `README.md`, `DECISIONS.md`, `SCENE_RULES.md`, `REVIEW.md`, `src/engine/scene.ts`, one existing pair such as `src/crypto/mlkem.ts` + `tests/mlkem.test.ts` + `src/scenes/mlkem.ts`, `claims.yaml`, `scripts/gate.mjs`, `scripts/bench/rsa.ts`.

## Principles (non-negotiable)

1. Shrink the numbers, never change the mechanism. The toy run and the full-size run go through the same functions in `src/crypto/`. If an algorithm is already small enough to show at real size, show it at real size.
2. Every scene renders a recorded trace of a real run. Give the functions a `record` callback or return intermediate values so a scene can draw every step without redoing arithmetic.
3. No stand-in metaphors. Numbers are things you can count: dots, positions on a clock, switches that are on or off. Geometry only where the maths is geometric.
4. One idea per scene. Where a picture would mislead, a note says so in plain words.
5. Reader has school maths only. No notation in prose or captions.

## Deliverables

1. `src/crypto/<name>.ts`: implementation(s), reusing existing files in `src/crypto/` wherever possible (for example `keccak.ts`, `sha2.ts`, `rsa.ts` for modpow/modinv, `dh.ts` for curve ladders, `trust.ts` for curve point arithmetic). TypeScript strict, no new runtime dependencies, browser-safe (no `node:` imports in `src/`).
2. `tests/<name>.test.ts` (vitest): the full-size algorithm matches official test vectors (RFC or NIST values typed into the test with their source named) AND an established library (`node:crypto`, or `@noble/post-quantum` which is already installed; do not add packages). Toy-size round trips. At least one failure case per algorithm (tamper, wrong key, reused nonce, too much noise). One test per factual sentence you put in the claims, named so a reviewer can find it.
3. `scripts/bench/<chapter>.ts` if any sentence states a measured or scaling number: default-export a record of `key: value`; only deterministic values (counts, sizes), never wall-clock times. Run `npm run bench`.
4. `specs/<chapter>.md`: for each scene: id, title (sentence case), the one idea, toy parameters and why they are faithful, the exact trace steps (field names, and which `src/crypto` call gives each), what to draw (objects, stable keys, role per object using only `plain | secret | public | message | noise | attacker | ok | fail`, where `k`/`n` ties go), three caption examples built from real trace values you have actually computed, the "check it yourself" control (fields, defaults, input caps, exact output sentence), and the exact `claims.yaml` entries. Also name the chapter file to create or edit in `src/chapters/` (id, order, title, moment claim).
5. Claims rules: each entry is `id`, `text`, `evidence` (`test` | `measurement` | `citation`), `pointer`. `test` pointers name your test file and a test must really prove the sentence. `measurement` text contains no typed digits, only `{bench:key}` placeholders. `citation` pointers are https URLs of primary sources (the standard, RFC or original paper) that you have checked say what the sentence says; fetch them if you can, and mark any you could not open as UNVERIFIED in the spec. Historical claims separate proven, reported and alleged. Writing rules: plain sentences that could be wrong, no hype, no hedging padding, no exclamation marks, no words from `gate/banned.txt`, state the real sizes, state where the toy picture would mislead. Do NOT add the claims to `claims.yaml` yourself (the gate rejects claims no scene shows); they live in the spec until the scene task adds them.

## Acceptance

`npm install`, `npm run gate`, `npm test`, `npm run build` all pass with your files in place. Commit on your branch; do not push or merge. Report: branch, commit, test names and counts, any algorithm or claim you dropped and why, anything UNVERIFIED.
