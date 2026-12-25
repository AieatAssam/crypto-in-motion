# Progress

## Status

- [x] Foundation: toolchain, tokens, engine, scrubber, gate, claims registry, CI, Pages shell
- [x] Vertical slice: RSA scenes 1 to 3 (built by Haiku, reviewed by a fresh Haiku session, fixed by the orchestrator)
- [x] Phase 1 built, deployed and smoke-tested live: journey spine, AES, RSA 1 to 5, key agreement, ML-KEM, trust; all review fixes landed
- [x] Phase 2 built, reviewed, fixed and deployed: fingerprints, ChaCha20 and modes, signatures and certificates, randomness, TLS 1.3 with the Signal ratchet and hybrid key agreement, ML-DSA, SLH-DSA, FN-DSA, HQC and the size comparison (52 scenes in 8 chapters)
- [x] Live URL passes trace, bad-value and smoke tests on desktop and mobile (2026-12-06, after the ML-DSA redesign)
- [x] Final Opus correctness audit merged: 34 claims corrected or narrowed, one added, none removed; eight captions corrected; four tests added; no defect found in `src/crypto`
- [x] Gap round (2026-12-06): Falcon-512 checked against the official round 3 vectors; full-size HQC-1 KEM built (Opus) and matching the official known-answer and Reed-Solomon vectors; SLH-DSA-SHAKE-128s signing byte-identical to the library at full size (`SLOW=1 npm test`); HMAC_DRBG vectors compared with NIST's own file; journey order asserted in the smoke test
- [x] Page redesign (2026-12-06): one stop and one scene at a time, with tabs, Back/Next links, arrow keys and swipe; clock, RSA, signature and curve scenes keep their walk drawn

## Escalations

| Task | From | To | Cause |
| --- | --- | --- | --- |
| ML-KEM scenes | Haiku | Opus | Passed its tests but failed review on checklist items 3 and 6, and the picture was too small and thin to carry the idea: on/off zones invisible, variable names as labels, a seed whose secret contained a zero so terms did not move the hand. A mechanism-level redesign of the picture, not a fix list. |
| Falcon, HQC and families scenes | Haiku | Opus | Mechanically wrong on first review: basis coordinates and a scale typed into `draw()`, signing coefficients computed in the scene file, a forger's accepted signature drawn as verified, and claims whose tests did not exist. The fix needs changes to `src/crypto` and its tests, which scene tasks may not touch. |
| Signature and certificate scenes | Haiku | Opus | Passed tests, failed review: the ECDSA and Ed25519 pictures were lists of labelled numbers with no walk or derivation drawn, a public value coloured secret, verified shown before the check, and a label and claim ("fresh count") that contradicted the page's own note. The spec asked for several of these, so the picture and spec need redesign. |
| ML-DSA signing and checking scenes | Haiku | Opus | Second Haiku pass still left `mldsa-sign` as a table of labelled numbers beside a clock on which nothing moves, and had read the answer limit by probing the signer rather than from its parameters (replaced by the orchestrator with an exported `limits()` and a test). The picture needs a redesign. |

## Process changes after the slice

- The engine now animates size changes (bar heights) as well as position.
- Text no longer inherits the stroke pattern of its role; the attacker role became a faint fill so that small dots stay readable.
- `SCENE_RULES.md` holds the rules every scene task shares; `scripts/shots.mjs` takes screenshots so the builder and the reviewer look at the picture.
- `claims.yaml` uses a union merge so parallel branches append without conflicts.
- Lesson from the review: the gate cannot tell whether a claim's evidence proves the sentence. That is checklist item 6 and it found most of the defects.

## Reviews

### RSA scenes 1 to 3: failed first review, fixed

- `rsa-multiply`: the row-by-row picture contradicted "it takes one step". Claim reworded, a note added saying what the picture does, and the public-key sentence now cites RFC 8017.
- `rsa-factor`: the zero-leftover count was drawn in the failed colour on the success frame. Fixed. Test now asserts the order of widths tried.
- `rsa-cost`: "one step" was a typed constant. Replaced by a measured count of single-digit products from a real long multiplication. The 617-digit sentence now says it is arithmetic carried forward, not a measurement. The low-particle tier no longer drops the twelve-digit run that the prose cites.

### Phase 1 chapters: all failed first review, fixes applied

Every review ran in a fresh session from screenshots first, then code. Recurring findings:

- Evidence that did not prove its sentence (a tautological test, a citation to the wrong section, a general claim tested on one case). Fixed by rewording to what is proven, changing evidence type, or adding the missing test.
- The `public` role used as a generic "state" colour in AES. The block is now `message` until the final ciphertext.
- Labels using variable names (ML-KEM), counts unlabelled (visited dots, clock size), the current object not marked. A `cursor` convention was added to the engine stylesheet.
- A toy-size statement missing from RSA scene 4.
- The screenshot script only captured two steps on a fixed port; it now captures five steps and a whole-section shot on a free port.

### Phase 2 review: ChaCha20, modes and tags (fresh Haiku reviewer, 2026-12-06)

Failed on colour and labels; fixed by the orchestrator in one pass: matching tag switches drawn public rather than verified, differ count hidden until a tag is compared, changed switch derived from the trace constant and labelled, repeat letters and boxes explained in words, GHASH claim cut back to what the tests prove. Not changed: mixed ChaCha words stay secret (every mixed word depends on the key; the reviewer read them as public).

### Phase 2 review: fingerprints (fresh Haiku reviewer, 2026-12-06)

Failed all seven scenes. Causes: comparisons visible only with real numbers on, attacker success drawn as failed, SHA-3 capacity drawn secret and labelled "never shown" while shown, two overclaims. Fixed by a Haiku pass under three rules now applied to every chapter: long hex only in real-numbers mode with a visible grid or count standing in; verified and failed only for an honest party's check; an attacker's success uses the attacker role.

### Phase 2 review: randomness (fresh Haiku reviewer, 2026-12-06)

Failed all three scenes. Causes: "undefined" in a real-numbers formula, a recovered key derived from the known time rather than the searched one, "nothing in this scene is reduced" while two inputs were left out, search hits drawn as verified, missing real-size and window notes, two overclaims. Fixed by a Haiku pass; the clock search now covers 200 seconds and says so.

### Phase 2 reviews: Falcon/HQC/families, signatures, ML-DSA/SLH-DSA

All failed first review. The first two went to Opus (see Escalations); ML-DSA/SLH-DSA is in a Haiku fix pass. A browser test that fails on any step showing null, undefined or NaN is added once the one known case (slh-tree step 1) is fixed.

### Process change: browser tests per checkout

Parallel worktrees shared preview port 4173 with `reuseExistingServer`, so a browser test run could silently test another checkout's build (found when a new test kept failing on a bug already fixed). Each checkout now gets its own port and never reuses a running server. CI was never affected. A browser test now fails on any step that shows null, undefined or NaN.

### Final correctness audit (Opus, 2026-12-06)

Read every claim against its test or source and every scene against the algorithm. Wrong as written and corrected: three sentences on RSA and Diffie-Hellman that described the wrong multiplication, the site-wide "only the size is reduced" (false for Falcon, HQC, ML-KEM rounding and textbook RSA), the TLS requirement for AES-GCM (only the 128-bit suite is required), and several history sentences in "Who chose the numbers" that stated reported things as fact. Left in place and known: the intro and chapter-moment sentences are checked only by the smoke test; the HMAC_DRBG vectors were copied from a third-party mirror of the NIST file (backed by the RFC 6979 match); the Debian advisory page could not be re-opened by the auditor (it was read when the claim was written); informational RFCs are called standards.

### Second fresh review of the reworked chapters (three Opus reviewers, 2026-12-06)

39 findings. Three sentences were wrong and are corrected: the SLH-DSA checksum claim (single checksum digits can go up; the checksum as one number goes down, now asserted), "the tag of AES-GCM is called GHASH", and the SHA-256 padding caption that read as a 24-bit length field. The rest were misleading wording, attacker success drawn as `ok`, hand-typed values in scenes, and undefined terms. Randomness and signature findings fixed by the orchestrator; fingerprints/modes and together/quantum by two Haiku fixers, each diff read and merged by the orchestrator. Not changed: byte grids stay visible without the real-numbers toggle (project convention), and the families bars keep ML-DSA-44 and SLH-DSA-SHA2-128s, now stated in the claim.

Still open: the joined X25519MLKEM768 secret has no official vector and no independent implementation to compare with (see DECISIONS.md).

### The maths tab (2026-12-06)

A ninth tab, "The maths, step by step", set apart at the end of the row because it is not a stop of the page load. Eight lessons on small numbers, each a recorded run like every other scene: remainders on a clock, powers and Fermat's little theorem, why both sides of a key agreement reach the same number, Euclid's method, finding the RSA private number, flipping switches, doubling, and rounding away small errors. Written by the orchestrator, reviewed by one fresh Opus session.

### Clearer scenes, first two (2026-12-24)

Scenes can be told in stages. "Meeting on a clock" (43 steps to 24) and "Inside SHA-256" (68 to 22) are reworked that way. Two lessons fill the gap noted above: adding two points on a curve, and how a hash mixes. A browser test now fails on any label that leaves its picture. The direction was agreed on 2026-12-24 and the other scenes with more than one idea have moved over too. A unit test checks that every staged scene runs through its stages in order.
