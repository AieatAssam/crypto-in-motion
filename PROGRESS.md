# Progress

## Status

- [x] Foundation: toolchain, tokens, engine, scrubber, gate, claims registry, CI, Pages shell
- [x] Vertical slice: RSA scenes 1 to 3 (built by Haiku, reviewed by a fresh Haiku session, fixed by the orchestrator)
- [ ] Phase 1: journey spine, AES, RSA 4 to 5, key exchange, ML-KEM, trust
- [ ] Phase 2: remaining chapters

## Escalations

None yet.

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
