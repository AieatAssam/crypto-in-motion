# Scene review checklist

The reviewer is a fresh session that did not write the scene. It reads only the built page for that scene first, then the code.

1. **Describe it back.** From the scene alone (picture, captions, prose), write two or three sentences stating the one idea. If this cannot be done, or it does not match the spec, the scene fails.
2. **Mechanism fidelity.** Every drawn object is a value in the trace. Every movement is an operation of the algorithm. No hand-authored values in `draw()`. The trace comes from the shared implementation in `src/crypto`, which has full-size tests.
3. **Basic maths only.** No notation unless "show the real numbers" is on. A reader with school maths can follow each caption.
4. **Colour semantics.** Secret, public, message, noise, attacker, verified and failed use their role and nothing else does. Meaning is also carried by shape, pattern or a label.
5. **Honesty.** The real size is stated. Where the picture would mislead, a note says so.
6. **Checkable sentences.** Every sentence in the scene's claims states something that could be wrong. Evidence pointers resolve and prove the sentence.
7. **Gate.** `npm run gate`, `npm test`, `npm run build`, `npm run e2e` all pass.
