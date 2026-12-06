# Fingerprints

Spec for the scene task. Read `SCENE_RULES.md` first. Everything below was computed with the code in this branch; every caption example and number is a real output.

## Files

- Chapter: create `src/chapters/fingerprints.ts`:
  ```ts
  import type { Chapter } from '../journey';
  import { fpWhat, fpSha2, fpSha3, fpCollide, fpExtend, fpHmac, fpPassword } from '../scenes/fingerprints';
  const chapter: Chapter = { id: 'fingerprints', order: 15, title: 'Fingerprints', moment: 'fingerprints.moment', scenes: [fpWhat, fpSha2, fpSha3, fpCollide, fpExtend, fpHmac, fpPassword] };
  export default chapter;
  ```
  Order 15 places it between "Agreeing on a secret" (10) and "Proving identity" (20).
- Scenes: create `src/scenes/fingerprints.ts`, exporting the seven scenes above.
- Crypto (done, do not edit): `src/crypto/sha2.ts`, `src/crypto/keccak.ts`, `src/crypto/fingerprints.ts`.
- Tests (done): `tests/fingerprints.test.ts`. Bench (done): `scripts/bench/fingerprints.ts`, values in `src/generated/bench.json`.

The brief listed MACs as one item. It holds two ideas, so it is two scenes here: `fp-extend` (why key-then-message fails) and `fp-hmac` (the fix). SHA-512 is not implemented because no scene needs it.

## Functions you will call

From `src/crypto/sha2.ts`:
- `sha256(msg, record?, start?, fed?)`. `record(block, round, s, w, k)` runs after every round. `s` is the eight working words a to h, `w` the schedule word, `k` the round constant. `start = { h, len }` resumes from eight chaining words that already cover `len` bytes. `fed(block, before, after)` sees the chaining words before and after each block is added back in.
- `sha256Rounds(msg)` returns `{ digest, rounds, chain }`. `rounds[i]` is `{ block, round, s, w, k }` with `s` copied. `chain[0]` is `H0` and `chain[b + 1]` is the chaining words after block `b`.
- `pad(msg, before = 0)` returns the padded bytes.
- `words(digest)` returns the 8 words of a fingerprint.
- `H0`, `K`.

From `src/crypto/keccak.ts`:
- `sha3_256(msg, record?)`. `record(phase, state, block)` gets `phase` of `'absorb'` (after a block is mixed in), `'stir'` (after Keccak-f) or `'squeeze'` (when output is read), plus a copy of the 25 lanes.
- `stateBits(state)` returns 1600 numbers, 0 or 1. Switch `64 * lane + z` is bit z, lowest first, of lane `x + 5y`. Message byte `i` lands in switches `8i` to `8i + 7`.
- `SHA3_256_RATE = 136`. The first 136 bytes, switches 0 to 1087, are the rate. Switches 1088 to 1599 (lanes 17 to 24) are the capacity.

From `src/crypto/fingerprints.ts`:
- `utf8`, `hex`, `concat`.
- `bits(bytes)` returns switches with the highest switch of byte 0 first.
- `flip(bytes, i)`, `differing(a, b)`, `prefix(digest, n)`.
- `tryInput(label, i)`.
- `firstCollision(n, label, record?)`. `record(i, value, seenBefore)` runs for every try. The function returns `{ tries, first, second, value }`.
- `hmacParts(key, msg)` returns `{ k0, innerKey, outerKey, inner, tag, calls }`. `hmacSha256(key, msg)` returns the tag.
- `keyThenMessage(key, msg)`.
- `extend(tag, knownLen, suffix)` returns `{ glue, forged }`.
- `pbkdf2(password, salt, c, dkLen)` returns `{ dk, calls }`. `calls` counts SHA-256 runs.
- `IPAD = 0x36`, `OPAD = 0x5c`, `BLOCK = 64`.

All scenes: a switch that is on is a filled square (`rect`, `a: { width, height }`). A switch that is off is not drawn. Each grid gets one outline `rect` (role `plain`, key `<grid>-box`) so the empty squares read as off. Each set of on-switch rects carries `n:` tied to a trace field that counts them. Hex strings are `real: true` text only. Captions never contain hex.

Layout rule: text at font size 13 is about 7 view units per character, and at size 11 about 6. Every right edge (`x + cols * cell`, or `x + characters * 7`) must stay at or under 470, and every bottom edge under the view height. The coordinates below already meet this; keep them.

Trace rule: every field named in a `k` or `n` must be present, not undefined, on every step where that element is drawn. If a set is empty on a step, draw nothing for it on that step rather than tying it to a missing field.

Shared helper (write once in the scene file): `grid(prefix, bitsArray, x, y, cols, cell, role, nField)`. It returns the outline rect plus one rect per on switch, keyed `${prefix}-${index}`, each with `n: nField`.

---

## Chapter moment

```yaml
- id: fingerprints.moment
  text: While the two sides agree on a secret, each keeps a fingerprint of every handshake message sent so far. Many of the computations that follow use that fingerprint.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8446#section-4.4.1
```
Checked: RFC 8446 section 4.4.1 says that many of the cryptographic computations in TLS use a transcript hash, which is the hash of all included handshake messages.

---

## Scene 1: `fpWhat`

- id `fp-what`, title `A fingerprint of any input`, view `[480, 400]`.
- Idea: any input gives 256 switches out; the same input gives the same output; one changed switch in the input changes about half the output switches.
- Size: real SHA-256 at real size, nothing reduced. The input is `utf8('crypto in motion')`, 16 bytes or 128 switches. Flipping switch 7 (the lowest switch of the first byte) turns it into `brypto in motion`, so the change is readable.
- intro `['fp.what.size', 'fp.what.same', 'fp.what.flip']`, notes `['fp.what.avalanche', 'fp.what.goals']`. The chapter moment is shown by the chapter, not by this scene.

Trace, 6 steps. Common fields:
- `kind`
- `textA = 'crypto in motion'`, `textB = new TextDecoder().decode(flip(A, 7))`
- `inA = bits(A)`, `inB = bits(flip(A, 7))`, `outA = bits(sha256(A))`, `outB = bits(sha256(B))`, `diff = outA.map((v, i) => v ^ outB[i])`
- counts `inOnA`, `inOnB`, `outOnA`, `outOnB`, `differ = differing(sha256(A), sha256(B))`, `outBits = sha256(A).length * 8`
- `hexA`, `hexB`
- `again = hex(sha256(A)) === hex(sha256(utf8(textA)))`

Assert in `trace()` that `outBits === 256` and that `hex(sha256(A))` equals `hexA`. Throw if either fails.

| step | kind | shows |
| --- | --- | --- |
| 0 | `input` | input A switches |
| 1 | `print` | plus fingerprint A |
| 2 | `flip` | input B switches, with the flipped switch ringed |
| 3 | `printB` | plus fingerprint B |
| 4 | `differ` | plus the differing switches |
| 5 | `again` | A fingerprinted a second time, equal to the first |

Draw:
- Input: a grid of 16 columns by 8 rows, cell 8, at (16, 40), ending at (144, 104). Role `message`, n `inOnA` or `inOnB`. Above it at y 32, text `textA` or `textB` (role `message`, k `textA` or `textB`). The label "input, 16 bytes" goes at (160, 72).
- Flipped switch (steps 2 to 5): a ring rect, key `flip-ring`, role `plain`, at switch 7. Label "one switch changed".
- Fingerprint A: grid 16 by 16, cell 9, at (16, 150), ending at (160, 294). Role `public`, n `outOnA`. Label "fingerprint A" at (16, 142).
- Fingerprint B: the same at (172, 150), n `outOnB`. Label "fingerprint B" at (172, 142).
- Differ: grid 16 by 16, cell 9, at (328, 150), ending at 472. Role `plain`, n `differ`. Label "switches that differ" at (328, 142), and text `differ` (k `differ`) at (328, 314).
- Step 5 (`again`): the input is the unchanged input, with no flip ring and no "one switch changed" label. Fingerprint A run again is a second grid at (172, 150), role `public`, n `againOn`, labelled "fingerprint A, run again". Text "same input, same fingerprint" at (16, 316), with the count `againDiffer` (k) at (328, 316) and "switches differ" beside it. No `ok` marker: the comparison is a count, not an outcome.
- `hexA` and `hexB` are `real: true` text at font 11, in one block below all grids. Put `hexA` in two lines of 32 characters at (16, 340) and (16, 354), and `hexB` the same at (16, 372) and (16, 386). Add the fields `hexA1`, `hexA2`, `hexB1` and `hexB2` to the trace and tie each line with k. Step 5 uses `againHex1` and `againHex2` in the same places as `hexB1` and `hexB2`.

Caption examples (real values):
- step 0: `Input: crypto in motion, 128 switches, 67 of them on.` (real counts: `inOnA` 67, `inOnB` 66, `outOnA` 135, `outOnB` 119)
- step 3: `One switch changed the input to brypto in motion. New fingerprint below.`
- step 4: `The two fingerprints differ in 116 of 256 switches.`

Check it yourself (`check.label`: `Compare fingerprints`):
- Fields: `text` "Your text", default `crypto in motion`, at most 200 characters. `switch` "Switch to flip", default `7`.
- The switch must be a whole number from 0 to (bytes × 8 − 1). Otherwise return `Pick a switch from 0 to N.`
- Output: `Your text and the text with switch 7 flipped differ in 116 of 256 fingerprint switches.`
- Over 200 characters: `Use at most 200 characters.`

Claims:
```yaml
- id: fp.what.size
  text: SHA-256 turns an input of any length into a fingerprint of exactly 256 switches. Nothing in this scene is reduced. The grid shows all 256.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.what.same
  text: The same input always gives the same fingerprint. There is no key and no randomness, so anyone can compute it again and compare.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.what.flip
  text: Changing one switch of the input changes many switches of the fingerprint. In our test, each of the 128 single-switch changes to a 16-byte input changed between 91 and 165 of the 256 output switches.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.what.avalanche
  text: Over {bench:fingerprints.avalanche.runs} runs, each flipping one switch of a different input, the two fingerprints differed in {bench:fingerprints.avalanche.mean} of {bench:fingerprints.avalanche.bits} switches on average. That is about half, as if the two had nothing to do with each other.
  evidence: measurement
  pointer: scripts/bench.ts
- id: fp.what.goals
  text: The standard calls SHA-256 secure because two jobs are meant to be far too much work. One is finding an input for a given fingerprint. The other is finding two different inputs with the same fingerprint.
  evidence: citation
  pointer: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
```
Tests: `fingerprint size: ...`, `fingerprint same input: ...`, `fingerprint flip: ...`. Checked: the FIPS 180-4 abstract says the algorithms are called secure because it is computationally infeasible to find a message for a given digest, or two different messages with the same digest.

---

## Scene 2: `fpSha2`

- id `fp-sha2`, title `Inside SHA-256: padding and rounds`, view `[480, 450]`.
- Idea: the input is padded to whole 64-byte blocks, then each block is stirred into eight words over 64 rounds. Each round two words are new and six move along one place. At the end the starting words are added back in.
- Size: real size. The message is `utf8('abc')`, which is one block.
- intro `['fp.sha2.pad', 'fp.sha2.rounds', 'fp.sha2.add']`, notes `['fp.sha2.real']`.

Trace, 68 steps, from `const r = sha256Rounds(utf8('abc'))` and `pad(utf8('abc'))`. Assert `hex(r.digest) === hex(sha256(utf8('abc')))`, and that the last chain equals `words(r.digest)`.
- Step 0, kind `input`: `msg = 'abc'`, `msgBytes = 3`, `msgBits = bits(utf8(msg))` (24), `msgOn` (on switches, 10).
- Step 1, kind `pad`: `blockBits = bits(pad(msg))` (512), `padOn` (number of on switches, 13), `lengthBits = 24`, `blocks = 1`.
- Step 2, kind `start`: `words = H0`, `origin = ['h0','h1',...,'h7']`, `round = 0`.
- Steps 3 to 66, kind `round`: `round = i + 1` for round index i. `words = r.rounds[i].s`. `w` and `k` as 8-digit hex. `origin`: start from the previous origin, shift right by one, and set positions 0 and 4 to `r${i}a` and `r${i}e`. `moved = 6`, `fresh = 2`.
- Step 67, kind `add`: `words = r.chain[1]`, `origin` all new `out0` to `out7`, `digestHex = hex(r.digest)`.
- Every step after step 1 also has `on`, the total of on switches across the 8 words.

Draw:
- Step 0: only the 24 message switches, in the first row of a 32 by 16 grid, cell 8, at (40, 60). Role `message`, n `msgOn`.
- Step 1: the whole padded block of 512 switches in the same grid. Switches 0 to 23 keep their keys and role `message`, n `msgOn`. The other on switches (the 0x80 switch and the length switches) are role `plain`, n `padExtraOn` (3). Add `padExtraOn` to step 1 as `padOn - msgOn`. The last 64 switches (rows 14 and 15) sit in a `cursor-length` outline labelled "length: 24 bits". The one switch just after the message sits in a `cursor-one` outline labelled "one switch on".
- Steps 2 onward: 8 rows, labels `a` to `h` at x 20. Row j is at y `60 + 36 * j`. Each row is 32 switch cells of size 9 at x 40. On switches are keyed `${origin[j]}-${bit}`, so a word keeps its key while it slides to the next row; that is the move transition. Role `plain` for every word. On `round` steps the new words (`freshRows`, rows 0 and 4 in this trace) get a `cursor-new-j` outline and the label "new". n is `on`.
- Each word's hex is `real: true` text at x 380 (`hexWords.j`). From step 2 on, on `round` steps the schedule word `w` and round constant `k` are each a row of 32 switches (cell 6, at (150, 381) and (150, 409), roles `message` and `plain`, n `wOn` and `kOn`, counts at x 350). Their hex strings are `real: true` at (20, 434) and (200, 434). Put the strings in the trace as `hexWords` (built with `toString(16).padStart(8, '0')`), and set k to `hexWords.j`.
- Text `Round ${round} of ${rounds}` with k `round`, where `rounds = r.rounds.length`.
- Step 67: label "starting words added back" at (200, 340). The fingerprint hex is `real: true` at (20, 434), k `digestHex`.

Caption examples:
- step 1: `Padded to 1 block: one switch, zeros, then the 24-bit length.`
- step 3: `Round 1 of 64: 2 new words, 6 move along one place.`
- step 67: `After 64 rounds the starting words are added back. That is the fingerprint.`

Check it yourself (`check.label`: `Count the blocks`):
- Field `text` "Your text", default `abc`, at most 200 characters.
- Output: `Your 3 bytes pad to 1 block of 64 bytes, so 64 rounds run.` Use `BLOCK` (64) and `pad(...).length / BLOCK` blocks, and `sha256Rounds(...).rounds.length` rounds.
- Over 200 characters: `Use at most 200 characters.`

Claims:
```yaml
- id: fp.sha2.pad
  text: SHA-256 first pads the input with one switch on, then zeros, then the input's length, until it fills whole blocks of 64 bytes. The three letters abc fill one block.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.sha2.rounds
  text: Each block is stirred into eight words of 32 switches over 64 rounds. Each round mixes in one word made from the block and one fixed constant. Two words are new and the other six move along one place.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.sha2.add
  text: After the last round the eight starting words are added back in. For a one-block input the result is the fingerprint. A longer input carries the result forward as the start of the next block.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.sha2.real
  text: This scene runs at real size on a real message. The values match the worked example for abc that NIST publishes alongside the standard.
  evidence: test
  pointer: tests/fingerprints.test.ts
```
Tests:
- `SHA-2 padding: ...`
- `SHA-2 rounds: 64 rounds per block ...` (round 0 and round 63 words typed from the NIST SHA-256 example for "abc")
- `SHA-2 rounds: each round six words move along one place ...`
- `SHA-2 rounds: a message over 55 bytes takes two blocks ...`

Checked: the round 1 and round 64 words in the test were found in the text of NIST's example `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf` (strings `5D6AEBCD` and `506E3058`). The scene can point readers there.

Real values for the scene author:
- After round 1: `5d6aebcd 6a09e667 bb67ae85 3c6ef372 fa2a4622 510e527f 9b05688c 1f83d9ab`, w `61626380`, k `428a2f98`.
- After round 64: `506e3058 d39a2165 04d24d6c b85e2ce9 5ef50f24 fb121210 948d25b6 961f4894`.
- Fingerprint: `ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad`.

---

## Scene 3: `fpSha3`

- id `fp-sha3`, title `Inside SHA-3: the sponge`, view `[480, 330]`.
- Idea: SHA-3 keeps 1600 switches. Input is mixed into the first part only (the rate), the whole state is stirred, and the output is read from the start. The rest (the capacity) is never written by the input and never sent.
- Size: real SHA3-256, all 1600 switches, message `utf8('abc')`.
- intro `['fp.sha3.state', 'fp.sha3.absorb', 'fp.sha3.stir']`, notes `['fp.sha3.capacity', 'fp.sha3.layout']`.

Trace, 4 steps. Step 0 is kind `empty`, with state `Array(25).fill(0n)` (the sponge starts from all off). Steps 1 to 3 are the three `record` calls of `sha3_256(utf8('abc'), record)`, kinds `absorb`, `stir`, `squeeze`. Assert that the squeeze state's first 32 bytes, read as in the test, equal `sha3_256(utf8('abc'))`.

Fields per step:
- `kind`
- `outOn`: on switches among 0 to 255
- `restOn`: among 256 to 1087
- `capOn`: among 1088 to 1599
- `rateBits = 1088`, `capBits = 512`, `stateBits = 1600`
- `digestHex`: on the squeeze step only

Real values:

| step | kind | outOn | restOn | capOn |
| --- | --- | --- | --- | --- |
| 0 | empty | 0 | 0 | 0 |
| 1 | absorb | 12 | 1 | 0 |
| 2 | stir | 125 | 406 | 255 |
| 3 | squeeze | 125 | 406 | 255 |

Draw:
- 25 rows of 64 switches, one row per lane in lane order 0 to 24. Cell 6 at (16, 30), so the grid is 384 by 150 and ends at (400, 180).
- Rows 0 to 16 are the rate and rows 17 to 24 the capacity, so the capacity is the bottom 8 rows.
- On-switch rects:
  - switches 0 to 255: role `message` on `absorb`, `public` on `squeeze`, `plain` otherwise; n `outOn`
  - switches 256 to 1087: role `plain`; n `restOn`
  - switches 1088 to 1599: role `plain` (drawn like any other on switch); n `capOn`
- Keys are `s-${index}`, stable across steps.
- Bracket lines at x 408, one spanning rows 0 to 16 (y 30 to 132) and one spanning rows 17 to 24 (y 132 to 180). Short labels beside them: "rate" at (414, 84) and "capacity" at (414, 160). Longer labels go below the grid: "rate: first 17 rows, 1088 switches" at (16, 204), and "capacity: last 8 rows, 512 switches, never sent" at (16, 224).
- The count texts go at (16, 250), (16, 268) and (16, 286). `digestHex` is font 11, in two lines at (16, 306) and (16, 320); add `digestHex1` and `digestHex2` to the trace.
- Counts as text tied with k: `outOn`, `restOn`, `capOn`.
- On `squeeze`, label "output: first 256 switches". `digestHex` is `real: true`.
- Use role `plain` for the capacity: it is not a secret. Its label says it is never sent, and the count comes from the trace.

Caption examples:
- step 0: `The state starts with all 1600 switches off.`
- step 1: `Absorb: the padded input turns on 13 switches, all inside the rate.`
- step 2: `Stir: one Keccak run mixes all 1600. Now 255 capacity switches are on.`

Check it yourself (`check.label`: `Run the sponge`):
- Field `text` "Your text", default `abc`, at most 1000 characters.
- Output: `Your 3 bytes were absorbed in 1 block of 136 bytes, then stirred and squeezed.` Blocks are the count of `absorb` records. The trace also asserts that the first 32 bytes of the squeezed state, read with `stateBits` (switch 8j + b is bit b of byte j), equal `sha3_256(utf8('abc'))`.
- Over the limit: `Use at most 1000 characters.`

Claims:
```yaml
- id: fp.sha3.state
  text: SHA-3 keeps a state of 1600 switches, drawn here as 25 rows of 64. Nothing in this scene is reduced.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.sha3.absorb
  text: Absorbing mixes one block of the input into the first 1088 switches only. For SHA3-256 the other 512 switches, the capacity, are never written by the input and never read as output.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.sha3.stir
  text: Stirring runs one permutation over all 1600 switches, 24 rounds of five steps. Squeezing reads the fingerprint, 256 switches, from the start of the state. The result matches OpenSSL, and the empty input gives the value NIST publishes.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.sha3.capacity
  text: Someone who sees the 256 output switches has not seen the other 1344, so they cannot restart the sponge from where it stopped.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.sha3.layout
  text: The standard arranges the state as a 5 by 5 square of lanes, each lane 64 switches deep. The picture lays the 25 lanes out one under another, in the order the input fills them.
  evidence: citation
  pointer: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf
```
Tests:
- `SHA-3 sponge: the state is 1600 switches ...`
- `SHA-3 capacity: the message only touches the first 1088 switches ...`
- `SHA-3 sponge: absorb, stir, squeeze ...`
- `SHA-3 capacity: after the last stir ...`
- `SHA-3 stir: Keccak-f is 24 rounds of the five steps (theta, rho with pi, chi, iota)`
- `SHA-3 capacity: an outsider cannot restart the sponge from the output, but the full state can` (proves `fp.sha3.capacity`)

Checked: FIPS 202 section 2.1 defines the state array as a 5-by-5-by-w array of bits (w = 64 here) and the capacity as the width minus the rate.

The 24 rounds of five steps are checked by `SHA-3 stir: Keccak-f is 24 rounds of the five named steps`.

---

## Scene 4: `fpCollide`

- id `fp-collide`, title `Two inputs, the same first switches`, view `[480, 480]`.
- Idea: keep only the first 16 switches of real SHA-256 fingerprints. Numbered inputs are tried until two share a value. Because any pair can match, this takes a few hundred tries, not 65,536. Each 4 extra switches multiply the values by 16 but the tries by only about 4.
- Size: real SHA-256, truncated to 16 switches. The truncation is the only change, and the full fingerprints of the matching pair are shown so the reader sees they differ.
- intro `['fp.collide.pairs', 'fp.collide.why', 'fp.collide.growth']`, notes `['fp.collide.real', 'fp.collide.note', 'fp.collide.sha1']`.

Trace: `firstCollision(16, 'fingerprints', record)`, keeping every `(i, value)` in a list `all`. Real result: `{ tries: 239, first: 47, second: 238, value: 7209 }`.
- Steps are taken at tries `[1, 2, 3, 4, 8, 16, 32, 64, 128, 238, 239]`, 11 steps.
- Fields:
  - `tries`
  - `pairs = tries * (tries - 1) / 2`
  - `values = 65536` (from `2 ** 16`)
  - `latest`: the input text for try `tries - 1`, e.g. `fingerprints 238`
  - `latestValue`
  - `dots`: `all.slice(0, tries)`
  - `match`: on the last step `{ first, second, value, inputA: 'fingerprints 47', inputB: 'fingerprints 238', hexA, hexB }`, otherwise null
- Assert that the last step's `tries` equals the returned `tries`, and that `prefix(sha256(tryInput(...first)), 16) === value`.

Real latest values by try: 1: 17447, 2: 49234, 3: 39572, 4: 47443, 8: 6540, 16: 10226, 32: 64216, 64: 35287, 128: 55084, 238: 49726, 239: 7209.

Draw:
- A square field of 320 by 320 at (16, 40), ending at (336, 360), with an outline rect. Above it at (16, 30), the text `values` (k `values`) followed by a separate label "possible values".
- Each try is a dot (circle r 2) at `x = 16 + (value % 256) * 1.25` and `y = 40 + Math.floor(value / 256) * 1.25`, key `try-${i}`, role `attacker`, n `tries`.
- On the last step, a ring (circle r 7, role `attacker`, key `match-ring`) at the shared value, with the texts "same first" and "16 switches", both role `attacker`. A plain note "a dot's position only encodes its value" sits at (16, 376).
- Right column at x 350, font 12: label "tries" at y 60 with `tries` (k) at y 80, label "pairs" at y 110 with `pairs` (k) at y 130, and label "latest input" at y 160 with `latest` (k) at y 180. "fingerprints 238" is about 100 wide, so it ends near 450.
- On the last step, below the field, at font 11: `inputA` at (16, 396) and `inputB` at (16, 414). Their full fingerprints `hexA` at (16, 434) and `hexB` at (16, 450) are `real: true`, 64 characters, about 390 wide. Real values start `1c29207c35a9b861...` and `1c293efdffafb6b4...`; the full hex is in the trace. Count `match.differ` at (16, 468) reads "of 256 full fingerprint switches differ".

Caption examples:
- step 4 (8 tries): `8 tries so far make 28 pairs, and no two share a value yet.`
- step 9 (238 tries): `238 tries make 28,203 pairs, and still no match.`
- step 10: `Input fingerprints 238 matches input fingerprints 47 after 239 tries.`

  Caption grammar: "1 try makes" for one try, "tries make" otherwise; "1 pair" for one pair, "pairs" otherwise. Tries are counted from 1, but input numbers start at 0. Name inputs by their text, never as "try N".

Check it yourself (`check.label`: `Search for a match`):
- Fields: `bits` "Switches kept", default `16`, a whole number from 1 to 24. `label` "Input label", default `fingerprints`, at most 40 characters.
- The 24 cap keeps the run under about 20,000 tries.
- Output: `Keeping 16 switches, fingerprints 47 and fingerprints 238 matched after 239 tries.`
- Bad input: `Pick a whole number of switches from 1 to 24.`

Claims:
```yaml
- id: fp.collide.pairs
  text: Keep only the first 16 switches of each SHA-256 fingerprint, so there are 65,536 possible values. Fingerprint numbered inputs one after another until two share a value.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.collide.why
  text: A match can come from any pair of tries, not only from the newest one, and the number of pairs grows much faster than the number of tries. That is why a match comes long before every value has been tried.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.collide.growth
  text: We ran {bench:fingerprints.birthday.searches} searches at each size. With {bench:fingerprints.birthday.values.16} possible values a match took {bench:fingerprints.birthday.tries.16} tries on average, with {bench:fingerprints.birthday.values.20} it took {bench:fingerprints.birthday.tries.20}, and with {bench:fingerprints.birthday.values.24} it took {bench:fingerprints.birthday.tries.24}. Between the last two sizes, {bench:fingerprints.birthday.valueGrowth} times the values meant about {bench:fingerprints.birthday.growth} times the tries.
  evidence: measurement
  pointer: scripts/bench.ts
- id: fp.collide.real
  text: If the tries keep doubling with every two more switches, as they did here, all {bench:fingerprints.birthday.realBits} switches would need a count of tries about {bench:fingerprints.birthday.realDigits} digits long. That last number is arithmetic, not a measurement.
  evidence: measurement
  pointer: scripts/bench.ts
- id: fp.collide.note
  text: The picture keeps 16 switches so that a match turns up in a few hundred tries. The two inputs that match here still have different full fingerprints.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.collide.sha1
  text: Collisions are hard, not impossible. In 2017 researchers published two different files with the same SHA-1 fingerprint. SHA-1 is an older design with 160 switches. They reported work equal to about ten billion billion runs of its mixing step, using a shortcut much faster than counting pairs.
  evidence: citation
  pointer: https://eprint.iacr.org/2017/190
```
Tests:
- `collision search: the two inputs differ but share the first switches ...`
- `collision search: every try is recorded ...`
- `collision search: tries grow with the square root ...`

Checked: eprint 2017/190, "The first collision for full SHA-1" by Stevens et al. It reports the first known collision, with effort equivalent to 2^63.1 SHA-1 compressions, which is about 9.8 billion billion. The collision is proven: the colliding files are published.

Bench values now: 16 switches 315 tries, 20 switches 1,306, 24 switches 5,362, growth 4.1. `realDigits` is 39: the measured 24-switch mean doubled once for each 2 of the remaining 232 switches. The bench computes it from the measured mean.

---

## Scene 5: `fpExtend`

- id `fp-extend`, title `Why key then message is not enough`, view `[480, 350]`.
- Idea: publishing the SHA-256 fingerprint of a secret key followed by a message does not prove the sender holds the key. An outsider can resume SHA-256 from that fingerprint and get a valid fingerprint for a longer message.
- Size: real SHA-256. The key is `utf8('sixteen byte key')` (16 bytes), the message `utf8('amount=10&to=bob')` (16 bytes), the added text `utf8('&to=eve')` (7 bytes). Key and message together make 32 bytes, so the padding (glue) is exactly 32 bytes and block 1 is key, message and glue. Block 2 is the added text and its own padding.
- intro `['fp.extend.naive', 'fp.extend.how', 'fp.extend.len']`.

Trace, 5 steps:
- `tag = keyThenMessage(key, msg)`
- `{ glue, forged } = extend(tag, 32, suffix)`
- `server = keyThenMessage(key, concat(msg, glue, suffix))`
- Assert `hex(forged) === hex(server)`.
- Fields:
  - `keyBytes = 16`, `msgBytes = 16`, `glueBytes = 32`, `suffixBytes = 7`
  - `pad2Bytes = 57`: block 2 padding, `64 - 7`
  - `tagHex`, `forgedHex`, `serverHex`
  - `startWords`: `words(tag)` as hex strings
  - `accepted = forgedHex === serverHex`
  - `msgText`, `suffixText`

| step | kind | shows |
| --- | --- | --- |
| 0 | `sign` | block 1: key cells (secret), message cells (message), glue cells (plain, labelled "padding SHA-256 adds") |
| 1 | `publish` | the fingerprint as a grid of 256 switches (32 by 8, cell 5, role `public`, n `tagOn`) with its 8 words (`real: true`) beside it, under the label "published fingerprint, 8 words"; message text public, labelled "sent: message and fingerprint" |
| 2 | `resume` | the outsider copies the 8 words as a starting point; key cells hidden (grey outline only, labelled "key not known") |
| 3 | `extend` | block 2: suffix cells (attacker) and padding cells (plain). The outsider's result is a grid of 256 switches (role `attacker`, n `forgedOn`, label "outsider's value") with `forgedHex` (`real: true`) below |
| 4 | `check` | the key holder fingerprints key, message, glue and suffix. a grid of the key holder's value (role `plain`, n `serverOn`), `serverHex` (`real: true`), the count `equal` (k) with the label "of 256 switches are equal", the outsider's line (role `attacker`) "outsider's value matches the key holder's", and an `ok` marker labelled "server accepted a message nobody with the key wrote" |

- Byte cells are rects 6 wide, 64 per row. Row 1 at y 60 is block 1, row 2 at y 110 is block 2.
- Keys are `b1-${i}` and `b2-${i}`.
- n ties: `keyBytes`, `msgBytes`, `glueBytes`, `suffixBytes`, `pad2Bytes`, one per set.
- Text k: `tagHex`, `forgedHex`, `serverHex`, `msgText`, `suffixText`.

Real values:
- `tagHex = a4baf4dd1fcfcb48874386460b751b5ed52c2ee9cdd730a1fe3923d0210c26cc`
- glue: `80` followed by 29 zero bytes, then `0100` (the length, 256 switches)
- `forgedHex = serverHex = c2802fe327623354203f9ee356ad30acd64a90b495b08399c64c33ba3a9160f7`

Caption examples:
- step 0: `Key and message fill 32 bytes. SHA-256 pads them with 32 more.`
- step 3: `Starting from the published words, the outsider adds 7 bytes: &to=eve.`
- step 4: `The key holder gets the same 256 of 256 switches.`

Check it yourself (`check.label`: `Try the extension`):
- Fields: `guess` "Guessed key length", default `16`, a whole number from 0 to 64. `suffix` "Text to add", default `&to=eve`, at most 40 characters.
- Run `extend(tag, guess + 16, suffix)` and compare with `keyThenMessage(key, concat(msg, glue, suffix))`.
- Output if they match: `Key length 16: the key holder computes the same value, so it is accepted.`
- Output otherwise: `Key length 15: the values differ, so it is rejected.`
- Bad input: `Pick a key length from 0 to 64.`

Claims:
```yaml
- id: fp.extend.naive
  text: A tempting way to prove a message came from someone holding a key is to publish the SHA-256 fingerprint of the key followed by the message. This does not work.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.extend.how
  text: The fingerprint is the eight words SHA-256 ended on. An outsider can start from those words, add the padding SHA-256 used and any text they like, and get the right fingerprint for the longer message without knowing the key.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.extend.len
  text: The outsider needs the length of the key, not the key itself. In our test only the right length out of 65 guesses worked, and lengths are easy to try one by one.
  evidence: test
  pointer: tests/fingerprints.test.ts
```
Tests:
- `length extension: from a key-then-message fingerprint alone ...`
- `length extension: the outsider must know the key length ...`
- `length extension: resuming SHA-256 from a fingerprint equals ...`

---

## Scene 6: `fpHmac`

- id `fp-hmac`, title `HMAC: two nested fingerprints`, view `[480, 400]`.
- Idea: HMAC fingerprints the key with a fixed pattern followed by the message, then fingerprints the key with a second pattern followed by that result. The outer pass hides the inner fingerprint, so the trick from the previous scene fails.
- Size: real HMAC-SHA-256, with the same key, message and added text as `fp-extend`.
- intro `['fp.hmac.nest', 'fp.hmac.stops', 'fp.hmac.vectors']`, notes `['fp.hmac.std']`.

Trace, 6 steps, from `const p = hmacParts(key, msg)`. Assert `hex(p.tag) === hex(hmacSha256(key, msg))`.
- Fields:
  - `keyBytes = 16`, `zeroBytes = 48` (k0 is the key followed by zeros up to 64 bytes)
  - `innerHex`, `tagHex`
  - `innerOn`: on switches of `p.inner`
  - `tagOn`
  - `calls = p.calls` (2)
  - step 5: `extendedHex = hex(extend(p.tag, 32, suffix).forged)` and `realHex = hex(hmacSha256(key, concat(msg, glue, suffix)))`, where `glue` comes from `extend`; `rejected = extendedHex !== realHex`

| step | kind | shows |
| --- | --- | --- |
| 0 | `key` | 64 byte cells: 16 key (secret), 48 zeros (plain, outline only) |
| 1 | `inner` | the same row, labelled "key mixed with pattern 36"; its hex prefix `455f4e42...` as `real: true`; then message cells (message). Pattern byte from `IPAD` |
| 2 | `innerPrint` | a 16 by 16 grid of the inner fingerprint, role `plain`, n `innerOn` |
| 3 | `outer` | the key row relabelled "key mixed with pattern 5c" (`real: true` prefix `2f352428...`), followed by the inner grid moving next to it (same keys, so it slides) |
| 4 | `tag` | a 16 by 16 grid of the tag, role `public`, n `tagOn`, plus text "2 SHA-256 runs" with k `calls` |
| 5 | `try` | two 16 by 16 grids, the outsider's extension (role `attacker`, n `extOn`) and the real HMAC of the longer message (role `public`, n `realOn`), a count `differ` (k) with the label "of 256 switches differ", both hex strings (`real: true`), and an `ok` marker labelled "server's check: rejected, values differ" |

Real values:
- `innerHex = bd14766e36df717ae6e1cdfae88b829bf2143ce4391a6f9087523cedcd74fdfa`
- `tagHex = 2c990286bb75f8ffcbc8ac5be9f9f3f80e598c5a907da4f42792aeafbce88d69`
- `extendedHex = 60dff0bd9738a4a49ba6cf912062e967e1fbfbb20bea81a6a25a25b5f8a099ee`
- `realHex = 8f2c88f902e2aa5189a745e6b310ed395c1d5abc87957410e99b75f6a701f760`

Caption examples:
- step 1: `Pass one: the key mixed with a fixed pattern, then the 16-byte message.`
- step 3: `Pass two: the key mixed with a second pattern, then the first fingerprint.`
- step 5: `The extension differs from the real HMAC in ${differ} of ${outBits} switches.`

Check it yourself (`check.label`: `Compute both`):
- Fields: `key` "Key", default `sixteen byte key`, at most 200 characters. `message` "Message", default `amount=10&to=bob`, at most 200 characters.
- Output: `HMAC starts 2c990286. Key then message starts a4baf4dd.` Use the first 8 hex digits of `hmacSha256` and of `keyThenMessage`. Hex is allowed here because it is the reader's own output.
- Over the limit: `Use at most 200 characters for each.`

Claims:
```yaml
- id: fp.hmac.nest
  text: HMAC fingerprints the message twice. First comes the key mixed with one fixed pattern, followed by the message. Then comes the key mixed with a second pattern, followed by that first fingerprint.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.hmac.stops
  text: The outer pass hides the inner fingerprint. Extending the published value gives an answer that does not match the HMAC of the longer message, so the trick from the previous scene fails.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.hmac.vectors
  text: Our HMAC gives the published answers of RFC 4231 and matches OpenSSL for short, block-sized and long keys.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.hmac.std
  text: HMAC was published in 1997 as RFC 2104. It can be used with any fingerprint function that works block by block, such as SHA-256.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc2104
```
Tests:
- `HMAC: two nested passes ...`
- `length extension fails against HMAC ...`
- `HMAC: RFC 4231 test cases 1 to 7 ...`
- `HMAC: matches OpenSSL ...`
- `HMAC: a changed message or a wrong key gives a different tag`

Checked: the RFC 2104 header is dated February 1997. Its abstract says that HMAC can be used with any iterative cryptographic hash function.

---

## Scene 7: `fpPassword`

- id `fp-password`, title `Storing passwords: salt and slowness`, view `[480, 420]`.
- Idea: a site stores a slow, salted value computed from each password. The salt makes the same password give unrelated values for different people. The repeats make every guess cost many SHA-256 runs.
- Size: real PBKDF2-HMAC-SHA-256 with a 16-byte salt and a 32-byte output. The iteration count is 3 so that each repeat can be drawn; the same function runs at any count. Real guidance is at least 1,000 (see `fp.pw.minimum`).
- intro `['fp.pw.salt', 'fp.pw.slow', 'fp.pw.cost']`, notes `['fp.pw.minimum', 'fp.pw.vectors', 'fp.pw.scrypt', 'fp.pw.argon', 'fp.pw.notshown']`.

Setup:
- `password = utf8('hunter2')`
- `salt = sha256(utf8('salt for ann')).slice(0, 16)`, real hex `78f5d59873621de0276d9cf60012f7b0`
- `C = 3`
- `guesses = ['123456', 'password', 'letmein', 'hunter2']`
- `bobSalt = sha256(utf8('salt for bob')).slice(0, 16)`

Trace, 10 steps.
- Steps 1 to 3, kind `repeat`, with `j = 1..3`: the running value is `pbkdf2(password, salt, j, 32).dk`, and `calls = pbkdf2(...).calls`.
  - This uses the real function at count j. Since PBKDF2 at count j is the running total after j repeats, this is exact.
  - Assert that step 3 equals `pbkdf2(password, salt, 3, 32).dk`.
  - Fields: `j`, `calls` (2, 4, 6), `runOn` (on switches: 131, 133, 130), `runHex`.
- Step 0, kind `setup`: `passwordText`, `saltHex`, `saltBytes = 16`.
- Step 4, kind `stored`: `storedHex = f5b190320b8033b1ce20a2a8f7bead99aadaeff376f11513690afb7b9d912142`, `storedOn`.
- Steps 5 to 8, kind `guess`. For each guess: `guessText`, `guessHex = hex(pbkdf2(utf8(g), salt, 3, 32).dk)`, `match = guessHex === storedHex`, `totalCalls` (6, 12, 18, 24 from summing `.calls`), `guessesMade` (1 to 4).
- Step 9, kind `otherSalt`: `bobHex = hex(pbkdf2(password, bobSalt, 3, 32).dk)`, `differ = differing(stored, bob)`.

Real guess prefixes:

| guess | value starts |
| --- | --- |
| 123456 | 24226d4346fd66dc |
| password | fb893242ff057e1f |
| letmein | 0bd0cf2875a3600f |
| hunter2 | f5b190320b8033b1 (match) |

Bob's value with the same password starts `c5ea2e12e906c790`.

Draw:
- Password as text, role `secret`, k `passwordText`.
- Salt as 128 switches, a 32 by 4 grid, role `public`, n `saltOn`. Add `saltOn` to the trace (real value 64).
- Running value: a 16 by 16 grid, role `plain`, n `runOn`, with a counter text "SHA-256 runs: 6" and k `calls`.
- Stored: the same grid relabelled "stored on the server", role `public`, n `storedOn`.
- Guess steps:
  - guess text, role `attacker`, k `guessText`
  - total runs, k `totalCalls`
  - the switches that differ from the stored value (k `guessDiffer`, labelled "switches differing from stored", with "switches differ" beside it), and the guess's first 16 hex digits (`real: true`)
  - on the match step, an `attacker` marker labelled "match: password found"
  - otherwise a `plain` "no match" label
- `otherSalt`: Bob's grid next to Ann's, role `public`, labelled "same password, different salt". Text `differ` (k) and the label "switches differ".

Caption examples:
- step 3: `Repeat 3 of 3: 6 SHA-256 runs so far.`
- step 8: `Guess 4, hunter2, matches the stored value after 24 SHA-256 runs in total.`
- step 9: `Same password, another salt: the stored values differ in 121 switches.` Take the 121 from `differ` in the trace.

Check it yourself (`check.label`: `Compute the stored value`):
- Fields: `password` "Password", default `hunter2`, at most 64 characters. `salt` "Salt", default `salt for ann`, at most 64 characters. `count` "Iteration count", default `3`, a whole number from 1 to 10000.
- The 10,000 cap keeps the check under about a second.
- Output: `Stored value starts f5b19032. One guess costs 6 SHA-256 runs.` The salt field is used as `sha256(utf8(salt)).slice(0, 16)`, so the default reproduces the scene.
- Bad input: `Pick an iteration count from 1 to 10,000.`

Claims:
```yaml
- id: fp.pw.salt
  text: A site can store a value computed from each password instead of the password, and still check a login. A salt is a random value stored beside it. With different salts the same password gives unrelated stored values, so one guess cannot be checked against everyone at once.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.pw.slow
  text: PBKDF2 repeats HMAC over and over, feeding each result into the next. Each repeat is two runs of SHA-256, and the site chooses the number of repeats, called the iteration count.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.pw.cost
  text: We counted the fingerprint runs one password guess costs. With {bench:fingerprints.pbkdf2.count.1000} repeats it took {bench:fingerprints.pbkdf2.calls.1000} runs, and with {bench:fingerprints.pbkdf2.count.10000} repeats {bench:fingerprints.pbkdf2.calls.10000}. The site pays this once per login. Someone guessing pays it for every guess.
  evidence: measurement
  pointer: scripts/bench.ts
- id: fp.pw.minimum
  text: RFC 8018 quotes NIST guidance that the iteration count should be as large as users will accept, and at least 1,000. The picture uses 3 so that each repeat can be seen.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8018#section-4.2
- id: fp.pw.vectors
  text: Our PBKDF2 gives the published answers in section 11 of RFC 7914, including the one with 80,000 repeats, and matches OpenSSL.
  evidence: test
  pointer: tests/fingerprints.test.ts
- id: fp.pw.scrypt
  text: scrypt, described in RFC 7914, needs a large amount of memory for each guess. Its authors say this gives added protection against attacks using custom hardware.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc7914
- id: fp.pw.argon
  text: RFC 9106 describes Argon2, another password hash that needs a lot of memory. Its first recommended setting is Argon2id with 2 GiB of memory for each run.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc9106#section-4
- id: fp.pw.notshown
  text: PBKDF2 has settings for the salt, the number of repeats and the output length, but none for memory. This scene does not show memory hardness.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8018#section-5.2
```
Tests:
- `PBKDF2 salt: ...`
- `PBKDF2 cost: ...`
- `PBKDF2: RFC 7914 section 11 vector ...` (two tests)
- `PBKDF2: matches OpenSSL ...`
- `PBKDF2: a wrong password guess ...`

Checked:
- RFC 8018 section 4.2 quotes SP 800-132: "as large as possible, as long as the time ... is acceptable", and "A minimum iteration count of 1,000 is recommended."
- The RFC 7914 abstract says scrypt is based on memory-hard functions, "which offer added protection against attacks using custom hardware".
- RFC 9106 section 4 says the first recommended option is Argon2id with t=1, p=4 and m=2^21 (2 GiB).
- RFC 8018 section 5.2 says the inputs of PBKDF2 are P, S, c and dkLen.
- NIST SP 800-63B-4 section 3.1.1.2 was also checked. It requires salted password hashing with a cost factor, but it does not name memory-hard functions, so it is not cited.

---

## Gate notes for the scene author

- Captions and labels must not use "just", "very", "really", "actually", "simply", "imagine" or "of course".
- Keep each string literal under 16 words.
- Labels such as "pattern 36" and "pattern 5c" are fine.
- Test-file words `fake`, `mock` and `dummy` are banned in code. Use "forged" or "outsider".
