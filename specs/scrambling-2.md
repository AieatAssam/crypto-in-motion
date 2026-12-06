# Scrambling the page, part 2: ChaCha20, block modes, tags

Four scenes appended to the existing chapter. Reference code is done and tested; the scene task writes `src/scenes/modes.ts`, edits `src/chapters/scrambling.ts` and adds the claims below to `claims.yaml`. Read `SCENE_RULES.md` first. Do not edit `src/crypto/` or `tests/`.

## Files you use

| File | What it gives you |
| --- | --- |
| `src/crypto/chacha.ts` | `quarterRound`, `chachaBlock` (with `record`), `chacha20`, `QUARTERS`, `P1305`, `polyKey`, `poly1305` (with `record`), `macData`, `polyKeyFor`, `chachaPolySeal`, `chachaPolyOpen` (null on a bad tag), `sameBytes`, `switchesDiffer`, `flipSwitch` |
| `src/crypto/modes.ts` | `ecb` (with `record`), `repeatedBlocks`, `ctr` (with `record`), `inc32`, `xorBytes`, `gfMul`, `ghash`, `gcmSeal`, `gcmOpen` |
| `src/crypto/aes.ts` | `encryptBlock` (already used by the AES scenes) |
| `tests/modes.test.ts` | 25 tests; each claim below names its test by the prefix before the colon |

All byte strings are plain `number[]`, so they serialise into `window.__traces`. Poly1305 totals are `bigint`, which is also fine.

Switch numbering used everywhere on the page: a byte's switches are drawn left to right from the highest (switch 1) to the lowest (switch 8). Code bit index = `8 - switch`. A 32-bit word is drawn as 32 switches with the highest on the left (bit 31 at the left), so that adding looks like adding and rotating left moves squares left. Draw by numeric value, never by byte order in memory.

## Chapter file

Edit `src/chapters/scrambling.ts`. Keep `id: 'scrambling'`, `order: 30`, `title: 'Scrambling the page'`, `moment: 'scrambling.moment'`. Append the four scenes after `aesRounds`, in this order:

```ts
import { modesChacha, modesRepeat, modesCounter, modesTamper } from '../scenes/modes';
scenes: [aesKey, aesSwap, aesMove, aesRounds, modesChacha, modesRepeat, modesCounter, modesTamper]
```

Scene IDs all start with `modes-`, so `node scripts/shots.mjs <dir> modes-` covers them.

## Shared constants in `src/scenes/modes.ts`

Store every input as hex or as short strings (the gate flags literals of 16 or more words, and an apostrophe breaks its literal matching):

```ts
const unhex = (h: string) => Array.from({ length: h.length / 2 }, (_, i) => parseInt(h.slice(2 * i, 2 * i + 2), 16));
const text = (s: string) => Array.from(s, (c) => c.charCodeAt(0));
// RFC 8439 section 2.3.2
const CHACHA_KEY = Array.from({ length: 32 }, (_, i) => i);
const CHACHA_NONCE = unhex('000000090000004a00000000');
// FIPS 197 Appendix B key, the one the AES scenes use
const AES_KEY = unhex('2b7e151628aed2a6abf7158809cf4f3c');
const PICTURE_ROWS = ['................', '....##....##....', '....##....##....', '................', '..##........##..', '...##########...', '................', '................'];
const NONCE12 = Array(12).fill(0);
const counterBlock = (n: number) => [...NONCE12, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const M1 = 'Meet me at noon by the old mill.';
const M2 = 'Bring the money to the old mill.';
// RFC 8439 section 2.8.2
const AEAD_KEY = Array.from({ length: 32 }, (_, i) => 0x80 + i);
const AEAD_NONCE = unhex('070000004041424344454647');
const AEAD_AAD = unhex('50515253c0c1c2c3c4c5c6c7');
const AEAD_PLAIN = unhex('4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e');
```

Captions: each string literal under 16 words, no exclamation marks, no symbols, nothing from `gate/banned.txt`. All numbers in captions come from the step.

---

## Scene 1: `modes-chacha`, "The other scrambler: ChaCha20"

Export name `modesChacha`. View `[470, 420]`.

**One idea.** ChaCha20 scrambles with only three operations on sixteen 32-bit numbers: add, flip and rotate. There is no table.

**Toy parameters.** None. This is the real size: sixteen 32-bit words, 512 switches, 20 rounds, the key, counter and nonce of RFC 8439 section 2.3.2. The trace records all 977 states (`chachaBlock`'s `record`), and the scene shows a slice: the start, the twelve operations of the first quarter round, the end of round 1, the end of round 20, and the final add. Faithful because nothing is reduced; the jumps are stated in a note.

**Trace.** In `trace()`:

```ts
const ops: ChaChaOp[] = [];
const ks = chachaBlock(CHACHA_KEY, 1, CHACHA_NONCE, (o) => ops.push(o));
```

Assert `ops.length === 977` and that the last state, written as little-endian bytes, equals `ks`; throw otherwise. Pick the ops at positions `[0, 1..12, 48, 960, 976]` (16 steps). Each step:

| Field | Type | Source |
| --- | --- | --- |
| `n` | number | `op.n` (operations done so far) |
| `total` | number | count of recorded ops with `round` 1 to 20 (960) |
| `kind` | `'start' \| 'add' \| 'flip' \| 'rotate' \| 'round' \| 'final'` | `op.op` mapped (`xor` becomes `flip`); position 48 and 960 become `round`, 976 becomes `final` |
| `round` | number | `op.round` (976 has 21; show "20" in captions for `final`) |
| `to`, `from`, `by` | number or undefined | `op.to`, `op.from`, `op.by` |
| `rows` | number[4] | `[0, 4, 8, 12].map((w) => op.state[w])`, the four words drawn as switch rows |
| `state` | number[16] | `op.state` |
| `spin` | number[4] | cumulative left rotation per drawn row: add `op.by` to the row whose word is `op.to` on every `rotate` op among positions 1 to 12; mod 32. Frozen after position 12 |
| `changed` | number | switches that differ in word `to` between this op and the op just before it in the full recording (`ops[n - 1]`); 0 on `start`, `round`, `final` |
| `sinceStart` | number | `switchesDiffer` of all 64 state bytes now against `ops[0]` |
| `touched` | number[] | words changed at least once by positions 1..n (on `round` and later: all 16) |

**Values computed from this exact run** (use them to check your trace):

| pos | kind | to | from/by | rows (decimal) | changed | sinceStart |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | start | | | 1634760805, 50462976, 319951120, 1 | 0 | 0 |
| 1 | add | 0 | from 4 | 1685223781, 50462976, 319951120, 1 | 4 | 4 |
| 2 | flip | 12 | from 0 | 1685223781, 50462976, 319951120, 1685223780 | 16 | 20 |
| 3 | rotate | 12 | by 16 | 1685223781, 50462976, 319951120, 2036622450 | 14 | 20 |
| 6 | rotate | 4 | by 12 | 1685223781, 1195911415, 2356573570, 2036622450 | 16 | 50 |
| 12 | rotate | 4 | by 7 | 2881135196, 977686934, 1799136340, 3737530066 | 16 | 63 |
| 48 | round | | | (same four as pos 12) | 0 | 257 |
| 960 | round | | | 2205644971, 3304247495, 861041090, 3516666548 | 0 | 249 |
| 976 | final | | | 3840405776, 3354710471, 1180992210, 3516666549 | 0 | 252 |

Position 12's four words equal `quarterRound` on the starting words 0, 4, 8, 12 (test `chacha.first-quarter`). The keystream at 976 is `10f1e7e4d13b5915...a2503c4e`, the RFC 8439 2.3.2 output.

**Draw.**

- Word map, top. 16 `rect`s, key `word-{w}`, at `x = 20 + 108 * (w % 4)`, `y = 30 + 26 * floor(w / 4)`, `width 100`, `height 22`. Role: before it is in `touched`, words 0-3 and 12-15 are `public` (fixed numbers, counter and nonce are sent or known), 4-11 are `secret` (key). Once touched, `secret`. Inside each, a `text` key `word-{w}-hex` at `(rectX + 8, rectY + 16)`, `real: true`, the word as 8 hex digits, `font-size 12`.
- Frame: 4 `rect`s key `frame-{j}`, role `plain`, around words 0, 4, 8, 12 (the four in play), 2 px larger than the word rect, `fill: none`.
- Switch rows: for drawn row `r` in 0..3 (words 0, 4, 8, 12), 32 `rect`s at `x = 60 + 12 * p`, `y = 170 + 40 * r`, `width 10`, `height 10`, where `p = 0` is the highest switch. Switch is on when `(rows[r] >>> (31 - p)) & 1`. Key: `sw-{r}-{(p + spin[r]) % 32}` so that a rotation slides the same squares left and the ones falling off the left come back on the right. Role: on switches take the word's role from the word map; off switches `plain`. On switches carry `n: 'onRow{r}'`, with trace fields `onRow0..onRow3` (count of on switches per drawn row); add those four fields to the trace.
- Row labels: `text` key `row-{r}-label` at `x = 20`, `y = 179 + 40 * r`, text `Word ${[0,4,8,12][r]}`, `font-size 12`.
- Status lines (role `plain`, `font-size 13`): key `opname` at `(20, 340)` text from `kind` ("start", "add", "flip", "rotate", "after round", "add back"); key `done` at `(20, 370)` text `n`, `k: 'n'`, label key `done-label` at `(70, 370)` "operations done"; key `since` at `(20, 400)` text `sinceStart`, `k: 'sinceStart'`, label key `since-label` at `(70, 400)` "of 512 switches differ from the start".

**Captions** (templates; numbers from the step):

- start: `Starting state: four fixed numbers, eight from the key, counter ${state[12]}, three from the nonce.` gives "Starting state: four fixed numbers, eight from the key, counter 1, three from the nonce."
- add: `Operation ${n} of ${total}: add word ${from} to word ${to}. ${changed} switches changed.` gives "Operation 1 of 960: add word 4 to word 0. 4 switches changed."
- flip: `Operation ${n} of ${total}: flip word ${to} where word ${from} is on. ${changed} changed.` gives "Operation 2 of 960: flip word 12 where word 0 is on. 16 changed."
- rotate: `Operation ${n} of ${total}: rotate word ${to} left by ${by} places.` gives "Operation 3 of 960: rotate word 12 left by 16 places."
- round: `After round ${round}, ${n} operations: ${sinceStart} of 512 switches differ from the start.` gives "After round 1, 48 operations: 257 of 512 switches differ from the start."
- final: `Starting words added back. ${sinceStart} of 512 switches differ from the start.` gives "Starting words added back. 252 of 512 switches differ from the start."

**Check it yourself.** Label `Run a quarter round`. Fields `a`, `b`, `c`, `d`, labels "First number", "Second number", "Third number", "Fourth number", defaults `286331153`, `16909060`, `2609737539`, `19088743` (the RFC 8439 2.1.1 inputs in decimal). Each must match `/^\d{1,10}$/` and be at most 4294967295; otherwise return `Use four whole numbers from 0 to 4294967295.` Run `quarterRound([a, b, c, d])` and return `The quarter round turns ${a}, ${b}, ${c}, ${d} into ${out.join(', ')}.` With the defaults: "The quarter round turns 286331153, 16909060, 2609737539, 19088743 into 3928658676, 3407673550, 1166100270, 1484899515." (RFC 8439 2.1.1 output.)

**Claims.** `intro: ['chacha.state', 'chacha.quarter', 'chacha.rounds']`, `notes: ['chacha.picture', 'chacha.aes-timing', 'chacha.no-table']`.

```yaml
- id: chacha.state
  text: ChaCha20 is a second scrambler. It works on sixteen numbers of 32 switches each, 512 switches in all. Four are fixed, eight come from the key, one is a block counter and three are a nonce, a number used once per message. This is the real size.
  evidence: test
  pointer: tests/modes.test.ts

- id: chacha.quarter
  text: A quarter round takes four of the sixteen numbers and does twelve operations on them. Each is one of three things. Add one number to another, letting anything past 32 switches fall off. Flip a number's switches where another's are on. Rotate a number's switches to the left, so the ones that fall off the left come back on the right.
  evidence: test
  pointer: tests/modes.test.ts

- id: chacha.rounds
  text: Twenty rounds of four quarter rounds make 960 operations. Then each number has its starting value added back, and the sixteen results are 64 bytes of keystream for this counter.
  evidence: test
  pointer: tests/modes.test.ts

- id: chacha.picture
  text: The picture follows the first quarter round one operation at a time, then jumps to the end of round one and of round twenty. Each number is drawn highest switch first.
  evidence: test
  pointer: tests/modes.test.ts

- id: chacha.aes-timing
  text: The standard for ChaCha20 notes that many AES programs are open to timing attacks that work through the computer's memory cache.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8439#section-1

- id: chacha.no-table
  text: ChaCha20 has no table. Which numbers it touches, and how many operations it does, never depend on the key.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8439#section-4
```

Tests: `chacha.size` (state, sizes, word layout), `chacha.quarter` and `chacha.first-quarter` (quarter round), `chacha.ops` (960 ops of add, flip, rotate only, 16 final adds), `chacha.block`, `chacha.encrypt`, `chacha.openssl` (full size), and the failure case `chacha failure case` (one key switch changes about half the keystream).

---

## Scene 2: `modes-repeat`, "Same block in, same block out"

Export name `modesRepeat`. View `[470, 300]`.

**One idea.** Scrambling each 16-byte block on its own with the same key lets repeated content show through: equal blocks in give equal blocks out.

**Toy parameters.** None reduced: real AES-128 with the FIPS 197 key, real 16-byte blocks, a real 128-byte message (the picture above, ASCII `.` and `#`). Eight lines of sixteen characters are exactly eight blocks, so a line is a block.

**Trace.** In `trace()`:

```ts
const data = text(PICTURE_ROWS.join(''));
const rec: EcbStep[] = [];
const out = ecb(AES_KEY, data, (s) => rec.push(s));
```

Assert `repeatedBlocks(out) === 4`; throw otherwise. 9 steps: step 0 is before any block is scrambled; step `i` (1..8) has blocks `0..i-1` scrambled. Fields:

| Field | Source |
| --- | --- |
| `done` | number of blocks scrambled (0..8) |
| `line` | `done` (1-based line just scrambled; 0 on step 0) |
| `sameAs` | `rec[done - 1].sameAs + 1` (1-based earlier line with the same output, 0 if none; 0 on step 0) |
| `outputs` | `rec.slice(0, done).map((s) => s.output)` |
| `repeatsIn` | `repeatedBlocks(data)` = 4 |
| `repeatsOut` | `repeatedBlocks(outputs.flat())` |
| `groups` | for each scrambled line, a letter: `A` for the first distinct output, `B` for the next, ... (from `sameAs`) |

Values from this run: `sameAs` per line (1-based, 0 = new): `0, 0, 2, 1, 0, 0, 1, 1`. Groups: `A B B A C D A A`. `repeatsOut` by step: `0, 0, 0, 1, 2, 2, 2, 3, 4`. First switch of each output byte (1 = on), per output line:
line 1 `0000111110001011`, line 2 `1111100011000101`, line 3 same as line 2, line 4 same as line 1, line 5 `1000011000010010`, line 6 `0101010000110111`, lines 7 and 8 same as line 1.

**Draw.**

- Input picture: 128 `rect`s key `in-{row}-{col}` at `x = 20 + 11 * col`, `y = 40 + 22 * row`, `width 9`, `height 18`. Role `message` when the character is `#`, else `plain`.
- Label `in-label` at `(20, 28)`: "Message, one line per block".
- Output: for scrambled rows only, 16 `rect`s key `out-{row}-{col}` at `x = 240 + 11 * col`, same `y`, `width 9`, `height 18`. Each shows the first switch of output byte `col`: role `public` when on, `plain` when off. Unscrambled rows draw nothing.
- Label `out-label` at `(240, 28)`: "Sent, first switch of each byte".
- Group letters: for scrambled rows, `text` key `group-{row}` at `(424, 54 + 22 * row)`, text the letter, role `attacker` (this is what a listener sees). For rows whose `sameAs > 0`, also a `rect` key `rep-{row}` at `(418, 40 + 22 * row)` `width 22 height 18` role `attacker`, `n: 'repeatsOut'`.
- Count: `text` key `repeats` at `(20, 230)` text `repeatsOut`, `k: 'repeatsOut'`; label `repeats-label` at `(50, 230)` "sent blocks repeat an earlier one". `text` key `repeats-in` at `(20, 260)` text `repeatsIn`, `k: 'repeatsIn'`; label `repeats-in-label` at `(50, 260)` "message lines repeat an earlier one".
- Hex of each output block `real: true`: skip (no room); the note says only the first switch is drawn.

**Captions.**

- step 0: `Eight lines of sixteen characters, eight blocks. ${repeatsIn} lines repeat an earlier line.` gives "Eight lines of sixteen characters, eight blocks. 4 lines repeat an earlier line."
- `sameAs > 0`: `Line ${line} scrambles to the same block as line ${sameAs}.` gives "Line 3 scrambles to the same block as line 2."
- `sameAs === 0`: `Line ${line} scrambles to a block not seen before.` gives "Line 5 scrambles to a block not seen before."
- last step, append: `${repeatsOut} sent blocks repeat.` gives "Line 8 scrambles to the same block as line 1. 4 sent blocks repeat." (Two literals, each under 16 words.)

**Check it yourself.** Label `Compare two lines`. Fields `a` "First line" default `1`, `b` "Second line" default `4`. Each must be a whole number 1 to 8, else `Use line numbers from 1 to 8.` Compute the outputs with `ecb(AES_KEY, data)` once, take blocks `a-1` and `b-1`, `d = switchesDiffer(...)`. If the two input lines are equal: `Lines ${a} and ${b} are the same, and so are their scrambled blocks, all 128 switches.` Else: `Lines ${a} and ${b} differ, and their scrambled blocks differ in ${d} of 128 switches.` Defaults give "Lines 1 and 4 are the same, and so are their scrambled blocks, all 128 switches." Lines 1 and 5 give "Lines 1 and 5 differ, and their scrambled blocks differ in 63 of 128 switches." Lines 1 and 2 give 61.

**Claims.** `intro: ['modes.ecb.same', 'modes.ecb.picture']`, `notes: ['modes.ecb.drawn']`.

```yaml
- id: modes.ecb.same
  text: AES scrambles 16 bytes at a time. The plainest way to send a longer message is to cut it into 16-byte blocks and scramble each one alone with the same key. Then the same block in always gives the same block out.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.ecb.picture
  text: This message is a picture of eight lines of sixteen characters, so each line is one block. Four lines repeat an earlier line. After scrambling, four blocks repeat an earlier block, in the same places. A listener without the key still sees which lines match.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.ecb.drawn
  text: Each sent byte is drawn by its first switch only. The blocks are real AES with the key from the earlier scenes, and blocks that match here match in all 128 switches.
  evidence: test
  pointer: tests/modes.test.ts
```

Tests: `ecb.same` (equal blocks give equal blocks, matches OpenSSL `aes-128-ecb`), `ecb.picture` (4 repeated lines in, 4 repeated blocks out, `sameAs` list, and 0 repeats in counter mode).

---

## Scene 3: `modes-counter`, "Scrambling a counter instead"

Export name `modesCounter`. View `[470, 480]`.

**One idea.** Counter mode scrambles a counter and flips the message with the result; using the same counter twice with the same key lets a listener cancel the key out.

**Toy parameters.** None reduced: AES-128 with the FIPS 197 key, real 16-byte counter blocks (12 zero bytes of nonce, then a 4-byte counter starting at 1), two real 32-byte messages, two blocks each. The messages were chosen so they agree in 15 bytes; the count is computed, not assumed.

**Trace.** In `trace()`:

```ts
const rec: CtrStep[] = [];
const c1 = ctr(AES_KEY, counterBlock(1), text(M1), (s) => rec.push(s));
const c2 = ctr(AES_KEY, counterBlock(1), text(M2));
const both = xorBytes(c1, c2);
const guess = xorBytes(both, text(M2));
```

Assert `both` equals `xorBytes(text(M1), text(M2))` and `guess` equals `text(M1)`; throw otherwise. 8 steps, each with these fields (bytes as `number[32]`, unknown parts filled with 0 and marked by `known`):

| Field | Meaning |
| --- | --- |
| `phase` | `'setup' \| 'scramble' \| 'flip' \| 'second' \| 'cancel' \| 'guess'` |
| `counter` | counter number in use (1 or 2), from `rec[i].counter[15]` |
| `rowA`, `rowB`, `rowC`, `rowD` | the 32 bytes shown in each row (see below) |
| `knownA`..`knownD` | how many of the 32 bytes of that row are drawn (0, 16 or 32) |
| `ksOn` | on switches in the keystream block just made (72 for counter 1, 68 for counter 2) |
| `zeros` | bytes of `both` that are 0 (15) on `cancel` and `guess`, else 0 |
| `recovered` | `String.fromCharCode(...guess)` on `guess`, else `''` |

Rows by step (A = top, D = bottom):

| step | phase | A | B | C | D |
| --- | --- | --- | --- | --- | --- |
| 0 | setup | scrambled counters, none yet | message 1 | sent 1, none yet | empty |
| 1 | scramble | `rec[0].keystream` (bytes 1-16) | message 1 | none | empty |
| 2 | flip | same | message 1 | `rec[0].output` (bytes 1-16) | empty |
| 3 | scramble | + `rec[1].keystream` (bytes 17-32) | message 1 | bytes 1-16 | empty |
| 4 | flip | all 32 | message 1 | all 32 of `c1` | empty |
| 5 | second | all 32 | message 1 | `c1` | `c2` (sent 2) |
| 6 | cancel | `both` | empty | `c1` | `c2` |
| 7 | guess | `both` | `text(M2)` (the guess) | `guess` (message 1, recovered) | `c2` |

In steps 6 and 7 rows A, B and C change meaning; take each row's label and role from the table below, chosen by what the row holds at that step.

Values: keystream 1 `57127d4034b1bebfaef466b9c7726fc6` (72 switches on), keystream 2 `973f2ef34879e2027f1734303ff21f89` (68 on). `c1 = 1a77183414dcdb9fcf8046d7a81d01e6f5460e87201cc26d1373145d569e73a7`. `c2 = 1560142e5391cad7cbd40bd6a91716e6e3500e87201cc26d1373145d569e73a7`. `both = 0f170c1a474d114804544d01010a170016160000000000000000000000000000`: 15 zero bytes, at byte 16 and bytes 19 to 32.

**Draw.** Each row is 32 byte columns of 8 switches: `rect` key `{row}-{byte}-{sw}` (sw 1 to 8) at `x = 60 + 11 * byte`, `y = rowY + 9 * (sw - 1)`, `width 8`, `height 8`, `rowY` = 40, 150, 260, 370 for A, B, C, D. Draw only the first `known{Row}` bytes. On switches take the row role, off switches `plain`. Under rows holding text (message 1, the guess, the recovered message), a `text` key `{row}-char-{byte}` at `(60 + 11 * byte, rowY + 86)`, `font-size 10`, the character (space drawn as nothing). Row label `text` key `{row}-label` at `(20, rowY - 8)`; labels and roles:

| content | label | role |
| --- | --- | --- |
| keystream | `Counter ${counter} scrambled` | `secret` |
| message 1 | `Message 1` | `message` |
| `c1` | `Sent 1` | `public` |
| `c2` | `Sent 2, same counters` | `public` |
| `both` | `Sent 1 flipped by sent 2` | `attacker` |
| guess of message 2 | `A guess at message 2` | `attacker` |
| recovered | `Message 1, no key used` | `attacker` |

Byte numbers along the left: `text` key `{row}-start` at `(20, rowY + 40)`, text `1`, and `{row}-mid` at `(236, rowY + 80)` text `17` (below the row, clear of the label), `font-size 10`, only when the row has 32 bytes. Count lines: `text` key `zeros` at `(300, 470)` text `zeros`, `k: 'zeros'`, label `zeros-label` at `(330, 470)` "bytes all off", shown on `cancel` and `guess`. All-off byte columns in row A on those steps: a `rect` key `zero-{byte}` at `(60 + 11 * byte, 112)` `width 8 height 4` role `attacker`, `n: 'zeros'`.

Rows A and C hold up to 256 switch rects each; that is fine (the AES scenes draw similar counts).

**Captions.**

- setup: `Message 1, ${len} bytes. The counter starts at ${counter}.` Add a field `len` = `text(M1).length`. Gives "Message 1, 32 bytes. The counter starts at 1."
- scramble: `Counter ${counter} scrambled with AES. ${ksOn} of its 128 switches are on.` gives "Counter 1 scrambled with AES. 72 of its 128 switches are on."
- flip: `Message bytes flipped wherever scrambled counter ${counter} is on.` gives "Message bytes flipped wherever scrambled counter 1 is on."
- second: `Message 2 sent with the same key and the same counters.`
- cancel: `The listener flips the two sent messages together. ${zeros} of 32 bytes are all off.` gives "The listener flips the two sent messages together. 15 of 32 bytes are all off."
- guess: `A guess at message 2 reveals message 1: ${recovered}` gives "A guess at message 2 reveals message 1: Meet me at noon by the old mill."

**Check it yourself.** Label `Send both messages`. Fields `a` "Counter for message 1" default `1`, `b` "Counter for message 2" default `1`. Whole numbers 0 to 4294967294 (`/^\d{1,10}$/`), else `Use whole numbers from 0 to 4294967294.` Compute `c1 = ctr(AES_KEY, counterBlock(a), text(M1))`, `c2 = ctr(AES_KEY, counterBlock(b), text(M2))`, `target = xorBytes(text(M1), text(M2))`, `m` = bytes where `xorBytes(c1, c2)` equals `target`. Each message uses its counter and the next one, so counters one apart reuse a scrambled counter one block out of line. If `a === b`: `Same counters: the sent messages flipped together equal the messages flipped together in ${m} of 32 bytes.` (defaults give 32). Else if the two differ by 1: `Counter ${Math.max(a, b)} is used by both messages, one block apart. That block is exposed.` Else: `Different counters: the sent messages flipped together match the messages flipped together in ${m} of 32 bytes.` With counters 1 and 3 this gives 0 of 32 (also 0 for 1 and 5, and 1 and 1000000). Every literal is under 16 words; split at the full stop if a template grows.

**Claims.** `intro: ['modes.ctr.how', 'modes.ctr.chacha', 'modes.ctr.reuse', 'modes.ctr.reveal']`, `notes: ['modes.ctr.picture', 'modes.ctr.tls']`.

```yaml
- id: modes.ctr.how
  text: Counter mode does not scramble the message itself. It scrambles a counter, 1, then 2, and so on, and flips the message's switches wherever the scrambled counter has a switch on. Flipping again with the same scrambled counter gives the message back.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.ctr.chacha
  text: ChaCha20 is used the same way. Each 64-byte block of its keystream comes from the same key and nonce with a higher block counter, and is flipped into the message.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8439#section-2.4

- id: modes.ctr.reuse
  text: The same counter must never be used twice with the same key. Here two messages use the same key and counters. Flip the two sent messages together and the scrambled counters cancel. What is left is the two messages flipped together, with no key involved.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.ctr.reveal
  text: Where the two messages have the same character, the result is all off, so a listener sees that 15 of these 32 bytes match. Anyone who knows or guesses one message reads the other.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.ctr.picture
  text: Sent this way, the picture from the last scene has no repeated blocks, because each line is flipped with a different scrambled counter.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.ctr.tls
  text: TLS builds each record's nonce from a record number that goes up by one per record. If that number would wrap round, the connection must change keys or close.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8446#section-5.3
```

Tests: `ctr.vector` (NIST SP 800-38A F.5.1), `ctr.openssl`, `ctr.counter` (keystream is the scrambled counter, counter goes up by one), `ctr.reuse` (cancel, 15 zero bytes, guess reveals message 1), `ctr.reuse control` (different counters: no cancel), `ecb.picture` (0 repeats in counter mode).

---

## Scene 4: `modes-tamper`, "A tag that catches changes"

Export name `modesTamper`. View `[470, 560]`.

**One idea.** A tag computed from the sent bytes with a one-time secret key catches any change: flip one switch and the tag check fails, so nothing is unscrambled.

**Which tag.** Poly1305, the tag of ChaCha20-Poly1305. Its steps are add a block and multiply on a clock of 2 to the power 130 minus 5 positions, which the earlier chapter's clocks prepare the reader for and which draws as countable switches. AES-GCM's tag (GHASH) multiplies in a number system where adding is flipping switches; it is implemented and tested (`gcm.vector`, `gcm.openssl`, `gcm failure cases`) but not drawn. Say so in the note `modes.tag.ghash`.

**Toy parameters.** None reduced: RFC 8439 section 2.8.2 (key, nonce, 12 bytes of extra data, 114-byte message). Poly1305 reads 10 blocks: 1 of extra data, 8 of message (the last padded), 1 of lengths. The total is 130 switches, the tag 128.

**Trace.** In `trace()`:

```ts
const { ct, tag } = chachaPolySeal(AEAD_KEY, AEAD_NONCE, AEAD_PLAIN, AEAD_AAD);
const pk = polyKeyFor(AEAD_KEY, AEAD_NONCE);
const good: PolyStep[] = [];
const computed = poly1305(pk, macData(AEAD_AAD, ct), (p) => good.push(p));
const BYTE = 39, SWITCH = 1;               // byte 40, switch 1: bit 7
const bad = flipSwitch(ct, BYTE, 8 - SWITCH);
const forged: PolyStep[] = [];
const badTag = poly1305(pk, macData(AEAD_AAD, bad), (p) => forged.push(p));
```

Assert `sameBytes(computed, tag)`, `chachaPolyOpen(AEAD_KEY, AEAD_NONCE, ct, tag, AEAD_AAD)` equals `AEAD_PLAIN`, and `chachaPolyOpen(..., bad, tag, ...) === null`; throw otherwise. 20 steps:

| steps | phase | content |
| --- | --- | --- |
| 0 | `start` | total 0, no block read |
| 1-10 | `block` | `good[i - 1]` |
| 11 | `tag` | computed tag vs sent tag: match |
| 12-18 | `tamper-block` | `forged[3..9]` (the first block that differs is block 4; blocks 1-3 are equal and are skipped) |
| 19 | `tamper-tag` | `badTag` vs sent `tag` |

Fields:

| Field | Meaning |
| --- | --- |
| `phase` | as above |
| `blockNo` | 1-based block just read (0 on start, 10 on tag steps) |
| `blockKind` | `'extra data' \| 'message' \| 'lengths'` for `blockNo` 1, 2-9, 10 |
| `acc` | `after` of the step's PolyStep (`bigint`), 0n on start; on tag steps the last `after` |
| `accOn` | on switches in `acc` |
| `tampered` | true from step 12 |
| `tagNow` | `number[16]`: computed tag on tag steps, else empty |
| `sent` | `tag` (always) |
| `differ` | `switchesDiffer(tagNow, sent)` on tag steps, else 0 |
| `verdict` | `'opens'` on step 11, `'refused'` on step 19, else `''` |
| `flipByte`, `flipSwitchNo` | 40 and 1 (`BYTE + 1`, `SWITCH`), on every step |

Values from this run: `r = 0x0455e9a4057ab6080f47b42c052bac7b`, `s = 0xff53d53e7875932aebd9751073d6e10a` (both secret; from `polyKey(pk)`). Totals (`after`) in hex with on-switch counts: block 1 `1bb22680babc3dcdc0a0c9a383695c4a3` (60), block 2 `2c28892718bbf4b439094be1a6c562472` (59), block 3 `eac8e912bae4da39e51785abd7d75a22` (68), ..., block 10 `191b28b9252b8fd537f08943ee5350010` (59). Tag `1ae10b594f09e26a7e902ecbd0600691` (the RFC tag). Forged tag `5bef7e38ebec7cb8992415a13a68d45d`, differs in 63 of 128 switches.

**Draw.**

- Blocks, top left: 10 rows, row `b` (0..9) at `y = 40 + 18 * b`. 16 `rect`s key `blk-{b}-{j}` at `x = 20 + 11 * j`, `width 9`, `height 14`. Role: row 0 `public` (extra data), rows 1-8 `public` (sent message), row 9 `plain` (lengths); padding bytes (row 0 bytes 12-15, row 8 bytes 2-15) `plain`. On tamper steps the cell for byte 40 (row 3, `j = 7`) is `attacker`. Rows already read (`< blockNo`) get a `rect` key `read-{b}` at `(200, 40 + 18 * b)` `width 8 height 14` role `plain` and `n: 'blockNo'`. Label `text` key `blk-label-{b}` at `(214, 52 + 18 * b)`, `font-size 11`: "extra data", "message 1" ... "message 8", "lengths".
- Running total: label `acc-label` at `(20, 236)` "Running total, 130 switches". 130 `rect`s key `acc-{p}` at `x = 20 + 11 * (p % 26)`, `y = 246 + 11 * floor(p / 26)`, `width 9 height 9`, `p = 0` the highest switch (bit 129). On: `secret` (depends on the secret r), off: `plain`; on switches `n: 'accOn'`. Total in hex: `text` key `acc-hex` at `(20, 316)`, `real: true`, `font-size 10`.
- Tags: label `tag-label` at `(20, 346)` "Tag computed by the receiver", and `sent-label` at `(20, 436)` "Tag sent". Each tag is 128 `rect`s, 4 rows of 32: key `tag-{p}` / `sent-{p}` at `x = 20 + 11 * (p % 32)`, `y = 356 + 11 * floor(p / 32)` (computed) or `446 + ...` (sent), `width 9 height 9`, `p = 0` is bit 7 of byte 0 (byte order as sent). Sent tag: on `public`, off `plain`. Computed tag (only on tag steps): switches equal to the sent tag are `ok` when on and `plain` when off; switches that differ are `fail` and carry `n: 'differ'`.
- Outcome: `text` key `verdict` at `(20, 520)` text `verdict`, `k: 'verdict'`, role `ok` on step 11 and `fail` on step 19, with label `verdict-label` at `(90, 520)` "the message" on those steps. `text` key `differ` at `(20, 545)` text `differ`, `k: 'differ'`, label `differ-label` at `(60, 545)` "of 128 tag switches differ".

**Captions.**

- start: `Ten blocks to read: extra data, eight of message, the two lengths.`
- block: `Block ${blockNo}, ${blockKind}: added to the total, multiplied by r, wrapped round the clock.` gives "Block 1, extra data: added to the total, multiplied by r, wrapped round the clock."
- tag (match): `The tag matches the one sent in all 128 switches. The message opens.`
- tamper-block, first: `Switch ${flipSwitchNo} of byte ${flipByte} flipped. Blocks before ${blockNo} agree, block ${blockNo} differs.` gives "Switch 1 of byte 40 flipped. Blocks before 4 agree, block 4 differs."
- tamper-block, later: `Block ${blockNo}: the total keeps differing from the honest run.`
- tamper-tag: `The tag differs from the one sent in ${differ} of 128 switches. Refused, nothing unscrambled.` gives "The tag differs from the one sent in 63 of 128 switches. Refused, nothing unscrambled."

**Check it yourself.** Label `Change one switch`. Fields `byte` "Byte (1 to 114, 0 for none)" default `40`, `sw` "Switch (1 to 8)" default `1` (do not name a variable `switch`; it is a reserved word). Byte must be a whole number 0 to 114 and sw 1 to 8, else `Use a byte from 0 to 114 and a switch from 1 to 8.` If byte is 0: `No switch flipped. The tag matches and the message opens.` Else `bad = flipSwitch(ct, byte - 1, 8 - sw)`, `t = poly1305(pk, macData(AEAD_AAD, bad))`, `opened = chachaPolyOpen(AEAD_KEY, AEAD_NONCE, bad, tag, AEAD_AAD)`; return `Switch ${sw} of byte ${byte} flipped: ${switchesDiffer(t, tag)} of 128 tag switches differ. ${opened ? 'The message opens.' : 'Refused, nothing unscrambled.'}` Defaults give "Switch 1 of byte 40 flipped: 63 of 128 tag switches differ. Refused, nothing unscrambled." Byte 1 switch 1 gives 69; byte 41 switch 3 gives 68; byte 114 switch 8 gives 66.

**Claims.** `intro: ['modes.tag.change', 'modes.tag.tls', 'modes.tag.both', 'modes.tag.poly', 'modes.tag.key', 'modes.tag.tamper']`, `notes: ['modes.tag.ghash', 'modes.tag.drop']`.

```yaml
- id: modes.tag.change
  text: Scrambling hides a message but does not stop changes. Flip one switch of a message sent in counter mode and the same switch flips in what the receiver reads, with nothing else changed.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.tag.tls
  text: TLS 1.3 requires every implementation to support AES-128-GCM, and says they should also support ChaCha20-Poly1305.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8446#section-9.1

- id: modes.tag.both
  text: Both scramble in counter mode and add a tag, a 16-byte check value computed from what is sent. AES-GCM counts from the nonce followed by 2.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.tag.poly
  text: This scene shows Poly1305, the tag of ChaCha20-Poly1305. It reads 16 bytes at a time. For each block it adds the block, with one extra switch turned on after its last byte, to a running total, multiplies by a secret number r, and wraps round a clock of 2 to the power 130 minus 5 positions. A second secret number is added at the end, and 16 bytes of the result are the tag.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.tag.key
  text: The two secret numbers are new for every message, as long as the nonce is never reused. They are the first 32 bytes of ChaCha20 keystream with the counter at 0, and the message is scrambled from counter 1.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.tag.tamper
  text: This message has 912 switches. In our test, flipping any one of them gave a tag that did not match the one sent, and the receiver unscrambled nothing.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.tag.ghash
  text: The tag of AES-GCM, called GHASH, also adds each block and multiplies, but in a number system where adding means flipping switches. It is built and tested here but not drawn.
  evidence: test
  pointer: tests/modes.test.ts

- id: modes.tag.drop
  text: In TLS, a record whose tag does not match ends the connection.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8446#section-5.2
```

Tests: `ctr.malleable` (modes.tag.change), `poly.vector` and `poly.clock` (modes.tag.poly), `aead.vector` and `aead.openssl` (modes.tag.key: the RFC construction with counter 0 for the key and counter 1 for the message reproduces the RFC and OpenSSL output), `aead.tamper` (all 912 flips fail, `open` returns null), `aead failure cases` (extra data, tag, wrong key, OpenSSL refuses the same forgery), `gcm.vector`, `gcm.openssl`, `gcm failure cases` (modes.tag.ghash).

---

## Claim to evidence

Test names are the strings in `tests/modes.test.ts`, up to the colon.

| Claim | Evidence |
| --- | --- |
| `chacha.state` | `chacha.size` |
| `chacha.quarter` | `chacha.quarter`, `chacha.ops` |
| `chacha.rounds` | `chacha.ops`, `chacha.block` |
| `chacha.picture` | `chacha.first-quarter`, `chacha.ops` |
| `chacha.aes-timing` | RFC 8439 section 1 |
| `chacha.no-table` | RFC 8439 section 4 |
| `modes.ecb.same` | `ecb.same` |
| `modes.ecb.picture` | `ecb.picture` |
| `modes.ecb.drawn` | `ecb.picture` |
| `modes.ctr.how` | `ctr.counter`, `ctr.openssl` |
| `modes.ctr.chacha` | RFC 8439 section 2.4 (and `chacha.encrypt`) |
| `modes.ctr.reuse` | `ctr.reuse`, `ctr.reuse control` |
| `modes.ctr.reveal` | `ctr.reuse` |
| `modes.ctr.picture` | `ecb.picture` |
| `modes.ctr.tls` | RFC 8446 section 5.3 |
| `modes.tag.change` | `ctr.malleable` |
| `modes.tag.tls` | RFC 8446 section 9.1 |
| `modes.tag.both` | `gcm.vector` (GCM ciphertext equals AES counter mode from nonce and 2), `aead.vector` |
| `modes.tag.poly` | `poly.vector`, `poly.clock` |
| `modes.tag.key` | `aead.vector`, `aead.openssl` |
| `modes.tag.tamper` | `aead.tamper` |
| `modes.tag.ghash` | `gcm.vector`, `gcm.openssl`, `gcm failure cases` |
| `modes.tag.drop` | RFC 8446 section 5.2 |

## Citations checked

All fetched on 2026-12-06 and read for the sentence they support:

- RFC 8439 section 1 (text version grepped): "many AES implementations are vulnerable to cache-collision timing attacks". It does not mention tables, so the claim does not either.
- RFC 8439 section 4: ChaCha20 uses only additions, XORs and fixed rolls; offsets and operation counts do not depend on the key.
- RFC 8439 section 2.4 (text version grepped): the block function is called "with the same key and nonce, and with successively increasing block counter parameters", and the keystream is XORed with the plaintext.
- RFC 8446 section 5.3 (text version grepped): the sequence number "is incremented by one after reading or writing each record".
- RFC 8446 section 9.1: MUST implement TLS_AES_128_GCM_SHA256, SHOULD implement TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256. (Appendix B.4 also lists two AES-CCM suites; the claim does not say "only".)
- RFC 8446 section 5.3: per-record nonce is the 64-bit sequence number XORed with the write IV; a sequence number that would wrap forces a rekey or termination.
- RFC 8446 section 5.2: if decryption fails, the receiver MUST terminate the connection with `bad_record_mac`.

UNVERIFIED: none of the claims. NIST SP 800-38D could not be read as text (the PDF did not convert), so no claim cites it; the GCM structure is instead proven by `gcm.vector`, which checks that GCM's ciphertext equals AES counter mode from the nonce followed by 2.

## Benchmarks

None. Every number in the claims is a count proven by a test, so `scripts/bench/` is unchanged.

## Where the picture would mislead

- Scene 1 skips 948 of the 960 operations; the note `chacha.picture` says so.
- Scene 2 draws one switch of each scrambled byte; the note `modes.ecb.drawn` says so.
- Scene 3 messages were chosen to share an ending; the claim gives the measured count (15), not "most".
- Scene 4 draws Poly1305 only; `modes.tag.ghash` says AES-GCM's tag is different and not drawn.
