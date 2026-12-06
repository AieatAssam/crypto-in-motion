# Chapter spec: Putting it together

## Review fixes (current state)

Where this section and the scene blocks or claim blocks below differ, this section, `claims.yaml` and `src/scenes/together.ts` are authoritative. The text below was the original plan.

- **together-order.** The browser and server counters add each message's own bytes as the message is drawn (`clientSent`, `serverSent`). Every row has an arrowhead and a "from browser" or "from server" label. The shared record is one line under the rows, with its size from the trace. Claim `together.order.record` explains the difference: 657 bytes of messages plus 22 bytes of wrapping make the 679-byte record. Test: `RFC 8448: a record holds its messages plus 22 bytes of wrapping`.
- **together-schedule.** Columns moved so every value and label fits 480 px. Labels for the two "other uses" steps are `for other uses` and `for reconnecting`. The check takes any label the reader types (default `browser`) and reports the result. Claim `together.schedule.label` now says that most steps write a label, that early, handshake and main secret have none, and that a different label gives a different result. Test: `schedule: a different label gives a different result, ...`.
- **together-finished.** Byte 6 is changed with `flip()` from `src/crypto/fingerprints.ts` (lowest bit, as the tests do). Each hash and check value is labelled by party. The server's check value is `public` (sent). The browser's own value and both hashes are `plain`, labelled "its own" or "hash". Only the mismatch result uses `fail`. The check key is labelled as made from the server handshake secret, matching claim `together.finished.mac`. The 8-character note is drawn: short values are the first 4 bytes.
- **together-chain.** Two labelled rows: Alice's sending chain and Bob's receiving chain. A chain key shows its value only while it is live; older boxes say `deleted` and carry no value. Message keys appear only in the step that makes or uses them; the kept key appears only while held. The thief's outcomes use `attacker`; the earlier keys are drawn as `deleted key` with no value. The check is "Run the thief's copy forward"; its default is 2000 steps, capped there.
- **together-reply.** `header key` is renamed `public key sent with it`: it is the sender's new X25519 public key, not an encryption key. Words "four" and "five" come from the decrypted plaintexts in the trace. Thief outcomes are `attacker` ("opens", "locked out").
- **together-hybrid.** Bars are scaled from the trace byte counts. Each half is a plain box with its value as text beside it. The handshake secret stays on screen at the last step, next to "out of reach for the listener" (`attacker`). "as in scene 2" is now "from 'One secret, many keys'". The 8-character note is drawn.
- **Claims changed** (`claims.yaml`): `together.order.sequence`, `together.order.scrambled`, `together.order.note` (validity wording), `together.order.record` (new), `together.schedule.label`, `together.finished.mac` (key made from the server handshake secret), `together.finished.tamper` (one bit flipped), `together.finished.note`, `together.finished.key`, `together.chain.context`, `together.chain.step` (plain words, keyed fingerprint), `together.chain.back` (describes our test, not the picture), `together.chain.vectors`, `together.reply.dh`, `together.reply.heal` (bounded search), `together.hybrid.forward` (RFC 10024 section 1), `together.hybrid.std` (section 7.1), `together.hybrid.join` (narrowed to the handshake secret), `together.hybrid.quantum` (RFC 10024 section 6), `together.hybrid.half`, `together.moment`.
- **Tests added** to `tests/together.test.ts`: two (see above). The file now has 35 tests; the 33 original tests are unchanged.


Reference implementation: `src/crypto/kdf.ts` (HMAC-SHA256, HKDF), `src/crypto/tls.ts` (TLS 1.3 key schedule, Finished check, RFC 8448 run, X25519MLKEM768), `src/crypto/rfc8448.ts` (the typed RFC 8448 inputs), `src/crypto/ratchet.ts` (Signal Double Ratchet).
Tests: `tests/kdf.test.ts` (6), `tests/together.test.ts` (33). No benchmark file: every number below is a size or count proved by a test, not a measurement.

## Chapter file

Create `src/chapters/together.ts`:

```ts
import type { Chapter } from '../journey';
import { togetherOrder, togetherSchedule, togetherFinished, togetherChain, togetherReply, togetherHybrid } from '../scenes/together';

const chapter: Chapter = { id: 'together', order: 50, title: 'Putting it together', moment: 'together.moment', scenes: [togetherOrder, togetherSchedule, togetherFinished, togetherChain, togetherReply, togetherHybrid] };
export default chapter;
```

All six scenes live in `src/scenes/together.ts`. Order 50 places the chapter after scrambling (30) and before the quantum chapter (60). The hybrid scene uses ML-KEM before the quantum chapter explains it, so its intro claim says so in plain words (`together.hybrid.forward`).

The user brief listed five ideas. Idea 4 (the Double Ratchet) holds two separate ideas, a chain that only runs forward and a fresh key agreement on each reply. SCENE_RULES says one idea per scene, so it is split into two scenes (`together-chain`, `together-reply`).

## Shared rules for all six scenes

- Every value comes from `src/crypto`. Every trace field holding bytes is a **lowercase hex string**, never a `Uint8Array` (bytes do not survive `JSON.stringify` and `String()` and break `k` ties). Use `toHex` from `src/crypto/tls.ts`.
- "Short" means the first 4 bytes, 8 hex characters, with no ellipsis character in the trace field (draw `…` as a separate text element, or not at all). The full value is drawn only with `real: true`.
- Compute all traces at module load, like `src/scenes/mlkem.ts`. Measured cost on a laptop: `rfc8448()` 37 ms, the ratchet run 104 ms, the hybrid run 122 ms.
- In each `trace()`, assert the end result equals what the `src/crypto` function returns and throw if not (each scene lists what to assert).
- Roles: secrets and keys are `secret`; anything on the wire is `public`; the protected content (page data, chat text, scrambled records) is `message`; anything the thief or listener holds or computes is `attacker`; `ok`/`fail` only for outcomes of checks. No `noise` in this chapter.
- Draw byte counts as text tied with `k`. Do not draw one dot per byte (there are thousands).
- **Check outputs and captions:** the gate counts whitespace-separated tokens of a whole string literal, `${...}` parts and ternaries included, and fails at 16 or more. Build every output sentence from pieces under 16 tokens each, joined with `+`, the way `src/scenes/mlkem.ts` joins `grid + secret + errors`. Compute ternaries into a `const` first. Each check section below shows the split.

---

## Scene 1: `together-order`

**Title:** `Who sends what, in order`

**The one idea:** A TLS 1.3 connection is a fixed order of messages. Each piece of it is something an earlier chapter showed: key agreement, certificate, signature, closing check, then scrambled records.

**Toy parameters:** none. This is the real RFC 8448 section 3 connection at real size. The only reduction: message bodies are not drawn, only their names and sizes.

**Trace.** `const run = rfc8448()` from `src/crypto/tls.ts`. One step per entry of `run.sent` (12 steps). Step `i`:

| field | value |
| --- | --- |
| `i` | index 0..11 |
| `from` | `run.sent[i].from` (`'client'` or `'server'`) |
| `name` | `run.sent[i].name` |
| `bytes` | `run.sent[i].bytes` |
| `scrambled` | `run.sent[i].scrambled` |
| `recordBytes` | `run.sent[i].recordBytes` |
| `piece` | from the table below, looked up by `name` and `i` |
| `clientWire`, `serverWire` | bytes on the wire so far from each side: sum of `recordBytes` over distinct records (`recordIndex`, with -1 counted per message) sent by that side up to step `i` |

Assert in `trace()`: `run.shared === toHex(x25519(fromHex(clientPrivate), fromHex(run.serverShare)))` and the 12 names are in the order of the table.

Piece table (layout labels, not trace data; the scene may type these):

| `i` | name | piece | earlier chapter |
| --- | --- | --- | --- |
| 0 | ClientHello | `key share` | Agreeing on a secret |
| 1 | ServerHello | `key share` | Agreeing on a secret |
| 2 | EncryptedExtensions | `settings` | (none) |
| 3 | Certificate | `certificate` | Proving identity, Who chose the numbers |
| 4 | CertificateVerify | `signature` | Proving identity |
| 5 | Finished | `closing check` | this chapter, scene 3 |
| 6 | Finished | `closing check` | this chapter, scene 3 |
| 7 | NewSessionTicket | `ticket for next time` | (none) |
| 8, 9 | application data | `page data` | Scrambling the page |
| 10, 11 | closing alert | `goodbye` | (none) |

**What to draw** (view `[480, 440]`):
- Two column headings: `browser` at x 70, `server` at x 410, y 20, role `plain`.
- For every step `j <= i`, one row at y = 50 + 30·j:
  - an arrow `line` from the sender's column to the receiver's column, key `arrow-j`. Role `public` if `scrambled` is false, `message` if true.
  - text key `name-j`: the message name, centred at x 240, y - 6, role `plain`.
  - text key `bytes-j`: `${bytes} bytes`. On the current step only, put the raw number in its own text element with `k: 'bytes'`, and on earlier rows keep the text without `k`.
  - text key `piece-j`: the piece label, small, right of centre, role `plain`.
  - for scrambled rows, a text `scrambled`, and for clear rows a text `in the clear`, key `state-j`, so the colour meaning is also in words.
- Rows 2 to 5 share one record: draw a bracket `path` key `record-0` beside them once `i >= 5`, with text `one record of 679 bytes`. The number comes from `recordBytes` of step 5, `k: 'recordBytes'` on step 5.
- Bottom line, keys `cw`/`sw`: `browser has sent ${clientWire} bytes`, `server has sent ${serverWire} bytes`, `k` on the numbers.

**Captions** (each literal under 16 words; built from step values):
- step 0: `The browser sends ClientHello: 196 bytes, in the clear, carrying its key share.`
- step 3: `The server sends Certificate: 445 bytes, scrambled, inside a 679-byte record.`
- step 6: `The browser sends Finished: 36 bytes, in a 58-byte record. The handshake is done.`

**Check it yourself.** Label `Look up a message`. Field `n`, label `Message number, 1 to 12`, default `4`. Parse an integer; if not an integer from 1 to 12 return `Type a whole number from 1 to 12.` Otherwise with `s = run.sent[n - 1]`, `who = s.from === 'client' ? 'browser' : 'server'`, `how = s.scrambled ? 'scrambled' : 'in the clear'`, return
`` `${s.name}, sent by the ${who}: ${s.bytes} bytes, ` + `${how}, in a record of ${s.recordBytes} bytes.` ``
For the default this gives `CertificateVerify, sent by the server: 136 bytes, scrambled, in a record of 679 bytes.`

**Claims** (`intro: ['together.order.source', 'together.order.sequence', 'together.order.scrambled']`, `notes: ['together.order.sizes', 'together.order.note']`):

```yaml
- id: together.order.source
  text: The recording below is the example connection published in RFC 8448 for checking TLS 1.3 code. Its secret keys are published too, which is why we can show every value.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8448#section-3

- id: together.order.sequence
  text: The browser speaks first with one message. The server answers with five, and the browser ends the handshake with one more. In this recording the page data flows only after that.
  evidence: test
  pointer: tests/together.test.ts

- id: together.order.scrambled
  text: Everything after the server's first reply is scrambled with keys from the key agreement, including the certificate. The server's four scrambled messages travel together in one record of 679 bytes.
  evidence: test
  pointer: tests/together.test.ts

- id: together.order.sizes
  text: The browser's first message is 196 bytes and the server's first reply 90 bytes. The certificate is 445 bytes, the signature message 136 bytes, and each closing check 36 bytes.
  evidence: test
  pointer: tests/together.test.ts

- id: together.order.note
  text: This example sends a key share for X25519 only, 32 bytes long. Its certificate holds a 1024-bit RSA key, signs itself, and expired on 30 July 2026.
  evidence: test
  pointer: tests/together.test.ts
```

Tests (`together.order.note`: the key_share holds one X25519 entry; the certificate verifies with its own key): `RFC 8448: the message order and sizes in bytes, and the record each travelled in`; `RFC 8448: everything after ServerHello is scrambled, including the certificate`; `RFC 8448: every scrambled record opens with the computed keys and holds exactly the typed messages (AES-128-GCM by node:crypto)`; `RFC 8448: the CertificateVerify signature checks against the key in the Certificate (RSA-PSS by node:crypto)` (1024 bits, self-signed, valid until 30 July 2026); `RFC 8448: X25519 of each private key gives the key share in its hello, and both sides reach the same shared secret` (32-byte shares).

---

## Scene 2: `together-schedule`

**Title:** `One secret, many keys`

**The one idea:** The shared secret is stretched step by step into separate keys for each direction and each stage. Each step is a keyed hash with a label written in.

**Toy parameters:** none. Real RFC 8448 values, real sizes. The reduction is only on screen: each 32-byte value is drawn by its first 4 bytes.

**Trace.** `run.schedule.nodes` (22 entries, in the order made). One step per node (22 steps). Step `i`:

| field | value |
| --- | --- |
| `i` | 0..21 |
| `id`, `label`, `op`, `mixedIn`, `bytes`, `short`, `value` | from `run.schedule.nodes[i]` (`KeyNode` in `tls.ts`) |
| `parent` | `short` of the node named by `from[0]`, or `''` for `early` |
| `shown` | object `{ [id]: short }` of nodes 0..i |
| `made` | `i + 1` |

Assert in `trace()`: `run.schedule.value.handshake === toHex(hkdfExtract(fromHex(run.schedule.value.derived1), fromHex(run.shared)))` (`hkdfExtract` from `kdf.ts`), and `nodes.length === 22`.

`op`: `extract` means HKDF-Extract (an HMAC with the parent as salt and `mixedIn` as input). `expand` means HKDF-Expand-Label with `label` written in, and the hash of the messages named by `mixedIn` as context.

**What to draw** (view `[480, 560]`). Node positions (x, y of the value text; label text 13 above it, font 11):

| id | x | y | | id | x | y |
| --- | --- | --- | --- | --- | --- | --- |
| early | 20 | 40 | | derived2 | 20 | 290 |
| derived1 | 20 | 90 | | master | 20 | 340 |
| handshake | 20 | 140 | | sApTraffic | 120 | 390 |
| sHsTraffic | 120 | 190 | | sApKey | 230 | 390 |
| sHsKey | 230 | 190 | | sApIv | 320 | 390 |
| sHsIv | 320 | 190 | | cApTraffic | 120 | 440 |
| sFinishedKey | 400 | 190 | | cApKey | 230 | 440 |
| cHsTraffic | 120 | 240 | | cApIv | 320 | 440 |
| cHsKey | 230 | 240 | | expMaster | 120 | 490 |
| cHsIv | 320 | 240 | | resMaster | 230 | 490 |
| cFinishedKey | 400 | 240 | | resumption | 320 | 490 |

- For each node made so far: text key `v-${id}`, text `short`, role `secret`, `k: 'shown.<id>'`. Label text key `l-${id}` in plain words: early `start`, derived1/derived2 `step`, handshake `handshake secret`, master `main secret`, sHsTraffic `server handshake`, cHsTraffic `browser handshake`, sApTraffic `server page`, cApTraffic `browser page`, `*Key` `key`, `*Iv` `start value`, `*FinishedKey` `check key`, expMaster `for exporting`, resMaster `for resuming`, resumption `ticket key`.
- A `line` key `e-${id}` from parent to node, role `plain`.
- A `rect` key `cursor` around the current node, role `plain`.
- Inputs at the left edge, drawn from step 2 on: text key `in-shared` `shared secret` role `secret` beside `handshake`; and on traffic-secret steps a text key `in-hash` `hash of ${mixedIn}` role `public`.
- Bottom line (y 540): `real: true` text key `real`, `k: 'value'`, font 10: the full hex value of the current node.
- Counter text key `made`, `k: 'made'`: `${made} of 22 values`.

**Captions:**
- step 2: `Handshake secret 1dc826e9: the shared secret mixed into the step value 6f2615a1.`
- step 3: `Label c hs traffic and the hash of both hellos give browser handshake b3eddb12.`
- step 7: `The server handshake key is 3fce5160, 16 bytes, made from server handshake b67b7d69.`

(Templates: `Label ${label} and the hash of ${mixedIn} give ${name} ${short}.` for expand-with-messages steps; for extract steps `${name} ${short}: ${mixedIn} mixed into ${parent}.`; for key/iv/finished steps `The ${name} is ${short}, ${bytes} bytes, made from ${parentName} ${parent}.` Keep each literal under 16 words.)

**Check it yourself.** Label `Try a label`. Field `label`, label `Label`, default `c hs traffic`. Trim; if empty or over 40 characters or not plain ASCII letters, digits and spaces, return `Type a label of up to 40 letters, digits or spaces.` Otherwise compute `deriveSecret(fromHex(run.schedule.value.handshake), label, cat(run.messages.clientHello, run.messages.serverHello))` and return
`Label "${label}" turns handshake secret 1dc826e9 into ${toHex(result).slice(0, 8)}.` (build the `1dc826e9` from the trace, do not type it).
Default output: `Label "c hs traffic" turns handshake secret 1dc826e9 into b3eddb12.` With `s hs traffic`: `b67b7d69`.

**Claims** (`intro: ['together.schedule.tree', 'together.schedule.label', 'together.schedule.stages']`, `notes: ['together.schedule.rfc', 'together.schedule.short']`):

```yaml
- id: together.schedule.tree
  text: The 32-byte shared secret from the key agreement is stretched into 22 different values. Each direction of each stage gets its own key and starting value, and each side gets its own key for the closing check.
  evidence: test
  pointer: tests/together.test.ts

- id: together.schedule.label
  text: Each step is a keyed hash of the value above it, with a label such as "c hs traffic" and a hash of the messages so far written in. A different label gives an unrelated result.
  evidence: test
  pointer: tests/together.test.ts

- id: together.schedule.stages
  text: Handshake keys scramble the certificate and the signature. The keys for the page are made from a hash that includes the server's closing check, so they only exist once that check has been made.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8446#section-7.1

- id: together.schedule.rfc
  text: Every value drawn here equals the value printed in RFC 8448. We computed each one again from the shared secret and the messages, and opened every scrambled record of the connection with the keys we got.
  evidence: test
  pointer: tests/together.test.ts

- id: together.schedule.short
  text: Each value is drawn by its first 4 bytes. The real secrets are 32 bytes, the keys 16 bytes and the starting values 12 bytes.
  evidence: test
  pointer: tests/together.test.ts
```

Tests: `RFC 8448: one 32-byte shared secret becomes 22 different values: ...`; `RFC 8448: Expand-Label writes length, "tls13 " label and context into the info field exactly as the RFC shows`; `RFC 8448: client and server traffic secrets differ, so each direction and each stage has its own key`; `RFC 8448: the key schedule reproduces every secret, key and IV of section 3 from the shared secret and the messages`; `RFC 8448: every scrambled record opens with the computed keys ...`. The live check shows "a different label gives an unrelated result" on the reader's own input.

---

## Scene 3: `together-finished`

**Title:** `The closing check`

**The one idea:** Each side sends a keyed hash of everything said so far. Change one byte on the way and the two sides get different values, so the connection stops.

**Toy parameters:** none. Real RFC 8448 values. The changed byte is byte 6 of the 907-byte transcript (the first byte of the ClientHello random, `cb`), flipped to `ca`. Any byte works; the test flips each of the 907 in turn.

**Where the picture would mislead:** the scene holds the check key fixed and changes only the transcript, to show the check by itself. In a real connection a changed ClientHello or ServerHello also changes the handshake secrets, so the two sides' handshake keys differ and the server's scrambled record already fails to open before the Finished values are compared. The note `together.finished.note` says so.

**Trace.** With `run = rfc8448()`, `t = run.schedule.transcriptToVerify` (907 bytes: ClientHello, ServerHello, EncryptedExtensions, Certificate, CertificateVerify), `sk = fromHex(run.schedule.value.sHsTraffic)`:
- `good = finished(sk, t)` (from `tls.ts`; returns `{ key, hash, mac }` hex).
- `bad` = copy of `t` with `bad[6] ^= 1`; `forged = finished(sk, bad)`.

Assert `good.mac === toHex(run.schedule.serverFinished.slice(4))`.

Steps (8). Every step carries `transcriptBytes: 907`, `parts: [196, 90, 40, 445, 136]`, `position: 6`, plus:

| step | `phase` | other fields |
| --- | --- | --- |
| 0 | `messages` | none |
| 1 | `hash` | `hash: good.hash.slice(0, 8)` (`edb7725f`) |
| 2 | `key` | `key: good.key.slice(0, 8)` (`008d3b66`) |
| 3 | `send` | `serverMac: good.mac.slice(0, 8)` (`9b9b141d`) |
| 4 | `compare` | `browserMac: good.mac.slice(0, 8)`, `match: true` |
| 5 | `tamper` | `before: 'cb'`, `after: 'ca'` (from `t[6]`, `bad[6]`) |
| 6 | `rehash` | `serverHash: forged.hash.slice(0, 8)` (`a08ecb94`), `browserHash: good.hash.slice(0, 8)` |
| 7 | `result` | `serverMac: forged.mac.slice(0, 8)` (`554918df`), `browserMac: good.mac.slice(0, 8)` (`9b9b141d`), `match: false` |

Story for steps 5 to 7: the two sides' records of the conversation differ in one byte. The server's check value is computed over its record, the browser's over its own; they differ. Do not say a listener changed it on the way (see the note above).

**What to draw** (view `[480, 360]`):
- Five bars (keys `part-0`..`part-4`), widths proportional to `parts` (scale 440/907 px per byte), role `public`, with name labels and byte counts (`k: 'parts.N'`).
- `transcriptBytes` text `k: 'transcriptBytes'`.
- Steps 1+: hash text `k: 'hash'` role `plain`; steps 2+: key text `k: 'key'` role `secret`, labelled `check key, from the server handshake secret`.
- Steps 3+: two values side by side, `server's value` and `browser's value`, role `public`, `k` on `serverMac`/`browserMac`.
- Step 4: a text `match` role `ok`. Step 7: a text `no match: connection ends` role `fail`.
- Steps 5+: a tick mark `rect` key `pos` at byte 6 of the first bar, role `attacker`, with text `${before} became ${after}` (`k` on `before` and `after` in separate elements).
- `real: true` full 32-byte hex of the values under the short ones.

**Captions:**
- step 1: `Both sides hash all 907 bytes said so far. The hash starts edb7725f.`
- step 3: `The server sends check value 9b9b141d, made with a key only both sides hold.`
- step 7: `One byte differs: the server's value is 554918df, the browser expects 9b9b141d.`

**Check it yourself.** Label `Change one byte`. Fields: `pos`, label `Byte position, 0 to 906`, default `6`; `val`, label `New value, 0 to 255`, default `202`. Validate integers in range, else return `Type a position from 0 to 906 and a value from 0 to 255.` Then set `copy[pos] = val`, compute `finished(sk, copy).mac.slice(0, 8)`. If `val === t[pos]` return `` `Byte ${pos} is already ${hex}. ` + `The value is ${mac}, which matches. The check passes.` `` Otherwise return `` `Byte ${pos} changed from ${oldHex} to ${newHex}. ` + `The value is ${mac}, not ${goodMac}. The check fails.` ``
Default output: `Byte 6 changed from cb to ca. The value is 554918df, not 9b9b141d. The check fails.`

**Claims** (`intro: ['together.finished.mac', 'together.finished.tamper', 'together.finished.abort']`, `notes: ['together.finished.note', 'together.finished.key', 'together.finished.order']`):

```yaml
- id: together.finished.mac
  text: The server hashes every handshake message so far, 907 bytes here, and computes an HMAC of the hash with a key made from the shared secret. That 32-byte value is its closing check.
  evidence: test
  pointer: tests/together.test.ts

- id: together.finished.tamper
  text: We changed each of those 907 bytes in turn, and every change gave a different value.
  evidence: test
  pointer: tests/together.test.ts

- id: together.finished.abort
  text: A side whose own value differs from the one it received must end the connection.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8446#section-4.4.4

- id: together.finished.note
  text: The picture keeps the check key fixed to show the check by itself. In a real connection a changed early message also changes the handshake keys, so the scrambled messages fail to open before the check is reached.
  evidence: test
  pointer: tests/together.test.ts

- id: together.finished.key
  text: Someone who changes a message on the way can hash the changed messages, but cannot make the matching value without the key. In our test a guessed key gave a different value.
  evidence: test
  pointer: tests/together.test.ts

- id: together.finished.order
  text: The browser's own check also covers the server's check message, and uses a different key.
  evidence: test
  pointer: tests/together.test.ts
```

Tests: `RFC 8448: both Finished values match the RFC, and match an HMAC computed by node:crypto`; `Finished: changing any one byte of any handshake message before it changes the check value`; `Finished: a listener who changed the ServerHello and recomputed the hash still lacks the key, so a guessed key gives a different value`; `Finished: the client check covers the server Finished too, and uses a different key from the server check`; `Finished: in a real connection a changed ClientHello also changes the handshake keys, so the first scrambled record fails to open`.

---

## Scenes 4 and 5: the Double Ratchet, shared run

Primary source: The Double Ratchet Algorithm, Revision 4, 2025-11-04, Trevor Perrin (editor), Moxie Marlinspike, Rolfe Schmidt, https://signal.org/docs/specifications/doubleratchet/ . **There are no official test vectors**; the tests check the properties the specification states (forward security in section 2.1, out-of-order handling in section 2.6 and 3.5, break-in recovery in section 2.1 and 2.3) and check the recommended building blocks against `node:crypto`.

Choices made where the specification leaves them to the application (state these if asked; they are in `ratchet.ts`):
- KDF_RK: HKDF-SHA256, salt = root key, input = X25519 output, info = ASCII `crypto-in-motion ratchet`, 64 bytes, first 32 the new root key, last 32 the new chain key.
- KDF_CK: HMAC-SHA256 keyed with the chain key, input byte `0x01` gives the message key, byte `0x02` the next chain key (as the specification recommends).
- ENCRYPT: HKDF-SHA256 with 32 zero bytes as salt, the message key as input, info `crypto-in-motion message`, 80 bytes split 32 (AES-256 key), 32 (HMAC key), 16 (CBC starting block); AES-256-CBC with PKCS#7; HMAC-SHA256 over associated data then ciphertext, full 32 bytes appended.
- Header: ratchet public key (32 bytes), previous chain length and message number (4 bytes each, big-endian). MAX_SKIP 1000.
- Key pairs: `seededKeys(label)` gives X25519 private keys SHA-256(`${label} ${counter}`), so the run is the same every time. Real use draws them at random.

Not covered: Revision 4 also defines a Sparse Post-Quantum Ratchet and a "Triple Ratchet" that combines it with this one (sections 5 and 6). Header encryption (section 4) is not used.

**The shared run** (compute once in `src/scenes/together.ts`):

```ts
const enc = new TextEncoder();
const AD = enc.encode('alice and bob');
const SK = sha256(enc.encode('shared secret from the first key agreement'));
const aliceKeys = seededKeys('alice'), bobKeys = seededKeys('bob');
const bobFirst = bobKeys();
const bob = initBob(SK, bobFirst);
const alice = initAlice(SK, bobFirst.pub, aliceKeys(), recordAlice);
// Alice sends 'one', 'two', 'three'. Bob receives them in the order one, three, two.
// Bob sends 'four'; Alice receives it. Alice sends 'five'; Bob receives it.
```

Pass a `record` callback to every `ratchetEncrypt` / `ratchetDecrypt` / `initAlice` call and keep the events (`RatchetEvent` in `ratchet.ts`, all values hex). The values this run produces (first 4 bytes):

| event | values |
| --- | --- |
| Alice init, root | X25519 out `044cd393`, root `132b51aa`, chain `5736d72a`, Alice key `0fbf32ef`, Bob key `711362be` |
| Alice sends 0, 1, 2 | chain `093cf389` `ec8d2440` `9fd15f76`; message keys `c0defcb5` `57ace64f` `ca5cfcff` |
| Bob receives 0 | first: root receive (`044cd393`, `132b51aa`, chain `5736d72a`), root send (new Bob key `948ea965`, X25519 `b76f206e`, root `047d3012`, chain `b9dc0a70`); then chain n 0, key `c0defcb5` |
| Bob receives 2 | skip n 1 key `57ace64f` (stored); chain n 2 key `ca5cfcff` |
| Bob receives 1 | used-skipped n 1 key `57ace64f` (deleted) |
| Bob sends 'four' | chain `6a7f3930`, key `25ad366a`, header key `948ea965` |
| Alice receives 'four' | root receive: X25519 `b76f206e`, root `047d3012`, chain `b9dc0a70`; root send: new Alice key `d69a3ebb`, X25519 `02da0b47`, root `22b996ea`, chain `f0269257`; chain n 0 key `25ad366a` |
| Alice sends 'five' | chain `0cf351c7`, key `5384e53f`, header key `d69a3ebb` |
| Bob receives 'five' | root receive `02da0b47` ...; chain n 0 key `5384e53f` |

Each sealed message here is 48 bytes (16 of ciphertext and a 32-byte check value).

---

## Scene 4: `together-chain`

**Title:** `A chain that only turns forward`

**The one idea:** Each message key is made from the chain key before it, and the old chain key is thrown away. Someone who steals today's chain key can go forward but not back.

**Toy parameters:** none; real HMAC-SHA256 and 32-byte keys, drawn by their first 4 bytes. Three messages instead of a long conversation.

**Trace** (8 steps), from the shared run's events. Fields on every step: `phase`, `chain` (current chain key short), `keys` (object `{0?: short, 1?: short, 2?: short}` of message keys known so far on that side), `held` (number of stored skipped keys), `opened` (list of message numbers opened so far, as a string like `0 2 1`).

| step | phase | content |
| --- | --- | --- |
| 0 | `start` | `chain: '5736d72a'` (Alice's sending chain; Bob reaches the same value on his side) |
| 1-3 | `send` | `n`, `chain` (new chain key), `mk` from Alice's send events n 0, 1, 2 |
| 4 | `receive` | Bob, n 0: `mk: 'c0defcb5'`, `opened: '0'` |
| 5 | `skip` | Bob gets n 2 first: `skipped: '57ace64f'` (n 1), `mk: 'ca5cfcff'`, `held: 1`, `opened: '0 2'` |
| 6 | `late` | n 1 arrives: `mk: '57ace64f'`, `held: 0`, `opened: '0 2 1'` |
| 7 | `steal` | `stolen: '9fd15f76'` (Bob's chain key now, `toHex(bob.CKr)` after step 6), `next: 'a71956ff'` (message key from `kdfCk(bob.CKr)`), `earlier: ['c0defcb5', '57ace64f', 'ca5cfcff']` |

Assert: step 7's `next` equals `toHex(kdfCk(bob.CKr)[1]).slice(0, 8)` and each event's `mk` equals the key Bob used.

**What to draw** (view `[480, 380]`):
- A row of chain-key boxes left to right (keys `ck-0`..`ck-3`), role `secret`, `k` on the chain values; an arrow between each labelled `HMAC with byte 2`.
- Under each, a message-key box (keys `mk-0`..`mk-2`), role `secret`, arrow labelled `HMAC with byte 1`.
- Thrown-away chain keys: once a newer chain key exists, redraw the older box hollow with text `deleted` (role `plain`). This is the only visual change; the value text stays for reference.
- Three envelope rects (keys `msg-0`..`msg-2`) role `message`, text `one`, `two`, `three`, moving to Bob's side in the order 0, 2, 1. Step 5 draws a `held` box with the stored key and text `kept for message 1` (role `secret`, `n: 'held'` on it).
- Step 7: a thief marker (text `thief has ${stolen}`, role `attacker`), an arrow forward to `next` (role `attacker`, text `can make`), and backward arrows to the three earlier keys drawn dashed with text `cannot go back` (role `fail`).
- `real: true`: full 32-byte hex of the current chain key at the bottom.

**Captions:**
- step 1: `Chain key 5736d72a gives message key c0defcb5 for message one, then is deleted.`
- step 5: `Message three arrives before two. Bob makes key 57ace64f for two and keeps it.`
- step 7: `A thief with chain key 9fd15f76 makes a71956ff next. No known way gives earlier keys.`

**Check it yourself.** Label `Steal and run forward`. Field `steps`, label `Steps forward, 1 to 2000`, default `2000`. Validate, else `Type a whole number from 1 to 2000.` From Bob's chain key after step 6, apply `kdfCk` `steps` times; collect message keys; count how many of the three earlier keys appear. Return
`` `${steps} steps forward made ${steps} new keys. ` + `Earlier keys found among them: ${found} of 3.` ``
(Always 0; the test runs the same 2000 steps.) Cap at 2000 so it stays fast (about 4000 HMACs).

**Claims** (`intro: ['together.chain.context', 'together.chain.step', 'together.chain.back']`, `notes: ['together.chain.order', 'together.chain.vectors']`):

```yaml
- id: together.chain.context
  text: The Signal Double Ratchet, used by chat apps, gives every message its own key. Each key can be deleted once its message is sent or opened.
  evidence: citation
  pointer: https://signal.org/docs/specifications/doubleratchet/#symmetric-key-ratchet

- id: together.chain.step
  text: Each step takes two HMACs of the chain key. With the byte 1 written in it gives this message's key, and with the byte 2 the next chain key. The old chain key is then deleted.
  evidence: test
  pointer: tests/together.test.ts

- id: together.chain.back
  text: A thief who copies a chain key can run the chain forward, but going back would mean undoing an HMAC. In our test, 2000 steps forward from a copied key gave none of the earlier message keys.
  evidence: test
  pointer: tests/together.test.ts

- id: together.chain.order
  text: Each message carries its number. A message that arrives early is still opened, and the keys for the ones it skipped are kept until they arrive. Each key opens one message and is then deleted.
  evidence: test
  pointer: tests/together.test.ts

- id: together.chain.vectors
  text: The specification publishes no official test values. Our version follows its recommended choices and is checked against the properties it states, and its HMAC, HKDF and AES against Node's own.
  evidence: test
  pointer: tests/together.test.ts
```

Tests: `ratchet: KDF_CK is HMAC of byte 2 ...`; `ratchet: from a captured chain key, the chain only runs forward: 2000 steps on, no earlier message key appears, and the state holds none`; `ratchet: two parties exchange messages both ways, with messages arriving out of order ...`; `ratchet: messages left behind in an old chain are kept when a new chain starts (the previous-chain-length path)`; `ratchet: after each message opened, the receiving chain key is replaced by the next one`; `ratchet: each message key opens one message only; a replayed message fails and leaves the state unchanged`; `ratchet: ENCRYPT matches node:crypto ...`; `kdf.test.ts` HMAC/HKDF tests.

---

## Scene 5: `together-reply`

**Title:** `A fresh key agreement on every reply`

**The one idea:** Each reply carries a new X25519 public key, and the result of a fresh key agreement is mixed into a root key that starts the next chains. A thief who copied the state is locked out once the owner makes a new key pair.

**Toy parameters:** none; real X25519 and HKDF from the shared run. Shown are two replies, not a long conversation.

**Trace** (7 steps) from the shared run's events. Also, before Alice receives 'four', take `stolen = { ...alice, skipped: new Map(alice.skipped) }` (a copy of her whole state, holding her private key with public key `0fbf32ef`).

| step | phase | fields |
| --- | --- | --- |
| 0 | `start` | `root: '132b51aa'`, `alicePub: '0fbf32ef'`, `bobPub: '711362be'` |
| 1 | `bobNew` | Bob's root-send event: `bobPub: '948ea965'`, `dh: 'b76f206e'`, `root: '047d3012'`, `chain: 'b9dc0a70'` |
| 2 | `bobSends` | `mk: '25ad366a'`, `headerKey: '948ea965'` |
| 3 | `aliceReceives` | Alice's root-receive event: `dh: 'b76f206e'`, `chain: 'b9dc0a70'`, `mk: '25ad366a'` |
| 4 | `aliceNew` | Alice's root-send event: `alicePub: 'd69a3ebb'`, `dh: '02da0b47'`, `root: '22b996ea'`, `chain: 'f0269257'` |
| 5 | `aliceSends` | `mk: '5384e53f'`, `headerKey: 'd69a3ebb'` |
| 6 | `thief` | `thiefDh: toHex(x25519(stolen.DHs.priv, fromHex(e.theirPub))).slice(0, 8)` where `e` is Alice's root-receive event (its `theirPub` is Bob's new public key in full) (`b76f206e`), `thiefOpens: '25ad366a'`, `thiefMisses: '5384e53f'`, `reachable: false` |

Assert in `trace()`: `thiefDh` equals step 1's `dh` (the thief can redo that agreement), and `x25519(stolen.DHs.priv, aliceNewPub)` differs from step 4's `dh` (the thief cannot redo Alice's new one; the scene computes it to show the mismatch).

**What to draw** (view `[480, 400]`):
- Two columns, Alice and Bob. Their current public keys as text, role `public`, `k` on `alicePub`/`bobPub`. Private keys as small hollow boxes labelled `private`, role `secret`, no value shown.
- Centre: a root-key box, role `secret`, `k: 'root'`, labelled `root key`.
- Steps 1 and 4: an arrow from both columns into a `dh` box (role `secret`, `k: 'dh'`, labelled `fresh key agreement`), then into the root, then out to a new `chain` box (`k: 'chain'`).
- Steps 2 and 5: an envelope (role `message`, text `four` / `five`) crossing with the header key written on it (role `public`, `k: 'headerKey'`).
- Step 6: a thief box (role `attacker`) holding `copy of Alice's state`; a solid arrow to `four` labelled `opens` (role `attacker`) and a dashed arrow to `five` labelled `locked out` (role `fail`). Plain-word text next to each.
- `real: true`: the full 32-byte value of the current `dh` or `mk`.

**Captions:**
- step 1: `Bob makes a new key pair, public part 948ea965, and agrees b76f206e with Alice.`
- step 4: `Alice makes new key pair d69a3ebb. Fresh result 02da0b47 starts her new chain.`
- step 6: `The thief's copy opens four, not five: Alice's new private key was never copied.`

**Check it yourself.** Label `Send a reply`. Field `text`, label `Bob's reply`, default `four`. Trim; if empty or over 40 characters return `Type a reply of up to 40 characters.` Re-run the shared run from scratch up to Alice having received 'four' and sent 'five' (fresh states, same seeds), then have Bob receive 'five' and send the reader's text, recording events. Return
`` `Bob's reply is sealed into ${ciphertext.length} bytes ` + `with a new public key ${pub8} and message key ${mk8}.` ``
Default output: `Bob's reply is sealed into 48 bytes with a new public key bd80abd7 and message key 8fd34daf.`

**Claims** (`intro: ['together.reply.dh', 'together.reply.heal']`, `notes: ['together.reply.limit']`):

```yaml
- id: together.reply.dh
  text: Each reply carries a new X25519 public key. The receiver does a fresh key agreement with it, mixes the result into a root key, and starts new chains in both directions.
  evidence: test
  pointer: tests/together.test.ts

- id: together.reply.heal
  text: In our test a thief who copied Alice's whole state could open Bob's next reply. Once Alice made her next key pair, none of the new keys could be made from the copy, because her new private key was never in it.
  evidence: test
  pointer: tests/together.test.ts

- id: together.reply.limit
  text: This only locks out a thief who copied the state and then watches. Someone who keeps sitting between the two and swapping in their own keys can keep reading.
  evidence: citation
  pointer: https://signal.org/docs/specifications/doubleratchet/#recovery-from-compromise
```

Tests: `ratchet: two parties exchange messages both ways ...` (header key changes between chains, `pn` = 3); `ratchet: KDF_CK ...; KDF_RK is HKDF split 32 and 32`; `ratchet: a captured state opens the next reply, but after the owner's own DH step none of the new keys can be derived from it` (the thief tries every captured private key with every public key seen, three rounds of root keys, 20 message keys per chain); `ratchet: seeded key pairs are real X25519 key pairs (public key checked by node:crypto)`.

---

## Scene 6: `together-hybrid`

**Title:** `Two key agreements side by side`

**The one idea:** Today's browsers run X25519 and ML-KEM-768 at once. Both results are joined and go into the key schedule where the X25519 result went before.

**Toy parameters:** none. Real X25519MLKEM768 at real size, from fixed seeds. Shares are drawn as bars to scale; only 4 bytes of each value are printed.

**Status of the standard.** draft-ietf-tls-ecdhe-mlkem (last version -05) was published as **RFC 10024** in August 2026, Standards Track, "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3", code point 4588, `Recommended: Y`. It builds on RFC 9954 ("Hybrid Key Exchange in TLS 1.3", July 2026). Cite RFC 10024, not the draft.

**Verification status: UNVERIFIED as a whole.** Neither RFC 10024 nor draft -05 contains test vectors, and `@noble/post-quantum`'s `hybrid` module offers `ml_kem768_x25519` with a SHA3-256 combiner (an X-Wing-style construction), which is a different construction from the TLS one (plain concatenation fed to the TLS key schedule). So no independent implementation of the joined secret was available. What is verified: the ML-KEM-768 half byte for byte against `@noble/post-quantum`'s `ml_kem768` (key, ciphertext, shared secret), the X25519 half against `node:crypto`, the order (ML-KEM first) and sizes against RFC 10024 sections 4.1 to 4.3.

**Trace.** Seeds: `s = (l) => sha256(new TextEncoder().encode(l))`.
```ts
const client = hybridClient(s('hybrid d'), s('hybrid z'), s('hybrid client x25519'));
const server = hybridServer(client.share, s('hybrid m'), s('hybrid server x25519'));
const done = hybridClientFinish(client, server.share);
const hs = keySchedule(server.secret, run.messages).value.handshake;
```
Assert `toHex(done.secret) === toHex(server.secret)`.

Steps (5). Every step carries `clientBytes: 1216`, `clientKem: 1184`, `clientX: 32`, `serverBytes: 1120`, `serverKem: 1088`, `serverX: 32` (all from `.length` of the slices, not typed), plus:

| step | phase | fields |
| --- | --- | --- |
| 0 | `browserShare` | `ek: 'd5d85984'`, `xPub: 'dd6eb048'` |
| 1 | `serverShare` | `ct: '5ba57ddd'`, `sPub: '4f9fa91d'`, `kem: '2fc7a036'`, `ecdh: 'e77a6823'` (server side) |
| 2 | `browserOpens` | `kem`, `ecdh` from `done`, `agree: true` |
| 3 | `join` | `joined: 64`, `first: kem short`, `second: ecdh short`, `handshake: '2de8a523'` |
| 4 | `quantum` | `known: 'e77a6823'` (the X25519 half a quantum listener could find), `unknown: 32`, `reachable: false` |

**What to draw** (view `[480, 360]`):
- Browser's share as one bar, 1216 bytes at 0.36 px per byte, split into an ML-KEM part (1184) and an X25519 part (32), each labelled with its byte count (`k: 'clientKem'`, `k: 'clientX'`), role `public`. The X25519 part is about 12 px wide; that thinness is the point.
- Server's share bar, 1120 bytes split 1088 and 32, the same way.
- Steps 1+: two 32-byte result boxes on each side, role `secret`, labelled `ML-KEM half` and `X25519 half`, `k` on `kem`/`ecdh`.
- Step 2: `same on both sides` text, role `ok`.
- Step 3: the two halves slide together into one 64-byte box (`k: 'joined'`, ML-KEM first), an arrow into `handshake secret` (`k: 'handshake'`), labelled `key schedule, as in scene 2`.
- Step 4: a listener box (role `attacker`) holding the X25519 half; the ML-KEM half drawn hollow with `unknown` (role `fail`), and text `handshake secret out of reach`.
- `real: true`: full hex of the current half or of the joined value (128 hex characters; use two lines).

**Captions:**
- step 0: `The browser sends 1216 bytes: a 1184-byte ML-KEM key, then a 32-byte X25519 key.`
- step 1: `The server answers with 1120 bytes and gets two halves, 2fc7a036 and e77a6823.`
- step 4: `A quantum listener could find the X25519 half. No known method finds the ML-KEM half.`

**Check it yourself.** Label `Run both`. Field `seed`, label `Any word`, default `hello`. Trim, cap at 40 characters, empty gives `Type a word first.` Run `hybridClient`, `hybridServer`, `hybridClientFinish` with `s(seed + ' d')`, `s(seed + ' z')`, `s(seed + ' m')`, `s(seed + ' client')`, `s(seed + ' server')`. Wrap in try/catch and return the error message as `Could not run: ${message}.` Return
`` `ML-KEM half ${kem8}, X25519 half ${ecdh8}. ` + `Joined: ${joined} bytes. Both sides agree: ${agreeWord}.` `` with `agreeWord = agree ? 'yes' : 'no'` computed first and `joined` the length of the secret.
Takes about 120 ms.

**Claims** (`intro: ['together.hybrid.forward', 'together.hybrid.std', 'together.hybrid.shares', 'together.hybrid.join']`, `notes: ['together.hybrid.either', 'together.hybrid.quantum', 'together.hybrid.half', 'together.hybrid.checked']`):

```yaml
- id: together.hybrid.forward
  text: ML-KEM is a key agreement designed to withstand attacks by quantum computers. This scene shows how it is used next to X25519. The chapter after this one shows how it works.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc10024#section-1

- id: together.hybrid.std
  text: Running X25519 and ML-KEM-768 side by side is called X25519MLKEM768. It was published as RFC 10024 in August 2026 and is marked as recommended for TLS.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc10024#section-7.1

- id: together.hybrid.shares
  text: The browser sends an ML-KEM-768 public key of 1184 bytes followed by an X25519 public key of 32 bytes, 1216 bytes in all. The server answers with a 1088-byte ML-KEM ciphertext and its own 32-byte X25519 key.
  evidence: test
  pointer: tests/together.test.ts

- id: together.hybrid.join
  text: Each side ends with two 32-byte results, the ML-KEM one first. Joined, the 64 bytes go into the key schedule where the X25519 result went before. Changing either half changes every key after it.
  evidence: test
  pointer: tests/together.test.ts

- id: together.hybrid.either
  text: The aim is a shared secret that stays safe as long as at least one of the two methods is unbroken.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc9954#section-6

- id: together.hybrid.quantum
  text: X25519 is the method a large enough quantum computer would break. ML-KEM is designed to withstand one.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc10024#section-1

- id: together.hybrid.half
  text: In our test, knowing the X25519 half exactly, as a quantum computer could, still left a 32-byte unknown and a different handshake secret.
  evidence: test
  pointer: tests/together.test.ts

- id: together.hybrid.checked
  text: There are no official test values for the joined secret. Each half is checked byte for byte against established libraries, and the order and sizes against the standard.
  evidence: test
  pointer: tests/together.test.ts
```

Tests: `hybrid: client share is 1216 bytes, server share 1120, shared secret 64, and both sides get the same secret`; `hybrid: each half matches an established library ...`; `hybrid: the 64-byte secret goes into the TLS key schedule where the X25519 output went, and changing either half changes the handshake secret`; `hybrid: a listener who could undo X25519 and so learned its half still does not have the ML-KEM half`; `hybrid: a changed ML-KEM ciphertext gives the client an unrelated ML-KEM half, so the two sides disagree`; `hybrid: refuses wrong lengths, an ML-KEM key that fails the modulus check, and an all-zero X25519 result`.

`together.hybrid.quantum`: RFC 10024 section 1 says ML-KEM is designed to withstand quantum attacks; that X25519 falls to a quantum computer is stated in its section 6 ("any passive observer with access to a cryptographically relevant quantum computer (CRQC) can recover the scalar"). If the scene task prefers one pointer per fact, point the first sentence at `https://www.rfc-editor.org/rfc/rfc10024#section-6`.

---

## Chapter moment claim

```yaml
- id: together.moment
  text: Key agreement, the certificate, the signature and the scrambler have each been shown on their own. A TLS 1.3 connection runs them in a fixed order and draws all its keys from the one shared secret.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8446#section-2
```

## Sources checked

| source | used for | checked |
| --- | --- | --- |
| RFC 8448 section 3 | every input and expected value | fetched; values typed into `src/crypto/rfc8448.ts` (inputs) and `tests/together.test.ts` (outputs) by a parser, then checked by the tests |
| RFC 8446 sections 2, 4.4.4, 7.1 | key schedule, Finished, overview | fetched. RFC 9846 (July 2026) obsoletes RFC 8446; its key schedule (section 7.1) uses the same labels. The tests reproduce RFC 8448, which was written against RFC 8446, so the claims cite RFC 8446 |
| RFC 4231 section 4 | HMAC-SHA256 vectors | fetched, cases 1 to 7 |
| RFC 5869 appendix A | HKDF vectors | fetched, cases A.1 to A.3 |
| Signal Double Ratchet, Revision 4, 2025-11-04 | sections 2.1, 2.2, 2.3, 3, 7.2, 8.2 | fetched; no test vectors exist. The anchors `#symmetric-key-ratchet` and `#recovery-from-compromise` exist as HTML ids (checked) |
| RFC 10024 sections 1, 4, 6, 7.1 | hybrid construction, sizes, status | fetched |
| RFC 9954 section 6 | "secure as long as at least one ... is unbroken" | fetched |
| draft-ietf-tls-ecdhe-mlkem-05 | looked for test vectors | fetched; none |

UNVERIFIED items: the joined X25519MLKEM768 secret against an independent implementation (none exists in the allowed libraries and no vectors are published). Nothing else.
