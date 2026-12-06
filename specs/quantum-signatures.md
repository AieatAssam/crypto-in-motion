# Quantum-safe signatures (additions to "The quantum problem")

Reference implementation for six scenes: three on ML-DSA (FIPS 204), two on SLH-DSA (FIPS 205), and one size comparison.

## Files

| File | What it is |
| --- | --- |
| `src/crypto/mldsa.ts` | ML-DSA generic over the parameter set. `ML_DSA_65` and `TOY` run the same functions, hashing included. Ring arithmetic (`add`, `sub`, `mul`, `dot`, `centred`) comes from `src/crypto/mlkem.ts`. SHAKE comes from `src/crypto/keccak.ts`. |
| `src/crypto/slhdsa.ts` | SLH-DSA (SHAKE) generic over the parameter set: `SHAKE_128S`, `SHAKE_128F`, `TOY`. |
| `src/crypto/sigsizes.ts` | `signatureSizes()`: public key and signature bytes for Ed25519, RSA-2048, ML-DSA-65 and SLH-DSA-SHAKE-128s, worked out from each scheme's structure. |
| `tests/mldsa.test.ts`, `tests/slhdsa.test.ts` | Tests. Each claim below names the test that proves it. |
| `scripts/bench/pqsign.ts` | Sizes in bytes, measured from signatures generated with fixed seeds. Writes the `pqsign.*` keys. |

Scenes go in a new `src/scenes/pqsign.ts`. Edit `src/chapters/quantum.ts` (id `quantum`, order 60, title "The quantum problem", moment `quantum.moment`, which stays as it is) and append the six scenes after the ML-KEM ones, in this order:

```ts
scenes: [mlkemKey, mlkemSend, mlkemOpen, mldsaSign, mldsaReject, mldsaVerify, slhChains, slhTree, pqSizes]
```

`gate/proper.txt` already allows "Merkle" and "Ed25519". The titles below use no other capitalised words after the first.

## What is and is not covered at full size

- **ML-DSA-65**: key generation, deterministic signing and verification are byte-identical to `@noble/post-quantum` for fixed seeds. Our verification also accepts the library's hedged signatures. The first 125 hex characters of the public key match NIST ACVP keyGen vector tgId 2 / tcId 26. Only that prefix was transcribed: the vector was read through a fetch tool that summarises with a model, and its transcription of the last 64 characters was wrong. The whole key is checked against the library. No ACVP signing vector was typed in.
- **SLH-DSA-SHAKE-128f**: key generation matches NIST ACVP keyGen tgId 4 / tcId 31 (the whole 32-byte public key). Deterministic signing is byte-identical to the library. Verification passes, and fails on tamper.
- **SLH-DSA-SHAKE-128s**: key generation matches NIST ACVP keyGen tgId 2 / tcId 11 (the whole public key; this takes about 20 s). Our code verifies the library's signatures and rejects tampered ones. **Signing at 128s was not run.** The same functions sign at 128f, but 128s signing builds seven trees of 512 one-time keys. That is about two million SHAKE calls, minutes of pure TypeScript with the bigint Keccak. The 128s signature size in the bench comes from the library.

## Toy parameters

### ML-DSA toy (`TOY` in `mldsa.ts`)

`{ n: 1, q: 97, k: 2, l: 2, eta: 2, tau: 1, gamma1: 8, gamma2: 8, d: 0, omega: 2, ctilde: 32 }`

- There is one number per slot on a clock of 97, as in the ML-KEM toy. The grid is two by two. Secrets run from -2 to 2. Masks run from -7 to 8. The challenge is plus or minus one. Answers are kept only while every number is between -5 and 5 (limit `gamma1 - tau*eta = 6`, kept when strictly less). The clock splits into 6 parts for the commitment's high part (`(q-1)/(2*gamma2) = 6`). `highBits` rounds to the nearest multiple of 16, so the parts are 89 to 8 (wrapping through 0), 9 to 24, 25 to 40, 41 to 56, 57 to 72 and 73 to 88.
- The rules (rounding, rejection, hints, the fingerprint and the challenge drawn from it) and the SHAKE calls are the same functions that run ML-DSA-65.
- `d = 0` keeps the whole public totals. The toy drops no low digits, so every hint is zero. The standard drops 13 binary digits and sends hints. Claim `mldsa.note.round` says so.
- Rejection is real. Across 200 toy keys, 743 of 943 tries were thrown away, and one signature took 30 tries. ML-DSA-65 throws tries away too (test `full size signing throws answers away too`).

Shared setup for the three ML-DSA scenes:

```ts
import { shake256 } from '../crypto/keccak';
import { centred } from '../crypto/mlkem';
import { keygen, sign, verifyDetail, highBits, TOY, type Attempt } from '../crypto/mldsa';
const enc = (s: string) => new TextEncoder().encode(s);
const KEY = keygen(TOY, shake256(enc('crypto in motion'), 32));
const MSG = 'hello';
const LOG: Attempt[] = [];
const SIG = sign(TOY, KEY.sk, enc(MSG), { record: (a) => LOG.push(a) });
const c97 = (x: number) => centred(x, TOY.q);   // show every secret, mask, challenge and answer number this way
```

Values this gives (computed):

- Grid `KEY.A` = `[[68, 55], [93, 9]]` (each entry is `[[v]]`, so read it as `KEY.A[r][c][0]`).
- First secret `c97(KEY.s1[i][0])` = `[-1, 2]`. Second secret `c97(KEY.s2[i][0])` = `[-2, 1]`.
- Public totals `KEY.t1[i][0]` = `[40, 23]`. With `d = 0` these are the whole totals.
- `LOG` for "hello" has 3 entries:

| attempt | y (mask) | w (commitment) | w1 (part) | c | z (answer) | zMax | r0Max | reason |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 8, -4 | 33, 29 | 2, 2 | 1 | 7, -2 | 7 | null | answer too big |
| 2 | -3, -6 | 48, 55 | 3, 3 | -1 | -2, -8 | 8 | null | answer too big |
| 3 | 6, 1 | 75, 82 | 5, 5 | 1 | 5, 3 | 5 | 3 | accepted |

- The accepted fingerprint `LOG[2].ctilde` starts with bytes 226, 142, 55.
- `verifyDetail(TOY, KEY.pk, enc('hello'), SIG.sig)` gives `ok: true`, `approx` (rebuilt commitment) `[[77], [81]]`, `w1` `[[5], [5]]`, and `again` starting 226, 142, 55.
- `verifyDetail(TOY, KEY.pk, enc('hellp'), SIG.sig)` gives `ok: false`, `approx` `[[77], [81]]`, `w1` `[[5], [5]]`, and `again` starting 23, 195, 154. The page's changed message is `hellp`, one letter from `hello`.
- The message "hellp" takes 6 tries: answer too big, commitment would shift (r0Max 6), then answer too big three times, then accepted. Use it as a check-control example.

### SLH-DSA toy (`TOY` in `slhdsa.ts`)

`{ n: 1, h: 4, d: 2, hp: 2, a: 2, k: 3, lgw: 2, m: 3 }`

- Fingerprints are one byte (a number from 0 to 255), from the real SHAKE256 with the real 32-byte addresses.
- Chains have 4 positions (3 hashes). A one-time key has 4 message chains and 2 checksum chains, 6 in all (`wots(TOY)` = `{ w: 4, len1: 4, len2: 2, len: 6 }`).
- Each tree has 4 leaves. The full toy scheme has 2 layers and a few-time layer, and round-trips through `sign`/`verify` in the tests. The scenes draw the one-time key and one tree only.

Shared setup for the two SLH-DSA scenes:

```ts
import { shake256 } from '../crypto/keccak';
import { Adrs, digits, keygen, wotsPkGen, wotsSign, wotsPkFromSig, xmssNode, xmssSign, xmssPkFromSig, TOY, type Ctx } from '../crypto/slhdsa';
const seed = shake256(enc('crypto in motion'), 3);
const [skSeed, skPrf, pkSeed] = [seed.slice(0, 1), seed.slice(1, 2), seed.slice(2, 3)];
const KEYS = keygen(TOY, skSeed, skPrf, pkSeed);           // KEYS.pk = [0x41, 233]: public seed, then root
const C: Ctx = { P: TOY, skSeed, pkSeed };
const top = () => new Adrs().layer(TOY.d - 1);              // the top tree, whose root is the public key
const LEAF = 1;
const FP = shake256(enc('hello'), 1);                       // message fingerprint: [18]
```

Values (computed):

- `digits(TOY, FP)`: message `[0, 1, 0, 2]`, checksum `[2, 1]`, all `[0, 1, 0, 2, 2, 1]`.
- `wotsPkGen(C, top().type(0).keyPair(LEAF))`:
  - `.chains`, as first bytes, are `[[37,51,59,82],[52,67,50,151],[133,100,83,4],[72,105,89,28],[91,43,204,61],[246,115,126,95]]`.
  - `.pk[0]` = 167.
- `xmssSign(C, FP, LEAF, top())`: `.wots` = `[37, 67, 133, 89, 204, 115]`, `.auth` = `[231, 211]`.
- `xmssPkFromSig(C, LEAF, sig, FP, top())`: `.leaf.pk` 167, `.path` `[167, 205, 233]`, `.root` 233. That equals `KEYS.pk[1]`.
- Leaves `xmssNode(C, i, 0, top())` for i = 0..3: 231, 167, 46, 36. Level 1 `xmssNode(C, i, 1, top())`: 205, 211. Root `xmssNode(C, 0, 2, top())`: 233.
- Changed message "hellp": fingerprint 11, digits `[0, 0, 2, 3, 1, 3]`, rebuilt root 204, which is not 233.

All byte values are `value[0]` of a one-byte `Uint8Array`. A fresh `Adrs` is needed for each call, because the functions write into the address they are given, as the standard does.

---

## Scene 1: `mldsa-sign`, "Commit, challenge, answer"

**One idea.** To sign, you commit to a secret mask, take a challenge from the fingerprint of the message and the commitment's part of the clock, and answer with the mask moved by challenge times secret.

**Picture.** View 440 x 822, in the visual language of `mlkem.ts`: a table of numbers at the top, a clock of 97 positions (centre (220, 530), radius 140) with a hand, and two lines under the clock saying what the step did. The clock is split into its 6 parts by thick marks, each part numbered outside the rim; the parts are found by running `highBits` over every position, so they come from `src/crypto`. Each term of a sum is drawn as a move along the rim in its own lane (earlier moves of the same row stay as thin arcs), so the terms visibly add up. A part found is marked by a thick band just inside the rim.

**Trace.** Uses `LOG.at(-1)` (the accepted try). Steps:
1. `start`: message, grid, secret.
2. `mask`: the mask `y0 y1`.
3. Per row (two rows): two `multiply` steps (grid number times mask number, added round the clock with `add`/`mul` from `crypto/mlkem`), then a `part` step (the commitment, its part from `highBits`, and the clock positions of that part). Asserts: the row total equals `LAST.w`, the part equals `LAST.w1`.
4. `challenge`: fingerprint `fp` (first three bytes) and `fpHex` (all 32), challenge `c`. Asserts: `sampleInBall(ctilde)` equals `LAST.c`, the signature bytes start with the fingerprint, and no hint of this signature is set.
5. Per answer: `answerStart` (hand at the mask number), then `answer` (hand moves by challenge times secret). Asserts the answer equals `SIG.z` and `LAST.z`.
6. `sent`: the fingerprint and the answer boxed as the signature.

**Roles.** Message: `message`. Grid: `public`. Under the header "Kept by the signer, not sent:": secret and mask `secret`; commitment, part and challenge `plain` (the signer's working; the checker works out its own part and challenge in scene 3). Under "Sent, the signature:": fingerprint and answer `public`. On the clock the commitment hand is an ink `cursor-hand` labelled "row N so far" or "commitment"; the answer hand is `secret` at the mask (labelled "mask") and `public` once it lands (labelled "answer N" and "moved by" with challenge times secret); the move by challenge times secret is `secret`.

**Captions** (values for "hello"):
- `To sign hello, the signer uses the public grid and its own secret numbers.`
- `The mask: two numbers, 6 and 1, drawn for this try and kept secret.`
- `Row 1: grid 68 times mask 6 is 408, a move of 20 forward.`
- `The commitment 75 falls in part 5. Only the part is kept.`
- `A fingerprint of the message and parts 5 and 5 gives challenge 1.`
- `Answer 1 starts where the mask is, at 6.`
- `Challenge 1 times secret -1 is -1, so the mask moves to 5.`
- `Sent: the fingerprint and the answer. The secret, mask, commitment and challenge stay.`

With "show the real numbers" on, a notation line is added: the product and running total, `HighBits`, the 32-byte fingerprint in hexadecimal, or `z = y + c·s₁`.

**Check it yourself.** Field `msg` ("Message", default `hello`), trimmed and capped at 40 characters. Empty input returns `Type a message first.` Output: `Mask {y0} {y1}, parts {w1_0} {w1_1}, challenge {c}, answer {z0} {z1}, after {attempts} tries.` ("try" for one.)

**Claims** (wording in `claims.yaml`): `quantum.signatures`, `mldsa.standard`, `mldsa.sign.idea` (intro); `mldsa.sign.size`, `mldsa.note.round` (notes). `mldsa.sign.idea` is proved by `toy commitment: the grid times the mask, rounded to one of six parts…` and `the answer is the mask plus the challenge times the secret, number by number`. `mldsa.sign.size` is proved by `the real sizes: ML-DSA-65 …` and `the real grid and challenge: …`. `mldsa.note.round` is here because the picture says the signature is the fingerprint and the answer: the toy signature also ends in hint bytes, all zero. It is proved by `a signature starts with the challenge fingerprint and ends with hint bits…` and `the real grid and challenge…` (13 digits dropped). `quantum.signatures` cites Shor's paper. `mldsa.standard` is VERIFIED (see the orchestrator review below).

## Scene 2: `mldsa-reject`, "Throwing answers away"

**One idea.** An answer near the edge would give the secret away, so the signer throws it away and tries again with a new mask. Every try is recorded.

**Where the numbers come from.**
- `LIMIT` is read from the real signer. `signCore` is run with zero secrets and a probe mask of `v` on the first try, and the first `v` it throws away as `answer too big`, minus one, is the limit. It is not a formula in the scene.
- `MASKS` are the masks the real signer drew over 40 sample signings (`sign(TOY, KEY.sk, ...)`). The sampler is not exported from `mldsa.ts`, so these are observed values. `trace()` asserts the largest observed mask equals `TOY.gamma1`.
- `axis` is the largest answer in the run, so the number line is drawn from the run's own numbers.

**Trace.** A `limit` step (`attempt` 0: `limit`, `minusLimit`, `maskLow`, `maskHigh`, `axis`, `minusAxis`), then one `try` step per entry of `LOG`: `y0 y1`, `c`, `z0 z1`, `zMax`, `reason`, `big`, `edge` (the limit or minus the limit, by the sign of `big`), `kept`, `rejected`. Asserts: `zMax` equals the largest answer; `answer too big` exactly when `zMax > LIMIT`; the last try is the accepted one and equals `SIG.z`.

**Draw.** View 460 x 330.
- `limit` step: labels `limit` and `masks` with their values only (no labels over empty space).
- `try` step: `mask`, `challenge` (`plain`), `biggest answer` (`plain`), `reason` (`ok` if accepted, `fail` otherwise), `outcome` ("kept" or "thrown away").
- Number line from `-axis` to `axis` with the band `-limit..limit` drawn as a `plain` rule labelled "kept if inside". Answer dots sit on the line: `public` if kept, `fail` if thrown away, each with a label "answer 1" / "answer 2".
- One square per try so far, `n: 'attempt'`, in `ok` or `fail` with the words "kept" or "thrown".

**Captions:**
- `Each try picks a random mask. Sample masks ran from -7 to 8. The limit: answers are kept only from -5 to 5.`
- `Try 1: answers 7 and -2. 7 is past 5, so this try is thrown away.`
- `Try 2: answers -2 and -8. -8 is past -5, so this try is thrown away.`
- `Try 3: answers 5 and 3, both inside the limit. This answer is kept.`
- A commitment-shift try reads `Try N: the commitment would move part, so this try is thrown away.` The scene's own run does not contain one; the check output does.

**Check it yourself.** Field `msg` ("Message", default `hellp`). Output: `{tries} tries: {n1} answers too big, {n2} commitments would shift, then one kept.` (singular where the count is 1; `{other} other,` is added only if other reasons occur).

**Claims** (wording in `claims.yaml`): `mldsa.reject.why` (intro). `mldsa.reject.why` is proved by `without throwing answers away, the range of answers gives the secret away; with it, every secret gives the same possible answers`. It also glosses the mask, the challenge and the commitment in plain words. `mldsa.reject.second` (note) is reworded to what the test shows: for each kept answer the commitment stays in the same part, so the checker rebuilds the same part. It is proved by `accepted tries: taking the challenge times the second secret off the commitment keeps it in the same part…`. The earlier claim that a try is thrown away for this reason is removed, since the drawn run never shows it and no test proves it. `mldsa.reject.real` (note) is proved by `full size signing throws answers away too…`.

## Scene 3: `mldsa-verify`, "Checking with public numbers only"

**One idea.** The checker, with public things only, multiplies the grid by the answer and takes away challenge times the totals, lands in the same part of the clock as the signer, fingerprints the message and the parts, and compares with the fingerprint in the signature. A changed message gives a different fingerprint.

**Picture.** The same clock, table and lines as scene 1 (view 440 x 822).

**Trace.** `GOOD = verifyDetail(TOY, KEY.pk, enc(MSG), SIG.sig)`, `BAD = verifyDetail(TOY, KEY.pk, enc(MSG_CHANGED), SIG.sig)`, where `MSG_CHANGED` is `hellp`. The answer is `GOOD.z`, read back from the signature bytes, and the challenge is `GOOD.c`. Steps:
1. `start`: message, grid, totals, and the received fingerprint and answer.
2. `challenge`: the challenge the signed fingerprint gives.
3. Per row: two `multiply` steps (grid number times answer number), a `subtract` step (take away challenge times total), then a `part` step. Asserts: the row total equals `GOOD.approx`; the part equals `GOOD.w1` and the signer's `LAST.w1`.
4. `fingerprint`: the checker's own fingerprint of the message and the parts (`plain`). Asserts it equals the signed one.
5. `compare`: the two side by side; the checker's bytes and the word "valid" turn `ok`.
6. `tamper`: the message becomes `hellp`. Asserts `BAD.w1` equals `GOOD.w1` (same parts) and its fingerprint differs; shown `plain`.
7. `reject`: compared again; the bytes and "rejected" turn `fail`.

**Roles.** Message: `message`. Grid, totals, received fingerprint and answer: `public`. Under "The checker's own working:": challenge, rebuilt commitment, part and its fingerprint, `plain`. `ok` and `fail` appear only on `compare` and `reject`. The hand is the ink `cursor-hand`, labelled "row N so far" or "rebuilt".

**Captions:**
- `The checker has public things only: the key, the message and the signature.`
- `The signed fingerprint gives the challenge, 1, the same way it did for the signer.`
- `Row 1: grid 68 times answer 5 is 340, a move of 48 back.`
- `Take away challenge 1 times total 40: the hand goes to 77.`
- `Rebuilt 77 falls in part 5, the part the signer's commitment was in.`
- `The checker fingerprints the message and parts 5 and 5 itself.`
- `It is the fingerprint in the signature, so the signature is valid.`
- `Change the message to hellp: the same parts give another fingerprint.`
- `It is not the fingerprint in the signature, so the signature is rejected.`

**Check it yourself.** Field `msg` ("Message to check", default `hellp`). Output: `Checked fingerprint starts {a} {b} {c}, signed fingerprint starts {…}: {valid|rejected}.`

**Claims** (wording in `claims.yaml`): `mldsa.verify.rebuild` (intro; glosses the grid, the totals, the challenge, the part and the commitment); proved by `accepted tries: …`, `toy totals are the grid times the first secret plus the second secret…` and `toy commitment: …`. `mldsa.verify.tamper` (intro); proved by `toy size: the same functions sign and verify…` and `full size: verification fails on a changed message…`. `mldsa.note.small`, `mldsa.note.guess`, `mldsa.note.round` (notes). `mldsa.note.small` is proved by `at toy size the secret is found by trying every small list`.

## Scene 4: `slh-chains`, "Signing by revealing points on chains"

**One idea.** A one-time key is a set of chains. You sign by revealing, on each chain, the point as many steps along as the message digit. The checker fingerprints each revealed point on to the chain end and compares the result with the public key.

**Trace.** `gen = wotsPkGen(...)`, `dg = digits(TOY, FP).all`, `sig = wotsSign(...)`, `back = wotsPkFromSig(...)`. Steps: `chains` (all six chains, `chains.r.c`), `digits` (`fp`, `nMsg`, `nSum`, `digits.r`), one `reveal` per chain (`i`, `chainNo`, `shown`, `at`, `unit`), `walk` (the checker fingerprints each revealed point on to its chain end), `compare` (`rebuilt`, `ok`). Asserts: each revealed point is on its chain; each chain end equals the generated end; the rebuilt key equals the public key.

**Roles.**
- Chain start (position 0): `secret`, under the header "secret". It is shown from the first step.
- Revealed point: `public`, labelled "sent". The reveal of chain i sends that point; the walk and compare steps have revealed every chain.
- Other values the checker works out (positions after a revealed point, and the chain ends): `plain`.
- Forward edges: `plain` throughout. Only the `rebuilt` value is coloured, `ok` on `compare`.
- Fingerprint of the message: `plain` (worked out, not sent). Public key: `public`.

**Draw.** View 460 x 350. Six rows of four positions, rows 40 apart. Headers "digit", "secret", "steps along", "chain end". Right-hand labels "message" for the four message digits and "checksum" for the two checksum digits.

**Captions:**
- `6 chains: each starts from a secret value and is fingerprinted 3 times.`
- `The message fingerprint 18 gives message digits 0 1 0 2, and checksum digits 2 1.`
- `Chain 2: digit 1, so reveal the point 1 step along: 67.`
- `The checker fingerprints each revealed point on, along its chain, to the chain end.`
- `The checker's chain ends fingerprint to 167, the public key. Valid.`

**Check it yourself.** Field `msg` ("Message", default `hello`). Output: `Fingerprint {f}: digits {…}, checksum {…}, revealed {…}.`

**Claims** (wording in `claims.yaml`): `slhdsa.chain.idea`, `slhdsa.chain.sign` (intro); `slhdsa.note.chains`, `slhdsa.chain.checksum`, `slhdsa.chain.once` (notes). `slhdsa.note.chains` states the toy size (6 chains of 4 positions) and the real SLH-DSA-SHAKE-128s size (35 chains of 16 positions). It is proved by `the toy size…` (`one-time signature: …`) and `the real sizes: SLH-DSA-SHAKE-128s … chains of 16 …` (both in `tests/slhdsa.test.ts`).

## Scene 5: `slh-tree`, "Many one-time keys under one fingerprint"

**One idea.** Fingerprint the one-time public keys in pairs, then the pairs, up to one root, which is the public key. A signature carries the one-time signature and the fingerprints beside the path from its leaf to the root.

**Trace.** `out = xmssPkFromSig(C, LEAF, TREE_SIG, FP, top())`, `badOut` for `hellp`. Steps: `leaves` (four one-time public keys), `pairs` (with `root`), `root`, `sign` (`leafNo`, `auth` sent), `climb` (one per level: `level`, `node`), `match` (`rebuilt`, `ok`), `tamper` (`msg`, `rebuilt`, `ok`). Asserts: the root equals the public key; the signing leaf is on the path; `badOut` has another root.

**Roles.**
- Leaves and pairs: `plain`, labelled "one-time public keys (key maker's working)" and "pairs". They are not sent.
- Root and public key: `public`.
- The sibling leaf and sibling pair that the signature sends: `public`, labelled "sent in signature".
- The used leaf: a `cursor-leaf` ring (ink) labelled "one-time key used".
- Climb values (`level`, `node`) and the path edges: `plain` while the checker climbs. On `match` the path edges are `ok` and `rebuilt` is `ok`. On `tamper` they are `fail`.
- Message: `message`.

**Draw.** View 460 x 345.

**Captions:**
- `4 one-time public keys: 231, 167, 46, 36.`
- `Fingerprint them in pairs, 205 and 211, then once more: 233, the root.`
- `The signature uses leaf 2 of 4. It sends 231 and 211 beside its path.`
- `Climb level 0: the node is 167, fingerprinted with its sibling next.`
- `The climb ends at 233, which is the public key. Valid.`
- `Changed to hellp, the climb ends at 204, not 233. Rejected.`

**Check it yourself.** Field `msg` ("Message", default `hellp`). Output: `The climb ends at {root}; the public key is 233: {valid|rejected}.`

**Claims** (wording in `claims.yaml`): `slhdsa.tree.idea`, `slhdsa.tree.path` (intro); `slhdsa.tree.hash` (intro, citation); `slhdsa.note.toy` (note). `slhdsa.tree.idea` is proved by `a tree of fingerprints: the path from any leaf rebuilds the root…`. `slhdsa.tree.path` is reworded to what the test shows: changing one path fingerprint gives a different root (the test changes an auth node, not the message). `slhdsa.tree.hash` is worded from the FIPS 205 abstract, which describes the scheme as hash-based; the page term is "fingerprint". `slhdsa.note.toy` is reworded: a matching one-byte input is found within 2000 tries (the test's bound), and the real scheme has 512-leaf trees stacked 7 layers deep (the real-sizes test). The 16-byte fingerprint and the few-time layer claims are removed, since no test proves them.

## Scene 6: `pq-sizes`, "What a signature costs in bytes"

**One idea.** The post-quantum signatures are much larger. An SLH-DSA signature is thousands of bytes, against 64 for an Ed25519 signature.

**Trace.** `signatureSizes()` from `src/crypto/sigsizes.ts`, one step per scheme in the order Ed25519, RSA-2048, ML-DSA-65, SLH-DSA-SHAKE-128s, each adding one run. `square` = `SIZES[0].sig`, the Ed25519 signature size in bytes read from the crypto module, so one square is one Ed25519 signature (64 bytes). `blocks` = `Math.ceil(sig / square)`. Values: 64/32, 256/256, 3309/1952, 7856/32.

**Draw.** View 460 x 430. A key line at the top, "one square is 64 bytes of signature, sent", with the number `square` (k). For each run: name, a signature line (`sig` public, "bytes signature"), a public key line (`pk`, "bytes public key"), and the squares in rows of 20, `public` (they are signature bytes that are sent). The current run's squares carry `n: 'blocks'`.

**Captions:**
- `Ed25519: 64 bytes, 1 square, with a 32-byte public key.`
- `RSA-2048: 256 bytes, 4 squares, with a 256-byte public key.`
- `ML-DSA-65: 3309 bytes, 52 squares, with a 1952-byte public key.`
- `SLH-DSA-SHAKE-128s: 7856 bytes, 123 squares, with a 32-byte public key.`

**Check it yourself.** Field `count` ("Signatures in a page load", default `5`, whole number from 1 to 1000; anything else returns `Type a whole number from 1 to 1000.`). Output: `{count} signatures: Ed25519 {…} bytes, ML-DSA-65 {…} bytes, SLH-DSA-SHAKE-128s {…} bytes.` (singular "signature" for 1).

**Claims** (wording in `claims.yaml`, all measurement, bench placeholders only): `pqsign.size.sig`, `pqsign.size.keys` (intro); `pqsign.size.ratio` (note). Each size has "bytes". The ratio says "about 123", because `edRatio` is `Math.round(7856 / 64)`, which the bench test checks.

- Bench values (from `npm run bench`): `pqsign.mldsa.sig` 3,309; `pqsign.mldsa.pk` 1,952; `pqsign.slhdsa.sig` 7,856; `pqsign.slhdsa.pk` 32; `pqsign.ed25519.sig` / `pk` 64 / 32; `pqsign.rsa.sig` / `pk` 256 / 256; `pqsign.slhdsa.edRatio` 123.
- The test `signature sizes worked out from structure match generated signatures and the bench` ties `signatureSizes()`, the bench and generated signatures together.

## Where the toy picture would mislead (covered by notes above)

- **Small secrets are found by trying** (`mldsa.note.small`). With hundreds of numbers they are not.
- **The toy challenge can be guessed** (`mldsa.note.guess`). The real one cannot.
- **The toy keeps the whole totals** (`mldsa.note.round`). The real scheme drops low binary digits and sends hints; the toy's hints are all zero, so the pictures call the signature the fingerprint and the answer.
- **One-byte fingerprints are matched by trying** (`slhdsa.note.toy`). The real scheme uses longer fingerprints, and its trees are stacked (512 leaves, 7 layers). The pictures leave out the few-time layer.
- **The toy has 6 chains of 4 positions** (`slhdsa.note.chains`). SLH-DSA-SHAKE-128s has 35 chains of 16 positions.

## Unverified

- `mldsa.standard` (FIPS 204) and `slhdsa.tree.hash` (FIPS 205): the PDFs were fetched but could not be read as text in this session. Open them before adding these claims.
- ACVP vectors were read through a fetch tool that passes pages through a model. The SLH-DSA values match both our code and the library byte for byte, which confirms them. For ML-DSA only the 125-character prefix is used.


## Orchestrator review (2026-12-06)

- `mldsa.standard`: VERIFIED. The FIPS 204 abstract says ML-DSA is believed secure even against a large-scale quantum computer. Add the claim as written.
- `slhdsa.tree.hash`: reworded above to what the FIPS 205 abstract says (hash-based). Use the wording above; ignore the UNVERIFIED remarks about it.
- The ML-DSA official vector test now checks the whole public key.
