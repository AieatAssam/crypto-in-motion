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
- `verifyDetail(TOY, KEY.pk, enc('hellox'), SIG.sig)` gives `ok: false`, `approx` `[[77], [81]]`, `w1` `[[5], [5]]`, and `again` starting 238, 51, 236.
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

**One idea.** To sign, you commit to a random mask, take a challenge from the fingerprint of the message and the commitment, and answer with mask plus challenge times secret.

**Trace.** Use `LOG.at(-1)` (the accepted try). Steps:

| kind | fields set |
| --- | --- |
| `start` | grid `a00 a01 a10 a11` (`KEY.A`), secret `s0 s1` (`c97(KEY.s1[i][0])`), totals `t0 t1` (`KEY.t1`) |
| `mask` | `y0 y1` = `c97(last.y[i][0])` |
| `commit` (one step per row r = 0, 1) | `row`, `w` = `last.w[r][0]`, `part` = `last.w1[r][0]` |
| `challenge` | `fp0 fp1 fp2` = `last.ctilde[0..2]`, `c` = `c97(last.c[0])` |
| `answer` (one step per i = 0, 1) | `i`, `z` = `c97(last.z[i][0])` |

Carry all earlier fields forward. In `trace()`:
- assert `w[r] === (a[r][0]*y0 + a[r][1]*y1) mod 97`;
- assert `part === highBits(TOY, w)`;
- assert `z === y_i + c*s_i` and that it equals `SIG.z[i][0]` centred;
- throw on any mismatch.

**Draw.** View 460 x 340.
- The clock of 97 at the right, as in `mlkem.ts` (0 at the top).
- Sector boundaries: do not type them. Compute `highBits(TOY, v)` for v = 0..96 and put a tick between v-1 and v wherever the value changes (this gives ticks before 9, 25, 41, 57, 73 and 89). Label each sector "part 0" to "part 5" at its middle (0, 16, 32, 48, 64, 80).
- In `trace()`, assert that each commitment value lies in the sector whose `highBits` equals `part`.
- Left column:
  - "public grid" with `a00..a11` (`public`, k);
  - "secret" `s0 s1` (`secret`, k);
  - "mask" `y0 y1` (`secret`, k: the mask is secret);
  - "commitment" `w` as a dot on the clock (`public`) with its part highlighted;
  - "fingerprint" `fp0 fp1 fp2` (`public`, k);
  - "challenge" `c` (`public`, k);
  - "answer" `z` (`public`, k).
- Keys: `a00`… `s0`, `y0`, `w-dot-<r>`, `part-<r>`, `fp0`, `c`, `z-<i>`.

**Captions** (built from the trace; values for "hello"):
- `Pick a secret mask: 6 and 1. Nobody else sees it.`
- `Row 1: grid times mask is 75 on the clock, which is in part 5.`
- `The fingerprint of the message and parts 5, 5 gives the challenge 1.`
- `Answer 1: mask 6 plus challenge 1 times secret -1 makes 5.`

**Check it yourself.**
- Fields: `msg` ("Message", default `hello`). Trim the input and cap it at 40 characters. Empty input returns `Type a message first.`
- Run `sign(TOY, KEY.sk, enc(msg), { record })`.
- Output: `Mask {y0} {y1}, parts {w1_0} {w1_1}, challenge {c}, answer {z0} {z1}, after {attempts} tries.` (accepted try values).

**Claims.**

```yaml
- id: quantum.signatures
  text: Signatures have the same problem. The same quantum method that finds loop lengths would let someone forge RSA and curve signatures.
  evidence: citation
  pointer: https://arxiv.org/abs/quant-ph/9508027
- id: mldsa.standard
  text: A newer standard, ML-DSA, signs with a problem that this quantum method does not help with as far as anyone has shown.
  evidence: citation
  pointer: https://doi.org/10.6028/NIST.FIPS.204
- id: mldsa.sign.idea
  text: To sign, the signer picks a secret mask and commits to it. The commitment is the public grid times the mask, rounded to one of six parts of the clock. The challenge is drawn from a fingerprint of the message and the commitment. The answer is the mask plus the challenge times the secret.
  evidence: test
  pointer: tests/mldsa.test.ts
- id: mldsa.sign.size
  text: ML-DSA-65 does this with 256 numbers per slot on a clock with 8380417 positions, a grid of six rows by five columns, and a challenge with 49 of its 256 places set to plus or minus one.
  evidence: test
  pointer: tests/mldsa.test.ts
```

- `quantum.signatures` cites Shor's paper (already the pointer of `quantum.moment`). The paper gives quantum algorithms for factoring and discrete logarithms, which are what RSA and curve signatures rest on. Signatures are not named in the paper, so the "forge" step is the inference this site already makes in `quantum.moment`.
- `mldsa.standard` is worded like the existing `quantum.mlkem`. It is UNVERIFIED: the FIPS 204 PDF was fetched but could not be read as text here. The scene task should open the doi link and check that FIPS 204 presents ML-DSA as secure against quantum computers.
- `mldsa.sign.idea` is proved by tests `toy commitment: the grid times the mask, rounded to one of six parts…` and `the answer is the mask plus the challenge times the secret, number by number`.
- `mldsa.sign.size` is proved by `the real sizes: ML-DSA-65 has 256 numbers per slot…` and `the real grid and challenge: six rows by five columns, 49 of 256 places…`.
- Scene: `intro: ['quantum.signatures', 'mldsa.standard', 'mldsa.sign.idea']`, `notes: ['mldsa.sign.size']`.

## Scene 2: `mldsa-reject`, "Throwing answers away"

**One idea.** An answer that sits near the edge would give the secret away, so the signer throws it away and tries again with a new mask. Every try is recorded.

**Trace.**
- First a `limit` step with `attempt` = 0, `limit` = `TOY.gamma1 - TOY.tau*TOY.eta - 1` (= 5), `maskLow` = `-(TOY.gamma1 - 1)` (= -7) and `maskHigh` = `TOY.gamma1` (= 8).
- Then one step per entry of `LOG`, with these fields:
  - `attempt`, `tries` = `LOG.length`;
  - `y0 y1`, `c`, `z0 z1` (all `c97`);
  - `zMax`;
  - `r0Max` (null shown as "not checked");
  - `reason`;
  - `kept` (number of tries so far with reason `accepted`, 0 or 1).
- `rejected` = count of earlier tries with reason other than `accepted`.
- Assert in `trace()`:
  - the last entry is `accepted` and its `z` equals `SIG.z`;
  - `zMax === Math.max(|z0|, |z1|)`;
  - a try is `answer too big` exactly when `zMax > limit`.

**Draw.** View 460 x 300.
- A number line from `-(gamma1 + tau*eta)` to `gamma1 + tau*eta` (-10 to 10, 21 ticks; answers can reach 10, as in the "hellp" run), with the allowed band -5..5 drawn as a `ok` outlined rect labelled "kept if inside".
- For the current try: two answer dots at `z0`, `z1` above the line. Use `public` if accepted, `fail` with the label "thrown away" if not. A text `zMax` (k).
- Below: a row of small squares, one per try so far (`n: 'attempt'`). Rejected ones use `fail`, the accepted one `ok`, each labelled with its number.
- Show mask `y0 y1` (`secret`, k), challenge `c` (`public`, k) and the reason text (k: `reason`).
- Keys: `z-dot-0`, `z-dot-1`, `try-<n>`, `zmax`, `reason`.

**Captions** (values for "hello"):
- `Masks run from -7 to 8. Answers are kept only between -5 and 5.`
- `Try 1: answers 7 and -2. 7 is past 5, so this try is thrown away.`
- `Try 2: answers -2 and -8. -8 is past -5, so this try is thrown away.`
- `Try 3: answers 5 and 3, both inside. This answer is kept.`
- For a `commitment would shift` try (message "hellp", try 2): `Try 2: the commitment would move part, so this try is thrown away.`

**Check it yourself.**
- Fields: `msg` ("Message", default `hellp`), capped at 40 characters, empty gives `Type a message first.`
- Output: `{tries} tries: {n1} answers too big, {n2} commitments would shift, then one kept.`
- For "hellp": `6 tries: 4 answers too big, 1 commitment would shift, then one kept.` Use the singular ("answer", "commitment") when the count is 1 and the plural otherwise.

**Claims.**

```yaml
- id: mldsa.reject.why
  text: The mask runs from minus 7 to 8, and the answer is the mask moved along by the challenge times the secret. If every answer were kept, where the answers start and stop would give the secret away. Answers past 5 either way are thrown away, and the answers that remain are the same whatever the secret.
  evidence: test
  pointer: tests/mldsa.test.ts
- id: mldsa.reject.second
  text: A try is also thrown away when taking the challenge times the second secret off the commitment could move it into another part of the clock, because the checker would then rebuild a different commitment.
  evidence: test
  pointer: tests/mldsa.test.ts
- id: mldsa.reject.real
  text: The full-size signer throws tries away too, so some messages need more than one try.
  evidence: test
  pointer: tests/mldsa.test.ts
```

- `mldsa.reject.why` is proved by `without throwing answers away, the range of answers gives the secret away; with it, every secret gives the same possible answers`.
- `mldsa.reject.second` is proved by `accepted tries: taking the challenge times the second secret off the commitment keeps it in the same part…`.
- `mldsa.reject.real` is proved by `full size signing throws answers away too: across 20 messages some signatures needed more than one try`.
- Scene: `intro: ['mldsa.reject.why']`, `notes: ['mldsa.reject.second', 'mldsa.reject.real']`.

## Scene 3: `mldsa-verify`, "Checking with public numbers only"

**One idea.** The checker rebuilds the commitment from the grid, the public totals, the challenge and the answer, then checks that the fingerprint comes out the same. A changed message gives a different fingerprint.

**Trace.** Use `good = verifyDetail(TOY, KEY.pk, enc('hello'), SIG.sig)` and `bad = verifyDetail(TOY, KEY.pk, enc('hellox'), SIG.sig)`. Steps:

| kind | fields |
| --- | --- |
| `start` | grid, totals `t0 t1`, answer `z0 z1`, challenge `c`, signed fingerprint `fp0..fp2` (`SIG.ctilde`) |
| `rebuild` (per row r) | `row`, `back` = `good.approx[r][0]`, `part` = `good.w1[r][0]` |
| `compare` | `msg` = `hello`, `again0..2` = `good.again[0..2]`, `ok` = `good.ok`, `outcome` = `'signature valid'` |
| `tamper` | `msg` = `hellox`, `again0..2` = `bad.again[0..2]`, `ok` = `bad.ok`, `outcome` = `'signature rejected'` |

Set `outcome` from `ok` (`ok ? 'signature valid' : 'signature rejected'`); do not type it per step.

- Assert `back === (a[r][0]*z0 + a[r][1]*z1 - c*t[r]) mod 97`.
- Assert `part === LOG.at(-1).w1[r][0]` (same part as the signer's commitment).

**Draw.** View 460 x 340. Use the same clock as scene 1.
- The rebuilt commitment dot (`public`) lands in the sector the signer used. Draw the signer's part number beside it as text for comparison, with the label "signer's part".
- Two fingerprint rows:
  - "in the signature" `fp0..fp2` (`public`);
  - "worked out again" `again0..2` (role `ok` when `ok`, `fail` otherwise, k).
- An outcome text showing `outcome` (k: `outcome`), with role `ok` when `ok` is true and `fail` otherwise. It appears on the compare and tamper steps.

**Captions:**
- `The checker has the grid, the totals 40 and 23, the answer and the challenge.`
- `Row 1: grid times answer minus challenge times total is 77: part 5, as signed.`
- `The fingerprint worked out again starts 226 142 55, the same as signed. Valid.`
- `Change hello to hellox: the fingerprint starts 238 51 236 instead. Rejected.`

**Check it yourself.**
- Fields: `msg` ("Message to check", default `hellox`), capped at 40 characters.
- Run `verifyDetail(TOY, KEY.pk, enc(msg), SIG.sig)`.
- Output: `Fingerprint starts {again0} {again1} {again2}, signed one starts 226 142 55: {valid|rejected}.` Build the "signed one" from `SIG.ctilde`, not typed.

**Claims.**

```yaml
- id: mldsa.verify.rebuild
  text: The checker has only public numbers. The grid times the answer, minus the challenge times the public totals, comes out as the commitment shifted by the challenge times the second secret, and that shift never moves it into another part.
  evidence: test
  pointer: tests/mldsa.test.ts
- id: mldsa.verify.tamper
  text: Change one letter of the message and the fingerprint worked out again differs from the one in the signature, so the check fails.
  evidence: test
  pointer: tests/mldsa.test.ts
- id: mldsa.note.small
  text: With two secret numbers between minus 2 and 2, trying all 25 possible secrets finds this one at once. The difficulty only appears with hundreds of numbers, and this picture cannot show that.
  evidence: test
  pointer: tests/mldsa.test.ts
- id: mldsa.note.guess
  text: Here the challenge is only plus or minus one, so a forger without the secret can guess it in advance, and about half the guesses give a signature that passes. The real challenge can be any of a number of choices 68 digits long.
  evidence: test
  pointer: tests/mldsa.test.ts
- id: mldsa.note.round
  text: The standard also drops the last 13 binary digits of each public total to save space, and sends small hints that repair the difference. This picture keeps the whole totals, so it needs no hints.
  evidence: test
  pointer: tests/mldsa.test.ts
```

- `mldsa.verify.rebuild` is proved by `accepted tries: …`.
- `mldsa.verify.tamper` is proved by:
  - `toy size: the same functions sign and verify…` (changed message fails);
  - `full size: verification fails on a changed message, a changed signature byte and a different key`.
- `mldsa.note.small` is proved by `at toy size the secret is found by trying every small list`.
- `mldsa.note.guess` is proved by:
  - `at toy size the challenge is only plus or minus one, so a signature can be forged without the secret by guessing it, and about half the guesses work`;
  - `the real grid and challenge: … (a choice count 68 digits long)`.
- `mldsa.note.round` is proved by:
  - `the real grid and challenge: … 13 low binary digits dropped`;
  - `signCore is the code path of both sizes` (toy totals equal the published numbers).
- Scene: `intro: ['mldsa.verify.rebuild', 'mldsa.verify.tamper']`, `notes: ['mldsa.note.small', 'mldsa.note.guess', 'mldsa.note.round']`.

## Scene 4: `slh-chains`, "Signing by revealing points on hash chains"

**One idea.** A one-time key is a set of hash chains. You sign by revealing, on each chain, the point as many steps along as the message digit. The checker hashes forward to the chain ends and compares with the public key.

**Trace.** `gen = wotsPkGen(C, top().type(0).keyPair(LEAF))`, `dg = digits(TOY, FP)`, `sig = wotsSign(C, FP, top().type(0).keyPair(LEAF))`, `back = wotsPkFromSig(C, sig, FP, top().type(0).keyPair(LEAF))`. Steps:

1. `chains`: `chain` = all 6 chains as arrays of first bytes (fields `ch0`…`ch5`, each an array of 4 numbers), `pk` = `gen.pk[0]`.
2. `digits`: `fp` = `FP[0]`, `d0`…`d5` = `dg.all`, `nMsg` = 4, `nSum` = 2.
3. `reveal` (one step per chain i): `i`, `shown` = `sig[i][0]`, `at` = `dg.all[i]`.
4. `finish`: `ends` = `back.chains.map(ch => ch.at(-1)[0])`, `rebuilt` = `back.pk[0]`, `ok` = `rebuilt === pk`.

Assert:
- `sig[i][0] === gen.chains[i][dg.all[i]][0]`;
- the ends equal `gen.chains[i][3][0]`;
- `back.pk[0] === gen.pk[0]`.

**Draw.** View 460 x 340.
- A grid of 6 rows by 4 columns of circles, one row per chain and one column per position 0..3, with an arrow line between columns labelled "hash".
- Position 0 values are `secret` and position 3 values `public`. The middle positions are `plain` and hidden until revealed.
- Rows 4 and 5 are labelled "checksum", rows 0 to 3 "message".
- The revealed point in each row gets role `message` and shows its byte (k: `shown` on the current step). Draw the digit `d<i>` at the row start.
- The public key `pk` sits at the right (`public`, k).
- On `finish`, the forward steps from the revealed point to the end are drawn as `ok` lines, and `rebuilt` (k) is shown next to `pk`.
- Keys: `node-<row>-<col>`, `digit-<row>`, `pk`, `rebuilt`.

**Captions:**
- `Six chains: each starts at a secret byte and is hashed three times.`
- `The message fingerprint 18 gives digits 0 1 0 2, and checksum digits 2 1.`
- `Chain 2: digit 1, so reveal the point one step along: 67.`
- `The checker hashes each revealed point to the end and gets 167, the public key.`

**Check it yourself.**
- Fields: `msg` ("Message", default `hello`), capped at 40 characters.
- Output: `Fingerprint {fp}: digits {d0} {d1} {d2} {d3}, checksum {d4} {d5}, revealed {s0} {s1} {s2} {s3} {s4} {s5}.`

**Claims.**

```yaml
- id: slhdsa.chain.idea
  text: This one-time key is six chains. Each starts at a secret value and is hashed three times. The public key is a fingerprint of the six chain ends.
  evidence: test
  pointer: tests/slhdsa.test.ts
- id: slhdsa.chain.sign
  text: To sign, the message fingerprint is cut into digits from 0 to 3. On each chain the signer reveals the point that many steps along. The checker hashes each revealed point on to the chain end and compares the fingerprint of the ends with the public key.
  evidence: test
  pointer: tests/slhdsa.test.ts
- id: slhdsa.chain.checksum
  text: Anyone can hash a revealed point further along, which would raise a digit. The two checksum digits go down whenever a message digit goes up, and moving back along a chain would mean undoing a hash.
  evidence: test
  pointer: tests/slhdsa.test.ts
- id: slhdsa.chain.once
  text: Each one-time key may sign only once. After two signatures, the lower revealed point on each chain lets anyone sign some other messages.
  evidence: test
  pointer: tests/slhdsa.test.ts
```

- `slhdsa.chain.idea` and `slhdsa.chain.sign` are proved by `one-time signature: the signature reveals one point per chain, and finishing each chain gives the public key`.
- `slhdsa.chain.checksum` is proved by `the checksum digits go down when a message digit goes up…`.
- `slhdsa.chain.once` is proved by `signing twice with one one-time key reveals enough to sign a third message nobody signed`.
- Scene: `intro: ['slhdsa.chain.idea', 'slhdsa.chain.sign']`, `notes: ['slhdsa.chain.checksum', 'slhdsa.chain.once']`.

## Scene 5: `slh-tree`, "Many one-time keys under one fingerprint"

**One idea.** Fingerprint the one-time public keys in pairs, then the pairs, up to one root, and the root is the public key. A signature carries the one-time signature and the fingerprints beside the path to the root.

**Trace.**
- `sig = xmssSign(C, FP, LEAF, top())`, `out = xmssPkFromSig(C, LEAF, sig, FP, top())`.
- `badOut = xmssPkFromSig(C, LEAF, sig, shake256(enc('hellp'), 1), top())`.

Steps:
1. `leaves`: `l0..l3` = `xmssNode(C, i, 0, top())[0]` (231, 167, 46, 36).
2. `pairs`: `p0 p1` = level 1 (205, 211).
3. `root`: `root` = 233. Assert `root === KEYS.pk[1]`: the root is the public key.
4. `sign`: `leaf` = LEAF, `auth0 auth1` = `sig.auth[j][0]` (231, 211).
5. `climb` (one step per level k = 0, 1, 2): `level` = k, `node` = `out.path[k][0]` (167, 205, 233).
6. `match`: `rebuilt` = `out.root[0]`, `ok` = `rebuilt === root`.
7. `tamper`: `msg` = `hellp`, `rebuilt` = `badOut.root[0]` (204), `ok` = false.

Assert that `out.path[0][0] === l1`.

**Draw.** View 460 x 320.
- A binary tree with 4 leaf circles at the bottom, 2 in the middle and 1 root, each showing its byte. Leaves are `public` and the root is `public` with the label "public key".
- The signing leaf is outlined `message`, with the label "one-time key used".
- Path siblings (`auth`) are `public`, with the label "sent in signature".
- The rebuilt path is drawn step by step: `ok` lines on a match; at `tamper`, the path is drawn as `fail` lines and `rebuilt` shows 204 with `fail`.
- Keys: `leaf-<i>`, `mid-<i>`, `root`, `path-<k>`, `rebuilt`.

**Captions:**
- `Four one-time public keys: 231, 167, 46 and 36.`
- `Fingerprint them in pairs, 205 and 211, then once more: 233 is the public key.`
- `Leaf 2 signs. The signature carries 231 and 211 from beside the path.`
- `Changed to hellp, the climb ends at 204, not 233. Rejected.`

**Check it yourself.**
- Fields: `msg` ("Message", default `hellp`), capped at 40 characters.
- Rebuild with `xmssPkFromSig` from the stored signature `sig` and the new fingerprint.
- Output: `The climb ends at {root}; the public key is 233: {valid|rejected}.` Take 233 from `KEYS.pk[1]`.

**Claims.**

```yaml
- id: slhdsa.tree.idea
  text: One-time keys are fingerprinted in pairs, then the pairs in pairs, up to a single root. The root is the public key, so one short public key covers many one-time keys.
  evidence: test
  pointer: tests/slhdsa.test.ts
- id: slhdsa.tree.path
  text: A signature names one leaf and carries the fingerprints beside its path to the root. The checker rebuilds the leaf from the one-time signature, climbs, and must arrive at the root. A changed message arrives somewhere else.
  evidence: test
  pointer: tests/slhdsa.test.ts
- id: slhdsa.tree.hash
  text: The standard describes SLH-DSA as a hash-based signature scheme. Each step shown here is a fingerprint and nothing else.
  evidence: citation
  pointer: https://csrc.nist.gov/pubs/fips/205/final
- id: slhdsa.note.toy
  text: Here a fingerprint is one byte, so a matching input turns up within a few hundred tries. SLH-DSA-SHAKE-128s uses 16-byte fingerprints and chains of 16 positions. Its trees have 512 leaves and are stacked 7 layers deep. The bottom layer signs a few-time key that signs the message, and the leaf is picked by the message fingerprint.
  evidence: test
  pointer: tests/slhdsa.test.ts
```

- `slhdsa.tree.idea` and `slhdsa.tree.path` are proved by:
  - `a tree of fingerprints: the path from any leaf rebuilds the root, and a changed path node gives a different root`;
  - `toy size: the same code signs and verifies, and fails on a changed message…`.
- `slhdsa.tree.hash` is UNVERIFIED. The FIPS 205 PDF was fetched but not readable as text here. Check the doi before adding the claim.
- `slhdsa.note.toy` is proved by:
  - `at toy size a one-byte fingerprint is matched by trying a few hundred inputs`;
  - `the real sizes: SLH-DSA-SHAKE-128s has a 32-byte public key …, chains of 16 and trees of 512 leaves in 7 layers`.
  - The few-time layer and the leaf choice are in `sign()` and are exercised by the 128f byte-identical test.
- Scene: `intro: ['slhdsa.tree.idea', 'slhdsa.tree.path', 'slhdsa.tree.hash']`, `notes: ['slhdsa.note.toy']`.

## Scene 6: `pq-sizes`, "What a signature costs in bytes"

**One idea.** The quantum-safe signatures are much larger. An SLH-DSA signature is thousands of bytes, against 64 for today's curve signatures.

**Trace.** `signatureSizes()` from `src/crypto/sigsizes.ts`. Use one step per scheme, in the order Ed25519, RSA-2048, ML-DSA-65, SLH-DSA-SHAKE-128s, each adding one bar. Fields: `name`, `pk`, `sig`, `blocks` = `Math.ceil(sig / 64)`, `shown` (index). Values: 64/32, 256/256, 3309/1952, 7856/32.

**Draw.** View 460 x 360.
- Each signature is a block of small squares, one square per 64 bytes (`n: 'blocks'` on the current scheme's squares). Ed25519 is 1 square, RSA-2048 4, ML-DSA-65 52, SLH-DSA-SHAKE-128s 123.
- Lay the squares out in rows of 20 under the scheme's name.
- Roles: `public` for all (signatures are sent). Label each with `sig` bytes (k) and "public key {pk} bytes" in `plain`.
- Keys: `sq-<scheme>-<j>`, `name-<scheme>`, `sig-<scheme>`.

**Captions:**
- `Ed25519: a 64-byte signature, one square.`
- `RSA-2048: 256 bytes, four squares.`
- `ML-DSA-65: 3309 bytes, 52 squares, with a 1952-byte public key.`
- `SLH-DSA-SHAKE-128s: 7856 bytes, 123 squares, with a 32-byte public key.`

**Check it yourself.**
- Fields: `count` ("Signatures in a page load", default `5`, integer from 1 to 1000; anything else returns `Type a whole number from 1 to 1000.`).
- Output: `{count} signatures: Ed25519 {count*64} bytes, ML-DSA-65 {count*3309}, SLH-DSA-SHAKE-128s {count*7856}.` Take the per-signature numbers from `signatureSizes()`.

**Claims** (measurement claims use only bench placeholders; the names carry digits, so they are bench values too):

```yaml
- id: pqsign.size.sig
  text: The cost is size. A {bench:pqsign.slhdsa.name} signature is {bench:pqsign.slhdsa.sig} bytes and an {bench:pqsign.mldsa.name} signature is {bench:pqsign.mldsa.sig} bytes. An {bench:pqsign.ed25519.name} signature is {bench:pqsign.ed25519.sig} bytes, and an {bench:pqsign.rsa.name} signature is {bench:pqsign.rsa.sig}.
  evidence: measurement
  pointer: scripts/bench/pqsign.ts
- id: pqsign.size.ratio
  text: One {bench:pqsign.slhdsa.name} signature takes the space of {bench:pqsign.slhdsa.edRatio} {bench:pqsign.ed25519.name} signatures.
  evidence: measurement
  pointer: scripts/bench/pqsign.ts
- id: pqsign.size.keys
  text: Public keys are {bench:pqsign.slhdsa.pk} bytes for {bench:pqsign.slhdsa.name}, {bench:pqsign.mldsa.pk} for {bench:pqsign.mldsa.name}, {bench:pqsign.ed25519.pk} for {bench:pqsign.ed25519.name} and {bench:pqsign.rsa.pk} for the number in an {bench:pqsign.rsa.name} key.
  evidence: measurement
  pointer: scripts/bench/pqsign.ts
```

- Bench values (from `npm run bench`):

  | key | value |
  | --- | --- |
  | `mldsa.sig` | 3,309 |
  | `mldsa.pk` | 1,952 |
  | `slhdsa.sig` | 7,856 |
  | `slhdsa.pk` | 32 |
  | `ed25519.sig` / `ed25519.pk` | 64 / 32 |
  | `rsa.sig` / `rsa.pk` | 256 / 256 |
  | `slhdsa.edRatio` | 123 |

- The test `signature sizes worked out from structure match generated signatures and the bench` ties `signatureSizes()`, the bench and generated signatures together.
- Scene: `intro: ['pqsign.size.sig', 'pqsign.size.keys']`, `notes: ['pqsign.size.ratio']`.

## Where the toy picture would mislead (covered by notes above)

- **Small secrets are found by trying** (`mldsa.note.small`). With hundreds of numbers they are not.
- **The toy challenge can be guessed** (`mldsa.note.guess`). The real one cannot.
- **The toy keeps the whole totals** (`mldsa.note.round`). The real scheme drops low digits and sends hints.
- **One-byte fingerprints are matched by trying** (`slhdsa.note.toy`). The real ones are 16 bytes. The real scheme also stacks trees and adds a few-time layer that the pictures leave out.

## Unverified

- `mldsa.standard` (FIPS 204) and `slhdsa.tree.hash` (FIPS 205): the PDFs were fetched but could not be read as text in this session. Open them before adding these claims.
- ACVP vectors were read through a fetch tool that passes pages through a model. The SLH-DSA values match both our code and the library byte for byte, which confirms them. For ML-DSA only the 125-character prefix is used.


## Orchestrator review (2026-12-06)

- `mldsa.standard`: VERIFIED. The FIPS 204 abstract says ML-DSA is believed secure even against a large-scale quantum computer. Add the claim as written.
- `slhdsa.tree.hash`: reworded above to what the FIPS 205 abstract says (hash-based). Use the wording above; ignore the UNVERIFIED remarks about it.
- The ML-DSA official vector test now checks the whole public key.
