# Randomness

New chapter with three scenes. Read `specs/README.md` and `SCENE_RULES.md` first.

## Files

- Chapter: create `src/chapters/randomness.ts`:
  ```ts
  import type { Chapter } from '../journey';
  import { randDrbg, randRepeat, randClock } from '../scenes/randomness';

  const chapter: Chapter = { id: 'randomness', order: 40, title: 'Where secret numbers come from', moment: 'randomness.moment', scenes: [randDrbg, randRepeat, randClock] };
  export default chapter;
  ```
- Scenes: create `src/scenes/randomness.ts` exporting `randDrbg`, `randRepeat`, `randClock`.
- Implementation (done, do not edit): `src/crypto/randomness.ts` (HMAC_DRBG, RFC 6979, recovery from a repeated count, clock-seeded program and search), `src/crypto/signatures.ts` (toy ECDSA, P-256), `src/crypto/sha2.ts` (HMAC-SHA256), `src/crypto/trust.ts`.
- Tests (done): `tests/randomness.test.ts`, plus `tests/signatures.test.ts` for ECDSA. Bench (done): `scripts/bench/randomness.ts`.
- Add the claims below to `claims.yaml` exactly as written, with the scenes.

Which generator, and why: **HMAC_DRBG with SHA-256** from NIST SP 800-90A Rev. 1. It is the one we can test against official vectors (NIST CAVP `HMAC_DRBG.rsp`), and RFC 6979 (deterministic ECDSA, used in the identity chapter) is built on the same update step, so the chapter reuses one piece of code. The ChaCha20-based designs (for example the Linux kernel's) have no official test vectors for the generator as a whole.

Relation to `trust-seeds`: that scene reproduces the 1997 P-curve seeds from `lrand48`. This chapter does not use `lrand48` or those seeds. Scene 3 seeds a sound generator (HMAC_DRBG) with a guessable seed, to show that a good recipe cannot rescue a bad seed. A caption or note may point readers to "Who chose the numbers" by name, but do not redraw the seeds.

## Moment claim

```yaml
- id: randomness.moment
  text: Along the way the browser has picked numbers nobody else should be able to guess, some kept secret for making keys and some sent in the open. TLS requires both kinds to come from a secure random number generator.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8446#appendix-C.1
```

Checked: RFC 8446 appendix C.1, "TLS requires a cryptographically secure pseudorandom number generator (CSPRNG)" and "TLS uses random values (1) in public protocol fields such as the public Random values in the ClientHello and ServerHello and (2) to generate keying material."

---

## Scene 1: `rand-drbg`, "Stretching a seed"

**One idea.** A secure generator is a fixed recipe that stretches a short seed into as many bytes as needed; it adds no randomness of its own, so the same seed always gives the same bytes.

**Size.** Real size: 32-byte K and V, SHA-256, the standard's update and generate steps. The page leaves out two optional inputs: a nonce and a personalisation string. The CAVP test in `tests/randomness.test.ts` exercises the nonce.

**Trace.** Seed `utf8('seed 42')`. Record every HMAC call with the `record` callback of `drbgInstantiate` and `drbgGenerate`.

| step | fields | from |
| --- | --- | --- |
| 0 `start` | `K`, `V` (hex), `seed` text | `drbgStart()` (K is 32 zero bytes, V 32 bytes of 01, as the standard fixes them) |
| 1 to 4 `mix` | `made` (`K` or `V`), `sep` (`00` for calls 1 and 2, `01` for calls 3 and 4), `value` hex, `K`, `V` | the four `DrbgCall`s from `drbgInstantiate(utf8('seed 42'), undefined, undefined, record)` |
| 5 `out` | `made: 'V'`, `out` hex | first call of `drbgGenerate(state, 32, record)`; this V is the output |
| 6 to 7 `forget` | `made`, `sep` (`00` for K, none for V), `K`, `V` | the two update calls after output (the old K and V are overwritten) |
| 8 `again` | `out2` hex, `same` true | `drbgGenerate(drbgInstantiate(utf8('seed 42')), 32).out`; assert equal to step 5 |
| 9 `other` | `seed3` `seed 43`, `out3` hex, `differ` count of differing switches | `drbgGenerate(drbgInstantiate(utf8('seed 43')), 32).out`; count switches of `out XOR out3` |

Assert in `trace()`: step 5's value equals `drbgGenerate(drbgInstantiate(seed), 32).out`, and the update calls leave the new K and V.

Real values (hex, first 8 characters shown in captions, full hex in the trace):
- after mix: K `cc6a871d`, V `27fb94c9`, K `8efd1e89`, V `02a76d61`
- output `8e71c091654ecb3412b843becd395afe9877cd46f84110dcd26c67c5f526a404`
- forget: K `219db949`, V `ffeb0d70`
- seed 43 output begins `c3c9a359`

**Draw** (view 480 by 380). Two rows of 32 squares, one row per value (K and V), each square a byte shown as its two hex characters (keys `K0`..`K31`, `V0`..`V31`); a byte that changed since the last step is outlined with a `cursor`-keyed rectangle. Roles: K and V `secret` (the generator's memory), seed `secret`, the output row (`O0`..`O31`) `secret` (the generator's output is used as a secret; it is not sent here). On steps 8 and 9 draw the second output row under the first (`P0`..`P31`) in role `plain`: the page does not mark bytes as equal or different one by one. Step 9 states the count of differing switches (trace field `differ`) with the label "switches differ from the first run". Step 8 has the text "Identical to the first run" in role `ok` (the page's own check of two runs of the same seed). Labels: "key K", "value V", "seed", "output".
- `real: true`, on steps that make K or V only: `K = HMAC(K, V || sep || seed)` for K at mix steps, `K = HMAC(K, V || sep)` at forget steps, `V = HMAC(K, V)` for V, where `sep` is the trace field (00 or 01).

**Captions:**
- Step 1: `The seed is mixed in. K becomes ${value.slice(0, 8)} and so on.`
- Step 5: `Fingerprint V with K as the key. The result, ${out.slice(0, 8)} and so on, is the output.`
- Step 8: `Same seed, run again: ${out2.slice(0, 8)} and so on, every byte the same.`

**Check it yourself.** Label `Run twice`. Fields `seed` "Seed" default `seed 42` (up to 100 characters), `bytes` "Bytes" default `16` (integer 1 to 64, else `Use 1 to 64 bytes.`). Output:
`First run ${hexA}. Second run ${hexB}. ${same ? 'Identical' : 'Different'}.`

**Claims** (intro: `rand.drbg.stretch`, `rand.drbg.same`; notes: `rand.drbg.seed`, `rand.drbg.standard`):

```yaml
- id: rand.drbg.stretch
  text: A computer gathers a few unpredictable bytes, the seed, and stretches them with a fixed recipe. The one shown is HMAC_DRBG from NIST. It keeps two 32-byte values and makes each new output by fingerprinting one with the other as the key.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.drbg.same
  text: The recipe adds nothing unpredictable of its own. The same seed gives the same bytes every time. A seed one switch different gives bytes that differ in about half their switches.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.drbg.seed
  text: So everything rests on the seed. Whoever learns or guesses it can run the same recipe and get the same bytes. The test checks this. The same 32-byte seed gives the same 1000 bytes.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.drbg.standard
  text: The generator runs at full size, with 32-byte K and V and SHA-256. The page leaves out two optional inputs, a nonce and a personal label. Our code reproduces the published NIST test values for this generator.
  evidence: test
  pointer: tests/randomness.test.ts
```

Tests: `HMAC_DRBG with SHA-256 matches the NIST CAVP vectors ...` in `tests/randomness.test.ts` (standard; it exercises the nonce, so the sentence about the omitted nonce is about the page, not the test). `same seed, same output ...` (seed, same, 1000 bytes), `failure case: a seed that differs in one switch ...` (same, second sentence), `the generator keeps only K and V ...` (stretch). The RFC 6979 match in `tests/signatures.test.ts` is not cited by `rand.drbg.standard`; the sentence does not rely on it, so the pointer stays on the NIST test. Provenance of the CAVP values: NIST's file is inside `drbgtestvectors.zip` linked from https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators; the two counts in the test were transcribed from a third-party copy (indutny/hmac-drbg on GitHub), named in the test. Our independent implementation reproducing them is the evidence that the copy is faithful. The SP 800-90A PDF (https://doi.org/10.6028/NIST.SP.800-90Ar1) resolves but its text could not be machine-read here: UNVERIFIED as a citation, so no claim cites it.

---

## Scene 2: `rand-repeat`, "One number used twice"

**One idea.** If an ECDSA signer uses the same per-signature secret count for two messages, school algebra on the two public signatures gives back the private key.

**Toy parameters.** `TOY` (101-point curve, base (1, 18)), private count 23, the repeated count 37, messages `Pay Bob 50` (fingerprint 33) and `Pay Ann 30` (fingerprint 90). Signatures by `ecdsaSignWith(TOY.C, TOY.G, 23n, z, 37n)` (the count is passed in on purpose: this is the mistake being shown). Recovery by `recoverFromRepeat(TOY.C.order, r, z1, s1, z2, s2)`. The same two functions recover a P-256 key in the test `full size P-256: ...`; the algebra is identical, only the clock is larger.

**Trace:**

| step | fields | from |
| --- | --- | --- |
| 0 `sign1` | `msg1`, `z1` 33, `r` 20, `s1` 57 | `ecdsaFingerprint`, `ecdsaSignWith(..., z1, 37n)` |
| 1 `sign2` | `msg2`, `z2` 90, `r2` 20, `s2` 64 | same with `z2` |
| 2 `notice` | `sameFirst` true | `r === r2`; this is all the listener needs to notice |
| 3 `subtract` | `dz` 44, `ds` 94 | `rec = recoverFromRepeat(101n, r, z1, s1, z2, s2)`; `rec.dz`, `rec.ds` (33 − 90 and 57 − 64, both wrapped onto the clock of 101) |
| 4 `count` | `k` 37 | `rec.k` (44 divided by 94 on the clock of 101) |
| 5 `key` | `d` 23, `ok` true | `rec.d`; `ok = times(TOY.C, rec.d, TOY.G)` equals the signer's public point (21, 1) |

Assert `rec.k === 37n` and `rec.d === 23n`.

**Draw** (view 480 by 380). A clock of 101 positions as a ring of small dots (`c0`..`c100`, role `plain`, grey) so subtraction and division "on the clock" can be pointed at. The ring has a label "0" at its top and "positions" in its centre; each marker circle has its value written beside it.
- Two signature cards at the top: `sig1`, `sig2`, each with message (role `message`), first half (role `public`, `k: 'r'` / `k: 'r2'`), second half (role `public`, `k: 's1'` / `k: 's2'`).
- Step 2: both first halves outlined together (`same-ring`, role `attacker`), label "same first half".
- Steps 3 and 4: listener working in role `attacker`: texts `k: 'dz'`, `k: 'ds'`, `k: 'k'`, each with a marker circle on the ring at that position and its value beside the marker (`k` bound). Labels "fingerprints apart", "second halves apart", "the repeated count".
- Step 5: `k: 'd'` text role `secret` (the recovered secret is still a secret value; its colour shows what was lost) with an `ok` text `matches the public key`, drawn by the page's own check of the recovered key against the public point.
- `real: true`: `k = (z1 − z2) / (s1 − s2) mod 101` from step 3 on; `d = (s1·k − z1) / r mod 101` from step 4 on, only when `k` is in the trace.

**Captions:**
- Step 2: `Both signatures start with ${r}. The same secret count was used twice.`
- Step 4: `Fingerprints differ by ${dz}, second halves by ${ds}. Dividing gives the count, ${k}.`
- Step 5: `With the count known, one more division gives the private count, ${d}.`

**Check it yourself.** Label `Recover the key`. Fields `d` "Private count" default `23` (1 to 100), `k` "Repeated count" default `37` (1 to 100), `m1` "First message" default `Pay Bob 50`, `m2` "Second message" default `Pay Ann 30` (each up to 200 characters). If `ecdsaSignWith` returns null for either, output `That count gives an unusable signature on this small curve. Try another.` If the two fingerprints are equal on the clock of 101, catch the error and output `These two messages give no equation to solve on this small clock. Try another pair.` Otherwise:
`Both signatures start with ${r}. Recovered count ${k}, recovered private count ${d}.`

**Claims** (intro: `rand.repeat.same`, `rand.repeat.algebra`; notes: `rand.repeat.full`, `rand.repeat.size`, `rand.repeat.fix`):

```yaml
- id: rand.repeat.same
  text: Suppose a signer uses the same per-signature secret count for two different messages. Both signatures then begin with the same first half, which anyone can see.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.repeat.algebra
  text: Each second half depends on the fingerprint, the private key and that count. Take one signature from the other and the private key drops out, leaving the count. With the count known, the private key follows. All of this is division on a clock, school algebra.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.repeat.full
  text: We ran the same recovery at full size on P-256, with two signatures that OpenSSL accepts as valid. It returned the private key.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.repeat.size
  text: The P-256 curve has a number of points 78 digits long, and the full-size test runs the same algebra on it. This page uses 101 positions. On a clock this small, two different messages can share a fingerprint, and then the method gives no answer.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.repeat.fix
  text: A later standard, RFC 6979, removes the random number from ECDSA signing. The count is computed from the private key and the message instead, so two different messages almost certainly get different counts.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc6979#section-3
```

Tests: `toy curve: two signatures with the same k give the private number back ...` (same, algebra), `full size P-256: two signatures that OpenSSL accepts ...` (full, size), `failure cases: different k values give a wrong answer, and equal fingerprints give no equation to solve` (size: the equal-fingerprint case). Citation `rand.repeat.fix`: RFC 6979 section 3, "the value k, instead of being randomly generated, is obtained through the process described in this section"; section 3.2 computes it with HMAC from the private key x and the message hash h1. "Almost certainly" because two messages could in principle share a hash. Our implementation of that process reproduces the RFC's A.2.5 values (test `ECDSA P-256 matches RFC 6979 A.2.5 ...`).

**Incident: UNVERIFIED, not included.** The widely reported case is Sony's PlayStation 3 signing key, presented by fail0verflow at the 27th Chaos Communication Congress in December 2010. The slides (https://fahrplan.events.ccc.de/congress/2010/Fahrplan/attachments/1780_27c3_console_hacking_2010.pdf) downloaded but their text could not be read in this session, and the talk page does not mention ECDSA. Do not write a claim for it.

The bitcoin.org Android alert of August 2013 was opened, but it says only that Android's random number component had "critical weaknesses"; it does not say counts repeated, so it must not be used for this scene.

---

## Scene 3: `rand-clock`, "Guessing the seed"

**One idea.** A sound generator started from a guessable seed, such as the clock time, can be replayed by anyone who tries every plausible seed; the number of tries is the number of seeds, not the size of the key.

**Size.** Real size: HMAC_DRBG with SHA-256, an 8-byte seed holding the Unix time in seconds, 32 bytes sent in the open, then 32 bytes turned into a P-256 private key by `scalarFromBytes`. What is shrunk is only the search window drawn: 200 seconds, not a day. The window ends at the program's second, so the search counts up to the match.

**Why 200 seconds.** The search runs in the browser when the reader presses the check. 200 tries take about 20 to 30 milliseconds in node, which keeps the page well under a tenth of a second. The whole-day figure is measured separately by `scripts/bench/randomness.ts` and quoted in `rand.clock.search`.

**The program** (`clockSession(t)` in `src/crypto/randomness.ts`): seed = the clock second; first 32 output bytes are sent in the open, as a TLS handshake sends its random bytes (RFC 8446 appendix C.1 names both uses); next 32 bytes become the private key. Program time for the trace: `Date.UTC(2023, 10, 14, 13) / 1000` = 1699966800 (13:00:00 UTC, 14 November 2023). The bench uses the same day.

**Trace:** the listener tries the 200 seconds from 12:56:41 to 13:00:00 (`FIRST = T − 199`, `T` = 1699966800), counting up.

| step | fields | from |
| --- | --- | --- |
| 0 `sent` | `sent8` (first 8 hex of the sent bytes, `24bea249`), `clock` `13:00:00`, `total` 200, `tries` 0, `shown` 0 | `clockSession(T).sent`; `searchClock(sent, FIRST, T).tries` for `total` |
| 1 to 6 `try` | `tries` 195..200, `total` 200, `shown` 1..6, `box` 0..5, `second` (`12:59:55` ... `13:00:00`), `got8`, `match`, `boxes` (every box so far) | `drbgGenerate(clockSeeded(t), 32).out` for t = T − 5 .. T |
| 7 `key` | `tries` 200, `keyStart` first 12 hex of the recovered private key, `found` `13:00:00` | `scalarFromBytes(clockSession(found.second).secret, P256.order)` |

Bytes for the last six tries (first 8 hex): 12:59:55 `fb0ec696`, 12:59:56 `d730e314`, 12:59:57 `7445ded4`, 12:59:58 `0bde578e`, 12:59:59 `4454a48a`, 13:00:00 `24bea249` (match). Assert in `trace()` that `searchClock(sent, T − 199, T)` returns `{ second: T, tries: 200 }`, that the last try matches, and that the key derived from `found.second` (not from the known time) equals the program's key, both as a scalar and as a point; throw otherwise.

**Draw** (view 480 by 384). A line of counters at the top: "Clock the program used" (`k: 'clock'`), "Seconds tried so far" (`k: 'tries'`), "Seconds the search tries in all" (`k: 'total'`), and "Last ones shown in the picture" (`k: 'shown'`). So the picture states plainly that it shows the last few of the seconds tried, counted up to the match. Below these, six boxes in two rows of three, one per shown second (`box0`..`box5`), each with its time, the 8 hex characters produced and a verdict. A tried box is role `attacker` with the verdict text "Match" or "No match" in role `attacker`; untried boxes are role `plain`. The box being tried has a `cursor` outline (role `plain`), and the current box's `got8` and `second` are bound with `k`. The target `sent-box` at top, role `public` for `sent8`, label "bytes sent in the open".
- Step 7: `key-text` role `secret`, label "private key, recovered", `k: 'keyStart'`; a `cursor-key` outline; `key-match` text in role `ok`, "Page check: same key as the program made", drawn by the page's own check of the listener's result.
- `real: true`: `seed = 1699966800` on every step, and `d = output mod (n - 1) + 1` on the key step only.

**Captions:**
- Step 0: `The program sent ${sent8} and so on. Its clock read ${clock}.`
- Steps 1 to 6: `Try ${tries} of ${total}, at ${second}. The generator gives ${got8} and so on.` then ` It matches the bytes sent. That was the seed.` or ` No match.`
- Step 7: `Seeded with ${found}, the generator gives a private key beginning ${keyStart}.`

**Check it yourself.** Label `Search`. Fields `start` "Program started, seconds after 13:00 (0 to 3599)" default `120`, `from` "Search starts, seconds after 13:00 (it tries 200 seconds)" default `0` (each integer 0 to 3599). The search tries 200 seconds from `from` and stops at the first match. Output when found:
`Found after ${tries} tries. The private key begins ${first 12 hex}.`
when not found: `Not found in ${tries} tries. The start time was outside the search range.`
Invalid input: `Use whole numbers in the ranges shown.`

**Claims** (intro: `rand.clock.setup`, `rand.clock.search`; notes: `rand.clock.key`, `rand.clock.seed`, `rand.clock.netscape`, `rand.clock.debian`):

```yaml
- id: rand.clock.setup
  text: Here a program seeds the same sound generator with nothing but the clock time in seconds. It sends the first 32 bytes in the open, as a handshake does, and turns the next 32 into a P-256 private key.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.clock.search
  text: A listener who knows the day tries each second from midnight, runs the generator and compares with the bytes sent. A program started at one in the afternoon was found after {bench:rand.clock.tries} tries. The whole day is {bench:rand.clock.dayAll} tries.
  evidence: measurement
  pointer: scripts/bench/randomness.ts

- id: rand.clock.key
  text: Once the second is found, the listener reruns the generator and gets the same private key the program made. The generator was sound. The seed was guessable.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.clock.seed
  text: A seed of 32 unpredictable bytes has a number of possible values 78 digits long. A day has {bench:rand.clock.dayAll} seconds.
  evidence: test
  pointer: tests/randomness.test.ts

- id: rand.clock.netscape
  text: In January 1996 Ian Goldberg and David Wagner reported that the Netscape browser seeded its generator from the time of day and two process numbers. With the seconds and the process numbers known, about a million seeds remained, and they reported testing all of them in about 25 seconds.
  evidence: citation
  pointer: https://people.eecs.berkeley.edu/~daw/papers/ddj-netscape.html

- id: rand.clock.debian
  text: In 2008 Debian announced that the random number generator in its OpenSSL package was predictable, because of a change Debian itself had made. It told users to make all affected keys again from scratch.
  evidence: citation
  pointer: https://lists.debian.org/debian-security-announce/2008/msg00152.html
```

Tests: `clock-seeded generator: from the bytes sent in the open and a one-hour window ...` (setup, key), `failure case: outside the window the search finds nothing ...` (search window), `the seconds in a day and a year, and the size of a 32-byte seed, as stated on the page` (seed: 78 digits; the day is 86,400 seconds). Bench (`scripts/bench/randomness.ts`, from `npm run bench`): `rand.clock.tries` = the tries for a program started at 13:00 when the listener searches the day from midnight, and `rand.clock.dayAll` = the tries for the last second of the day (the whole day, 86,400). Citations checked: Goldberg and Wagner, Dr. Dobb's Journal, January 1996, the page states the seed used "the time of day, the process ID, and the parent process ID", "only one million possible values" for the microseconds once the rest is known, and "about 25 seconds on an HP 712/80". Debian DSA-1571 (May 2008, CVE-2008-0166): "the random number generator in Debian's openssl package is predictable", caused by "an incorrect Debian-specific change", first vulnerable version uploaded 2006-09-17, and all key material "recreated from scratch". Both are reports by the finders and the vendor; nothing on this page reproduces them.

Direction: the bench searches from midnight up to the program's second, and the picture searches the 200 seconds ending at the program's second. Both count up to the match.

## Where the toy would mislead

- Scene 2 uses a 101-point curve, where two different messages share a fingerprint roughly one time in a hundred (7-bit fingerprints wrapped onto 101 positions) and the recovery then has nothing to subtract (the check handles this with its own sentence). At P-256 size that chance is negligible; the test runs the recovery there. The note `rand.repeat.size` gives the real size.
- Scene 3 draws the last six of 200 seconds tried; the search in the picture is not the whole day. The measured numbers in `rand.clock.search` give the real day-long search.
