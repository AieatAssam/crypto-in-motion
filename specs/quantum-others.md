# The quantum problem: other families (Falcon, HQC, why more than one)

Additions to the existing chapter `src/chapters/quantum.ts` (id `quantum`, order 60, title "The quantum problem", moment claim `quantum.moment`, unchanged). Append three scenes after `mlkemOpen`, exported from a new file `src/scenes/pqothers.ts`:

```ts
import { pqFalcon, pqHqc, pqFamilies } from '../scenes/pqothers';
// scenes: [mlkemKey, mlkemSend, mlkemOpen, pqFalcon, pqHqc, pqFamilies]
```

Reference code: `src/crypto/falcon.ts`, `src/crypto/hqc.ts` (reuse `src/crypto/mlkem.ts` `mul`/`centred` and `src/crypto/keccak.ts` `shake256`). Tests: `tests/falcon.test.ts`, `tests/hqc.test.ts`. Measurements: `scripts/bench/pqothers.ts` (already run; values are in `src/generated/bench.json`).

## Standardisation status (checked 2026-12-06)

| Status | Algorithm | Evidence |
| --- | --- | --- |
| Standardised | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), all published 13 August 2024 | https://csrc.nist.gov/publications/fips (lists 203, 204, 205 as Final, 8/13/2024; no FIPS 206 or 207 listed) |
| Draft published | none of the algorithms below | the same list, and the CSRC drafts search, show no FIPS 206 or FIPS 207 draft |
| Selected, no draft yet | FN-DSA (Falcon), to be FIPS 206. Selected 5 July 2022. NIST presented "FIPS 206: FN-DSA (Falcon)" at the 6th PQC Standardization Conference, 25 Sep 2025, but no draft has been published | https://csrc.nist.gov/news/2022/pqc-candidates-to-be-standardized-and-round-4 ; https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon ; NIST IR 8547 (October 2026, approved 2026-10-21), section 2.1.1: "NIST is developing a FIPS that specifies a digital signature algorithm derived from FALCON", https://doi.org/10.6028/NIST.IR.8547 |
| Selected, no draft yet | HQC (KEM). Selected 11 March 2025. NIST said then it expected a draft in about a year and a final standard in 2027; as of December 2026 no draft is published | https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption ; NIST IR 8547 section 2.1.2: "A FIPS that specifies HQC-KEM is under development" |

The CSRC post-quantum project page (https://csrc.nist.gov/projects/post-quantum-cryptography, marked updated 4 December 2026) says Falcon and HQC "were selected for ongoing standardization; that process is underway". Secondary sites report that the FIPS 206 draft was submitted for internal approval in August 2025; that is not on a NIST page I could read, so nothing here relies on it.

Primary sources read for this spec:

- Falcon specification v1.2 (2020-10-01), https://falcon-sign.info/falcon.pdf. Read: section 2.2 (GPV framework; round-off "leaks information about the basis B"; Klein's randomized sampler "is proven to leak no information about the basis B"), section 3.9 (signing: the naive rounding "is known to be insecure and to leak the private key"), section 3.10 Algorithm 16 (verify), section 3.11 (encodings), Table 3.3 (n = 512, q = 12289, bound 34034726, public key 897 bytes, signature 666 bytes).
- Nguyen and Regev, "Learning a Parallelepiped: Cryptanalysis of GGH and NTRU Signatures" (Eurocrypt 2006; journal version), https://courant.nyu.edu/~regev/papers/gghattack.pdf. Abstract: each GGH-style signature leaks information on the secret key; "400 signatures are sufficient to recover the NTRUSign-251 secret key".
- HQC specification v5.1 (2026-11-09), https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf. Read: section 1 (security "based on the Quasi-Cyclic Syndrome Decoding (QCSD) problem"), section 3.5 (concatenated shortened Reed-Solomon outer code and duplicated RM(1,7) inner code, Tables 6 and 7), section 3.6 (HQC-PKE: s = x + h·y; u = r1 + h·r2; v = C.Encode(m) + Truncate(s·r2 + e); decrypt decodes v - Truncate(u·y)), section 4 (Table 8: HQC-1 n = 17669, ω = 67, ωr = ωe = 76, DFR < 2^-127; Table 9: HQC-1 encapsulation key 2241 bytes, ciphertext 4433 bytes, shared key 32 bytes; "parameters are chosen based on the minimal workfactor of the best known attacks"). Note: v5.1 changed ω and ωr by 1 from v5.0, so older sources give different numbers.
- NIST news, 11 March 2025 (HQC): "a backup standard that is based on a different math approach than ML-KEM", HQC "built around ... error-correcting codes".
- FIPS 203/204/205 landing pages: titles "Module-Lattice-Based Key-Encapsulation Mechanism Standard", "Module-Lattice-Based Digital Signature Standard", "Stateless Hash-Based Digital Signature Standard".

## What is real size, what is toy only

- **Falcon verify: real.** `falcon512Verify` in `src/crypto/falcon.ts` parses real Falcon-512 public keys and detached signatures (header bytes, 14-bit key numbers, the compressed signature format with all its rejection rules), hashes to a point with our SHAKE-256, and runs the same `verify()` the toy uses. Tests check it accepts every signature made by `@noble/post-quantum` and agrees with that library on 300 single-bit corruptions.
- **Falcon key generation and signing at full size: library only.** Our code does not generate Falcon-512 keys or sign at full size (that needs NTRUSolve over a tower of fields and the fast Fourier sampler with floating point). `toyKeygen` is Falcon's key equation at one number per slot (extended Euclid); `toySign` is Babai rounding, which is what Falcon deliberately does not do (see the notes).
- **No official Falcon test vector is typed in.** The NIST round 3 answer files are published inside a zip archive (`falcon-round3.zip` on https://falcon-sign.info/); none was read in plain text in this session, and downloading the archive needs the user's permission, which this session could not ask for. The full-size cross-check is against `@noble/post-quantum` 0.7.1 only, which states it passes the round 3 answer files and labels itself pre-FIPS-206.
- **HQC: reduced model, no full size.** No HQC library is installed and HQC-128 was not implemented. `src/crypto/hqc.ts` runs the real HQC-PKE equations (section 3.6) with general functions, but: one duplicated first-order Reed-Muller block replaces the concatenated Reed-Solomon plus duplicated Reed-Muller code; switch positions are drawn by a simple rejection sampler, not the standard's byte-exact `SampleFixedWeightVect`; the bit order inside a Reed-Muller codeword is ours; the KEM layer (salted Fujisaki-Okamoto transform, hashing to the shared key) is not modelled. The only link to real size that is tested is HQC's rule for n (smallest prime above the code length for which 2 is primitive), which reproduces 17669, 35851 and 57637 from Table 8.

## Test names (for claim pointers)

`tests/falcon.test.ts` (16):
1. full size: our Falcon-512 verify accepts every library signature, and the pair is inside the bound
2. full size: a changed message or another key is rejected
3. full size: our verify agrees with the library on 300 single-bit changes to signatures and keys
4. full size: hashing to a point gives 512 numbers on the clock of 12289, and the same nonce and message give the same point
5. full size: the signature that needs no secret, (hash, 0), is far outside the bound
6. the real sizes: 512 numbers per slot on a clock of 12289, an 897-byte public key, and signatures under 752 bytes
7. toy: the secret rows and the public rows make the same grid
8. toy: signing every possible hash with the secret rows gives a short pair that the shared verify accepts
9. toy: signing counts the target in secret steps, rounds each count, and the signature is target minus the point reached
10. toy: the box drawn for the secret rows has its far corner at one of each row added, a grid point
11. toy: with the public rows, rounding finds a point on the line s2 = 0, so the signature is the hash itself, rejected for most hashes
12. toy: changing the published s2 by one moves s1 by h and the signature fails
13. toy: in two dimensions the public number h alone gives a short basis in a few steps, and that basis signs every hash
14. toy leak: the spread of rounding signatures over all hashes has the shape of the secret rows, not of the public ones
15. toy: with 97 positions on the clock, different messages share a hash and so a signature
16. toy: the grid drawn on the page has a point at every whole-number pair with s1 + s2·h = 0

`tests/hqc.test.ts` (13):
1. n follows HQC's rule: 17669, 35851 and 57637 for the three published code lengths, and 37 for the toy's 32
2. multiplying rows is the same in either order and adds rotated copies
3. toy: sampled secrets have exactly the stated number of switches on
4. what remains after taking away u·y is the codeword with exactly the leftover flips
5. toy: decryption gives the message back whenever the leftover flips number 7 or fewer
6. toy: with the stated weights some runs fail, and every failure had more than 7 flips
7. the code corrects any 7 flipped switches
8. too many errors: flipping 9 of the 16 switches where two codewords differ decodes to the wrong message
9. at toy size the secret y is found by trying every pair of positions
10. the key: s is x plus a copy of h turned round by each switch on in y
11. the pattern: for each of the 16 choices it is one block of 8 switches written 4 times
12. the sent rows: u is r1 plus h times r2, and v is the pattern plus s times r2 plus e, cut to the pattern length
13. the model's shape: one inner pattern of 8 switches written 4 times, no outer code, and opening gives the four choices, not a shared key

Bench keys (in `src/generated/bench.json`): `falcon.toy.q` 97, `falcon.toy.trivialPass` 15, `size.falcon512.pk` 897, `size.falcon512.sigRuns` 50, `size.falcon512.sigMean` 655, `size.falcon512.sigMax` 657, `size.mlkem768.ek` 1184, `size.mlkem768.ct` 1088, `size.mldsa44.pk` 1312, `size.mldsa44.sig` 2420, `size.slhdsa128s.pk` 32, `size.slhdsa128s.sig` 7856, `size.x25519.pk` 32, `size.ed25519.pk` 32, `size.ed25519.sig` 64, `hqc.toy.runs` "10,000", `hqc.toy.fails` 228, `hqc.toy.pairs` 666, `hqc.real.choicesDigits` 190. Size values are plain numbers so the comparison scene can draw them.

---

## Scene 1: `pq-falcon`

- **Export:** `pqFalcon`. **Title:** `Signing with short secret steps`. **View:** `[460, 506]`.
- **One idea:** a Falcon signature is the short difference between a hashed target and a nearby grid point; only the holder of short secret steps can find a nearby point, and anyone can check the difference with the public key.
- **Toy parameters and why they are faithful:** Falcon at one number per slot (n = 1) on a clock of q = 97, secret f = 3, g = 8. This is Falcon's own construction at degree one, not a stand-in: the public key is h = g/f on the clock (35), the secret basis has rows (g, -f) = (8, -3) and (G, -F) = (3, 11) with f·G - g·F = q, the public basis has rows (q, 0) = (97, 0) and (-h, 1) = (-35, 1), and verification is the same `verify()` call Falcon-512 uses (s1 = c - s2·h on the clock, then s1² + s2² against a limit). Only the size shrinks (512 numbers on a clock of 12289 become 1 number on a clock of 97) and the signer is rounding instead of Falcon's randomized sampler (said in a note). The toy limit is `toyBound(K.secret)` = 55, the far corner of the box rounding can land in. The grid is genuinely geometric, which is why a geometric picture is allowed here.

### Setup (module level)

```ts
import { gridPoints, hashToPoint, toyBound, toyKeygen, toySign, verify } from '../crypto/falcon';
import { centred, type Ring } from '../crypto/mlkem';
const K = toyKeygen(97, 3, 8);          // { q: 97, f: 3, g: 8, F: -11, G: 3, h: 35, secret: [[8,-3],[3,11]], pub: [[97,0],[-35,1]] }
const R1: Ring = { n: 1, q: 97 };
const BOUND = toyBound(K.secret);       // 55
const NONCE = new Uint8Array(40);       // real Falcon draws 40 random bytes per signature; fixed here so the page repeats
const MSG = 'pay Alice 5';
const PLOT = 50;                        // the grid is listed, and plotted, with both numbers in -PLOT..PLOT
```

### Trace (`trace()`), one object per step, fields

`babai()` in `src/crypto/falcon.ts` returns the `target`, the unrounded `counts` (num / det) and the rounded `z`, and `corner(B)` the far corner of the box two rows span, so the scene does no arithmetic of its own. `trace()` throws unless the checker recovers `s1` from `s2` (for both the signer and the forger) and each `z` is its count rounded.

Every step carries the same fields; `stage` (0 to 6) decides what is drawn. Values for `pay Alice 5`:

- Key and grid: `h` 35; `grid` = `gridPoints(K.q, K.h, PLOT)`, `points` its length (105); `sec` = K.secret, `pub` = K.pub, `corner` = `corner(K.secret)` ([11, 8]); strings `pub0` "(97, 0)", `pub1` "(-35, 1)", `sec0` "(8, -3)", `sec1` "(3, 11)" built from those arrays; `bound` 55; `msg`.
- Hash and rounding: `c` = `hashToPoint(R1, NONCE, utf8(MSG))[0]` (17); `t1`, `t2` = g.target (17, 0), where `g = toySign(K.secret, 97, c)`; `a1`, `a2` = g.counts to 2 decimals ("1.93", "0.53"); `z1`, `z2` = g.z (2, 1); `p1`, `p2` = g.point (19, 5), `near` "(19, 5)".
- Signature and check: `s1`, `s2` = g.s (-2, -5); `v = verify(R1, [K.h], [c], [g.s[1]], BOUND)`; `check1` = v.s1[0] (-2); `sizeSum` "-2 times -2 plus -5 times -5"; `norm` = v.norm (29); `verdict` "accepted" or "rejected".
- Forger: `b = toySign(K.pub, 97, c)`; `bp1`, `bp2` = b.point (0, 0); `bs1`, `bs2` = b.s (17, 0); `bv = verify(R1, [K.h], [c], [b.s[1]], BOUND)`; `bSizeSum` "17 times 17 plus 0 times 0"; `bnorm` 289; `bok` = bv.ok; `bverdict` "forgery accepted" or "forgery rejected".

| stage | shows |
| --- | --- |
| 0 | grid, both pairs of steps |
| 1 | target |
| 2 | counts and rounding: the secret box and the nearby point |
| 3 | the signature: first number (not sent), second number (sent) |
| 4 | the checker works out the first number |
| 5 | size, defined in words with the trace's numbers, against the limit; the honest checker's verdict |
| 6 | the forger, who has only the public steps |

### Draw

Plot area: s1 to the right, s2 upwards, both from -PLOT to PLOT, 4 view units per step, origin at (230, 220). Keys are stable across steps. All positions come from trace arrays; only layout offsets are typed.

- `pt-i`: small circle per grid point, role `plain`, `n: 'points'`. `origin`: circle at (0, 0).
- `pub-a`, `pub-b`: lines, role `public`, to `pub[0]` and `pub[1]`, cut where they leave the plot; when an arrow is cut, a plain note "cut at the edge" says so. Labels `k: 'pub0'`, `k: 'pub1'` and the words "public steps".
- `sec-a`, `sec-b`: lines, role `secret`, labels `k: 'sec0'`, `k: 'sec1'` and the words "secret steps". `sec-box`: path through 0, `sec[0]`, `corner`, `sec[1]`, role `secret`, stages 2 to 5.
- `target` (stage 1 on): circle at (t1, t2), role `message`, label `k: 'c'` and "target".
- `near` (stages 2 to 5): circle at (p1, p2), role `plain` (target minus the signature, so anyone can work it out) with an ink outline `cursor-near`, label `k: 'near'` and "nearby point". `diff` (stages 3 to 5): line from near to target, role `plain`.
- Stages 3 to 5: `s1` role `plain`, "first number, not sent" (anyone can work it out from the second); `s2` role `public`, "second number, sent".
- Stage 4: `check1`, role `plain`, "first number, as the checker works it out".
- Stage 5: "size", `k: 'sizeSum'`, "is", `k: 'norm'` (role `plain`: a quantity); "limit", `k: 'bound'`; `k: 'verdict'`, role `ok` if accepted else `fail` (the honest checker's outcome).
- Stage 6: `bnear` circle at (bp1, bp2), role `attacker`, "forger's point"; `bdiff` line to the target, role `attacker`; "forger's difference" with `k: 'bs1'`, `k: 'bs2'`, role `attacker`; "size", `k: 'bSizeSum'`, "is", `k: 'bnorm'` (plain); "limit", `k: 'bound'`; `k: 'bverdict'`, role `fail` when rejected and `attacker` when a forgery gets through.

### Captions (real values from the trace above)

- stage 0: `Each dot is a pair where first plus 35 times second lands on 0.`
- stage 1: `The message pay Alice 5 hashes to 17, so the target is (17, 0).`
- stage 2: `In secret steps the target is 1.93 and 0.53; rounded, 2 and 1.`
- stage 3: `The signature is the difference (-2, -5). Only -5 is sent.`
- stage 4: `From -5 and 35 the checker works out the first number, -2.`
- stage 5: `Size is each number times itself, added: 29. Limit 55: accepted.`
- stage 6: `A forger with public steps only reaches (0, 0): size 289, forgery rejected.`

### Check it yourself

- `label`: `Sign and check`. Field `msg`, label `Message`, default `pay Alice 5`.
- Reject empty input or more than 60 characters: `Type a message of 1 to 60 characters.`
- Run the same `sign(msg)` as the trace (hash, secret signing, check, forger with the public steps, `bv = verify(R1, [K.h], [c], [b.s[1]], BOUND)`).
- Output, two literals joined: `` `Hash ${c}. Secret steps give (${v.s1[0]}, ${g.s[1]}), size ${v.norm} of ${BOUND}: ${say(v.ok)}.` `` and `` ` A forger with public steps gives (${b.s[0]}, ${b.s[1]}), size ${bv.norm}: ${forged(bv.ok)}.` ``
- Computed examples: `pay Alice 5` gives `Hash 17. Secret steps give (-2, -5), size 29 of 55: accepted. A forger with public steps gives (17, 0), size 289: forgery rejected.` `pay Alice 50` gives hash 96, secret (-1, 0) size 1 accepted, forger (-1, 0) size 1: forgery accepted (the toy weakness the note `pqfalcon.public-rate` states).

### Claims (`claims.yaml`, add with the scene)

```yaml
- id: pqothers.status
  text: NIST has chosen two more designs for future standards, Falcon for signatures and HQC for agreeing on a key. Its transition report of October 2026 says the standards for both are still being written.
  evidence: citation
  pointer: https://doi.org/10.6028/NIST.IR.8547

- id: pqfalcon.grid
  text: A Falcon public key is a list of numbers on a clock, called h. The pairs of whole numbers where the first plus the second times h lands on zero form a grid of points. With one number on a clock of 97, as here, the grid is flat and can be drawn.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.bases
  text: Two pairs of steps reach every point of this grid. The public pair, (97, 0) and (-35, 1), is long and slanted. The secret pair, (8, -3) and (3, 11), is short. Both reach the same points.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.sign
  text: To sign, the message is hashed to a position on the clock, which marks a target point. The signer counts how many of each secret step it takes to reach the target, rounds each count to a whole number, and takes the short difference between the target and the point reached. Only the second number of that difference is sent.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.verify
  text: Anyone can check a signature with the public key alone. They work out the first number of the difference from the second and h, then confirm that the pair's size, each number times itself, added, is within the limit. Changing the second number by one moves the first by h, and the check fails.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.public
  text: Rounding with the long public pair only reaches the point at zero, so the difference it gives is the hash itself, too long for most hashes.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.public-rate
  text: On this small clock {bench:falcon.toy.trivialPass} of the {bench:falcon.toy.q} possible hashes are short enough to pass anyway.
  evidence: measurement
  pointer: scripts/bench/pqothers.ts

- id: pqfalcon.public-real
  text: At the real size the hash itself is more than a hundred times over the limit.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.flat
  text: In two dimensions this is easy to break. A few steps of whole-number arithmetic on the public pair give a short pair, and that pair signs every hash.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.dims
  text: Falcon-512 uses 512 numbers in each half of the pair, so its grid has 1024 dimensions. Its security rests on finding short steps in such grids being hard.
  evidence: citation
  pointer: https://falcon-sign.info/falcon.pdf

- id: pqfalcon.leak
  text: Rounding gives the secret away. Signatures made by rounding fill a box shaped by the secret pair, and here the spread of all 97 possible signatures matches that shape to within five percent.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.leak-history
  text: This is not only a problem at small size. In 2006 Nguyen and Regev reported recovering the secret key of NTRUSign, an earlier scheme that signed by rounding, from 400 signatures.
  evidence: citation
  pointer: https://courant.nyu.edu/~regev/papers/gghattack.pdf

- id: pqfalcon.random
  text: Falcon does not round. It picks the nearby point with carefully shaped randomness, a method its designers cite as proven to reveal nothing about the secret pair. The signer in this picture is the unsafe rounding one.
  evidence: citation
  pointer: https://falcon-sign.info/falcon.pdf

- id: pqfalcon.collide
  text: With only 97 positions on the clock, different messages often share a hash and so share a signature. The real hash is 512 numbers on a clock of 12289.
  evidence: test
  pointer: tests/falcon.test.ts

- id: pqfalcon.size
  text: Falcon-512 uses 512 numbers per list on a clock of 12289, with an 897-byte public key. The code on this page checks real Falcon-512 signatures, made by an established library, with the same check step as the picture.
  evidence: test
  pointer: tests/falcon.test.ts
```

Scene wiring: `intro: ['pqothers.status', 'pqfalcon.grid', 'pqfalcon.bases', 'pqfalcon.sign', 'pqfalcon.verify']`, `notes: ['pqfalcon.public', 'pqfalcon.public-rate', 'pqfalcon.public-real', 'pqfalcon.flat', 'pqfalcon.dims', 'pqfalcon.leak', 'pqfalcon.leak-history', 'pqfalcon.random', 'pqfalcon.collide', 'pqfalcon.size']`.

Citation checks: `pqothers.status` (IR 8547 sections 2.1.1 and 2.1.2, read); `pqfalcon.dims` (Falcon spec: n = 512, lattice in dimension 2n, security from SIS over NTRU lattices, also stated on https://falcon-sign.info/; read); `pqfalcon.leak-history` (abstract, read); `pqfalcon.random` (section 2.2, "proven to leak no information about the basis B", read). None UNVERIFIED.

---

## Scene 2: `pq-hqc`

- **Export:** `pqHqc`. **Title:** `Hiding four choices under flipped switches`. **View:** `[460, 380]`.
- **One idea:** HQC sends a message as a codeword that can repair a few wrong switches, hidden under switches flipped by the public key; the secret holder removes everything except a few wrong switches, and the code repairs those.
- **Toy parameters and why they are faithful:** `P = { n: 37, m: 3, mult: 4, w: 2, wr: 2, we: 2 }`. The equations are HQC-PKE's exactly (section 3.6). The code is HQC's inner code at smaller size: RM(1,3) (4 message bits in 8 switches) written 4 times, 32 switches, where HQC-1 uses RM(1,7) (8 bits in 128 switches) written 3 times, 384 switches, and then 46 of those blocks under a Reed-Solomon code (dropped here, said in a note). n = 37 follows HQC's rule (smallest prime above the code length for which 2 is primitive), the same rule that gives 17669 for HQC-1. Secrets have 2 switches on where HQC-1 has 67 and 76. Switches are things you can count; nothing is a metaphor.

### Setup

```ts
import { decrypt, encrypt, keygen, leftover, sampleToy, weight, type HqcParams } from '../crypto/hqc';
const P: HqcParams = { n: 37, m: 3, mult: 4, w: 2, wr: 2, we: 2 };
const SEED = 'crypto in motion';
const MSG = [1, 0, 1, 1];
const D = sampleToy(P, SEED);
const K = keygen(D.h, D.x, D.y);
const C = encrypt(P, K.h, K.s, MSG, D.r1, D.r2, D.e);
const O = decrypt(P, D.y, C.u, C.v);
const FLIPS = leftover(P, D.x, D.y, D.r1, D.r2, D.e);
```

In `trace()`, compute `xor(O.received, C.codeword)` with the crypto module's `xor` and throw unless it equals `FLIPS`; `wrong` lists the positions where that row is on. Counts use the module's `weight`.

### Trace, fields

Fixed on every step: `h`, `x`, `y`, `s` (arrays of 0/1, length 37), `hOn` 15, `xOn` 2, `yOn` 2, `sOn` 18, `msg` "1011".

| # | kind | fields and source |
| --- | --- | --- |
| 0 | `key` | as fixed |
| 1 | `encode` | `codeword` = C.codeword (32 switches; first block 11000011, repeated 4 times); `copies` 4 |
| 2 | `send` | `r1`, `r2`, `e` (D), `u` = C.u (`uOn` 16), `v` = C.v (32 switches, `vOn` 13) |
| 3 | `remove` | `uy` = O.uy (`uyOn` 18); `received` = O.received; `wrong` = positions where received differs from codeword, `flips` = weight(FLIPS) = 9 |
| 4 | `vote` | `sums` = O.sums ([3,3,0,2,2,1,3,3]: copies on per column, out of 4) |
| 5 | `decode` | `got` = O.msg joined ("1011"); `right` = got === msg (true); `result` = `right ? 'right' : 'wrong'` ("right") |

Also on every step: `block` = 2^m (8) and `copies` = mult (4), so no 8 or 4 is typed in the drawing or captions.

### Draw

- Rows of 37 switches, 11 view units apart from x = 30, label above each row. On is a filled 9 by 9 square, off a flat bar, in the row's role. `n: 'hOn'`, `xOn`, `yOn`, `sOn`, `uOn`, `vOn`, `uyOn` on the on-squares.
- Rows appear only on the stages that use them: stage 0 h, x, y, s; stage 1 the same plus the pattern; stage 2 h, s, the sender's random r1, r2, e, then u and v; stage 3 y, u, v and "u times secret y, taken away from v"; stages 4 and 5 only the grids.
- Roles: h, s, u, v `public`; x, y `secret`; u times y `secret` (only the holder of y can make it, and with it anyone could read the choices); r1, r2, e `noise`, drawn as rings on a plain line because the noise outline is too thin to read as a flat bar; the pattern and the received word `message`.
- From stage 1: the pattern as `copies` rows of `block` switches (`cw-i`), 26 units per column and 24 per copy, labelled "pattern sent, 4 copies". From stage 3: the received word in the same shape to its right (`rec-i`), labelled "receiver is left with", with a small `noise` ring under each wrong switch (`flip-i`, `n: 'flips'`) and, on every stage that draws rings, a key "ring under a switch: that switch is wrong".
- Stages 4 and 5: `sum-j` (`k: 'sums.j'`) centred under column j of the received word, with "copies on, per column".
- Stage 5: "choices sent" `k: 'msg'` and "choices got" `k: 'got'`, both `message`; `k: 'result'`, role `ok` when right, else `fail`, with "choices got compared with those sent".

### Captions (real values)

- step 0: `Public h has 15 switches on. Secret x and y have 2 and 2.`
- step 1: `The choices 1011 become 8 switches, written 4 times: 32 in all.`
- step 2: `The sent rows u and v have 16 and 13 switches on.`
- step 3: `Taking away u times y leaves the pattern with 9 switches wrong.`
- step 4: `Copies on in each column: 3, 3, 0, 2, 2, 1, 3, 3.`
- step 5: `The closest pattern is 1011, the choices sent: right.`

### Check it yourself

- `label`: `Send and open`. Fields: `seed`, label `Seed text`, default `crypto in motion`; `extra`, label `Extra error switches`, default `0`.
- Bad input: seed empty or over 40 characters, or extra not a whole number from 0 to 20: `Use a seed of 1 to 40 characters and 0 to 20 extra switches.`
- Run with `Q = { ...P, we: 2 + extra }`: `d = sampleToy(Q, seed)`, `k = keygen(d.h, d.x, d.y)`, `c = encrypt(Q, k.h, k.s, MSG, d.r1, d.r2, d.e)`, `o = decrypt(Q, d.y, c.u, c.v)`, `f = weight(leftover(Q, d.x, d.y, d.r1, d.r2, d.e))`.
- Output: with `const got = o.msg.join('')` and `const result = got === '1011' ? 'right' : 'wrong'`: `` `${f} switches came out wrong. Sent 1011, got ${got}: ${result}.` ``
- Computed examples: `crypto in motion`, 0: `9 switches came out wrong. Sent 1011, got 1011: right.` `crypto in motion`, 8: `14 switches came out wrong. Sent 1011, got 0001: wrong.` `hello`, 0: `5 switches came out wrong. Sent 1011, got 1011: right.` `hello`, 16: 11 wrong, got 1101, wrong.

### Claims

```yaml
- id: pqhqc.why
  text: NIST chose HQC in March 2025 as a backup to ML-KEM that rests on different mathematics, error-correcting codes instead of grids of points.
  evidence: citation
  pointer: https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption

- id: pqhqc.key
  text: Everything here is a row of switches, on or off, and adding two switches means on plus on gives off. The public key is a row h of random switches and a row s. To make s, take a secret row with two switches on, and add a copy of h, turned round by the position of each switch on in a second secret row y.
  evidence: test
  pointer: tests/hqc.test.ts

- id: pqhqc.send
  text: To send four on-off choices, the sender writes them as a pattern of 8 switches, 4 times over. With a few random switches of their own, they build a row u from h, and a row v by adding switches made from s to the pattern.
  evidence: test
  pointer: tests/hqc.test.ts

- id: pqhqc.open
  text: The receiver combines the first row with the secret y and adds the result to the second. What remains is the pattern with some switches wrong. Each column has four copies, so the receiver counts them and picks the pattern that agrees best.
  evidence: test
  pointer: tests/hqc.test.ts

- id: pqhqc.fail
  text: The pattern can repair any 7 wrong switches. Past that it may pick the wrong one. 9 wrong switches in the right places are enough to turn one message into another.
  evidence: test
  pointer: tests/hqc.test.ts

- id: pqhqc.fail-rate
  text: With these small rows, {bench:hqc.toy.fails} of {bench:hqc.toy.runs} runs came out wrong.
  evidence: measurement
  pointer: scripts/bench/pqothers.ts

- id: pqhqc.fail-real
  text: For the smallest real size, HQC-1, the specification puts the chance of a wrong answer below one in a number 39 digits long.
  evidence: citation
  pointer: https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf

- id: pqhqc.small
  text: With 37 switches, trying all 666 ways to place two switches on finds the secret y.
  evidence: test
  pointer: tests/hqc.test.ts

- id: pqhqc.choices
  text: At the real size, listing every way to place a secret's switches would take a count {bench:hqc.real.choicesDigits} digits long.
  evidence: measurement
  pointer: scripts/bench/pqothers.ts

- id: pqhqc.real
  text: In version 5.1 of the specification (November 2026), HQC-1 uses rows of 17669 switches with 67 on in each secret, a 2241-byte public key and a 4433-byte ciphertext. The sizes are set against the best attacks known.
  evidence: citation
  pointer: https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf

- id: pqhqc.chain
  text: Real HQC chains two codes, an outer one over bytes and an inner one written several times.
  evidence: citation
  pointer: https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf

- id: pqhqc.reduced
  text: This page uses one small inner code only, a pattern of 8 switches written 4 times, with no outer code. It leaves out the step that turns the choices into a shared key, so it is a reduced model.
  evidence: test
  pointer: tests/hqc.test.ts
```

Scene wiring: `intro: ['pqhqc.why', 'pqhqc.key', 'pqhqc.send', 'pqhqc.open']`, `notes: ['pqhqc.fail', 'pqhqc.fail-rate', 'pqhqc.fail-real', 'pqhqc.small', 'pqhqc.choices', 'pqhqc.real', 'pqhqc.chain', 'pqhqc.reduced']`. `pqhqc.reduced` points at the "model's shape" test; the earlier sentence "No full-size HQC runs here" was dropped because no test can show it.

Citation checks: `pqhqc.why` (NIST news page, read); `pqhqc.fail-real` (Table 8, DFR < 2^-127; 2^127 = 170141183460469231731687303715884105728, 39 digits); `pqhqc.real` (Tables 8 and 9 and section 4.1, read); `pqhqc.chain` (section 3.5, read). None UNVERIFIED.

---

## Scene 3: `pq-families`

- **Export:** `pqFamilies`. **Title:** `Why keep more than one family`. **View:** `[470, 420]`.
- **One idea:** the standards come from different families of hard problems, and each family pays a different price in bytes.
- **Data:** this scene draws measured sizes, not a toy run. The trace reads `src/generated/bench.json` (`import bench from '../generated/bench.json'`, as `src/claims.ts` does); the numbers there come from `scripts/bench/pqothers.ts`, which generates every key, ciphertext and signature with fixed seeds (ML-KEM-768 with our `src/crypto/mlkem.ts`; Falcon-512, ML-DSA-44 and SLH-DSA-SHA2-128s with `@noble/post-quantum`, each Falcon signature also checked with our `falcon512Verify`; X25519 and Ed25519 with `node:crypto`). In `trace()`, throw if any key is missing. HQC gets no bar: nothing here generates it at full size (note `pqhqc.real` gives its published sizes).

### Trace, one step per group (each step adds bars; earlier bars stay)

| # | kind | bars added: (key, label, family, bytes from bench key) |
| --- | --- | --- |
| 0 | `curves` | `x25519-pk` "X25519 public key", curve, `size.x25519.pk` (32); `ed25519-pk` "Ed25519 public key", curve, `size.ed25519.pk` (32); `ed25519-sig` "Ed25519 signature", curve, `size.ed25519.sig` (64) |
| 1 | `mlkem` | `mlkem-ek` "ML-KEM-768 public key", lattice, `size.mlkem768.ek` (1184); `mlkem-ct` "ML-KEM-768 ciphertext", lattice, `size.mlkem768.ct` (1088) |
| 2 | `falcon` | `falcon-pk` "Falcon-512 public key", lattice, `size.falcon512.pk` (897); `falcon-sig` "Falcon-512 signature, average", lattice, `size.falcon512.sigMean` (655) |
| 3 | `mldsa` | `mldsa-pk` "ML-DSA-44 public key", lattice, `size.mldsa44.pk` (1312); `mldsa-sig` "ML-DSA-44 signature", lattice, `size.mldsa44.sig` (2420) |
| 4 | `slhdsa` | `slh-pk` "SLH-DSA-SHA2-128s public key", hash, `size.slhdsa128s.pk` (32); `slh-sig` "SLH-DSA-SHA2-128s signature", hash, `size.slhdsa128s.sig` (7856) |

Each step object holds `bars` (array of `{ key, label, family, bytes }` so far), `count` (bars.length) and `max`, the largest size over every group, which sets the full bar width on every step.

### Draw

- One row per bar, 34 view units apart: label text above (role `plain`), bar below from x = 12 with width `bytes / max * 380`, and the byte count after the bar with `k: 'bars.i.bytes'`. Put `n: 'count'` on every bar rect. A bar narrower than 2 units is drawn 2 wide, and whenever that happens the picture says "The shortest bars are widened to show."
- Every bar is something published (a public key, a ciphertext or a signature), so every bar has role `public`. The family is shown as a plain-word tag after the label: "curve family", "grid family" (grids of points, the page's word for lattices) or "hash family".
- Row keys are the bar keys above, so bars keep their place as later steps add rows.

### Captions (real values)

- step 0: `Today's curve keys are 32 bytes and an Ed25519 signature is 64.`
- step 1: `ML-KEM-768 sends a 1184-byte key and a 1088-byte ciphertext.`
- step 2: `Falcon-512: an 897-byte key, signatures averaging 655 bytes.`
- step 3: `ML-DSA-44: a 1312-byte key and a 2420-byte signature.`
- step 4: `SLH-DSA rests on hashing only: a 32-byte key, a 7856-byte signature.`

### Check it yourself

- `label`: `Add up a chain`. Field `count`, label `Signatures and keys in a chain`, default `3`.
- Bad input: not a whole number from 1 to 100: `Use a whole number from 1 to 100.`
- Output: read every size from `bench`, never type it. With `const b = (k: string) => Number(bench[k as keyof typeof bench])` and `const pair = (sig: string, pk: string) => n * (b(sig) + b(pk))`, compute `ed = pair('size.ed25519.sig', 'size.ed25519.pk')`, `fa = pair('size.falcon512.sigMean', 'size.falcon512.pk')`, `ml = pair('size.mldsa44.sig', 'size.mldsa44.pk')`, `sl = pair('size.slhdsa128s.sig', 'size.slhdsa128s.pk')`, then return two literals joined with a space: `` `${n} signatures and ${n} public keys:` `` and `` `Ed25519 ${ed} bytes, Falcon-512 ${fa}, ML-DSA-44 ${ml}, SLH-DSA ${sl}.` ``
- Computed example, 3: `3 signatures and 3 public keys: Ed25519 288 bytes, Falcon-512 4656, ML-DSA-44 11196, SLH-DSA 23664.`

### Claims

Measurement claims cannot contain typed digits, so scheme names with digits (ML-KEM-768 and so on) stay in the drawn labels, not in these sentences.

```yaml
- id: pqfamilies.why
  text: NIST wants a backup that rests on different mathematics, so that a weakness found in one family does not leave nothing to switch to.
  evidence: citation
  pointer: https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption

- id: pqfamilies.measured
  text: Each bar is a size in bytes, measured by this site's benchmark script. The ML-KEM key and ciphertext come from the code behind this page. The Falcon, ML-DSA and SLH-DSA keys and signatures come from an established library, @noble/post-quantum, and this page's code also checks each Falcon signature. The curve keys and signature come from the crypto module built into Node.js.
  evidence: measurement
  pointer: scripts/bench/pqothers.ts

- id: pqfamilies.falcon-vary
  text: Falcon signatures vary in length. The bar is the average of {bench:size.falcon512.sigRuns} signatures, the longest of which was {bench:size.falcon512.sigMax} bytes.
  evidence: measurement
  pointer: scripts/bench/pqothers.ts

- id: pqfamilies.mlkem
  text: The ML-KEM standard relates its security to the Module Learning with Errors problem, and its full title calls it module-lattice-based, that is, built on grids of points.
  evidence: citation
  pointer: https://doi.org/10.6028/NIST.FIPS.203

- id: pqfamilies.mldsa
  text: ML-DSA is built on module lattices, grids of points, too, as its full name, Module-Lattice-Based Digital Signature Algorithm, says.
  evidence: citation
  pointer: https://doi.org/10.6028/NIST.FIPS.204

- id: pqfamilies.falcon
  text: Falcon's security rests on finding short steps in NTRU lattices, a different grid of points.
  evidence: citation
  pointer: https://falcon-sign.info/

- id: pqfamilies.hqc
  text: HQC's security rests on decoding a family of random codes, a problem about rows of switches rather than grids.
  evidence: citation
  pointer: https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf

- id: pqfamilies.slhdsa
  text: SLH-DSA is built from hash functions, a third family.
  evidence: citation
  pointer: https://doi.org/10.6028/NIST.FIPS.205
```

Scene wiring: `intro: ['pqfamilies.why', 'pqfamilies.measured']`, `notes: ['pqfamilies.falcon-vary', 'pqfamilies.mlkem', 'pqfamilies.mldsa', 'pqfamilies.falcon', 'pqfamilies.hqc', 'pqfamilies.slhdsa', 'pqhqc.real']`.

Citation checks: `pqfamilies.why` (NIST news, read); `pqfamilies.mldsa`, `pqfamilies.slhdsa` (FIPS titles, read on the CSRC FIPS list); `pqfamilies.falcon` (falcon-sign.info home page: "short integer solution problem (SIS) over NTRU lattices", read); `pqfamilies.hqc` (section 1, read). `pqfamilies.mlkem` (FIPS 203 abstract: "The security of ML-KEM is related to the computational difficulty of the Module Learning with Errors problem", read). None UNVERIFIED.

## Gate notes for the scene task

- Every string or template literal in `src/` must stay under 16 whitespace-separated tokens, counting each `${...}` and any words inside it. That is why verdict words are trace fields (`verdict`, `bverdict`, `result`) rather than ternaries inside captions, and why check outputs are two literals joined with a space. Build captions as templates over trace fields, for example `` `From ${s.s2} and ${s.h} the checker gets ${s.check1}.` `` plus `` `Size ${s.norm} is within ${s.bound}: ${s.verdict}.` ``.

- The three titles have no capitalised word after the first, so they pass the gate's title-case rule without changes to `gate/proper.txt`.
- Captions are each under 16 words and use no symbols outside `real: true` elements.
- Claim IDs are lower case with dots and hyphens only, as the gate's ID pattern requires.
