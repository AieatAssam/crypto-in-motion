# Proving identity, part 2: signatures and certificates

Adds four scenes to the existing chapter. Read `specs/README.md` and `SCENE_RULES.md` first.

## Files

- Scenes: create `src/scenes/signatures.ts` exporting `sigRsa`, `sigEcdsa`, `sigEd`, `sigChain`.
- Chapter: edit `src/chapters/identity.ts` (id `identity`, order 20, title `Proving identity`, moment `identity.moment`, unchanged). Append the four scenes after the RSA ones:
  `scenes: [rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop, sigRsa, sigEcdsa, sigEd, sigChain]`.
- Implementation (done; `src/crypto/signatures.ts` may gain recording hooks such as `walkHops`, never changed results): `src/crypto/signatures.ts`, `src/crypto/randomness.ts` (number helpers and RFC 6979), `src/crypto/sha2.ts` (SHA-512, HMAC), `src/crypto/trust.ts` (curve arithmetic, toy curve), `src/crypto/rsa.ts`.
- Tests (done): `tests/signatures.test.ts`. Bench (done): `scripts/bench/signatures.ts`.
- Add every claim below to `claims.yaml` exactly as written, in the same commit as the scenes.

Messages used everywhere: `Pay Bob 50` (signed) and `Pay Bob 500` (the changed message). Encode with `new TextEncoder().encode(...)`. Do not pick other messages for the traces: the values below were computed for these.

Words for readers: the private key is "the private number" (RSA) or "the private count" (curves). The fingerprint is "the fingerprint". `r` and `s` are "the first half" and "the second half" of the signature. Show the letters only in `real: true` elements.

---

## Scene 1: `sig-rsa`, "Signing with the private number"

**One idea.** A signature is the RSA round trip run the other way: the owner moves the fingerprint with the private number, and anyone moves it back with the public number.

**Toy parameters.** `keygen(7n, 11n, 7n)` from `src/crypto/rsa.ts`: the same 77-position clock, public number 7, private number 43, as in `rsa-keys`. Faithful because signing is the same modpow as decryption (`rsaSign` calls `decrypt`), and checking is the same modpow as encryption (`rsaCheck` calls `encrypt`). The full-size test runs PSS on 2048-bit keys through the same `decrypt`/`encrypt`.

Toy fingerprint: `rsaToyFingerprint(msg, 77n)` keeps the leftmost 6 bits of SHA-256 (one fewer than the 7 bits of 77), so it is always below 77. This mirrors PSS, which makes the encoded message one bit shorter than the key. It is not PSS: the note `sig.rsa.toy` says so. At this size two messages can share a fingerprint, so no claim may say that any change of message changes the fingerprint; `sig.rsa.fingerprint` speaks only of the page's two messages.

**Trace.** The moves are walked one multiplication per step, as `rsa-keys` does, so the hand visibly travels; `trace()` asserts the walk ends on `rsaSign(z, k)` and `rsaCheck(sig, k)`.

| steps | fields | from |
| --- | --- | --- |
| 1 `message` | `msg`, `z` 16, `value` = z | `rsaToyFingerprint(utf8('Pay Bob 50'), 77n)` |
| 43 `sign` | `count` 1 to 43, `value` = one multiplied by z `count` times; `sig` 37 on the last | assert last `value === rsaSign(z, k)` |
| 1 `send` | `sig` | unchanged |
| 7 `check` | `count` 1 to 7, `value`; on the last `back` 16 and `ok` true | assert last `value === rsaCheck(sig, k) === z` |
| 1 `tamper` | `msg2`, `z2` 4, `ok` false | `rsaToyFingerprint(utf8('Pay Bob 500'), 77n)`; assert `back !== z2` |

**Draw** (view 480 by 330). 77 ticks on a ring, each with `n: 'size'`. A hand (`cursor` ring) at `value`, sliding one position per step. Markers: fingerprint (`message`), signature (`public`, from the end of signing). The landing point is `ok` only at the last check step and `fail` only at the tamper step, each with a plain-word verdict; the changed fingerprint is `message`, never `fail`. A text list on the right: message, fingerprint, signature, private number (`secret`, signing only), public number (`public`, checking on), multiplications done (`k: 'count'`), where the hand is (`k: 'value'`). `real: true` lines: `16^43 mod 77 = 37`, `37^7 mod 77 = 16`.

**Captions** (each literal under 16 words):
- Signing: `Signing: multiplied by ${z}, ${count} of ${d} times. The hand is at ${value}.`; last: `After ${d} multiplications the hand is at ${sig}: the signature.`
- Checking: `Anyone checks: multiplied by ${sig}, ${count} of ${e} times. The hand is at ${value}.`; last: `After ${e} multiplications the hand is back on ${back}, the fingerprint. Good.`
- Tamper: `The changed message has fingerprint ${z2}. The signature still lands on ${back}. No match.`

**Check it yourself.** Label `Sign and check`. Fields: `msg` "Message" default `Pay Bob 50`; `other` "Message to check" default `Pay Bob 500`. Reject either longer than 200 characters: `Use messages up to 200 characters.` Output:
`Fingerprint ${z}, signature ${sig}. The message to check has fingerprint ${z2}: ${z2 === back ? 'it matches' : 'no match'}.`

**Claims** (intro: `sig.rsa.reverse`, `sig.rsa.fingerprint`; notes: `sig.rsa.toy`, `sig.rsa.pss`, `sig.rsa.pss-test`):

```yaml
- id: sig.rsa.reverse
  text: A signature runs the round trip the other way. The owner starts at one and multiplies by the fingerprint the private number of times on the clock. Anyone can start at one, multiply by the result the public number of times, and see the fingerprint come back.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.rsa.fingerprint
  text: What is signed is not the message but its fingerprint, a number made from the message by SHA-256. Here the changed message has another fingerprint, so the old signature does not land on it.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.rsa.toy
  text: On this 77-position clock the fingerprint keeps only six switches, so there are 64 possible fingerprints and different messages often share one. A real fingerprint has 256 switches.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.rsa.pss
  text: Real RSA signatures do not sign the fingerprint this plainly. For new uses the RSA standard requires a method called PSS, which mixes in a randomly generated salt and fills the whole length of the key before signing.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8017#section-8

- id: sig.rsa.pss-test
  text: Our PSS code, run with 2048-bit keys, makes signatures that OpenSSL accepts, and accepts the signatures OpenSSL makes.
  evidence: test
  pointer: tests/signatures.test.ts
```

Tests: `toy RSA signing on the 77-position clock ...` (reverse, and 256 switches for `sig.rsa.toy`), `toy RSA failure case: on the page, ...` (fingerprint: `Pay Bob 50` gives 16 and signature 37, `Pay Bob 500` gives another fingerprint the signature does not land on), `toy RSA misleads ...` (toy), `RSASSA-PSS full size ...` and `RSASSA-PSS failure cases ...` (pss-test). Citation checked: RFC 8017 section 8, "RSASSA-PSS is REQUIRED in new applications"; section 8.1 speaks of a "randomly generated salt value".

---

## Scene 2: `sig-ecdsa`, "Signing on a curve"

**One idea.** The signer walks a second secret count from the starting point; the left-right position where it lands is the first half. The checker, using only public values, reaches the same point by two walks, one from the starting point and one from the public key, joined together.

**Toy parameters.** `TOY` from `src/crypto/signatures.ts` = curve `TOY_W` (y² = x³ − 3x + 5 on a clock of 107, 101 points, a prime) and base `TOY_P` = (1, 18). Private count `d = 23n`, public key (21, 1). The second secret count comes from `ecdsaSign`, which derives it from the private count and the message by RFC 6979 (38 for `Pay Bob 50`). Name it "second secret count". No label, caption or claim may call it fresh, random, or "for this signature alone": on this page it is derived, and at toy size two messages can share it. `sig.ecdsa.replay` says how the page makes it; `sig.ecdsa.fresh` says what the original design does.

**Walks.** `walkHops(C, k, P)` in `src/crypto/signatures.ts` records the points a doubling walk passes through: read k's binary digits from the left, double the count so far, and add one more step of P when the digit is 1. It asserts that it ends where `times(C, k, P)` ends. Each hop is one trace step.

| steps | what moves | values |
| --- | --- | --- |
| 5 `walk` key | owner walks d = 23 from G | counts 1, 2, 5, 11, 23; lands on Q (21, 1) |
| 1 `fingerprint` | | `z` 33 |
| 6 `walk` sign | owner walks k = 38 from G | counts 1, 2, 4, 9, 19, 38; lands on R (23, 71) |
| 1 `first` | first-half line appears at R's left-right position | `r` 23 (assert R's left-right position equals r) |
| 1 `second` | | `s` 52 |
| 1 `counts` | signer's path removed; the checker never sees it | `u1` 22, `u2` 49 |
| 5 `walk` start | checker walks u1 from G | counts 1, 2, 5, 11, 22 |
| 6 `walk` pub | checker walks u2 from Q, each step adding Q | counts 1, 3, 6, 12, 24, 49 |
| 1 `join` | lines from both walk ends to their sum X | X (23, 71); assert X = R and `addPoints` of the ends = X |
| 1 `match` | X sits on the first-half line: `ok` here only | `ok` true |
| 1 `tamper-counts` | changed message | `z2` 9, `u1b` 6, `u2` unchanged 49 |
| 1 `tamper-walk` | checker's new walk from G, drawn whole | counts 1, 3, 6 |
| 1 `tamper` | join to X2, off the line: `fail` here only | X2 (53, 97), `ok2` false |

Each step also carries `G`, `points` (the 100 points with a position), `pointCount`, `order`, and per-walk hop counts `keyHops`, `signHops`, `startHops`, `pubHops`, `tamperHops` for the `n` ties.

**Draw** (view 480 by 700). The 100 points as hollow dots on a 107 by 107 grid at 4 units per position (`n: 'pointCount'`). Starting point: filled circle (`public`); public key: filled square (`public`). Only the walk under way is drawn: one path per hop, a line ending in a small ring, `secret` for the owner's walks and `public` for the checker's (`n` tied to that walk's hop count). A `cursor` ring rides the walk; a finished checker walk keeps its ring at its end until the join. The point where the walks meet is a diamond (`public` at the join, `ok` or `fail` at the compare steps), with the same diamond as its swatch. Whenever a walk line or join line is on the grid, the walk row names it. The first half is a vertical `public` line across the grid, value at its foot (`k: 'r'`). Under the grid: swatch legend, then the values in use at that step (private count `secret`, fingerprint `message`, second secret count `secret` while signing, first and second half `public`, the checker's two counts `public`), a walk row (`owner's walk, secret` or `checker's walk, public`, `count` of `total` steps), and at join, match and tamper the left-right position where the walks meet plus the verdict. No "inverse of the count"; the inverse appears only inside the `real` formula. `real: true`: the current walk point as `count·G = (x, y)`, `s = k⁻¹(z + r·d) mod 101`, `u1·G + u2·Q = (x, y)`.

**Captions** (each literal under 16 words; examples):
- `To sign, the owner walks a second secret count, ${k} steps, from the start.`
- `Double the steps so far, plus one when needed: ${count} of ${total} steps.`
- `The checker works out two counts, ${u1} and ${u2}, from public values only.`
- `The checker adds the two end points. They meet at ${X[0]}, ${X[1]}.`
- `That left-right position, ${X[0]}, is the first half. The signature is good.`
- `The walks meet at ${X2[0]}, ${X2[1]}, off the first-half line. No match.`

**Check it yourself.** Label `Sign and check`. Fields `d` "Private count" default `23` (integer 1 to 100, else `Use a private count from 1 to 100.`), `msg` "Message" default `Pay Bob 50` (up to 200 characters). Output:
`First half ${r}, second half ${s}. Checked with the public key: ${ok ? 'good' : 'not good'}.`

**Claims** (intro: `sig.ecdsa.sign`, `sig.ecdsa.verify`; notes: `sig.ecdsa.replay`, `sig.ecdsa.size`, `sig.ecdsa.fresh`):

```yaml
- id: sig.ecdsa.sign
  text: Here the private key is a secret count, and the public key is where that many steps from a fixed starting point land. A long walk is quick, because each hop can double the steps so far and add one more when needed. To sign, the owner walks a second secret count and keeps the left-right position where it lands. That is the first half. The second half combines it with the fingerprint and both secret counts.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ecdsa.verify
  text: The checker uses only public values. From the signature and the fingerprint it works out two counts, walks one from the starting point and one from the public key, and adds the two points. The signature is good if that lands where the signer landed.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ecdsa.size
  text: This curve has 101 points. One of them, the empty point where a walk of 101 steps ends, has no position, so the picture draws the other 100. The standard curve P-256 has a number of points 78 digits long. Our code reproduces the published P-256 test values and agrees with OpenSSL in both directions.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ecdsa.replay
  text: On this page the second secret count is worked out from the private count and the message by the method of RFC 6979, so the picture comes out the same every time. The next scene shows another way of making a count from the message.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ecdsa.fresh
  text: ECDSA as first designed draws the second secret count at random for every signature, and even a slight bias in how it is picked can be turned into an attack.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc6979#section-1
```

Tests: `toy ECDSA on the 101-point curve ...` (sign, verify: the checker lands on R), `walking by doubling ends where times() ends ...` (the hop rule in `sig.ecdsa.sign`), `toy ECDSA on the page: the second secret count ...` (replay: k for `Pay Bob 50` equals an RFC 6979 section 3.2 derivation written in the test with OpenSSL's HMAC, equals 38, and repeats), `toy curve on the page: 100 points have a position ...` (size: 100 drawn, 101 steps reach the empty point), `P-256 constants ...` (78 digits), `ECDSA P-256 matches RFC 6979 A.2.5 ...`, `ECDSA P-256 against OpenSSL ...`. Citation checked: RFC 6979 section 1 says k must be fresh, random and uniform, and "Even slight biases in that process may be turned into attacks".

---

## Scene 3: `sig-ed`, "A signature with no random draw"

**One idea.** Ed25519 makes the per-signature count from a fingerprint of a secret part of the key and the message, so the same message always gives the same count and no random draw is needed.

**Toy parameters.** `TOY_ED` from `src/crypto/signatures.ts`: twisted Edwards curve −x² + y² = 1 + 3x²y² on a clock of 797, 776 points = 8 × 97, base `B` = (140, 4) of order 97 (checked in `toy EdDSA curve (p = 797, d = 3) ...`). The same `edKey`, `edSign`, `edVerify` run RFC 8032 Ed25519 in the tests. Encodings 2 bytes instead of 32; the hash keeps the first 4 bytes of SHA-512. Secret key: the 2 bytes `utf8('k1')`.

**Trace.** Fields on every step: `prefix` `d2df`, `msg`, `msg2`, `L` 97 (`TOY_ED.L`, the number of possible counts), `r` 51, `r2` 51, `r3` 37, `runs` (message and count of each run), `R`, `S`, `pubHex` `5e00`, `sigHex` `33024a00`, `ok`.

| step | phase | what moves |
| --- | --- | --- |
| 0 | `inputs` | the secret part and `Pay Bob 50` sit on their cards |
| 1, 2 | `feed`, `out` run 1 | both inputs slide into the fingerprint box; the count slides out onto position 51 of a ring of 97 |
| 3, 4 | run 2, same message | the same inputs go in; the count lands on 51 again (ringed, "the same") |
| 5, 6 | run 3, `Pay Bob 500` | the count lands on 37 |
| 7 | `sign` | the signature, `public`, made with count 51 |
| 8 | `check` | `edVerify(TOY_ED, key.pub, msg, sig)`: `ok` here only |

Assert in `trace()`: run 2 gives the same count and signature bytes as run 1; run 3 gives another count; the signature checks.

**Draw** (view 480 by 590). Two input cards ("secret part of the key", "message") feeding a box labelled "fingerprint". A ring of 97 ticks (`n: 'L'`, with the count `k: 'L'` "possible counts"). Count markers `secret`, labelled on the ring; a table below the ring lists each run's message and count (`k: 'r'`, `'r2'`, `'r3'`). The public key (`public`, `k: 'pubHex'`) is drawn from the first step, the signature (`public`, `k: 'sigHex'`) from the sign step. No mixing number, no curve point: the one idea does not need them. `real: true`: `H(d2df ‖ message) mod 97 = count` at the out steps; `R = 51·B = (x, y), S = 74` at the sign step.

**Captions:**
- `Two inputs: the secret part of the key, ${prefix}, and the message.`
- `Out comes the count, ${r}, one of ${L} possible values.`
- `Out comes ${r2} again. Nothing was drawn at random.`
- `A different message gives a different count: ${r3}.`
- `Anyone checks it with the public key ${pubHex}: ${ok ? 'good' : 'not good'}.`

**Check it yourself.** Runs full-size Ed25519. Label `Sign twice`. Field `msg` "Message" default `Pay Bob 50` (up to 200 characters). Secret key: the RFC 8032 section 7.1 TEST 1 secret key. Output:
`Both signatures begin ${first 16 hex characters}. Same both times: ${same ? 'yes' : 'no'}. Checks: ${edVerify(...) ? 'yes' : 'no'}.`

**Claims** (intro: `sig.ed.derived`, `sig.ed.same`; notes: `sig.ed.why`, `sig.ed.toy`, `sig.ed.rfc`, `sig.ed.ecdsa`):

```yaml
- id: sig.ed.derived
  text: Ed25519 signs on a curve too, but it does not draw its per-signature count at random. It makes the count from a fingerprint of a secret part of the key together with the message.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ed.same
  text: Sign the same message twice and the count, and so the whole signature, is the same. Sign a different message and the count changes.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ed.why
  text: The standard gives the reason. Signing with bad randomness can, for some methods, give away the whole private key, and good random numbers are hard to get right.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc8032#section-8.2

- id: sig.ed.toy
  text: The picture uses a curve with 776 points on a clock of 797, built to the same pattern as Ed25519. Its count has only 97 possible values, so different messages often share one. For Ed25519 the number of possible values is 76 digits long.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ed.rfc
  text: Run at full size, our code produces the signature bytes printed in the Ed25519 standard, and the same bytes as OpenSSL for random keys and messages.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ed.ecdsa
  text: ECDSA can make its count the same way. A later standard, RFC 6979, derives it from the private key and the message, and our P-256 code reproduces its published examples.
  evidence: test
  pointer: tests/signatures.test.ts
```

Tests: `EdDSA derives the per-signature number ...` (derived, same), `toy EdDSA on the page ...` (the page's messages), `toy EdDSA runs the same sign and verify code ...` (toy: a shared count among 300 messages), `toy EdDSA curve (p = 797, d = 3) ...`, `Ed25519 constants ...` (76 digits), `Ed25519 matches RFC 8032 section 7.1 tests 1 to 3 ...`, `Ed25519 against OpenSSL ...`, `ECDSA P-256 matches RFC 6979 A.2.5 ...`. Citation checked: RFC 8032 section 8.2.

---

## Scene 4: `sig-chain`, "A chain of signatures"

**One idea.** A certificate is a name and a public key signed by someone else's private key; the browser follows the signatures link by link up to a root key it already holds, and a changed name breaks its link.

**Toy parameters.** Three toy ECDSA keys on `TOY`: root `Toy Root` private count 23, issuer `Toy Issuer` 58, site `example.com` 77, each written once in the scene (`CHAIN`) and carried into the trace. Two certificates made with `issueCert`.

**Trace:**

| step | fields | from |
| --- | --- | --- |
| 0 `root` | `rootName`, `rootKey` [21, 1] | what the browser holds: a name and a public key, nothing private |
| 1 `issue1` | `mid` cert, `signer` `Toy Root`, `signerD` 23 | `issueCert('Toy Issuer', 58·G, 'Toy Root', 23n)` |
| 2 `issue2` | `site` cert, `signer` `Toy Issuer`, `signerD` 58 | `issueCert('example.com', 77·G, 'Toy Issuer', 58n)` |
| 3 `check1` | `links.0` (z 65, ok true) | `links = checkChain([site, mid], root)` |
| 4 `check2` | `links.1` (z 13, ok true) | same call |
| 5 `tamper` | `siteName` `examp1e.com`, `bad.0` (z 109, ok false), `bad.1` ok true | `checkChain([{ ...site, name: 'examp1e.com' }, mid], root)` |

**Draw** (view 480 by 372). Three stacked cards. The root card says "held by the browser" and shows only the root name and public key. At each issue step a separate panel beside the certificate being signed names the signer and shows its private count (`secret`, `k: 'signerD'`) as "signs with its own private count"; the count never appears on a card. Link lines between cards are `plain` until checked, then `ok` or `fail` from `links[i].ok` or `bad[i].ok` at the step the check is made. Tamper step: the site name is `attacker`, with a panel "someone on the way changed the site name".

**Captions:**
- `${signer} signs the issuer's name and key with its own private count.`
- `The site certificate checks with the issuer key. Fingerprint ${links[0].z}.`
- `On the way, someone changes the name to ${bad[0].name}. Fingerprint ${bad[0].z}: the link fails.`

**Check it yourself.** Label `Check the chain`. Field `name` "Site name in the certificate" default `examp1e.com` (1 to 60 characters, else `Use a name of 1 to 60 characters.`). Output:
`Site link: ${ok0 ? 'checks' : 'fails'}. Issuer link: ${ok1 ? 'checks' : 'fails'}.`

**Claims** (intro: `sig.chain.cert`, `sig.chain.root`; notes: `sig.chain.tamper`, `sig.chain.toy`, `sig.chain.real`):

```yaml
- id: sig.chain.cert
  text: A certificate says that a public key belongs to a name, and carries a signature made with someone else's private key. The browser checks the site's certificate with the issuer's public key, then the issuer's certificate with the next key up.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.chain.root
  text: The chain ends at a root key the browser already holds. Checking the chain confirms, step by step from that root, that the name and key in the site's certificate belong together.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc5280#section-6.1

- id: sig.chain.tamper
  text: In the picture, changing one letter of the site name changes the fingerprint the browser computes, so the issuer's signature no longer fits and that link fails. Swapping the site key or the root fails the same way.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.chain.toy
  text: On this small curve a changed name can still pass by chance. We put {bench:sig.cert.tried} other names, each the word site followed by a number and .com, in place of the site name, and {bench:sig.cert.passed} of them passed. The picture cannot show how rare this is at full size.
  evidence: measurement
  pointer: scripts/bench/signatures.ts

- id: sig.chain.real
  text: A real certificate holds more than a name and a key, including a serial number, the issuer, the dates it is valid and extensions, and the signature covers all of them.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc5280#section-4.1
```

Tests: `toy certificate chain: three keys, two signatures ...`, `toy certificate failure cases ...` (tamper: the changed letter changes the fingerprint the browser computes and fails that link; a swapped key or root fails), `toy certificates mislead ...`, `the same signing code at full size ...`. Bench `scripts/bench/signatures.ts`: replaces the site name with `site0.com` to `site999.com` and counts how many still pass (`sig.cert.tried`, `sig.cert.passed`). Citations checked: RFC 5280 sections 6.1 and 4.1.

---

## Dropped or deferred

- RSA PSS is not drawn at toy size: its encoding needs at least 66 bytes of key, so a toy clock cannot hold it. Only the claims `sig.rsa.pss` and `sig.rsa.pss-test` speak about it.
- Ed25519's second number (the fingerprint of the point, public key and message) and the walked point are not drawn: the scene's one idea is how the count is made.
- No incident claims in this part; incidents live in the Randomness chapter.
