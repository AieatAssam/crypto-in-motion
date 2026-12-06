# Proving identity, part 2: signatures and certificates

Adds four scenes to the existing chapter. Read `specs/README.md` and `SCENE_RULES.md` first.

## Files

- Scenes: create `src/scenes/signatures.ts` exporting `sigRsa`, `sigEcdsa`, `sigEd`, `sigChain`.
- Chapter: edit `src/chapters/identity.ts` (id `identity`, order 20, title `Proving identity`, moment `identity.moment`, unchanged). Append the four scenes after the RSA ones:
  `scenes: [rsaMultiply, rsaFactor, rsaCost, rsaKeys, rsaLoop, sigRsa, sigEcdsa, sigEd, sigChain]`.
- Implementation (done, do not edit): `src/crypto/signatures.ts`, `src/crypto/randomness.ts` (number helpers and RFC 6979), `src/crypto/sha2.ts` (SHA-512, HMAC), `src/crypto/trust.ts` (curve arithmetic, toy curve), `src/crypto/rsa.ts`.
- Tests (done): `tests/signatures.test.ts`. Bench (done): `scripts/bench/signatures.ts`.
- Add every claim below to `claims.yaml` exactly as written, in the same commit as the scenes.

Messages used everywhere: `Pay Bob 50` (signed) and `Pay Bob 500` (the changed message). Encode with `new TextEncoder().encode(...)`. Do not pick other messages for the traces: the values below were computed for these.

Words for readers: the private key is "the private number" (RSA) or "the private count" (curves). The fingerprint is "the fingerprint". `r` and `s` are "the first half" and "the second half" of the signature. Show the letters only in `real: true` elements.

---

## Scene 1: `sig-rsa`, "Signing with the private number"

**One idea.** A signature is the RSA round trip run the other way: the owner moves the fingerprint with the private number, and anyone moves it back with the public number.

**Toy parameters.** `keygen(7n, 11n, 7n)` from `src/crypto/rsa.ts`: the same 77-position clock, public number 7, private number 43, as in `rsa-keys`. Faithful because signing is the same modpow as decryption (`rsaSign` calls `decrypt`), and checking is the same modpow as encryption (`rsaCheck` calls `encrypt`). The full-size test runs PSS on 2048-bit keys through the same `decrypt`/`encrypt`.

Toy fingerprint: `rsaToyFingerprint(msg, 77n)` keeps the leftmost 6 bits of SHA-256 (one fewer than the 7 bits of 77), so it is always below 77. This mirrors PSS, which makes the encoded message one bit shorter than the key. It is not PSS: the note `sig.rsa.toy` says so.

**Trace** (one record per step; `trace()` calls the functions named):

| step | fields | from |
| --- | --- | --- |
| 0 `message` | `msg: 'Pay Bob 50'`, `z` | `rsaToyFingerprint(utf8(msg), 77n)` gives 16 |
| 1 `sign` | `z`, `d`, `sig` | `k = keygen(7n, 11n, 7n)`, `d = k.d` (43), `sig = rsaSign(z, k)` gives 37 |
| 2 `send` | `msg`, `sig` | unchanged (message and signature now public) |
| 3 `check` | `sig`, `e`, `back`, `ok` | `back = rsaCheck(sig, k)` gives 16; `ok = back === z` |
| 4 `tamper` | `msg2: 'Pay Bob 500'`, `z2`, `back`, `ok2` | `z2 = rsaToyFingerprint(utf8(msg2), 77n)` gives 4; `ok2 = back === z2` (false) |

Assert in `trace()`: `back === z` at step 3 and `ok2 === false` at step 4; throw otherwise.

**Draw** (view 480 by 320). A clock of 77 positions as small circles on a ring (keys `pos0`..`pos76`, role `plain`), like `rsa-keys`. Markers:
- `fp`: circle on position `z`, role `message`, label text "fingerprint" (`fp-label`) and value `k: 'z'`.
- `sig`: circle on position `sig`, role `public`, label "signature" (`sig-label`), `k: 'sig'`. Appears from step 1.
- `priv`: text `k: 'd'`, role `secret`, label "private number" (step 1 only). `pub`: text `k: 'e'`, role `public`, label "public number" (step 3 on).
- `back`: circle on position `back`, role `ok` at step 3 (label "back to the fingerprint"), and at step 4 a second marker `fp2` on `z2`, role `fail`, label "fingerprint of the changed message", `k: 'z2'`.
- Message text `msg-text` role `message`, `k: 'msg'`; at step 4 `msg2-text` role `message`, `k: 'msg2'`.
- `real: true` text: `16 to the power 43, on a clock of 77, is 37` written with symbols, key `real-sign`.

**Captions** (each literal under 16 words; built from step values):
- Step 1: `The owner moves fingerprint ${z} with the private number ${d}. It lands on ${sig}.`
- Step 3: `Anyone moves ${sig} with the public number ${e}. It lands on ${back}, the fingerprint.`
- Step 4: `The changed message has fingerprint ${z2}. The signature still lands on ${back}. No match.`
Real values: z 16, d 43, sig 37, e 7, back 16, z2 4.

**Check it yourself.** Label `Sign and check`. Fields: `msg` "Message" default `Pay Bob 50`; `other` "Message to check" default `Pay Bob 500`. Reject either longer than 200 characters: `Use messages up to 200 characters.` Output:
`Fingerprint ${z}, signature ${sig}. The message to check has fingerprint ${z2}: ${z2 === back ? 'it matches' : 'no match'}.`

**Claims** (intro: `sig.rsa.reverse`, `sig.rsa.fingerprint`; notes: `sig.rsa.toy`, `sig.rsa.pss`, `sig.rsa.pssTest`):

```yaml
- id: sig.rsa.reverse
  text: A signature runs the round trip the other way. The owner moves a number round the clock with the private number. Anyone can move the result on with the public number and see the first number come back.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.rsa.fingerprint
  text: What is signed is not the message but its fingerprint, a number made from the message by SHA-256. Change the message and the fingerprint changes, so the old signature no longer lands on it.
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

- id: sig.rsa.pssTest
  text: Our PSS code, run with 2048-bit keys, makes signatures that OpenSSL accepts, and accepts the signatures OpenSSL makes.
  evidence: test
  pointer: tests/signatures.test.ts
```

Tests proving them: `toy RSA signing on the 77-position clock ...` (reverse; also asserts a SHA-256 fingerprint has 256 switches, for `sig.rsa.toy`), `toy RSA failure case ...` (fingerprint), `toy RSA misleads ...` (toy), `RSASSA-PSS full size ...` and `RSASSA-PSS failure cases ...` (pssTest). Citation checked: RFC 8017 section 8, "RSASSA-PSS is REQUIRED in new applications"; section 8.1 speaks of a "randomly generated salt value"; section 9.1.1 step 4, "Generate a random octet string salt of length sLen", and step 10 sets the encoded message to the key length less one bit. (Also true, not cited: RFC 8446 section 4.2.3 allows only PSS for RSA signatures in TLS 1.3 handshake messages, with a salt as long as the hash; our tests use that salt length, 32.)

---

## Scene 2: `sig-ecdsa`, "Signing on a curve"

**One idea.** On a curve, a signature is a fresh secret count walked from the starting point, plus a second number that ties that count to the fingerprint and the private count; the checker reaches the same point using only public values.

**Toy parameters.** `TOY` from `src/crypto/signatures.ts` = curve `TOY_W` (y² = x³ − 3x + 5 on a clock of 107, 101 points, a prime) and base `TOY_P` = (1, 18). Same shape as P-256 (a = −3, prime number of points). Private count `d = 23n`, public point `times(TOY.C, 23n, TOY.G)` = (21, 1). The per-signature count comes from `ecdsaSign`, which derives it by RFC 6979 at toy size (38 for `Pay Bob 50` with d = 23). Say in no caption that it was drawn at random or that it is fresh: the note `sig.ecdsa.replay` says how it was made, and `sig.ecdsa.fresh` says what the original design does. Fingerprint: `ecdsaFingerprint(TOY.C, msg)` keeps the leftmost 7 bits of SHA-256, the standard rule for a 7-bit group size. Same functions run P-256 in the tests (RFC 6979 A.2.5 vectors, OpenSSL both ways).

**Trace:**

| step | fields | from |
| --- | --- | --- |
| 0 `keys` | `d` 23, `Q` [21, 1] | `times(TOY.C, d, TOY.G)` |
| 1 `fingerprint` | `msg`, `z` 33 | `ecdsaFingerprint(TOY.C, utf8('Pay Bob 50'))` |
| 2 `walk` | `k` 38, `R` [23, 71] | `sig = ecdsaSign(TOY.C, TOY.G, d, utf8(msg))`; `k = sig.k`, `R = sig.R` |
| 3 `first` | `r` 23 | `sig.r` (left-right position of `R`, on the clock of 101) |
| 4 `second` | `kInv` 8, `s` 52 | `sig.kInv`, `sig.s` |
| 5 `checkCounts` | `w` 68, `u1` 22, `u2` 49 | `v = ecdsaVerify(TOY.C, TOY.G, Q, z, sig)` |
| 6 `checkPoint` | `X` [23, 71], `ok` true | `v.X`, `v.ok` |
| 7 `tamper` | `msg2` `Pay Bob 500`, `z2` 9, `X2` [53, 97], `ok2` false | `ecdsaVerify(TOY.C, TOY.G, Q, ecdsaFingerprint(TOY.C, utf8(msg2)), sig)` |

Assert `v.ok`, `v.X` deep-equals `sig.R`, and `ok2 === false`.

**Draw** (view 480 by 420). All 100 affine points of `TOY_W` as small dots (enumerate x from 0 to 106 with `lift`, both mirror images; keys `pt-x-y`, role `plain`; the point at infinity is not drawn, note `sig.ecdsa.size` covers it). Grid 107 by 107 scaled into a 340 square at left.
- `G` dot role `public`, label "starting point". `Q` dot role `public`, label "public key". `d` text role `secret`, label "private count" (`k: 'd'`).
- Step 2: `R` dot role `secret` until step 3, label "fresh count walked" with `k` text role `secret` (`k: 'k'`). Step 3: a vertical line `r-line` from `R` to the axis, role `public`, text `k: 'r'` label "first half".
- Step 4: text `k: 's'` role `public`, label "second half".
- Steps 5 and 6: `u1`, `u2` texts role `public` with labels "count from the start", "count from the public key"; dot `X` role `ok` drawn on top of `R`'s position, label "checker lands here".
- Step 7: dot `X2` role `fail`, label "changed message lands elsewhere".
- `real: true`: `s = k⁻¹(z + r·d) mod 101` with numbers, key `real-s`; `X = u1·G + u2·Q`, key `real-x`.

**Captions:**
- Step 2: `A secret count for this signature alone, ${k}. Walking it lands at ${R[0]}, ${R[1]}.`
- Step 4: `The second half, ${s}, ties the fingerprint ${z} to both secret counts.`
- Step 6: `The checker walks ${u1} from the start and ${u2} from the public key. Same point.`
(Real values above. Write coordinates with a comma and space as shown.)

**Check it yourself.** Label `Sign and check`. Fields `d` "Private count" default `23` (integer 1 to 100, else `Use a private count from 1 to 100.`), `msg` "Message" default `Pay Bob 50` (up to 200 characters). Output:
`First half ${r}, second half ${s}. Checked with the public key: ${ok ? 'good' : 'not good'}.`

**Claims** (intro: `sig.ecdsa.sign`, `sig.ecdsa.verify`; notes: `sig.ecdsa.replay`, `sig.ecdsa.size`, `sig.ecdsa.fresh`):

```yaml
- id: sig.ecdsa.sign
  text: Here the private key is a secret count, and the public key is where that many steps from a fixed starting point land. To sign, the signer picks a second secret count for this signature alone, walks it, and keeps the left-right position. That is the first half. The second half combines it with the fingerprint and both secret counts.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ecdsa.verify
  text: The checker uses only public values. From the signature and the fingerprint it works out two counts, walks one from the starting point and one from the public key, and adds the two points. The signature is good if that lands where the signer landed.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ecdsa.size
  text: This curve has 101 points, one of which has no place on the picture. The standard curve P-256 has a number of points 78 digits long. Our code reproduces the published P-256 test values and agrees with OpenSSL in both directions.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ecdsa.replay
  text: The secret count in this picture was computed from the private key and the message, so the picture comes out the same every time. The next scene shows that way of making it.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.ecdsa.fresh
  text: ECDSA as first designed needs a new random secret count for every signature, and even a slight bias in how it is picked can be turned into an attack.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc6979#section-1
```

Tests: `toy ECDSA on the 101-point curve ...` (sign, verify: asserts the checker lands on R), `toy ECDSA fingerprint keeps the leftmost 7 bits ...` (replay: signing twice gives the same signature), `toy ECDSA failure cases ...`, `P-256 constants ...` (101 and 78 digits), `ECDSA P-256 matches RFC 6979 A.2.5 ...`, `ECDSA P-256 against OpenSSL ...`. Citation checked: RFC 6979 section 1 says k must be fresh, random and uniform, and "Even slight biases in that process may be turned into attacks".

---

## Scene 3: `sig-ed`, "A signature with no random draw"

**One idea.** Ed25519 makes the per-signature secret count from a hash of a secret part of the key and the message, so the same message always gives the same count and no random number is needed.

**Toy parameters.** `TOY_ED` from `src/crypto/signatures.ts`: twisted Edwards curve −x² + y² = 1 + 3x²y² on a clock of 797, 776 points = 8 × 97, base `B` = (140, 4) of order 97. It has the same shape as Ed25519: clock size 5 more than a multiple of 8, a = −1, d not a square, eight times a prime points (all checked in `toy EdDSA curve (p = 797, d = 3) ...`). The same `edKey`, `edSign`, `edVerify` run RFC 8032 Ed25519 in the tests. Reductions: encodings 2 bytes instead of 32; the hash keeps the first 4 bytes of SHA-512 instead of 64 (RFC 8032 section 3 lets H be any hash with 2b bits; b = 16 here). Secret key: the 2 bytes `utf8('k1')`.

**Trace:**

| step | fields | from |
| --- | --- | --- |
| 0 `key` | `prefix` hex `d2df`, `s` 29600, `A` [292, 94] | `key = edKey(TOY_ED, utf8('k1'))`; `prefix` as hex string |
| 1 `count` | `msg` `Pay Bob 50`, `r` 51 | `a = edSign(TOY_ED, utf8('k1'), utf8(msg))`; `a.r` |
| 2 `point` | `R` [458, 563] | `a.R` |
| 3 `halves` | `kk` 8, `S` 74 | `a.k` (name the field `kk`, the scene's caption calls it "the mixing number"), `a.S` |
| 4 `again` | `r2` 51 | `edSign(...)` on the same message again; assert `r2 === r` and the two `sig` byte arrays are equal |
| 5 `other` | `msg2` `Pay Bob 500`, `r3` 37 | `edSign(TOY_ED, utf8('k1'), utf8(msg2)).r` |
| 6 `check` | `ok` true | `edVerify(TOY_ED, key.pub, utf8(msg), a.sig)` |

**Draw** (view 480 by 360). Do not draw the 776 points (too many to label); draw the 97 possible counts as a row of 97 small squares wrapped into rows of 20 (keys `c0`..`c96`, role `plain`, `n` not needed). Highlight:
- `prefix` text role `secret`, label "secret part of the key"; `msg-text` role `message`.
- An arrow-free pair of boxes "fingerprint of secret part and message" (`hash-box`, role `plain`) feeding square `c${r}` filled role `secret`, label "count", `k: 'r'`.
- Step 4: the same square gets a second outline `again` role `ok`, text `k: 'r2'`, label "same message, same count".
- Step 5: square `c${r3}` role `secret`, text `k: 'r3'`, label "another message, another count".
- Step 6: text `ok-text` role `ok`, label "checked with the public key".
- `real: true`: `r = SHA-512(prefix ‖ M) mod L` with numbers.

**Captions:**
- Step 1: `The count comes from a fingerprint of the secret part and the message: ${r}.`
- Step 4: `Signing the same message again gives the same count, ${r2}. Nothing was drawn at random.`
- Step 5: `A different message gives a different count, ${r3}.`

**Check it yourself.** Runs full-size Ed25519 (about 20 ms). Label `Sign twice`. Field `msg` "Message" default `Pay Bob 50` (up to 200 characters). Secret key: the RFC 8032 section 7.1 TEST 1 secret key (`9d61b19d...7f60`, type it in the scene file as the hex string, it is a published test key). Sign twice with `edSign(ED25519, ...)`; output:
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

Tests: `EdDSA derives the per-signature number ...` (derived, same), `toy EdDSA runs the same sign and verify code ...` (toy: asserts a shared count among 300 messages), `toy EdDSA curve (p = 797, d = 3) ...`, `Ed25519 constants ...` (76 digits), `Ed25519 matches RFC 8032 section 7.1 tests 1 to 3 ...`, `Ed25519 against OpenSSL ...`, `ECDSA P-256 matches RFC 6979 A.2.5 ...`. Citation checked: RFC 8032 section 8.2, "EdDSA signatures are deterministic. This protects against attacks arising from signing with bad randomness" ... "range up to full private key compromise".

---

## Scene 4: `sig-chain`, "A chain of signatures"

**One idea.** A certificate is a name and a public key signed by someone else's private key; the browser follows the signatures link by link up to a root key it already holds, and a changed name breaks its link.

**Toy parameters.** Three toy ECDSA keys on `TOY` (101 points): root `Toy Root` private count 23, issuer `Toy Issuer` 58, site `example.com` 77. Two certificates made with `issueCert` (each signs `certBytes`: name, issuer and key joined by `|`). Faithful: each link is a real ECDSA signature over a fingerprint of the certificate bytes, checked with the issuer's public key, as RFC 5280 path validation does; the real certificate holds more fields (note `sig.chain.real`).

**Trace:**

| step | fields | from |
| --- | --- | --- |
| 0 `root` | `rootName`, `rootKey` [21, 1] | `times(TOY.C, 23n, TOY.G)`; "the browser already holds this" |
| 1 `issue1` | `mid` cert: key [76, 38], sig r 21, s 4 | `issueCert('Toy Issuer', times(TOY.C, 58n, TOY.G), 'Toy Root', 23n)` |
| 2 `issue2` | `site` cert: key [25, 19], sig r 87, s 22 | `issueCert('example.com', times(TOY.C, 77n, TOY.G), 'Toy Issuer', 58n)` |
| 3 `check1` | `links.0` (z 65, ok true) | `links = checkChain([site, mid], root)` |
| 4 `check2` | `links.1` (z 13, ok true) | same call |
| 5 `tamper` | `bad.0` (name `examp1e.com`, z 109, ok false), `bad.1` ok true | `checkChain([{ ...site, name: 'examp1e.com' }, mid], root)` |

Assert `links.every(l => l.ok)` and `bad[0].ok === false`. The root's name and key come from the trace's `root` object; they are not inside the chain (the browser holds them).

**Draw** (view 480 by 400). Three stacked cards (rect + texts), root at top, site at bottom:
- Card `card-root`: name text role `public`, key text role `public` (`k: 'rootKey.0'` and `'rootKey.1'` as two texts), label "held by the browser".
- Cards `card-mid`, `card-site`: name (role `message`), key (role `public`), signature halves (role `public`, `k: 'mid.sig.r'` etc.), label "signed by" plus issuer name.
- A line from each card to its issuer card (`link-1`, `link-2`), role `plain` until checked, then `ok` or `fail`, with a text label "checks" or "fails".
- Private counts are never drawn on the chain except as a single `secret` text on the issuing card at the issue steps, label "private count", `k: 'issuerD'` (add `issuerD` to the issue steps: 23 then 58).
- Step 5: site name text changes to `examp1e.com` role `attacker`, label "changed name"; `link-2` becomes `fail`.

**Captions:**
- Step 3: `The site certificate checks with the issuer key. Fingerprint ${links[0].z}.`
- Step 4: `The issuer certificate checks with the root key the browser already holds.`
- Step 5: `Name changed to ${bad[0].name}. Fingerprint ${bad[0].z}, and the issuer signature no longer fits.`

**Check it yourself.** Label `Check the chain`. Field `name` "Site name in the certificate" default `examp1e.com` (1 to 60 characters, else `Use a name of 1 to 60 characters.`). Replace the site certificate's name with it, run `checkChain`, output:
`Site link: ${ok0 ? 'checks' : 'fails'}. Issuer link: ${ok1 ? 'checks' : 'fails'}.`
Typing `example.com` passes, most other names fail, and about one name in 40 passes by chance on this curve (note `sig.chain.toy`).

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
  text: Change one letter of the site name and its fingerprint changes, so the issuer's signature no longer fits and that link fails. Swapping the key or the root fails the same way.
  evidence: test
  pointer: tests/signatures.test.ts

- id: sig.chain.toy
  text: On this small curve a changed name can still pass by chance. Of {bench:sig.cert.tried} changed names we tried, {bench:sig.cert.passed} passed. The picture cannot show how rare this is at full size.
  evidence: measurement
  pointer: scripts/bench.ts

- id: sig.chain.real
  text: A real certificate holds more than a name and a key, including a serial number, the issuer, the dates it is valid and extensions, and the signature covers all of them.
  evidence: citation
  pointer: https://www.rfc-editor.org/rfc/rfc5280#section-4.1
```

Tests: `toy certificate chain: three keys, two signatures ...`, `toy certificate failure cases ...`, `toy certificates mislead ...` (asserts some pass, fewer than 50 of 1000), `the same signing code at full size ...`. Bench: `sig.cert.tried` = "1,000", `sig.cert.passed` = 25 (from `npm run bench`). Citations checked: RFC 5280 section 6.1 ("verify the binding between a subject distinguished name ... and subject public key ... based on the public key of the trust anchor"); section 4.1 lists version, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, extensions inside the signed tbsCertificate.

---

## Dropped or deferred

- RSA PSS is not drawn at toy size: its encoding needs at least 66 bytes of key, so a toy clock cannot hold it. Only the claims `sig.rsa.pss` and `sig.rsa.pssTest` speak about it.
- No incident claims in this part; incidents live in the Randomness chapter.
