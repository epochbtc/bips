```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Decaf448 Public Keys in Tapscript
  Authors: Benjamen Keroack <EMAIL>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 340, 341, 342, bk-schnorr, bk-tapscript
```

## Abstract

This document specifies Schnorr signatures over the decaf448 group (RFC 9496), and gives meaning to 56-byte public keys in BIP342 tapscript (leaf version 0xc0): `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` verify a 112-byte Decaf448 Schnorr signature for a 56-byte key.

decaf448 is the prime-order group built on Ed448-Goldilocks, with order about 2<sup>446</sup> and rho about 2<sup>222.8</sup>. The signature scheme is [bip-bk-schnorr](bip-bk-schnorr.md) with decaf448's encoding in place of a Weierstrass point encoding. Hashing is BIP340 tagged SHA-256, as in every other tapscript key type; SHAKE256, which Ed448 uses, is not needed. No new opcodes, leaf versions or output types are introduced.

## Motivation

Tapscript has one elliptic-curve key type, secp256k1, at about 2<sup>128</sup>. Proposals add a 521-bit curve at about 2<sup>260</sup> ([bip-p521-tapscript](https://github.com/rbitcoin-org/bips/blob/p521-tapscript/bip-p521-tapscript.md), [bip-satp521d1-tapscript](bip-satp521d1-tapscript.md)), at five to seven times the verification cost of a BIP340 check. Decaf448 fills the step between them:

- **About 2<sup>223</sup> against generic attacks**, far above secp256k1, from a curve whose prime was chosen for speed and whose parameters have no unexplained constants. Ed448-Goldilocks passes the SafeCurves criteria, including twist security.
- **Cheaper than a 521-bit curve.** Verification measures 4.5–5.0 times a BIP340 check, against 5.0–6.0 for P-521 and 5.9–7.3 for satp521d1 on the same machines. Signatures are 112 bytes against 132, keys 56 bytes against 66.
- **A prime-order group with a canonical encoding.** decaf448 removes Ed448's cofactor of 4: every 56-byte string decodes to at most one group element, every element has exactly one encoding, and there is no small-subgroup or malleability case for a verifier to handle. That makes it fit bip-bk-schnorr's design, which assumes prime order.
- **Standardization and deployed code.** Ed448 is in RFC 8032 and FIPS 186-5; decaf448 is RFC 9496. Its arithmetic is libdecaf's, which OpenSSL's curve448 code derives from.

Like the 521-bit curves, Decaf448 hedges against a classical advance on elliptic-curve discrete logarithms that stops short of a large quantum computer. It does not resist Shor's algorithm. Scripts that need that pair an elliptic-curve key with a hash-based one ([bip-checkshrincs](https://github.com/rbitcoin-org/bips/blob/p2mr-checkshrincs/bip-checkshrincs.md)).

## Specification

### Group

| Parameter | Value |
|---|---|
| Field | *p* = 2<sup>448</sup> − 2<sup>224</sup> − 1 |
| Curve | edwards448: *x*<sup>2</sup> + *y*<sup>2</sup> = 1 + *d*·*x*<sup>2</sup>·*y*<sup>2</sup>, *d* = −39081 (RFC 7748, RFC 8032) |
| Group | decaf448 (RFC 9496 §5), of prime order *ℓ* |
| *ℓ* | 2<sup>446</sup> − 13818066809895115352007386748515426880336692474882178609894547503885 |
| Generator *G* | RFC 9496's canonical generator, 2·*B* for the edwards448 base point *B*, encoded as `66`×28 ‖ `33`×28 (hex) |

### Notation and encodings

The definitions are bip-bk-schnorr's, with these changes:

- *L* = 56. bitlen(*ℓ*) = 446.
- *int(x)* is the integer whose 56-byte little-endian encoding is *x*. *bytes(x)* is the 56-byte little-endian encoding of an integer 0 ≤ *x* < 2<sup>448</sup>.
- *encode_point(P)* is RFC 9496 §5.3.2 Encode. It is defined for every element except the identity.
- *decode_point(b)* is RFC 9496 §5.3.1 Decode, which rejects non-canonical field encodings, negative field elements and non-squares. In addition, *decode_point* fails if the result is the identity (the string of 56 zero bytes). No other bip-bk-schnorr encoding names the identity, and an identity public key would accept any signature *(r, s)* with *encode_point(s·G)* = *r*.
- The curve name in tags is `DECAF448`. The six tags are `DECAF448/nonce/0`, `DECAF448/nonce/1`, `DECAF448/challenge/0`, `DECAF448/challenge/1`, `DECAF448/aux/0` and `DECAF448/aux/1`.
- *hash_to_scalar(tag, x)* = (*int*((*H*<sub>0</sub> ‖ *H*<sub>1</sub>)[0:56]) mod 2<sup>446</sup>) mod *ℓ*, with *H*<sub>0</sub> and *H*<sub>1</sub> as in bip-bk-schnorr. Since 2<sup>446</sup> − *ℓ* < 2<sup>224</sup>, the result differs from uniform by less than 2<sup>−222</sup>.

### Schnorr signatures

Key generation, signing, verification and batch verification are bip-bk-schnorr's, with the notation above. A secret key is 56 bytes, a public key 56 bytes, and a signature *r* ‖ *bytes(s)* is 112 bytes.

Verification of a 112-byte *sig* by a 56-byte *pk* over a message *m*:

1. Let *P* = *decode_point(pk)*. Fail if decoding fails.
2. Let *r* = *sig*[0:56]. Let *s* = *int(sig*[56:112]). Fail if *s* ≥ *ℓ*.
3. Let *e* = *hash_to_scalar("challenge", r ‖ pk ‖ m)*.
4. Let *R'* = *s·G* − *e·P*. Fail if *R'* is the identity.
5. Fail if *encode_point(R')* ≠ *r*.

Decoding *r* is not needed for single verification: *encode_point* always returns a valid encoding, so step 5 rejects any *r* that does not decode. Step 4 is then the only check that rejects *r* = 0<sup>56</sup> with *s* = *e*·*d*, because RFC 9496 encodes the identity as 56 zero bytes. Test vector 17 covers it. Batch verification decodes each *r*. An implementation may compare *R'* with *decode_point(r)* using RFC 9496's equality instead of comparing encodings.

### Tapscript

This section extends bip-bk-tapscript's rules for signature opcodes to one more public key length, in leaf version 0xc0. Everything bip-bk-tapscript says about 48- and 64-byte keys applies to 56-byte keys with the values below. Its handling of empty signatures, the *hash_type* byte, the signature message and the stack is unchanged.

| Public key size | Key type | key_version | Signature sizes (without / with hash_type) | Validation weight per check |
|---|---|---|---|---|
| 56 bytes | Decaf448 | 0x06 | 112 / 113 | 248 |

### Validation weight

bip-bk-tapscript sets each key type's weight to meet two goals: (1) worst-case block validation time must not rise beyond today's, so a check's weight must be at least 50 times its verification time relative to a BIP340 check; (2) an *n*-of-*n* script of one key type should never exhaust its input's budget.

Each further Decaf448 check with a SIGHASH_DEFAULT signature adds 171 bytes to the witness: the 112-byte signature, its 1-byte length, and the 57-byte key push and the opcode in the script. Goal (2) therefore caps the weight at 171, or 3.42× a BIP340 check. Decaf448 measures 4.46–4.96×, so it cannot meet both goals. As in bip-satp521d1-tapscript, this document keeps goal (1): the weight, 248, is 50 times the highest measured ratio, rounded up. Scripts cover the difference with witness padding:

| Spend | Witness bytes counted | Budget (50 + witness) | Charged | Shortfall |
|---|---|---|---|---|
| P2MR, one leaf, `<pk> OP_CHECKSIG` | 175 | 225 | 248 | 23 |
| P2TR script path, depth 0 | 207 | 257 | 248 | 0 |
| each further check in an *n*-of-*n* | +171 | +171 | +248 | +77 |

Single-core key decoding plus verification, against libsecp256k1 BIP340 verification as Bitcoin Core builds it (x86-64 assembly on x86-64, portable C on ARM64), in the same process, five runs each of the `cross-bench` workflow of [libsatp521d1](https://github.com/epochbtc/libsatp521d1) on GitHub-hosted runners. Decaf448 uses Ubuntu 24.04's libdecaf 1.0.2 (`libdecaf-dev`) for the group and libsecp256k1's `secp256k1_tagged_sha256` for hashing; it verifies 64 signatures from this document's reference before timing. The other columns are measured in the same job:

| CPU (compiler) | Decaf448 | satp521d1 | P-521 (libsecp521r1) | Decaf448 parse + verify |
|---|---|---|---|---|
| Intel Xeon 6975P-C (gcc 13) | 4.46–4.52× | 5.93–5.97× | 5.00–5.06× | 131 µs |
| AMD EPYC 9V74 (clang 18) | 4.90–4.93× | 7.26–7.27× | 5.98–5.99× | 222 µs |
| Arm Neoverse-N2 (gcc 13) | 4.95–4.96× | 6.57× | 5.34–5.35× | 171 µs |
| Arm Neoverse-N2 (clang 18) | 4.88–4.90× | 7.06–7.07× | 5.67–5.70× | 171 µs |
| Weight / 50 | 4.96× | | | |

libdecaf is the distribution's build, not compiled with the matrix compiler. A tuned build could lower the ratio; the weight assumes none.

## Rationale

**Why decaf448 rather than Ed448.** Ed448 has cofactor 4. A verifier must then choose between cofactored and cofactorless equations, and implementations have disagreed on that choice for Ed25519; a consensus rule cannot tolerate such disagreement. decaf448 is a prime-order group with one encoding per element, so the verification equation has a single meaning. It costs one extra inverse square root per decoding compared with Ed448 point decompression.

**Why not RFC 8032 Ed448 signatures.** Ed448 hashes with SHAKE256 and derives nonces deterministically from the secret key. Using bip-bk-schnorr keeps SHA-256 as Bitcoin's only hash, lets every elliptic-curve key type share one signing and verification structure, sign the BIP341 signature message directly, and take synthetic nonces with auxiliary randomness as BIP340 does.

**Why two tagged hashes.** bitlen(*ℓ*) = 446 needs at least 446 bits of hash output per scalar. Two 32-byte halves give 512, of which 448 are kept. bip-bk-schnorr's rationale for independent halves, rather than one hash expanded, applies unchanged.

**Why little-endian.** RFC 9496 encodes elements and scalars little-endian, and every decaf448 and Ed448 library parses scalars that way. bip-bk-schnorr's curves are big-endian because SEC 1 is. Following each group's own convention lets implementations use their existing parsers.

**Why the identity is rejected.** RFC 9496 Decode accepts the identity. As a public key it would verify any *(r, s)* with *r* = *encode_point(s·G)*, for every message. As *R'* it is the case in the verification note above.

**Why key_version 0x06.** bip-bk-tapscript assigns 0x01 and 0x02, bip-checkshrincs 0x03, bip-p521-tapscript 0x04 and bip-satp521d1-tapscript 0x05. A distinct value keeps the message a Decaf448 key signs different from that of every other key type on the same transaction, whichever of these activate.

**Why 56-byte keys do not collide.** No other key type defined or proposed for tapscript is 56 bytes: secp256k1 keys are 32, bk383 and SHRINCS keys 48, bk511 keys 64, and P-521 and satp521d1 keys 66.

## Security

- **Generic attacks:** rho on a group of order *ℓ* ≈ 2<sup>446</sup> takes about 2<sup>222.8</sup> group operations. The group has no efficiently computable endomorphism beyond negation.
- **Structure** (checked with PARI/GP): the curve has order 4·*ℓ* with *ℓ* prime; its embedding degree exceeds 10<sup>4</sup>; *t*<sup>2</sup> − 4*p* ≈ −2<sup>449.5</sup>, so it has no small-discriminant endomorphism; and it is not anomalous. Its quadratic twist has order 4 times a 446-bit prime, so twist attacks also cost about 2<sup>222.8</sup>, and decaf448's decoding rejects off-curve input in any case.
- **Key derivation must be full-width.** A key derived from a 256-bit seed lies where generic discrete logarithms cost 2<sup>128</sup>. Full-width BIP32-style derivation, descriptors and PSBT fields for 56-byte keys are outside this document.
- **Nonces must be full-width**, per bip-bk-schnorr, with bitlen(*ℓ*) = 446.
- **Quantum:** like every elliptic-curve scheme, Decaf448 falls to Shor's algorithm. A 448-bit curve needs a larger quantum computer than a 256-bit one, but this document does not rely on that.

## Backward compatibility

As bip-bk-tapscript: tapscripts that check signatures against 56-byte keys are valid today for any non-empty signature, and after activation require valid Decaf448 signatures. Relay policy already discourages them (`SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE`), and the 80-byte tapscript stack item limit keeps 112-byte signatures from relaying until it changes.

## Deployment

TBD.

## Test vectors

[`bip-decaf448-tapscript/test-vectors.csv`](bip-decaf448-tapscript/test-vectors.csv) has 20 signature vectors in BIP340's format, with little-endian secret keys: five valid signatures (secret keys 1 and *ℓ* − 1, an empty and a 100-byte message), and fifteen invalid ones (the identity as public key, a negated key, non-canonical, negative and non-square key encodings, *s* = *ℓ*, *s* + *ℓ*, altered *r* and *s*, an *r* that does not decode, *r* = 0 with *s* = *e*·*d*, and signatures of 111 and 113 bytes). `gen_vectors.py` regenerates the file byte for byte.

`check_curve.gp` checks the group order, twist, embedding degree and discriminant in PARI/GP. `reference.py` implements the group and the scheme. `check_rfc.py` checks its encoding and decoding against RFC 9496 Appendix B: the 16 multiples of the generator encode, decode and re-encode exactly, and all 21 invalid encodings are rejected.

Script-level vectors are TBD.

## Reference implementation

`reference.py` (Python, not constant time). A C implementation and a Bitcoin Core branch are TBD; libdecaf and OpenSSL's curve448 code provide the group arithmetic.

## Acknowledgements

decaf448 is Mike Hamburg's construction, specified in RFC 9496 with Henry de Valence, Jack Grigg, Isis Lovecruft, George Tankersley and Filippo Valsorda. Ed448-Goldilocks is also Mike Hamburg's. The signature scheme is Brandon Black's bip-bk-schnorr.

## Copyright

This document is licensed under the 2-clause BSD license.
