```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: satp521d1 Public Keys in Tapscript
  Authors: Benjamen Keroack <EMAIL>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 340, 341, 342, bk-schnorr, bk-tapscript
```

## Abstract

This document specifies the elliptic curve **satp521d1**, Schnorr signatures over it, and the meaning of 66-byte public keys in BIP342 tapscript (leaf version 0xc0): `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` verify a 132-byte satp521d1 Schnorr signature for a 66-byte key.

satp521d1 is *y*<sup>2</sup> = *x*<sup>3</sup> − 3*x* + 167884 over the field of NIST P-521, *p* = 2<sup>521</sup> − 1. Its constant *b* is the smallest positive integer for which both the curve and its quadratic twist have prime order. Unlike secp256k1 and the bk curves, it has *j* ≠ 0 and a large CM discriminant.

The signature scheme is [bip-bk-schnorr](bip-bk-schnorr.md) with a 66-byte encoding and three tagged hashes per scalar instead of two. The tapscript rules are those of [bip-bk-tapscript](bip-bk-tapscript.md) for one more key length. No new opcodes, leaf versions or output types are introduced.

## Motivation

bip-bk-curves and bip-bk-tapscript add larger curves with secp256k1's shape: *a* = 0, *j* = 0, CM discriminant −3, and the GLV endomorphism. That keeps libsecp256k1's speed and implementation techniques. It also means, as bip-bk-curves states under Known limitations, that "any attack specific to *j* = 0 curves would apply to secp256k1 and to these curves alike."

satp521d1 is a hedge outside that class:
- *j* ≠ 0, no efficient endomorphism, and a CM discriminant far beyond SafeCurves' 2<sup>100</sup> threshold;
- a 521-bit prime order, with rho about 2<sup>260.3</sup>, the same margin as NIST P-521 and the largest of the curves proposed for Bitcoin;
- a prime-order quadratic twist, so twist rho is also about 2<sup>260.3</sup>;
- the arithmetic of NIST P-521 (same field, same *a*), which has been deployed for two decades.

NIST P-521 itself has been proposed for Bitcoin, most recently as [bip-p521-tapscript](https://github.com/rbitcoin-org/bips/blob/p521-tapscript/bip-p521-tapscript.md), which gives 66-byte tapscript keys to P-521. That document and this one take the same key length, so at most one of them can activate. satp521d1 offers the same field and the same arithmetic, so the same cost per curve operation, but its parameters come from a one-line minimality rule instead of a SHA-1 seed. Its twist is prime: P-521's twist order has the small factors 5 and 7, and bip-bk-curves gives its twist rho as about 2<sup>230</sup>. *x* = 0 is not on satp521d1, while it is on P-521.

A spender who wants all three assumptions can write `<secp256k1> OP_CHECKSIGVERIFY <bk511> OP_CHECKSIGVERIFY <satp521d1> OP_CHECKSIG`. Such a spend stays secure unless every one of the three curves is broken.

## Specification

### Curve

*E*: *y*<sup>2</sup> = *x*<sup>3</sup> + *a*·*x* + *b* over **F**<sub>*p*</sub>, with:

| | value |
|---|---|
| *p* | 2<sup>521</sup> − 1 |
| *a* | −3 |
| *b* | 167884 (`0x28fcc`) |
| *n* (order of *G*, prime) | `0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff139745087a83e47635739115a4ccbdaf870d79cd03d9c1a9d91f6e0317d94b809` |
| cofactor | 1 |
| *G<sub>x</sub>* | 4 |
| *G<sub>y</sub>* | `0x1e214fa6332bee91649acda7e5669bb3841bcf8bbb6fa1a877b1f8d4a00632852a186df1da75c3494c545eb2d6c7ac51f3c6d6f90101d935787b854dcf41e25bb58` |

*G<sub>y</sub>* is even. The order of the quadratic twist, 2(*p* + 1) − *n*, is prime.

### Notation and encodings

The notation and encodings of bip-bk-curves apply, with *L* = 66. The field and the scalars use 521 of the 528 bits, so 7 bits of byte 0 are spare. Points use bip-bk-curves' *encode_point*: the parity of *y* is the top bit, bit 7 of byte 0. The remaining 527 bits hold *x*.

`decode_point(b)` is bip-bk-curves' algorithm with these changes:
- *v* = *int(b)*, *t* = ⌊*v* / 2<sup>527</sup>⌋, *x* = *v* mod 2<sup>527</sup>. Fail unless *x* < *p*. This also rejects any of bits 6 to 1 of byte 0 being set.
- *c* = *x*<sup>3</sup> − 3*x* + *b* mod *p*, and *y* = *c*<sup>(*p*+1)/4</sup> = *c*<sup>2<sup>519</sup></sup> mod *p*. Fail unless *y*<sup>2</sup> ≡ *c* (mod *p*).

*b* is a quadratic non-residue mod *p*, so *x* = 0 is not on the curve and the all-zero string never decodes.

Scalars and secret keys are *bytes(x)* with 0 ≤ *x* < *n*. Since *n* < 2<sup>521</sup>, bits 7 to 1 of byte 0 of a valid scalar are 0.

Implementations MUST validate every input point as `decode_point` does. If the curve-equation check is skipped, an *x* for which *c* is not a square yields a point on the quadratic twist. That twist has prime order, so such a point leaks nothing about a secret key through small subgroups, but the check is still required.

### Schnorr signatures

The scheme is bip-bk-schnorr with *L* = 66, the curve name `SATP521D1` in every tag, and *hash_to_scalar* widened to three tagged hashes:

- *hash_wide(tag, x)* = (*H*<sub>0</sub> || *H*<sub>1</sub> || *H*<sub>2</sub>)[0:66], where *H<sub>i</sub>* = *tagged_hash*(`"SATP521D1/"` || *tag* || `"/"` || *i*, *x*) and *i* is the ASCII digit `0`, `1` or `2`.
- *hash_to_scalar(tag, x)* = (*int*(*hash_wide(tag, x)*) mod 2<sup>521</sup>) mod *n*.
- The auxiliary mask is *hash_wide*("aux", *a*), XORed into *sk*.

*tagged_hash* is BIP340's, so SHA-256 is the only hash function. The nine tags are `SATP521D1/aux/0`, `…/aux/1`, `…/aux/2`, `SATP521D1/nonce/0` to `/2`, and `SATP521D1/challenge/0` to `/2`.

Key generation, default signing, verification and batch verification are bip-bk-schnorr's algorithms with these definitions substituted. As there, an implementation may skip decoding *r* in single verification, provided it rejects *R'* = ∞.

| | size |
|---|---|
| Secret key | 66 bytes |
| Public key | 66 bytes |
| Signature | 132 bytes |

### Tapscript

This section extends bip-bk-tapscript's rules for signature opcodes to one more public key length, in leaf version 0xc0. Everything bip-bk-tapscript says about 48- and 64-byte keys applies to 66-byte keys with the values below. Its handling of empty signatures, the *hash_type* byte, the signature message and the stack is unchanged.

| Public key size | Key type | key_version | Signature sizes (without / with hash_type) | Validation weight per check |
|---|---|---|---|---|
| 66 bytes | satp521d1 | 0x05 | 132 / 133 | 364 |

Step 2.4 of bip-bk-tapscript's procedure verifies *sig'* over *msg* under *pk* with the satp521d1 verification algorithm above.

### Validation weight

bip-bk-tapscript sets each key type's weight to meet two goals:
1. The worst-case block validation time must not rise beyond today's. A check's weight must be at least 50 times its verification time relative to a BIP340 check.
2. An *n*-of-*n* script of a single key type must never exhaust its input's budget.

**satp521d1 cannot meet both.** Each additional satp521d1 check adds 201 bytes to the witness: the 132-byte signature, its length byte, and the 68-byte key push and opcode. Goal (2) therefore caps the weight at 201, that is 4.02× a BIP340 check. Key parsing plus verification in libsatp521d1 measures 5.93–7.27× BIP340 (see the table below). There is no GLV endomorphism to recover the difference.

This document keeps goal (1) and gives up goal (2). The weight, 364, is 50 times the highest measured ratio, rounded up, so a block of satp521d1 checks takes no longer to validate than today's worst case. In return, a script with satp521d1 checks must carry up to 163 bytes of extra witness per check, less the input's fixed overhead:

| Spend | Witness bytes counted | Budget (50 + witness) | Charged | Shortfall |
|---|---|---|---|---|
| P2MR, one leaf, `<pk> OP_CHECKSIG` | 205 | 255 | 364 | 109 |
| P2TR script path, depth 0 | 237 | 287 | 364 | 77 |
| each further check in an *n*-of-*n* | +201 | +201 | +364 | +163 |

A spender covers the shortfall with padding, for example a witness item consumed by `OP_DROP` in the leaf script. Padding is ordinary witness data and pays the ordinary fee. Without the padding, the script fails with a validation weight error, so wallets and miniscript must compute it.

Single-core key parsing plus verification in [libsatp521d1](https://github.com/epochbtc/libsatp521d1) (portable C, no assembly) against libsecp256k1 as Bitcoin Core builds it (x86-64 assembly on x86-64, portable C on ARM64), from five runs each of its `verify-bench` workflow on GitHub-hosted runners:

| CPU (compiler) | satp521d1 ÷ BIP340 | satp521d1 parse + verify |
|---|---|---|
| Intel Xeon 6975P-C (clang 18) | 6.55–6.57× | 188 µs |
| AMD EPYC 9V74 (gcc 13) | 6.46–6.47× | 231 µs |
| Arm Neoverse-V3 (gcc 13) | 6.22–6.24× | 193 µs |
| Arm Neoverse-N2 (clang 18) | 7.04–7.07× | 247 µs |
| AMD EPYC 9V74 (clang 18), `cross-bench` | 7.26–7.27× | 328 µs |
| Intel Xeon 6975P-C (gcc 13), `cross-bench` | 5.93–5.97× | 173 µs |
| Arm Neoverse-N2 (gcc 13), `cross-bench` | 6.57× | 227 µs |
| Weight / 50 | 7.28× | |

The ratios should be re-measured on bip-bk-tapscript's full set of CPUs and compilers, and on builds without a native 128-bit type, before this document leaves Draft. Assembly for the 521-bit field would lower the ratio. It is not assumed here.

libsatp521d1's `cross-bench` workflow also runs libsecp521r1's own benchmark, at the commit bip-p521-tapscript vendors, in the same job with the same compiler and flags. libsecp521r1 measures 5.00–5.99× there, so libsatp521d1 is 18–24% slower on the same machines. The two curves share the field and *a*, so a point operation costs the same on either; the gap is between the libraries (libsecp521r1 uses, among others, a half-GCD split of the verification scalars), and porting those optimizations would lower satp521d1's weight.

## Rationale

**Why charge the full cost and require padding.** The alternative, a weight of 201, would let a block filled with satp521d1 checks take 55–76% longer to validate than today's worst case. bip-bk-tapscript treats an 8% excess on uncommon build targets as a cost worth stating; a default-build excess of that size is not acceptable. Padding moves the cost to the spender who chose the expensive key, in bytes that the fee market already prices.

A later soft fork that defines annex-based padding (anticipated by BIP342) would let the padding move out of the script.

**Why a curve without an endomorphism.** The endomorphism that makes secp256k1 and the bk curves fast is a consequence of *j* = 0, and it is the property that correlates them. A hedge against a structural attack on *j* = 0 curves has to give it up, and with it the GLV speed-up.

**Why the P-521 field.** *p* = 2<sup>521</sup> − 1 is a Mersenne prime with the fastest possible reduction. It is the field of NIST P-521, so its arithmetic has been implemented, optimized and reviewed for two decades, and code for it exists in every major cryptographic library. *a* = −3 allows the cheaper doubling formula that NIST curves use.

**Why not NIST P-521 itself.** satp521d1 shares P-521's field, *a*, sizes and speed. It differs in *b*:
- P-521's *b* is the output of SHA-1 on an unexplained seed. The doubts about that procedure may well be unfounded, but they cannot be settled. satp521d1's *b* is the smallest positive value meeting a stated rule, which anyone can recompute.
- P-521's quadratic twist has order 5·7·*c* for a composite 516-bit *c*, with twist rho about 2<sup>230</sup> per bip-bk-curves. satp521d1's twist is prime.
- P-521 has points with *x* = 0. satp521d1 has none.

What P-521 offers that satp521d1 does not is existing hardware support. Secure elements and HSMs that implement P-521 with fixed parameters cannot sign for satp521d1. Those that accept explicit curve parameters, or a generic prime-field engine, can.

**Decaf448 alongside.** Decaf448 (RFC 9496), the prime-order group built on Ed448-Goldilocks, is proposed for 56-byte keys in [bip-decaf448-tapscript](bip-decaf448-tapscript.md). On several counts it is the better choice:
- 56-byte keys and 112-byte signatures, 10 and 20 bytes smaller than satp521d1's;
- faster verification: 4.46–4.96× a BIP340 check against satp521d1's 5.93–7.27× on the same machines (bip-decaf448-tapscript), so a weight of 248 against 364;
- an Edwards curve with complete addition formulas, twist-secure, passing every SafeCurves criterion;
- the curve is standardized (Ed448 in RFC 8032 and FIPS 186-5), with several independent implementations.

satp521d1 provides what Decaf448 does not:
- more margin: rho about 2<sup>260.3</sup> against about 2<sup>222.8</sup>, and about 2<sup>174</sup> against 2<sup>149</sup> per key under the non-uniform precomputation attack that bip-bk-schnorr considers;
- the field, *a* and sizes of NIST P-521, so it can take P-521's place where a proposal has already accepted a 521-bit curve's cost, with parameters from a minimality rule and a prime twist;
- a short Weierstrass curve with cofactor 1, so bip-bk-schnorr, MuSig2-style and BIP32-style algebra apply unchanged, with no encoding layer over a cofactor-4 curve.

The two documents are independent: either can activate without the other.

**Why not a larger-margin 512-bit curve.** The bk curves have one spare bit in a 64-byte encoding by construction. A curve over 2<sup>521</sup> − 1 needs 66 bytes; 2 more bytes per key and 4 more per signature than bk511 buy the Mersenne field and 6 more bits of rho.

**Why three tagged hashes.** bip-bk-schnorr's "Why two tagged hashes" applies unchanged. Each scalar must be derived from at least bitlen(*n*) = 521 bits of hash output, so that it is not a public function of any single 256-bit intermediate. Two SHA-256 outputs give 512 bits, which falls short; three give 768, of which 528 are kept and 521 used. 2<sup>521</sup> − *n* < 2<sup>260</sup>, so the reduction mod *n* is within statistical distance 2<sup>−260</sup> of uniform.

**Why SHA-256.** As in bip-bk-schnorr: one hash primitive in consensus. The scheme's collision security stays at Bitcoin's existing 2<sup>128</sup>. The curve raises the cost of discrete logarithms and key recovery.

**Why key_version 0x05.** bip-bk-tapscript assigns 0x01 and 0x02, bip-checkshrincs 0x03 and bip-p521-tapscript 0x04. A distinct value makes the message a satp521d1 key signs differ from that of every other key type on the same transaction, including a P-521 key of the same length.

**66-byte keys and bip-p521-tapscript.** bip-p521-tapscript also gives meaning to 66-byte keys, so the two documents are alternatives for one key length: at most one can activate in leaf version 0xc0. Giving satp521d1 a type byte (67-byte keys) would let both activate, at the cost of a second 521-bit curve in consensus with no gain in security. No other key type is 66 bytes: secp256k1 keys are 32, bk383 and SHRINCS keys 48, Decaf448 keys 56, and bk511 keys 64.

## Security

| Property | satp521d1 | Method |
|---|---|---|
| *p* prime | proven | Mersenne prime (Lucas–Lehmer) |
| *n* prime, cofactor 1 | proven | ECPP certificate (PARI `primecert`) in [bip-satp521d1/certs](bip-satp521d1/certs); *n*·*P* = ∞ for random points |
| Not anomalous (*n* ≠ *p*) | yes | direct |
| Quadratic twist | prime (522 bits), proven | ECPP certificate |
| Rho | 2<sup>260.3</sup> | √(π*n*/4) (negation map only) |
| Twist rho | 2<sup>260.3</sup> | √(π*q*/4) |
| Embedding degree | > 10<sup>6</sup> | *p*<sup>*k*</sup> ≢ 1 (mod *n*) for all *k* ≤ 10<sup>6</sup> |
| *j*-invariant | ≠ 0, 1728 | direct |
| CM discriminant | *D* = *t*<sup>2</sup> − 4*p*, \|*D*\| ≈ 2<sup>523</sup> (squarefree, *D* ≡ 5 mod 8, so fundamental) | full factorization, all factors proven prime |
| Rigidity | full | Selection rule |

Factorization of *D* = *t*<sup>2</sup> − 4*p*: −1 · 309475853 · 1654332389 · 2989454957 · 24068139136973 · 4362422671687543 · 152658755834820599678784188372886669614977541448379353832572861512682699495740526497333053963152503269. *t* = *p* + 1 − *n* = `0xec68baf7857c1b89ca8c6eea5b33425078f28632fc263e5626e091fce826b47f7` (260 bits).

Known limitations:
- **No endomorphism, so it is slower.** See Validation weight.
- **Key derivation must be full-width**, as for the bk curves: a key derived from a 256-bit seed lies in an interval where generic discrete logarithms cost 2<sup>128</sup>. Full-width BIP32-style derivation, descriptors and PSBT fields for 66-byte keys are outside this document.
- **Nonces must be full-width.** bip-bk-schnorr's rule applies with bitlen(*n*) = 521. PuTTY's P-521 ECDSA nonces with 9 zero bits (CVE-2024-31497) are the known failure on this field.
- **Quantum attacks.** satp521d1 does not resist a quantum computer able to run Shor's algorithm at this size.

### Selection rule and prior appearance

- *p* is the Mersenne prime 2<sup>521</sup> − 1, the field of NIST P-521. *p* ≡ 3 (mod 4).
- *a* = −3.
- *b* is the smallest positive integer for which both the curve order and the quadratic twist order are prime. Every *b* from 1 to 167884 was tested.
- *G* is the point with the smallest non-negative *x* (*x* = 0, 1, 2, 3 are not on the curve) and even *y*.

The curve was derived from these requirements before a prior-art search found that the same rule was used in Microsoft Research's "NUMS" curve-selection work. A table in talks from that work lists *b* = 167884 for 2<sup>521</sup> − 1 (M. Naehrig, "Selecting Elliptic Curves for Cryptography: 'Real World' Issues", University of Washington, 2015-04-28; C. Costello, ECC 2014). The underlying paper is J. W. Bos, C. Costello, P. Longa and M. Naehrig, "Selecting Elliptic Curves for Cryptography: An Efficiency and Security Analysis", Journal of Cryptographic Engineering 6 (2016), [ePrint 2014/130](https://eprint.iacr.org/2014/130). The selection rule and the first listing of *b* = 167884 are theirs. The generator, the name and the implementation are new here.

The agreement is an independent check of the search: two parties applying the rule to the P-521 field arrived at the same *b*.

The name follows `secpNNNk1` in shape (`sat` for Bitcoin, `p521` for the field). `d1` follows the NUMS Weierstrass curve names.

## Backward compatibility

As bip-bk-tapscript: tapscripts that check signatures against 66-byte keys are valid today for any non-empty signature, and after activation require valid satp521d1 signatures. Relay policy already discourages them (`SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE`), and the 80-byte tapscript stack item limit keeps 132-byte signatures from relaying until it changes.

The validation weight of 364 is above BIP342's 50 for unknown key types, so it only tightens, and is soft-fork compatible.

## Deployment

TBD. This document requires bip-bk-tapscript's framework for additional key lengths, and can activate with it or after it.

## Test vectors

- Schnorr: [`vectors/satp521d1-schnorr.csv`](https://github.com/epochbtc/libsatp521d1/blob/11c64ca43588c77f258248ad540d85cd8dca8870/vectors/satp521d1-schnorr.csv) in libsatp521d1, 33 vectors in bip-bk-schnorr's format. Valid signatures cover secret keys 1, 3, (*n* − 1)/2, 2<sup>520</sup> and *n* − 1, and messages of 1, 64, 100 and 200 bytes. Invalid cases cover each of the six spare bits of byte 0 set in a public key, two of them in *R*, and the top byte of *s*; *x* = 0 to 3 (not on the curve) and *x* = *p*; flipped parities of the key and *R*; *R* not on the curve; *s* = *n* and *s* + *n*; an altered message; a short signature; and a signature whose *R'* is the point at infinity.
- Hash: libsatp521d1's tests include a *hash_wide* known answer computed with Python's `hashlib` alone. [check_vectors.py](bip-satp521d1/check_vectors.py), a second Python implementation written from this document's text, reproduces all 33 Schnorr vectors.
- Script: TBD, in the form of bip-bk-tapscript's `bk/` entries, including the padding boundary (budget exactly 0 and −1 after a satp521d1 check).

## Reference implementation

- Curve and signatures: [libsatp521d1](https://github.com/epochbtc/libsatp521d1) at commit [`11c64ca435`](https://github.com/epochbtc/libsatp521d1/commit/11c64ca43588c77f258248ad540d85cd8dca8870), a port of libsecp256k1 (via libbkcurves) in portable C. It is tested against a pure-Python reference by differential testing (10<sup>5</sup> cases of scalar multiplication, ECDSA and Schnorr), exhaustive tests on small groups, constant-time checks under valgrind, and fuzzing. It has not been audited.
- Tapscript: TBD, as a patch on bip-bk-tapscript's reference implementation.

## Acknowledgements

The curve's selection rule and the first listing of its *b* are due to Joppe Bos, Craig Costello, Patrick Longa and Michael Naehrig. The signature scheme and the tapscript framework are Brandon Black's bip-bk-schnorr and bip-bk-tapscript; this document only extends them.

## Copyright

This document is licensed under the 2-clause BSD license.
