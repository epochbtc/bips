#!/usr/bin/env python3
# Generates test-vectors.csv for bip-decaf448-schnorr. License: BSD-2-Clause.
import csv, hashlib, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as R

def det(tag, n=R.L):  # deterministic test bytes
    return (hashlib.sha256(tag.encode()).digest() * 4)[:n]

def sk_from(tag):
    d = R.int_(det(tag)) % R.l
    return R.bytes_(d)

rows = []
def add(sk, pk, aux, msg, sig, result, comment):
    assert R.verify(pk, msg, sig) == result, comment
    rows.append([len(rows), sk.hex().upper() if sk else "", pk.hex().upper(),
                 aux.hex().upper() if aux else "", msg.hex().upper(), sig.hex().upper(),
                 "TRUE" if result else "FALSE", comment])

one = R.bytes_(1)
m0 = bytes(32)
add(one, R.pubkey_gen(one), bytes(32), m0, R.sign(one, m0, bytes(32)), True, "secret key 1")
lm1 = R.bytes_(R.l - 1)
mf = b"\xff" * 32
add(lm1, R.pubkey_gen(lm1), b"\xff" * 32, mf, R.sign(lm1, mf, b"\xff" * 32), True, "secret key l-1")
sk = sk_from("sk A"); pk = R.pubkey_gen(sk); aux = det("aux A", 32); m = det("msg A", 32)
sigA = R.sign(sk, m, aux)
add(sk, pk, aux, m, sigA, True, "")
sk2 = sk_from("sk B"); pk2 = R.pubkey_gen(sk2)
add(sk2, pk2, det("aux B", 32), b"", R.sign(sk2, b"", det("aux B", 32)), True, "empty message")
m100 = bytes(range(100))
add(sk2, pk2, det("aux C", 32), m100, R.sign(sk2, m100, det("aux C", 32)), True, "100-byte message")
# Negative cases on (pk, m, sigA).
neg = lambda pk_, m_, s_, c: add(None, pk_, None, m_, s_, False, c)
neg(pk2, m, sigA, "wrong public key")
neg(pk, det("other", 32), sigA, "wrong message")
neg(bytes(R.L), m, sigA, "public key is the identity (56 zero bytes)")
P = R.decode(pk); negpk = R.encode(R.pt_neg(P))
neg(negpk, m, sigA, "public key negated")
bad_noncanon = bytes.fromhex("8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099e" + "ff" * 28)
neg(bad_noncanon, m, sigA, "public key not canonical (s >= p)")
s_neg = (R.p - R.int_(pk)) % R.p
neg(R.bytes_(s_neg) if s_neg < 2**448 else pk, m, sigA, "public key is a negative field element")
x = 2
while R.decode(R.bytes_(x)) is not None or R.is_negative(x): x += 2
neg(R.bytes_(x), m, sigA, "public key does not decode (not square)")
s = R.int_(sigA[R.L:])
neg(pk, m, sigA[:R.L] + R.bytes_((s + 1) % R.l), "s altered")
neg(pk, m, sigA[:R.L] + R.bytes_(s + R.l) if s + R.l < 2**448 else sigA, "s + l (s >= l)")
neg(pk, m, sigA[:R.L] + R.bytes_(R.l), "s = l")
neg(pk, m, R.bytes_(x) + sigA[R.L:], "r does not decode")
neg(pk, m, sigA[:R.L - 1] + bytes([sigA[R.L - 1] ^ 1]) + sigA[R.L:], "r altered")
# r = 56 zero bytes with s = e*d: s*G - e*P is the identity, whose encoding
# is 56 zero bytes. Only the identity check rejects it.
d = R.int_(sk); r0 = bytes(R.L)
e = R.hash_to_scalar("challenge", r0 + pk + m)
neg(pk, m, r0 + R.bytes_(e * d % R.l), "r = 0 (identity) with s = e*d: rejected only by the identity check")
neg(pk, m, sigA[:-1], "signature 111 bytes")
neg(pk, m, sigA + b"\x00", "signature 113 bytes")

w = csv.writer(sys.stdout, lineterminator="\n")
w.writerow(["index", "secret key", "public key", "aux_rand", "message", "signature", "verification result", "comment"])
w.writerows(rows)
