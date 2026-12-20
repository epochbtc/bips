# Checks reference.py against RFC 9496 Appendix B (decaf448 test vectors).
# Usage: python3 check_rfc.py <dir with reference.py> <rfc9496.txt>
# License: BSD-2-Clause.
import sys, re
sys.path.insert(0, sys.argv[1])
import reference as R
txt = open(sys.argv[2]).read()
def section(a, b):
    s = txt[txt.rindex(a):txt.rindex(b)]
    s = re.sub(r'\n[^\n]*RFC 9496[^\n]*\n|\nde Valence[^\n]*\n', '\n', s)
    return s
b1 = section('B.1.  Multiples', 'B.2.  Invalid')
toks = re.findall(r'\b[0-9a-f]{8}\b', b1)
vecs = [bytes.fromhex(''.join(toks[i:i+14])) for i in range(0, len(toks), 14)]
assert len(vecs) == 16, len(vecs)
P = R.IDENTITY
for i, v in enumerate(vecs):
    assert R.encode(P) == v, (i, R.encode(P).hex(), v.hex())
    Q = R.decode(v); assert Q is not None and R.pt_eq(Q, P) and R.encode(Q) == v
    P = R.pt_add(P, R.G)
print('B.1 ok', len(vecs))
b2 = section('B.2.  Invalid', 'B.3.  Group')
toks = re.findall(r'\b[0-9a-f]{8}\b', b2)
bad = [bytes.fromhex(''.join(toks[i:i+14])) for i in range(0, len(toks), 14)]
print('B.2', len(bad), 'rejected', sum(R.decode(x) is None for x in bad))
assert R.pt_eq(R.pt_mul(R.l, R.G), R.IDENTITY); print('order ok')
