# Checks the satp521d1 Schnorr vectors against an implementation written from
# bip-satp521d1-tapscript.md alone (not from libsatp521d1's reference.py).
# Usage: python3 check_vectors.py satp521d1-schnorr.csv
# Pure Python, variable-time, for testing only. BSD-2-Clause.
import csv, hashlib, sys
p=2**521-1; a=-3; b=167884
n=0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff139745087a83e47635739115a4ccbdaf870d79cd03d9c1a9d91f6e0317d94b809
L=66
def th(tag,x):
    t=hashlib.sha256(tag.encode()).digest(); return hashlib.sha256(t+t+x).digest()
def hw(tag,x): return b''.join(th("SATP521D1/%s/%d"%(tag,i),x) for i in range(3))[:L]
def h2s(tag,x): return (int.from_bytes(hw(tag,x),'big') % 2**521) % n
def add(P,Q):
    if P is None: return Q
    if Q is None: return P
    if P[0]==Q[0] and (P[1]+Q[1])%p==0: return None
    if P==Q: l=(3*P[0]*P[0]+a)*pow(2*P[1],-1,p)%p
    else: l=(Q[1]-P[1])*pow(Q[0]-P[0],-1,p)%p
    x=(l*l-P[0]-Q[0])%p; return (x,(l*(P[0]-x)-P[1])%p)
def mul(k,P):
    R=None
    for bit in bin(k)[2:]:
        R=add(R,R)
        if bit=='1': R=add(R,P)
    return R
def enc(P): return (P[0]+(P[1]&1)*2**527).to_bytes(L,'big')
def dec(B):
    v=int.from_bytes(B,'big'); t=v>>527; x=v%2**527
    if x>=p: return None
    c=(x**3+a*x+b)%p; y=pow(c,2**519,p)
    if y*y%p!=c: return None
    if y&1!=t: y=p-y
    return (x,y)
c=(4**3-12+b)%p; gy=pow(c,2**519,p); gy=gy if gy%2==0 else p-gy; G=(4,gy)
def verify(pk,m,sig):
    if len(pk)!=L or len(sig)!=2*L: return False
    P=dec(pk)
    if P is None: return False
    r=sig[:L]; s=int.from_bytes(sig[L:],'big')
    if s>=n: return False
    e=h2s("challenge",r+pk+m)
    R=add(mul(s,G),mul(n-e,P))
    return R is not None and enc(R)==r
def sign(sk,m,aux):
    d=int.from_bytes(sk,'big'); pk=enc(mul(d,G))
    t=bytes(x^y for x,y in zip(sk,hw("aux",aux)))
    k=h2s("nonce",t+pk+m); R=mul(k,G); r=enc(R)
    e=h2s("challenge",r+pk+m)
    return pk, r+((k+e*d)%n).to_bytes(L,'big')
ok=bad=0
for row in csv.DictReader(open(sys.argv[1])):
    pk=bytes.fromhex(row['public key']); m=bytes.fromhex(row['message']); sig=bytes.fromhex(row['signature'])
    exp=row['verification result']=='TRUE'
    res=verify(pk,m,sig)
    if row['secret key']:
        pk2,sig2=sign(bytes.fromhex(row['secret key']),m,bytes.fromhex(row['aux_rand']))
        res = res and pk2==pk and sig2==sig
    if res==exp: ok+=1
    else: bad+=1; print("MISMATCH", row['index'], row['comment'])
print("ok",ok,"bad",bad)
