\\ Checks the ECPP certificates: gp -q check_certs.gp
default(parisizemax, 4*10^9);
p = 2^521 - 1; E = ellinit([-3, 167884], p); n = ellcard(E); q = 2*(p + 1) - n;
\r satp521d1_n.gp
if (N != n || !primecertisvalid(C), error("n certificate"));
\r satp521d1_twist_q.gp
if (N != q || !primecertisvalid(C), error("twist certificate"));
if (!isprime(p), error("p"));
print("ok: n and the twist order are proven prime");
quit;
