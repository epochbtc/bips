\\ Checks the edwards448 group order, twist, embedding degree and |t^2-4p|.
\\ Usage: gp -q check_curve.gp < /dev/null   (License: BSD-2-Clause)
default(parisizemax, 4*10^9);
p = 2^448 - 2^224 - 1;
l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885;
N = 4*l; t = p + 1 - N;
print("isprime l: ", isprime(l));
tw = p + 1 + t; print("twist = 4*q: ", tw % 4 == 0, "  q prime: ", isprime(tw/4), "  log2 q: ", log(tw/4)/log(2));
print("log2 rho curve: ", log(sqrt(Pi*l/4))/log(2), "  twist: ", log(sqrt(Pi*tw/16))/log(2));
k = 1; m = Mod(p, l); while(m^k != 1 && k < 10^4, k++); print("embedding degree < 1e4? ", k < 10^4);
D = t^2 - 4*p; print("log2 |D|: ", log(abs(D))/log(2), "  t: ", t);
\\ cross-check #E via the Montgomery form curve448: y^2 = x^3 + 486662... use ellcard on edwards birational Weierstrass
E = ellinit(ellfromeqn(y^2 - (x^3 + 156326*x^2 + x)), p);
print("ellcard == 4l: ", ellcard(E) == N);
