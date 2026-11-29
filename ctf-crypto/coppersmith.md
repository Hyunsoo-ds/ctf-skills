# CTF Crypto - Coppersmith Small Roots

## Coppersmith via Howgrave-Graham Lattice (fpylll primary)

Pure-Python Coppersmith -- same `fplll` as Sage, `uv` only. Keep `X` explicit, `beta=0.5`, monic check `lc==1` else `inv_lc`. `flatter` optional for `dim>100` (`cargo install flatter` -- ~26x, LLL-only).

```python
from fpylll import IntegerMatrix, LLL
from sympy import Poly, symbols
import math

x = symbols("x")

def hg_matrix(f_coeffs, N, X, beta=0.5, m=4, t=None):
    """Howgrave-Graham lattice for f(x)=0 mod N, |x|<X.

    f_coeffs: [a0..ad] with ad==lc, monic required (lc==1) else scaled by inv_lc mod N.
    beta: fraction of N for the unknown divisor (0.5 for N=p*q, p~N^0.5).
    m, t: lattice params; dim = d*m+t, max degree = d*m+t-1.
    Shifts: x^j * N^{m-i} * f^i for i<m, j<d  and  x^j * f^m for j<t.
    Scales: column j multiplied by X^j (so row = coeffs of g(X*x)).
    Returns list-of-lists (d*m+t) x (d*m+t) scaled by X^j.
    dim>100: consider flatter -- fpylll primary still correct.
    """
    lc = f_coeffs[-1] % N
    if lc != 1:
        if math.gcd(lc, N) != 1:
            raise ValueError(f"lc={lc} not invertible mod N -- f must be monic")
        inv_lc = pow(lc, -1, N)
        f_coeffs = [(c * inv_lc) % N for c in f_coeffs]
    d = len(f_coeffs) - 1
    if d == 0:
        raise ValueError("f must have degree >=1")
    if t is None:
        t = d
    n = d * m + t
    # f^i as coefficient lists (least-significant first), integer coeffs
    f_pow = [[1]]
    for _ in range(1, m + 1):
        prev = f_pow[-1]
        cur = [0] * (len(prev) + d)
        for i, a in enumerate(prev):
            if a == 0:
                continue
            for j, b in enumerate(f_coeffs):
                cur[i + j] += a * b
        f_pow.append(cur)
    rows = []
    for i in range(m):
        pow_N = pow(N, m - i)
        coeffs_fi = f_pow[i]
        for j in range(d):
            poly = [0] * j + [c * pow_N for c in coeffs_fi]
            row = [0] * n
            for col, c in enumerate(poly):
                if col >= n:
                    break
                row[col] = c * pow(X, col)
            rows.append(row)
    coeffs_fm = f_pow[m]
    for j in range(t):
        poly = [0] * j + coeffs_fm[:]
        row = [0] * n
        for col, c in enumerate(poly):
            if col >= n:
                break
            row[col] = c * pow(X, col)
        rows.append(row)
    return rows
# pipeline: hg_matrix(f_coeffs,N,X,beta,m,t) -> IntegerMatrix -> LLL.reduction -> sympy Poly (beta=0.5, monic check)

def hg_small_roots(f_coeffs, N, X, beta=0.5, m=4, t=None):
    """Build HG lattice, LLL, extract integer roots via sympy Poly.

    Keeps X explicit, beta=0.5. Monic check inside hg_matrix.
    After LLL, each row h(y) with y=X*x gives G(x)=X^{deg} h(x/X).
    """
    rows = hg_matrix(f_coeffs, N, X, beta, m, t)
    B = IntegerMatrix.from_matrix(rows)
    LLL.reduction(B)  # delta=0.99 default; use float_type="mpfr" if precision issues
    ncols = B.ncols
    roots = set()
    for i in range(B.nrows):
        row = [int(B[i, j]) for j in range(ncols)]
        deg = ncols - 1
        while deg > 0 and row[deg] == 0:
            deg -= 1
        if deg == 0 and row[0] == 0:
            continue
        # G(x)=X^{deg} * h(x/X) = sum row[k] * X^{deg-k} * x^k
        coeffs = [row[k] * pow(X, deg - k) for k in range(deg + 1)]
        g = 0
        for c in coeffs:
            g = math.gcd(g, abs(c))
        if g > 1:
            coeffs = [c // g for c in coeffs]
        poly = Poly(sum(c * x**k for k, c in enumerate(coeffs)), x, domain="ZZ")
        for r, _ in poly.ground_roots().items():
            if r.is_Integer and abs(int(r)) < X:
                rv = int(r)
                if sum(c * pow(rv, idx, N) for idx, c in enumerate(f_coeffs)) % N == 0:
                    roots.add(rv)
    return sorted(roots)
```

## Coppersmith's Method (Close Private Keys)

**Pattern (Duality of Key):** Two RSA key pairs with d1 approx d2 (small difference).

**Attack:**
```python
from fpylll import IntegerMatrix, LLL
from sympy import Poly, symbols
import math
x = symbols("x")
# hg_matrix defined above -- reuse here

# From e1*d1 == 1 mod phi and e2*d2 == 1 mod phi:
# d2 - d1 == (e1*e2)^(-1) * (e1 - e2) mod p
r = (pow(e1 * e2, -1, N) * (e1 - e2)) % N
# f(x) = x - r  (monic, lc==1) with root x0 = d2-d1
f_coeffs = [(-r) % N, 1]
X = 2**128
beta = 0.5
B = IntegerMatrix.from_matrix(hg_matrix(f_coeffs, N, X, beta, m=4, t=1))
LLL.reduction(B)
roots = hg_small_roots(f_coeffs, N, X, beta=0.5, m=4, t=1)
if roots:
    x_val = int(roots[0])
    p = math.gcd(int(r - x_val) % N, N)
    q = N // p
else:
    roots = []  # no root -- try larger m/t or adjust X/beta
```

## Coppersmith's Method (Structured Primes, LACTF 2026)

**Pattern (six-seven-again):** p = base + 10^k * x where base is fully known, x is small.

**Condition:** x < N^{1/e} for degree-e polynomial (approx N^0.25 for linear).

**Attack:**
```python
from fpylll import IntegerMatrix, LLL
import math
# hg_matrix / hg_small_roots defined above

# p = base + 10^k * x, so x == -base * (10^k)^{-1} (mod p)
# Since p | N, construct polynomial with root x mod N
inv_10k = pow(10**k, -1, N)
f_const = (base * inv_10k) % N  # f(x)= x + const, monic lc==1
f_coeffs = [f_const, 1]
X = 2**70
beta = 0.5
B = IntegerMatrix.from_matrix(hg_matrix(f_coeffs, N, X, beta, m=4, t=1))
LLL.reduction(B)
roots = hg_small_roots(f_coeffs, N, X, beta=0.5, m=4, t=1)
if roots:
    x_val = int(roots[0])
    p = base + 10**k * x_val
    q = N // p
else:
    roots = []  # no root -- try larger m/t or adjust X/beta
```

**Key details:**
- Polynomial MUST be monic (leading coefficient 1) -- hg_matrix checks lc==1 else scales by inv_lc mod N
- `beta=0.5` means we're looking for a factor >= N^0.5
- `X` parameter is explicit upper bound on root size (e.g. `2**128`, `2**70`)
- `m, t` control lattice dim `d*m+t`; tune for bound vs dim>100 (flatter optional)
- Works for any "partially known prime" pattern
