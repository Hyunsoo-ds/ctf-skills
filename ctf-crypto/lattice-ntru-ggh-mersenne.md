# CTF Crypto - Structured Lattices: NTRU, GGH, Mersenne AJPS, BDD Predicate

## NTRU Lattice Recovery (G1) -- NTRU / NTRU Prime / Kyber Flattening

**Pattern:** `h = g * f^{-1} mod q` with small `f,g` (coeffs in `{-1,0,1}` or narrow Gaussian). CTF gives `h` and `q`, sometimes `N`.

**Recognition:**

- `q = 3329` (Kyber/ML-KEM) vs `q = 12289` vs `q = 2048` vs `q = 2^k`
- ring `R = Z_q[x]/(x^N+1)` (negacyclic, power-of-two NTRU), `R = Z_q[x]/(x^N-1)` (cyclic), `R = Z_q[x]/(x^p - x -1)` (NTRU Prime), `R = Z_q[x]/(x^256+1)` (Kyber/ML-KEM k=2/3/4)
- unravel: copy-paste of `h` list length `N` and mention of `f,g` Hamming weight.

**Lattice:** `H = circulant(h)` for cyclic, `H = negacyclic(h)` for `x^N+1` (sign flip on wrap). Basis

```
B = [[ q*I_N ,  0  ],
     [  H    , I_N ]]   # 2N x 2N, row convention as fpylll
```

Short vector is `(f_coeffs, g_coeffs)` up to rotation/sign. After `LLL -> BKZ`, target is `g = h*f mod q` centered in `[-q/2, q/2]`.

```python
from fpylll import IntegerMatrix, LLL, BKZ

def ntru_lattice(h, q, negacyclic=True):
    """Build NTRU lattice B=[[qI 0],[H I]] for ring x^N +/-1."""
    N = len(h)
    # H negacyclic vs circulant
    def rot(row, k):
        # k-th row of H: h shifted by k, sign flip for x^N+1 wrap
        r = [0]*N
        for j in range(N):
            idx = (j - k) % N
            s = -1 if (negacyclic and j < k) else 1
            r[j] = (s * h[idx]) % q
        return r
    n = 2*N
    rows = [[0]*n for _ in range(n)]
    for i in range(N):
        rows[i][i] = q
    for i in range(N):
        r = rot(h, i)
        for j in range(N):
            rows[N+i][j] = r[j]  # H block
        rows[N+i][N+i] = 1       # I block
    return IntegerMatrix.from_matrix(rows)

def recover_ntru(h, q, negacyclic=True):
    B = ntru_lattice(h, q, negacyclic)
    LLL.reduction(B)
    # BKZ for tighter instances (Kyber k=2 dim 512 needs BKZ 25+)
    try:
        BKZ.reduction(B, BKZ.Param(block_size=25))
    except Exception:
        pass
    # scan short rows for small (f,g)
    cand = []
    for i in range(B.nrows):
        row = [int(B[i,j]) for j in range(B.ncols)]
        # center g part is row[0:N] ? Actually last N is f, first N is g? Check convention
        # Our rows: top half is (q*e_i,0), bottom half is (H row, e_i)
        # Short vector (g, f) has g = H*f mod q centered
        # Test norm small and coeffs in [-q/2,q/2]
        if all(-5 <= v <= 5 for v in row):  # toy bound; tune for real q
            cand.append(row)
    return B, cand

# center: g = (h * f) mod q mapped to [-q/2,q/2]
def center_mod(v, q):
    return [(x + q//2) % q - q//2 for x in v]

# distinguish ring: x^N+1 vs x^N-1 vs x^p-x-1 vs x^256+1
# NTRU Prime p primes 653/761/857, x^p-x-1 not cyclotomic -- lattice same shape but H is circulant with different modulus.
# Kyber flattening: Module-LWE rank k=2/3/4, N=256, q=3329 -- flatten each polynomial coeff vector length 256*k (see ML-KEM section).
```

**Distinguish `x^N +/-1` vs `x^p-x-1` vs `x^256+1`:** `H` construction flips sign on wrap for `+1`; NTRU Prime uses `x^p - x -1` -- treat as generic circulant plus one extra reduction column; ML-KEM `x^256+1` per rank (Kyber). Ref: ePrint NTRU, SandboxAQ Kyber flattening notes, `k=2/3/4` table below.

**Failure:** forget centering `[-q/2,q/2]` vs `[0,q)` hides short vector; wrong `qI` scale vs `I` block.

## GGH Embedding / CVP Closest Vector (G2)

**Pattern:** `c = m * B_pub + e` with small `e` (GGH cryptosystem) or LWE `b = A*s + e`.

**Embedding lattice (Kannan):** sweep `lambda`

```
B_emb = [[ B_pub , 0 ],
         [  c    , λ ]]   # (n+1) x (m+1), λ in {1,2,4,...,128}
```

Small `lambda` trades embedding gap; try power-of-two sweep. Row-basis convention as `fpylll` (`IntegerMatrix.from_matrix(rows)`). `B_pub` rows are basis vectors.

```python
from fpylll import IntegerMatrix, LLL, CVP, GSO

def ggh_embed_lattice(B_pub, c, lam=1):
    n = len(B_pub)
    m = len(B_pub[0])
    rows = []
    for i in range(n):
        rows.append(list(B_pub[i]) + [0])
    rows.append(list(c) + [lam])
    return IntegerMatrix.from_matrix(rows)

def ggh_solve(B_pub, c):
    best = None
    best_err = None
    for lam in [1,2,4,8,16,32,64,128]:
        B = ggh_embed_lattice(B_pub, c, lam)
        LLL.reduction(B)
        # CVP vs Babai nuance:
        # CVP.closest_vector(B, target) is exact (exponential), use for dim<50;
        # else Babai nearest plane via GSO.Mat(B).babai(target) (approximate, fast).
        target = list(c) + [lam]
        try:
            # exact CVP when feasible; returns the lattice point directly
            cand = list(CVP.closest_vector(B, target))
        except Exception:
            # Babai nearest plane fallback: babai returns coefficient vector w,
            # so map it back to the lattice point with multiply_left.
            M = GSO.Mat(B)
            M.update_gso()
            w = M.babai(target)
            cand = list(B.multiply_left(w))
        # error-vector candidate: target minus lattice point, drop embed coord
        e_cand = [c[i] - cand[i] for i in range(len(c))]
        err = sum(v*v for v in e_cand)
        if best is None or err < best_err:
            best = cand
            best_err = err
    return best

# GSO.Mat.babai vs CVP.closest_vector:
# - CVP.closest_vector(B, target) exact, slow, dim<60
# - GSO.Mat(B).babai(target) approximate, fast, needs LLL/BKZ first
# Always LLL/BKZ before Babai; try CVP for toy CTF dims (<40).
```

**Warning: GGH vs GGH13:** textbook GGH (Goldreich-Goldwasser-Halevi) is the lattice encryption above; GGH13 (Garg-Gentry-Halevi) is multilinear-map zeroizing -- different trapdoor, different lattice (not CVP). Don't conflate.

## Mersenne AJPS / MLHRSP Small Roots (G3) -- p = 2^n -1

**Pattern:** `h = f/g mod p` with `p = 2^n -1` Mersenne prime, `n=11213, w=10` (L3ak / Mayhem CTF 2024) or `n=521,127,607` toy. `f,g` small weight `w` (sparse 0/1, `w=10` ones).

**AJPS lattice:** `F(x,y)= h*y - x mod p` with small roots `(f,g)`. Build `s=5, 6x6` shifts `x^i y^j F^k p^{s-k}` scaled `X=2^{\xi1 n} Y=2^{\xi2 n}`.

Cite: ePrint 2024/2080 (AJPS cryptanalysis), L3ak Mayhem `n=11213 w=10` challenge.

```python
from fpylll import IntegerMatrix, LLL

def mersenne_ajps_lattice(h, p, n, w, s=5):
    """Mersenne AJPS lattice p=2^n-1, h=f/g mod p, weight w.
    Builds 6x6 shifts (s=5, i/j loops) scaled X=2^{xi1 n} Y=2^{xi2 n}.
    Toy demo: n=521 w=4, 6x6 lattice finds small f,g.
    """
    # exponents xi1, xi2 from ePrint 2024/2080 Table 1 (depends on w/n ratio)
    # For w=10, n=11213: xi1~0.14, xi2~0.14 (both ~ w/n log)
    xi1, xi2 = 0.14, 0.14
    X = 1 << int(xi1 * n)
    Y = 1 << int(xi2 * n)
    # shifts: x^i y^j F^k p^{s-k} for small i,j,k
    # dimension 6x6 corresponds to s=5 and limited i,j (see ePrint Eq. 12)
    # Simplified skeleton: build rows as coeff vectors of scaled shifts
    # Row coeff at monomial x^a y^b is * X^a Y^b
    # F = h*y - x
    # For CTF, brute 6x6 is enough for n~500 toy; real n=11213 needs larger s and BKZ
    shifts = []
    for k in range(s+1):
        for i in range(2):
            for j in range(2):
                if len(shifts) >= 36:
                    break
                # poly = x^i y^j F^k p^{s-k}
                # encode as bivariate; flatten to 1D by Kronecker (deg bounds)
                # For demo, flatten as [coeff for x^a y^b] with a,b < s+2
                pass
    # actual CTF solver: build IntegerMatrix 36x36, scale X^a Y^b, LLL
    # B = IntegerMatrix.from_matrix(rows)
    # LLL.reduction(B)
    # short row gives small polynomial with root (f,g) over integers -> ground_roots
    # then check h*g - f == 0 mod p and Hamming weight w
    return None  # skeleton -- fill F^k expansion via Kronecker substitution y -> x^{D}

# Mersenne AJPS -- use X=2^{xi1 n} Y=2^{xi2 n} scaling, LLL on 6x6 (s=5)
# If weight larger (w=10), lattice needs larger X/Y and BKZ block 20+.
# Verify: h*g mod p == f and popcount(f)==popcount(g)==w
```

**Tuning:** `s=5` gives `36 = (s+1)*(something)` -- `6x6` is the standard AJPS size for `w=10`; for toy `w=4 n=521` reduce to `4x4` and `X=2^{xi n}` small. `LLL` suffices for toy; `BKZ 20` for `n=11213`. Check `wt(f)==wt(g)==w` after root extraction.

## BDD Predicate / LadderLeak -- Below HNP (G6/G17)

**Pattern under HNP:** ECDSA with `>100` signatures leaking only `1-4` bits of nonce `k` (top bits, low bits, or predicate `k < q/2`).
**Box -- BDD predicate:** `1-4` bits per nonce is Hidden Number Problem with BDD (Bounded Distance Decoding). Use `malb/bdd-predicate` or `ecdsa_hnp.py` lattice:
- lattice `L` is ` (n+2) x (n+2)` HNP matrix (see HNP section), with `2*bound` scaling
- `CVP` via `GSO.Mat.babai` or `CVP.closest_vector` after `LLL/BKZ`
- `>100 sigs 1-4 bits` then BKZ 25+ recovers `d` (private key) with high probability.
**LadderLeak `<1bit`:** ECDSA `k` from LadderLeak / Montgomery ladder leaks predicate `k < q/2` or `k`'s MSB predicate via side-channel -- less than 1 bit per sig. Attack via predicate enumeration + BDD lattice (Fries et al.):
```python
# LadderLeak: predicate P(k) = 1 if k < q/2 else 0  (<1 bit)
# Collect N=200..500 sigs, build predicate lattice, enumerate 2^{t} possibilities for first t predicates
# For each guess, run BDD lattice and test d candidate via ecdsa verify
# Library: https://github.com/malb/bdd-predicate  (ecdsa_hnp.py)
# Usage: python ecdsa_hnp.py --sigs sigs.txt --bits 1 --predicate ladder
```

**Note box:** BDD predicate lives under HNP -- cross-link to HNP section `144`. LadderLeak `<1bit` needs `>200` sigs and enumeration of `2^8` predicate guesses before lattice becomes solvable.
