# CTF Crypto - Lattice and LWE Attacks (archived sections)

<!-- Moved out of ctf-crypto/lattice-and-lwe.md by the diet (step 5). Each block below is the pre-diet text of
     one section or line range; reduced sections are archived whole, including the
     lines that stayed in the live file. See DIET_REPORT.md. -->

## Core Tools: LLL, BKZ, Babai, CVP, SVP (ASIS CTF Finals 2015, CTFZone 2017)

<!-- diet: reduce | concept | pre-diet lines 62-92 | What LLL is / when to use it is textbook; kept the fpylll call block (from_matrix, in-place LLL.reduction); Sage duplicate archived. -->
### LLL

Default first move. Fast, easy, often enough for CTF-sized parameters.

Use it when:

- dimensions are moderate
- the hidden vector is very short
- the challenge author clearly expects a standard embedding attack
- you want structure first, exact recovery second

```python
from fpylll import IntegerMatrix, LLL

M = IntegerMatrix.from_matrix(basis_rows)
LLL.reduction(M)
print(list(M[0]))
```

<details><summary>Sage fallback (optional)</summary>

```python
from sage.all import Matrix, ZZ

M = Matrix(ZZ, basis_rows)
R = M.LLL()
print(R[0])
```

</details>

<!-- diet: reduce | concept | pre-diet lines 93-116 | Generic BKZ prose and Sage duplicate archived; kept the block_size 20..35 range and the fpylll BKZ.reduction/BKZ.Param call. -->
### BKZ

Use when LLL almost works but not quite.

- better for harder CVP/SVP instances
- useful when the gap between the target vector and random lattice vectors is small
- in CTFs, `BKZ(block_size=20..35)` is often already enough

```python
from fpylll import BKZ

# M is an IntegerMatrix (from LLL example above)
BKZ.reduction(M, BKZ.Param(block_size=25))
# ponytail: fpylll LLL only, BKZ if >50 dims
```

<details><summary>Sage fallback (optional)</summary>

```python
R = M.BKZ(block_size=25)
```

</details>

<!-- diet: reduce | concept | pre-diet lines 117-132 | Generic Babai prose archived; kept the fpylll CVP.closest_vector call. -->
### Babai nearest plane

Good for approximate CVP after reduction.

- reduce basis with `LLL` or `BKZ` first
- then apply Babai to recover the nearby vector
- often enough for ternary or small-error LWE

```python
from fpylll import IntegerMatrix, LLL, CVP

# After building and reducing the lattice basis B (IntegerMatrix):
# LLL.reduction(B)
closest = CVP.closest_vector(B, target)
```

<!-- diet: archive | concept | pre-diet lines 133-144 | SVP vs CVP definitions; textbook. -->
### CVP vs SVP

- **SVP:** "find an unusually short non-zero lattice vector"
- **CVP:** "find the lattice vector closest to a target"

Rule of thumb:

- if you only know "some relation must be very short", think SVP / embedding
- if you already have a target vector and want the nearest valid lattice point, think CVP / Babai

---

## Hidden Number Problem (HNP): Partial Nonce / Biased Nonce (nullcon HackIM 2020, Ledger Donjon CTF 2020)

<!-- diet: archive | concept | pre-diet lines 147-217 | Generic HNP description, workflow list and an incomplete skeleton lattice (+ Sage copy); the exact layout lives in the ECDSA sub-section below. Key insight line 218 stays. -->
**Pattern:** signatures or RNG equations leak a few bits of a hidden value `k`, or `k` is sampled from a small / biased range.

This is the classic route from:

- ECDSA partial nonce leakage
- Schnorr biased nonce leakage
- custom congruence systems where only high bits or low bits are known

Generic shape:

`a_i * x + b_i ≡ e_i (mod q)`

where:

- `x` is the secret key
- `e_i` is small or partially known

That "small error" is what turns the problem into a lattice instance.

**When to use:**

- repeated signatures with leaked high bits / low bits of `k`
- same signing scheme with biased or short nonces
- LCG-like recurrence where each output leaks only part of the internal state

**Practical workflow:**

1. normalize all equations so the secret key is the same unknown in every row
2. isolate the bounded error term
3. scale rows so all coordinates have comparable size
4. run `LLL`
5. test the candidate secret against the original equations

Skeleton:

```python
from fpylll import IntegerMatrix

def build_hnp_lattice(q, coeffs, bounds):
    n = len(coeffs)
    rows = []
    for i in range(n):
        row = [0] * (n + 1)
        row[i] = q
        rows.append(row)

    last = [c for c in coeffs] + [bounds]
    rows.append(last)
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage fallback (optional)</summary>

```python
from sage.all import Matrix, ZZ

def build_hnp_lattice(q, coeffs, bounds):
    n = len(coeffs)
    rows = []
    for i in range(n):
        row = [0] * (n + 1)
        row[i] = q
        rows.append(row)

    last = [c for c in coeffs] + [bounds]
    rows.append(last)
    return Matrix(ZZ, rows)
```

</details>

<!-- diet: reduce | concept | pre-diet lines 220-307 | Kept the derivation defining t_i/c_i, the exact q-scaled Kannan embedding (q*q diagonal, W and q*W corners) and the post-LLL row-scan rule; archived the Sage duplicate and the generic next-steps list. -->
### Minimal ECDSA partial-nonce workflow

If a challenge leaks the top bits of each nonce `k_i`, write:

`k_i = leaked_i * 2^t + delta_i`

where `delta_i` is small. For ECDSA:

`s_i * k_i - h_i ≡ r_i * d (mod q)`

Substitute the leaked form of `k_i`, then multiply through by `s_i^-1 (mod q)`.
With `t_i = r_i * s_i^-1` and `u_i = h_i * s_i^-1 (mod q)`:

`t_i * d - c_i ≡ delta_i (mod q)`, where `c_i = leaked_i * 2^t - u_i (mod q)`

Now the unknowns are:

- the private key `d`
- a set of small corrections `delta_i`

That is the lattice hook.

Minimal starter code:

```python
from fpylll import IntegerMatrix

def build_ecdsa_partial_nonce_lattice(q, rs, ss, hs, leaked, t):
    # HNP form: t_i * d - c_i = delta_i (mod q), with t_i = r_i/s_i,
    # c_i = leaked_i * 2^t - h_i/s_i, and small unknown delta_i in [0, 2^t).
    n = len(rs)
    W = 1 << t
    ts = [int(rs[i] * pow(int(ss[i]), -1, q) % q) for i in range(n)]
    us = [int(hs[i] * pow(int(ss[i]), -1, q) % q) for i in range(n)]
    cs = [int((leaked[i] * W - u) % q) for i, u in enumerate(us)]
    # Kannan embedding of the q-ary lattice, scaled by q so every entry is
    # an integer: diagonal q*q, t/c rows multiplied by q, corners (W, q*W).
    rows = [[0] * (n + 2) for _ in range(n + 2)]
    for i in range(n):
        rows[i][i] = q * q
    for j in range(n):
        rows[n][j] = (q * ts[j]) % (q * q)
        rows[n + 1][j] = (q * cs[j]) % (q * q)
    rows[n][n] = W
    rows[n + 1][n + 1] = q * W
    return IntegerMatrix.from_matrix(rows)
```
After `LLL`, scan reduced rows for one with last entry `±q*W` and second-last
entry divisible by `W`: the candidate `d = |row[n]| // W` verifies as
`(t_i * d - c_i) mod q < 2^t` for every `i`.

<details><summary>Sage fallback (optional)</summary>

```python
from sage.all import Matrix, ZZ

def build_ecdsa_partial_nonce_lattice(q, rs, ss, hs, leaked, t):
    # Same HNP/Kannan embedding as above (Sage holds big ints natively).
    n = len(rs)
    W = 1 << t
    M = Matrix(ZZ, n + 2, n + 2)

    for i in range(n):
        M[i, i] = q * q

    for i in range(n):
        M[n, i] = (q * rs[i] * pow(int(ss[i]), -1, int(q))) % (q * q)
        M[n + 1, i] = (q * (leaked[i] * W - hs[i] * pow(int(ss[i]), -1, int(q)))) % (q * q)

    M[n, n] = W
    M[n + 1, n + 1] = q * W
    return M
```

</details>

What to do next:

1. build the lattice
2. run `LLL`
3. inspect short rows for a plausible `d`
4. verify `d` against all signatures
5. if one or two bits are off, brute-force the remaining uncertainty

**When this works best:** many signatures, enough leaked bits per nonce, and a single long-term signing key shared across all samples.

---

## LCG and Truncated Output as a Lattice Problem (X-MAS CTF 2018, FwordCTF 2020)

<!-- diet: archive | concept | pre-diet lines 310-335 | Generic truncated-LCG description and when-to-use lists; Key insight line 336 stays under the SKILL.md-linked heading. -->
**Pattern:** internal state follows an affine recurrence, but you only see:

- high bits
- low bits
- several states with unknown parameters
- several consecutive outputs plus a small hidden correction

Typical examples:

- unknown seed, known modulus
- known modulus, known `a`, known `b`, only top bits of outputs
- unknown `a`, unknown `b`, several exact or truncated outputs

The trick is to rewrite:

`state_i = observed_i * 2^t + hidden_i`

where `hidden_i` is small. Then the recurrence becomes a modular linear relation in those small hidden values.

**When to use:**

- high-bit leakage from LCG states
- recurrence modulo a large prime
- multiple consecutive outputs
- exact algebra seems messy but every step differs only by a small hidden remainder

<!-- diet: archive | concept | pre-diet lines 338-414 | Textbook derivation plus a starter lattice whose basis never encodes the multiplier a (the short vector it targets is not short unless a is tiny); a model writes the standard truncated-LCG lattice unaided. -->
### Minimal truncated-LCG workflow

Suppose:

`x_{i+1} = a*x_i + b (mod m)`

but the service leaks only the high bits:

`y_i = x_i >> t`

Then write:

`x_i = y_i * 2^t + z_i`

where `z_i` is the hidden low-bit part and is small.

Plugging into the recurrence gives:

`y_{i+1} * 2^t + z_{i+1} ≡ a*(y_i * 2^t + z_i) + b (mod m)`

Rearrange:

`z_{i+1} - a*z_i ≡ a*y_i*2^t + b - y_{i+1}*2^t (mod m)`

Now the unknowns are the small `z_i`. That is exactly the kind of bounded modular relation lattices like.

Minimal starter code:

```python
from fpylll import IntegerMatrix

def build_truncated_lcg_lattice(m, a, b, ys, t):
    n = len(ys) - 1
    rows = [[0] * (n + 1) for _ in range(n + 1)]
    for i in range(n):
        rows[i][i] = m
    for i in range(n):
        rhs = (a * ys[i] * (1 << t) + b - ys[i + 1] * (1 << t)) % m
        rows[n][i] = int(rhs)
    rows[n][n] = 1 << t
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage fallback (optional)</summary>

```python
from sage.all import Matrix, ZZ

def build_truncated_lcg_lattice(m, a, b, ys, t):
    n = len(ys) - 1
    M = Matrix(ZZ, n + 1, n + 1)

    for i in range(n):
        M[i, i] = m

    for i in range(n):
        rhs = (a * ys[i] * (1 << t) + b - ys[i + 1] * (1 << t)) % m
        M[n, i] = rhs

    M[n, n] = 1 << t
    return M
```

</details>

What to do next:

1. use several consecutive outputs
2. run `LLL`
3. recover candidate low bits `z_i`
4. reconstruct full states `x_i`
5. verify the recurrence exactly

**When this works best:** modulus is known, leakage is consecutive, and the hidden low part is much smaller than the modulus.

---

## LWE via Embedding and CVP (PlaidCTF 2016, Aero CTF 2020)

<!-- diet: archive | concept | pre-diet lines 417-434 | Generic LWE definition and obvious checks. -->
**Pattern:** given `A`, `b`, modulus `q`, and the promise:

`b = A*s + e (mod q)`

where:

- `s` is small or sparse
- `e` is small

This is the standard LWE shape.

**Immediate checks:**

- are coefficients of `s` in `{-1,0,1}` or a tiny range?
- is the error noticeably smaller than `q`?
- does the challenge give many rows and only a few columns?
- does solving over the integers almost work except for modular wraparound?

<!-- diet: reduce | concept | pre-diet lines 435-480 | Kept the fpylll basis layout [qI|0; A^T|I]; archived the Sage duplicate and the generic reduce/Babai bullet list. -->
### Embedding-style lattice

```python
from fpylll import IntegerMatrix

def lwe_embedding(A, q):
    # A: m x n as list-of-lists or IntegerMatrix; returns (m+n) x (m+n) IntegerMatrix
    if hasattr(A, "nrows"):
        # IntegerMatrix / Sage matrix -> convert to list-of-lists
        m, n = A.nrows, A.ncols
        A_list = [[int(A[i, j]) for j in range(n)] for i in range(m)]
    else:
        A_list = A
        m, n = len(A_list), len(A_list[0]) if A_list else (0, 0)
    dim = m + n
    rows = [[0] * dim for _ in range(dim)]
    for i in range(m):
        rows[i][i] = q
    # bottom block: [A^T | I_n]
    for j in range(n):
        for i in range(m):
            rows[m + j][i] = int(A_list[i][j])
        rows[m + j][m + j] = 1
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage fallback (optional)</summary>

```python
from sage.all import Matrix, ZZ, identity_matrix, zero_matrix, block_matrix

def lwe_embedding(A, q):
    m, n = A.nrows(), A.ncols()
    top = block_matrix([[q * identity_matrix(m), zero_matrix(ZZ, m, n)]])
    bottom = block_matrix([[A.transpose(), identity_matrix(n)]])
    return block_matrix([[top], [bottom]])
```

</details>

Then:

- reduce the basis
- use Babai / nearest-plane on the target
- recover the short secret / error pair

## Ring-LWE / Module-LWE Recognition Notes (PlaidCTF 2016, DiceCTF 2022)

<!-- diet: archive | concept | pre-diet lines 495-508 | Generic Ring-LWE recognition and shortcut lists; the practical-advice pitfalls (NTT order, sign, centering) below stay. -->
You should suspect Ring-LWE / Module-LWE when:

- objects are polynomials modulo `x^n ± 1`
- multiplication is cyclic or negacyclic convolution
- samples look like `(a(x), b(x)=a(x)s(x)+e(x))`
- coefficients are reduced modulo `q`

In many CTFs, the intended shortcut is not a full Ring-LWE attack, but one of these:

- coefficients are tiny enough to lift to integers directly
- the ring structure decouples into easier scalar problems
- the service leaks enough evaluations to turn the problem into plain LWE
- one representation bug breaks the intended hardness

<!-- diet: reduce | concept | pre-diet lines 516-560 | Kept the negacyclic rotation-matrix code (sign convention is easy to get wrong); archived the Sage duplicate. -->
### Flattening Ring-LWE to plain LWE

```python
from fpylll import IntegerMatrix

def ring_lwe_to_matrix(a_poly, n, q):
    """Flatten a(x) in Z_q[x]/(x^n+1) to its negacyclic rotation matrix."""
    coeffs = list(a_poly) + [0] * (n - len(list(a_poly)))
    rows = []
    for i in range(n):
        row = [0] * n
        for j in range(n):
            # negacyclic: x^n = -1
            if j <= i:
                row[j] = int(coeffs[i - j] % q)
            else:
                row[j] = int((-coeffs[n + i - j]) % q)
        rows.append(row)
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage fallback (optional)</summary>

```python
from sage.all import Matrix, ZZ, vector

def ring_lwe_to_matrix(a_poly, n, q):
    """Flatten a(x) in Z_q[x]/(x^n+1) to its negacyclic rotation matrix."""
    coeffs = list(a_poly) + [0] * (n - len(list(a_poly)))
    rows = []
    for i in range(n):
        row = [0] * n
        for j in range(n):
            idx = (i - j) % n
            sign = -1 if (i - j) < 0 and ((i - j) % n) != 0 else 1
            # negacyclic: x^n = -1
            if j <= i:
                row[j] = coeffs[i - j]
            else:
                row[j] = -coeffs[n + i - j]
        rows.append(row)
    return Matrix(ZZ, rows)
```

</details>

<!-- diet: reduce | writeup | pre-diet lines 567-648 | zer0pts 2022 HSSP: kept the two-stage workflow, the fpylll orthogonal-lattice layout and the Key insight line; archived pattern prose, Sage duplicate and when-to-use list. -->
## Orthogonal Lattices: HSSP / AHSSP Style Recovery (zer0pts CTF 2022)

**Pattern:** you do not directly know the secret matrix or subset, but you can construct vectors that should be orthogonal to it modulo `M` or `p`.

This often appears in hidden-subset style problems:

- recover a hidden binary matrix
- recover a hidden low-weight subspace
- reconstruct unknown rows from modular inner-product relations

Core workflow:

1. build a lattice whose short vectors represent orthogonal relations
2. reduce it
3. recover the orthogonal lattice
4. take the kernel / orthogonal complement
5. reduce again to expose the hidden binary or short basis

```python
from fpylll import IntegerMatrix, LLL

def orthogonal_lattice_recovery(H, M):
    """Recover hidden binary basis from h = alpha * A (mod M).

    H: observed matrix (k x n) over Z_M as list-of-lists or IntegerMatrix
    M: modulus
    Returns: LLL-reduced orthogonal lattice whose kernel reveals A.
    """
    if hasattr(H, "nrows"):
        k, n = H.nrows, H.ncols
        H_list = [[int(H[i, j] % M) for j in range(n)] for i in range(k)]
    else:
        H_list = H
        k, n = len(H_list), len(H_list[0]) if H_list else (0, 0)
    dim = k + n
    rows = [[0] * dim for _ in range(dim)]
    for i in range(k):
        rows[i][i] = M
    for j in range(n):
        for i in range(k):
            rows[k + j][i] = int(H_list[i][j] % M)
        rows[k + j][k + j] = 1
    L = IntegerMatrix.from_matrix(rows)
    LLL.reduction(L)
    # Short rows in the bottom-right block are orthogonal to the hidden basis
    return L
```

<details><summary>Sage fallback (optional)</summary>

```python
from sage.all import Matrix, ZZ, identity_matrix, block_matrix

def orthogonal_lattice_recovery(H, M):
    """Recover hidden binary basis from h = alpha * A (mod M).

    H: observed matrix (k x n) over Z_M
    M: modulus
    Returns: LLL-reduced orthogonal lattice whose kernel reveals A.
    """
    k, n = H.nrows(), H.ncols()
    # Build lattice: [M*I_k | 0; H^T | I_n]
    top = block_matrix([[M * identity_matrix(k), Matrix(ZZ, k, n)]])
    bot = block_matrix([[H.change_ring(ZZ).transpose(), identity_matrix(n)]])
    L = block_matrix([[top], [bot]])
    L_reduced = L.LLL()
    # Short rows in the bottom-right block are orthogonal to the hidden basis
    return L_reduced
```

</details>

**When to use:**

- challenge gives `h = αA` or affine variants of that relation
- unknown matrix entries are in `{0,1}` or another tiny alphabet
- direct solving fails because the structure lives in an unknown subspace

**Key insight:** in these problems, the shortest vectors are not the answer itself. They are the doorway to the answer: first recover the orthogonal space, then turn back and reconstruct the hidden basis.

---

<!-- diet: reduce | writeup | pre-diet lines 649-704 | Textbook knapsack lattice (HITCON 2017 / BackdoorCTF 2023); heading is a SKILL.md anchor so kept the fpylll layout block and the Key insight line only. -->
## Subset Sum / Knapsack via Lattice Reduction (HITCON CTF 2017, BackdoorCTF 2023)

**Pattern:** recover a binary vector `x_i ∈ {0,1}` such that:

`sum(a_i * x_i) = target`

This is the classic subset-sum / knapsack lattice setup.

Use it when:

- the instance is intentionally low-density
- the hidden vector is binary
- direct meet-in-the-middle is still too large

Skeleton:

```python
from fpylll import IntegerMatrix

def knapsack_lattice(weights, target):
    n = len(weights)
    rows = [[0] * (n + 1) for _ in range(n + 1)]
    for i in range(n):
        rows[i][i] = 1
        rows[i][n] = int(weights[i])
    rows[n][n] = int(-target)
    return IntegerMatrix.from_matrix(rows)
```

<details><summary>Sage fallback (optional)</summary>

```python
from sage.all import Matrix, ZZ

def knapsack_lattice(weights, target):
    n = len(weights)
    M = Matrix(ZZ, n + 1, n + 1)
    for i in range(n):
        M[i, i] = 1
        M[i, n] = weights[i]
    M[n, n] = -target
    return M
```

</details>

Then:

- run `LLL`
- look for a row whose last coordinate is `0`
- check whether the remaining coordinates are in `{0,1}` or `{−1,0,1}`

**Key insight:** the lattice is built so that the correct subset produces a vector with an abnormally small final coordinate. In easy CTF instances, that vector survives reduction.

---

## BDD Predicate / LadderLeak -- Below HNP (G6/G17)

<!-- diet: archive | concept | pre-diet lines 916-936 | BDD-predicate 'sketch' is an empty skeleton ('... fill ...', zero target); the thresholds, tool pointer and note lines around it stay. -->
```python
# BDD predicate sketch (>100 sigs 1-4 bits)
from fpylll import IntegerMatrix, LLL, GSO
def bdd_predicate_lattice(sigs, q, bits_leaked=1):
    """sigs: list of (r,s,hash, leaked_high_bits) etc. Build HNP BDD lattice."""
    n = len(sigs)
    # lattice: q*I | 0 ;  a_i | bound/q  ;  b_i | 0
    # a_i = r_i * s_i^{-1} mod q, b_i = hash * s_i^{-1} mod q
    # See HNP section for full build; here add predicate scaling for 1-4 bits
    rows = [[0]*(n+2) for _ in range(n+2)]
    # ... fill ...
    M = IntegerMatrix.from_matrix(rows)
    LLL.reduction(M)
    # CVP via Babai
    gso = GSO.Mat(M)
    gso.update_gso()
    target = [0]*(n+2)  # predicate target vector
    # ... set target from leaked bits ...
    cand = gso.babai(target)
    return cand
```
