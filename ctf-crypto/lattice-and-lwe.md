# CTF Crypto - Lattice and LWE Attacks

## Table of Contents
- [Quick Triage: Is This a Lattice Problem?](#quick-triage-is-this-a-lattice-problem)
- [Core Tools: LLL, BKZ, Babai, CVP, SVP](#core-tools-lll-bkz-babai-cvp-svp-asis-ctf-finals-2015-ctfzone-2017)
  - [LLL](#lll)
  - [BKZ](#bkz)
  - [Babai nearest plane](#babai-nearest-plane)
- [Hidden Number Problem (HNP): Partial Nonce / Biased Nonce](#hidden-number-problem-hnp-partial-nonce--biased-nonce-nullcon-hackim-2020-ledger-donjon-ctf-2020)
  - [Minimal ECDSA partial-nonce workflow](#minimal-ecdsa-partial-nonce-workflow)
- [LCG and Truncated Output as a Lattice Problem](#lcg-and-truncated-output-as-a-lattice-problem-x-mas-ctf-2018-fwordctf-2020)
- [LWE via Embedding and CVP](#lwe-via-embedding-and-cvp-plaidctf-2016-aero-ctf-2020)
  - [Embedding-style lattice](#embedding-style-lattice)
  - [For ternary or sparse secrets](#for-ternary-or-sparse-secrets)
- [Ring-LWE / Module-LWE Recognition Notes](#ring-lwe--module-lwe-recognition-notes-plaidctf-2016-dicectf-2022)
  - [Flattening Ring-LWE to plain LWE](#flattening-ring-lwe-to-plain-lwe)
- [Orthogonal Lattices: HSSP / AHSSP Style Recovery](#orthogonal-lattices-hssp--ahssp-style-recovery-zer0pts-ctf-2022)
- [Subset Sum / Knapsack via Lattice Reduction](#subset-sum--knapsack-via-lattice-reduction-hitcon-ctf-2017-backdoorctf-2023)
- [Common Failure Modes](#common-failure-modes)
- [Quick Checklist Before You Commit to Lattices](#quick-checklist-before-you-commit-to-lattices)
- [Modular Inversion Double Hidden Number Problem (MIDHNP) via Coppersmith (2026)](#modular-inversion-double-hidden-number-problem-midhnp-via-coppersmith-2026)

---

## Quick Triage: Is This a Lattice Problem?

Use lattice tools when the challenge gives you:

- many modular equations plus a promise that the hidden values are small, sparse, or close to each other
- partial leakage of a secret nonce, seed, or state bits
- linear relations with bounded error terms
- vectors or matrices over `Z_q` where the true solution should be unusually short
- a subset-sum or knapsack instance that "looks too structured"

Typical CTF phrasing:

- "high bits of k are known"
- "the error is small"
- "the secret coefficients are in {-1,0,1}"
- "recover seed from truncated outputs"
- "find a short vector"
- "solve noisy linear equations modulo q"

**First question to ask:** what is supposed to be small?

- the secret itself
- the error vector
- the nonce difference
- a subset indicator vector in `{0,1}^n`
- a correction term caused by modular wraparound

That "small thing" is usually what the lattice is trying to expose.

---

## Core Tools: LLL, BKZ, Babai, CVP, SVP (ASIS CTF Finals 2015, CTFZone 2017)

> Pure-Python stack: `fpylll` for `IntegerMatrix`/`LLL`/`BKZ`/`CVP`, `sympy` for `Matrix`/`Poly` over `GF(p)`.

### LLL

```python
from fpylll import IntegerMatrix, LLL

M = IntegerMatrix.from_matrix(basis_rows)
LLL.reduction(M)
print(list(M[0]))
```

### BKZ

- in CTFs, `BKZ(block_size=20..35)` is often already enough

```python
from fpylll import BKZ

# M is an IntegerMatrix (from LLL example above)
BKZ.reduction(M, BKZ.Param(block_size=25))
# ponytail: fpylll LLL only, BKZ if >50 dims
```

### Babai nearest plane

```python
from fpylll import IntegerMatrix, LLL, CVP

# After building and reducing the lattice basis B (IntegerMatrix):
# LLL.reduction(B)
closest = CVP.closest_vector(B, target)
```

## Hidden Number Problem (HNP): Partial Nonce / Biased Nonce (nullcon HackIM 2020, Ledger Donjon CTF 2020)

**Key insight:** HNP attacks usually do not require a perfect lattice model. In CTFs, once the true secret produces a vector much shorter than random noise, `LLL` often exposes it directly or gets you close enough to brute-force the last few bits.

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

## LCG and Truncated Output as a Lattice Problem (X-MAS CTF 2018, FwordCTF 2020)

**Key insight:** truncated-state recovery is often just HNP wearing different clothes. If the unknown carries per row are small enough, the lattice will expose them.

## LWE via Embedding and CVP (PlaidCTF 2016, Aero CTF 2020)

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

### For ternary or sparse secrets

After CVP:

- map near-zero values back into `{-1,0,1}`
- test both endian choices
- test both "row vectors" and "column vectors" conventions

**Key insight:** many CTF LWE instances are intentionally below the "real cryptography" hardness line. The challenge is usually not defeating production-grade LWE, but noticing that the secret or error was chosen tiny enough for `LLL + Babai` to work.

---

## Ring-LWE / Module-LWE Recognition Notes (PlaidCTF 2016, DiceCTF 2022)

**Practical advice:**

- first try to flatten the polynomial problem into vectors
- test coefficient embedding before chasing deeper algebra
- check whether NTT / inverse NTT is used incorrectly
- check sign conventions, endian order, and whether coefficients were centered into `[-q/2, q/2]`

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

# After flattening, treat as plain LWE: b_vec = A_mat * s_vec + e_vec (mod q)

**Key insight:** most Ring-LWE / Module-LWE CTF challenges are weakened by implementation mistakes, tiny errors, or over-structured secrets. Flatten to plain LWE first and check whether standard lattice tools solve it before pursuing ring-specific attacks.

---

## Orthogonal Lattices: HSSP / AHSSP Style Recovery (zer0pts CTF 2022)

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

**Key insight:** in these problems, the shortest vectors are not the answer itself. They are the doorway to the answer: first recover the orthogonal space, then turn back and reconstruct the hidden basis.

## Subset Sum / Knapsack via Lattice Reduction (HITCON CTF 2017, BackdoorCTF 2023)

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

**Key insight:** the lattice is built so that the correct subset produces a vector with an abnormally small final coordinate. In easy CTF instances, that vector survives reduction.

## Module-LWE / ML-KEM & Estimator -- Moved to post-quantum.md
> **PQC tables moved:** ML-KEM (k=2/3/4, q=3329, etau/dv), FO failure oracle, NTT misorder, and Kannan/Arora-Ge/estimator decision tree now live in `post-quantum.md` (lattice file exceeded 950 lines). This stub keeps grep hits for `ML-KEM`, `Kannan`, `Arora-Ge`, `hg_matrix`.
- **ML-KEM (Kyber) / ML-DSA (Dilithium):** `k=2/3/4`, `q=3329`, `eta` (`eta=3` for k=2, `eta=2` for k=3/4), `du/dv` compression (`10/4` for 512/768, `11/5` for 1024), FO failure oracle, NTT bitrev. Flatten Module-LWE `R_q^{k x k}` to plain LWE `Z_q^{256k x 256k}` via negacyclic `rot` (see `post-quantum.md` for full table and `flatten_mlkem` skeleton).
- **Kannan vs Bai-Galbraith vs Arora-Ge vs hybrid MITM:** Kannan embedding `[[B 0],[t lambda]]` sweep `lambda` (`1, q/4, q/2`); Bai-Galbraith tweaks `lambda` for small `q=3329` + tiny `eta`; Arora-Ge when `B < q/4` and `m >> n^d` (linearize); sparse `h<0.1n` use hybrid MITM + BKZ. See `post-quantum.md` decision tree and `estimator` (`malb/lattice-estimator`) cost model.
- **Cross-link Coppersmith:** `hg_matrix(f_coeffs,N,X,beta,m,t) -> IntegerMatrix.from_matrix -> LLL.reduction -> sympy Poly` lives in `coppersmith.md` (beta=0.5, monic check `lc==1` else `inv_lc`, `flatter` optional dim>100). Mersenne AJPS `p=2^n-1 n=11213 w=10 6x6 s=5 X=2^{xi1 n} Y=2^{xi2 n}` and NTRU `B=[[qI 0],[H I]]` remain in main file above.
See `post-quantum.md` for full 6x6 AJPS shifts, `flatten_mlkem` implementation, and estimator code.
## Common Failure Modes
- **Wrong scaling:** one coordinate dominates the basis and hides the short vector.
- **Wrong centering:** values should be mapped to `[-q/2, q/2]`, not kept in `[0, q)`.
- **Wrong orientation:** rows vs columns are swapped.
- **Too few samples:** the lattice exists, but not enough equations pin the secret down.
- **Noise too large:** `LLL` is not enough; try `BKZ`, better scaling, or a different embedding.
- **Mistaken problem type:** what looks like LWE may actually be plain linear algebra, CRT, or a bugged encoding problem.
- **Forgot brute-force finish:** lattice often gets you "almost correct"; the last few bits or signs may still need a tiny brute force.
---
## Quick Checklist Before You Commit to Lattices
- Can I write the unknown as "small secret" or "small error"?
- Is there a bounded term that should make one vector much shorter than random?
- Did I try centering coefficients?
- Did I test both row/column conventions?
- Did I try `LLL` first before building something more exotic?
- If `LLL` almost works, did I try `BKZ` or Babai?
- If the instance is polynomial-based, did I first flatten it into coefficient vectors?
If most answers are "yes", the challenge is very likely meant to be solved with lattice reduction.

## Modular Inversion Double Hidden Number Problem (MIDHNP) via Coppersmith (2026)

**Recognition:** the most significant bits of `z_i = v * (t_i + u)^(-1) mod p` are leaked for known `t_i`, with **both** `u` and `v` secret (reference instance: 1536-bit `p`, about 58% of each output kept, 8 samples). This is MIDHNP, not plain MIHNP; the MIHNP lattice alone yields nothing.

Ding, Dai, Wu, Wang and Zhang, "Coppersmith's Method for Solving Modular Inversion Hidden Number Problem via Determinant-Based Elimination", ePrint 2026/423, section 3.2, eliminates the hidden pair and shows MIDHNP is no harder than MIHNP. With `jvdsn/crypto-attacks`:

```python
L, monomials = small_roots.create_lattice(R, list(shifts.values()), [X] * count, order="degrevlex")
B = L.LLL(algorithm="flatter")
polys = small_roots.reconstruct_polynomials(B, None, p ** 2, monomials, bounds)
roots = next(small_roots.find_roots(R, polys, method="groebner"))   # the unknown low parts e_i
```

Then `z_i = y_i * X + e_i`, `u = (t_1 z_1 - t_0 z_0) * (z_0 - z_1)^(-1) mod p` and `v = z_0 * (u + t_0) mod p`.

**Source:** https://zyphensvc.com/blog/2026/09/13
