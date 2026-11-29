# CTF Crypto - RSA Attacks

## Table of Contents
- [RSA with Restricted-Digit Primes (LACTF 2026)](#rsa-with-restricted-digit-primes-lactf-2026)
- [Coppersmith for Structured RSA Primes (LACTF 2026)](#coppersmith-for-structured-rsa-primes-lactf-2026)
- [Manger's RSA Padding Oracle Attack (Nullcon 2026)](#mangers-rsa-padding-oracle-attack-nullcon-2026)
- [Manger's Attack on RSA-OAEP via Timing Oracle (HTB Early Bird)](#mangers-attack-on-rsa-oaep-via-timing-oracle-htb-early-bird)
- [Polynomial Hash with Trivial Root (Pragyan 2026)](#polynomial-hash-with-trivial-root-pragyan-2026)
- [Polynomial CRT in GF(2)\[x\] (Nullcon 2026)](#polynomial-crt-in-gf2x-nullcon-2026)
- [Affine Cipher over Non-Prime Modulus (Nullcon 2026)](#affine-cipher-over-non-prime-modulus-nullcon-2026)
- [Hastad Broadcast Attack with Linear Padding -- Coppersmith (PlaidCTF 2017)](#hastad-broadcast-attack-with-linear-padding----coppersmith-plaidctf-2017)
- [Franklin-Reiter Related Message Attack on RSA e=3 (N1CTF 2018)](#franklin-reiter-related-message-attack-on-rsa-e3-n1ctf-2018)
- [Coppersmith Attack on Linearly-Related RSA Primes (ASIS CTF 2018)](#coppersmith-attack-on-linearly-related-rsa-primes-asis-ctf-2018)
- [Boneh-Durfee Attack (Small Private Exponent beyond Wiener, d < N^0.292)](#boneh-durfee-attack-small-private-exponent-beyond-wiener-d--n0292)
- [Partial Key Exposure: Known Bits of d (MSB/LSB via Coppersmith)](#partial-key-exposure-known-bits-of-d-msblsb-via-coppersmith)
- [Williams p+1 Factorization and ECM Chain](#williams-p1-factorization-and-ecm-chain)
- [Bleichenbacher Decryption Oracle (0x00 0x02) — PKCS#1 v1.5 Interval Attack](#bleichenbacher-decryption-oracle-0x00-0x02--pkcs1-v15-interval-attack)
- [rsa-attacks-2.md: RSA p=q Validation Bypass (BearCatCTF 2026)](rsa-attacks-2.md#rsa-pq-validation-bypass-bearcatctf-2026)
- [rsa-attacks-2.md: RSA Cube Root CRT when gcd(e, phi) > 1 (BearCatCTF 2026)](rsa-attacks-2.md#rsa-cube-root-crt-when-gcde-phi--1-bearcatctf-2026)
- [rsa-attacks-2.md: Factoring n from Multiple of phi(n) (BearCatCTF 2026)](rsa-attacks-2.md#factoring-n-from-multiple-of-phin-bearcatctf-2026)
- [rsa-attacks-2.md: Weak RSA Key Generation via Base Representation (Sharif CTF 2016)](rsa-attacks-2.md#weak-rsa-key-generation-via-base-representation-sharif-ctf-2016)
- [rsa-attacks-2.md: RSA with gcd(e, phi(n)) > 1 (CSAW 2015)](rsa-attacks-2.md#rsa-with-gcde-phin--1-csaw-2015)
- [rsa-attacks-2.md: Batch GCD for Shared Prime Factoring (BSidesSF 2025)](rsa-attacks-2.md#batch-gcd-for-shared-prime-factoring-bsidessf-2025)
- [rsa-attacks-2.md: RSA Partial Key Recovery from dp dq qinv (0CTF 2016)](rsa-attacks-2.md#rsa-partial-key-recovery-from-dp-dq-qinv-0ctf-2016)
- [rsa-attacks-2.md: RSA-CRT Fault Attack / Bit-Flip Recovery (CSAW CTF 2016)](rsa-attacks-2.md#rsa-crt-fault-attack--bit-flip-recovery-csaw-ctf-2016)
- [rsa-attacks-2.md: RSA Homomorphic Decryption Oracle Bypass (ECTF 2016)](rsa-attacks-2.md#rsa-homomorphic-decryption-oracle-bypass-ectf-2016)
- [rsa-attacks-2.md: RSA with Small Prime Factors and CRT Decomposition (Hack The Vote 2016)](rsa-attacks-2.md#rsa-with-small-prime-factors-and-crt-decomposition-hack-the-vote-2016)

---

## Boneh-Durfee Attack (Small Private Exponent beyond Wiener, d < N^0.292)

**Pattern:** Wiener's bound `d < N^0.25` is tight for continued fractions. Boneh-Durfee pushes to `d < N^0.292` via a bivariate Coppersmith lattice. Same condition `e·d ≡ 1 (mod φ(N))` with `φ(N)=N+1-(p+q)`, but treat `f(x,y)=(N+1+y)·x+1` with small root `(k,d)` modulo `e` where `y=-(p+q)` and `|y|≈N^0.5`, `|x|=|k|<e^δ`. Lattice dimension `dim=(m+1)(m+2)/2` tuned by `δ≈log_e(d)`, `m≈4..7`, `t≈1`.

**When Wiener fails but `d≈N^0.28` (2048-bit, `d` ~ 576 bits):** use RsaCtfTool or fpylll lattice directly. Bound `δ<0.292` is heuristic; at the edge increase `m` or try neighboring `t`.

**Key insight:** Wiener is a prefix of Boneh-Durfee. If `d≈N^0.28` (≈ 570 bits for RSA-2048) and Wiener returns `None`, try Boneh-Durfee before brute-forcing. Tune `δ=log_e(d)`; if near `0.292`, increase `m` to `6-7` and `t` to `2-3` (dim ≈ 45-70). References: `mimoo/RSA-and-LLL-attacks`, Boneh-Durfee 1999, CyberSpace CTF 2024, `RsaCtfTool --attack boneh_durfee`.

## Partial Key Exposure: Known Bits of d (MSB/LSB via Coppersmith)

**Pattern:** Half of `d` leaked (MSB or LSB). Write `partial_d = known + 2^t·x` where `|x|<2^{t}` small, and enumerate `k<e` from `e·d ≡ 1+k·φ(N)`. For each `k`, build univariate `f_k(x)= known+2^t·x - (1+k·(N+1))/e + k·(p+q)/e` → small root `x` modulo `e` reveals missing bits. Lattice `≈35×35` solves `1056/1060` bits leaked from `2048-bit d` (≈ 11 of 2048 bits unknown per block) in seconds. For `e=65537` (common), FNP (Feng-Nitta-Phan) refinement saves `≈17` bits over naive bound.

**Key insight:** Leaking `≈50%` of `d` is fatal. MSB: `known = high_bits << t`; LSB: `known = low_bits`. Both reduce to `d = known + 2^t·x` with `|x| < X = 2^{remaining}` small → Coppersmith univariate per `k`. Enumerate `k<e` (often `< 50` when `e=65537`) and lattice `≈35×35` solves it. Pattern `PartialInteger` in RsaCtfTool covers this. FNP `e=65537` 17-bit saving means `1024-bit d` with `512` known bits still recovers. Refs: USC `D Lo` (2024), BSidesSF 2025 `truthescrow-2`, `eprint 2024/061`.

## Williams p+1 Factorization and ECM Chain

**Key insight:** Never stop at Pollard `p-1`. `p+1` smooth occurs equally often in weak keygen (e.g., `p = 2·smooth +1` vs `p = smooth·k -1`). Lucas `V_M` replaces `a^M` from Pollard. ECM is `p±1` generalized to random elliptic curves — `GMP-ECM B1≈1e5` with `10k` curves finds `≈40-bit` factors, `B1≈1e6` for `≈50-bit`. Triad `pollard-p1 / williams-p1 / ecm` as in `RsaCtfTool` should be the default RSA smooth-factor checklist. References: Williams 1982, GMP-ECM, ITSEC Asia 2025 2049-bit challenge (p+1 smooth 512-bit factor recovered via Williams after Pollard failed).

## Hastad Broadcast Attack with Linear Padding -- Coppersmith (PlaidCTF 2017)

**Key insight:** When the same message is encrypted with `e` different moduli but each applies a known affine transform `a_i * m + b_i`, CRT combines the congruences into a single polynomial of degree `e` over `Z/NZ`. Coppersmith's method recovers `m` as a small root, generalizing Hastad's attack beyond identical plaintexts.

## Stereotyped Coppersmith Attack (Single Modulus, Known Prefix) — Stereotyped Coppersmith

**Key insight:** Hastad needs `e` moduli with *same `m`*; stereotyped needs *one* modulus but `m=K+x` with `K` known and `x` small (`|x|<n^{1/e}`). Bound `X<n^{1/e}` is sharp — if suffix is `>n^{1/e}` the lattice fails (increase unknown prefix length). Distinguish by counting `n` values in the challenge. References: Coppersmith 1997, squ1rrel CTF 2024 `squ1rrel{` prefix, Hastad vs stereotyped cheat-sheet: `broadcast=e copies, stereotyped=1 copy+known K`.

## Small-CRT Attack: dp, dq < N^0.073 — Small CRT dp,dq (small CRT dp)

**Pattern:** CRT exponents `dp = d mod (p-1)` and `dq = d mod (q-1)` are unusually small (`dp,dq < N^0.073` for `e≈N`). Then `e·dp = 1 + k1·(p-1)` and `e·dq = 1 + k2·(q-1)` with `k1,k2 < e·N^{-0.073}` small, giving bivariate polynomial `f(x,y)= e·x·e·y - ...` or `g(x,y)= (e·dp-1)(e·dq-1) mod N`. Lattice similar to Boneh-Durfee but with `X≈N^0.073`, `Y≈N^0.5`. May 2004/Bleichenbacher-May bound `N^0.073` was later improved to `N^0.122` for balanced `p,q`.

**Key insight:** Small `dp,dq` leaks the factorization even though `d` itself may be large (`d≈N`). Bound `dp,dq < N^0.073` (~149 bits for RSA-2048) is the May 2004 heuristic; CTF often uses `dp,dq < N^0.1` with `m=5` to succeed. Distinct from partial `dp` leak (`dp` fully known → `p = (e·dp-1)/k +1` trivial). Check `dp` size early — if `dp` fits in `0.07·bitlen(N)` bits, run `small_crt` before generic `boneh_durfee`. References: May 2004, Bleichenbacher-May, `RsaCtfTool --attack small_crt`, eprint `2004/126`.

## Custom Totient Checklist: phi=(p^4-1)(q^4-1) and Variant Totients

**Pattern:** Challenges invent non-standard `φ*(n)` and use it as `phi` for `d = e^{-1} mod φ*`. Two distinct cases, and only the second one is an attack:

1. **`n = p^k*q`** (e.g. `n = p^2*q`): the correct totient is `p^{k-1}(p-1)(q-1)`, and `(p-1)(q-1)` really does fail to decrypt. Detect by checking `n % (p*p*q)` / counting factor multiplicities with `factorint(n)`.
2. **`n = p*q` with a made-up `phi`**: `phi = (p^4-1)(q^4-1)`, `p(p-1)q(q-1)`, `(p+1)(q+1)`, `n-1`, `lcm(p-1,q-1)` — these are all *multiples* of `(p-1)(q-1)` (or of `λ(n)`), so `d* = e^{-1} mod φ*` satisfies `d* == d (mod (p-1)(q-1))`. `pow(c, d_standard, n)` recovers `m` exactly; `pow(c, d*, n)` also recovers `m`. There is nothing to exploit — the standard phi already works, and the challenge description "only p4q4 yields d that decrypts" (L3ak 2025 `Lowkey`) is mathematically wrong. Only a `phi` that is **not** a multiple of `(p-1)(q-1)` and **not** a multiple of `λ(n)` produces a genuinely different `d`, and even then the attacker's decryption with the standard phi is unaffected.

## Bleichenbacher Decryption Oracle (0x00 0x02) — PKCS#1 v1.5 Interval Attack

**Key insight:** Bleichenbacher needs `~10k` oracle queries for RSA-2048 (`k=256`) — each query narrows interval `[a,b]` via `s` search. Distinguish oracles: *Bleichenbacher* checks `0x00 0x02` PKCS#1 v1.5 prefix (`modern-ciphers.md:409` ROBOT); *Manger* checks `m<B` threshold; *LSB* checks even/odd (`2m < n`). If the challenge returns distinct errors for bad padding vs bad content, it's Bleichenbacher; if it returns `m` doubled parity, it's LSB. Marvin `CVE-2023-46809` shows the oracle persists via timing even when errors are unified. References: Bleichenbacher 1998 CRYPTO, ROBOT (Return Of Bleichenbacher's Oracle Threat) `modern-ciphers.md:409`, Marvin Attack `CVE-2023-46809`.

---

### Franklin-Reiter Related Message Attack on RSA e=3 (N1CTF 2018)

**Key insight:** With RSA e=3, if the same message `m` is encrypted with two known affine transformations (`m+pad1`, `m+pad2`), polynomial GCD over `Zmod(n)` recovers `m` directly. Works whenever the padding difference is known, even without knowing the full padding.

### Coppersmith Attack on Linearly-Related RSA Primes (ASIS CTF 2018)

**Key insight:** When `q ~ k*p` for known `k`, then `q ~ sqrt(k*n)`. The difference between `q` and this approximation is small enough for Coppersmith's method. This generalizes Fermat factorization to non-consecutive primes with known ratio.

## RSA with Restricted-Digit Primes (LACTF 2026)

**Pattern (six-seven):** RSA primes p, q composed only of digits {6, 7}, ending in 7.

**Digit-by-digit factoring from LSB:**
```python
import math

# At each step k, we know p mod 10^k -> compute q mod 10^k = n * p^{-1} mod 10^k
# Prune: only keep candidates where digit k of both p and q is in {6, 7}
# num_digits = len(str(p)) — iterating one digit past the top only yields empty candidates
candidates = [(7,)]  # real prime must be odd: unit digit coprime to 10 (7, not 6)
for k in range(1, num_digits):
    new_candidates = []
    for p_digits in candidates:
        for d in [6, 7]:
            p_val = sum(p_digits[i] * 10**i for i in range(len(p_digits))) + d * 10**k
            # pow(p_val, -1, 10**(k+1)) needs gcd(p_val, 10) == 1 — skip otherwise
            if math.gcd(p_val, 10) != 1:
                continue
            q_val = (n * pow(p_val, -1, 10**(k+1))) % 10**(k+1)
            q_digit_k = (q_val // 10**k) % 10
            if q_digit_k in {6, 7}:
                new_candidates.append(p_digits + (d,))
    candidates = new_candidates
```

**General lesson:** When prime digits are restricted to a small set, digit-by-digit recovery from LSB with modular arithmetic prunes exponentially. Works for any restricted character set, but the leading (units) digit must stay coprime to the base — otherwise `pow(p_val, -1, 10**(k+1))` raises `ValueError`.

---

## Coppersmith for Structured RSA Primes (LACTF 2026)

**Pattern (six-seven-again):** p = base + 10^k * x where base is fully known and x is small (x < N^0.25).

**Attack via SageMath:**
```python
# Construct f(x) such that f(x_secret) = 0 (mod p) and thus (mod N)
# p = base + 10^k * x -> x + base * (10^k)^{-1} = 0 (mod p)
R.<x> = PolynomialRing(Zmod(N))
f = x + (base * inverse_mod(10**k, N)) % N
roots = f.small_roots(X=2**70, beta=0.5)  # x < N^0.25
```

**When to use:** Whenever part of a prime is known and the unknown part is small enough for Coppersmith bounds (< N^{1/e} for degree-e polynomial, approximately N^0.25 for linear).

---

## Manger's RSA Padding Oracle Attack (Nullcon 2026)

**Pattern (TLS, Nullcon 2026):** RSA-encrypted key with threshold oracle. Phase 1: double f until `k*f >= threshold`. Phase 2: binary search. ~128 total queries for 64-bit key.

See [advanced-math.md](advanced-math.md) for full implementation.

---

## Manger's Attack on RSA-OAEP via Timing Oracle (HTB Early Bird)

**Pattern:** Flask app implements RSA-OAEP with custom hash (PBKDF2, 2M iterations). Python's short-circuit `or` evaluation creates a timing oracle: if the first byte Y != 0, PBKDF2 is never called (~0.6s). If Y == 0, PBKDF2 runs (~2s).

**Vulnerable code pattern:**
```python
if Y != 0 or not self.H_verify(self.L, DB[:self.hLen]) or self.os2ip(PS) != 0:
    return {"ok": False, "error": "decryption error"}
```

**Oracle mapping:** Fast response → Y != 0 (decrypted message >= B). Slow response → Y == 0 (decrypted message < B = 2^(8*(k-1))).

**Full 3-step Manger's attack (~1024 iterations for 1024-bit RSA):**
```python
# Step 1: Find f1 where f1 * m >= B
f1 = 2
while oracle((pow(f1, e, n) * c) % n):
    f1 *= 2

# Step 2: Find f2 where n <= f2 * m < n + B
f2 = (n + B) // B * f1 // 2
while not oracle((pow(f2, e, n) * c) % n):
    f2 += f1 // 2

from Crypto.Util.number import ceil_div

# Step 3: Binary search narrowing m to exact value
mmin, mmax = ceil_div(n, f2), (n + B) // f2
while mmin < mmax:
    f = (2 * B) // (mmax - mmin)
    i = (f * mmin) // n
    f3 = ceil_div(i * n, mmin)
    if oracle((pow(f3, e, n) * c) % n):
        mmax = (i * n + B) // f3
    else:
        mmin = ceil_div(i * n + B, f3)
m = mmin
```

**Post-recovery OAEP decode:**
```python
from Crypto.Signature.pss import MGF1
maskedSeed = EM[1:hLen+1]
maskedDB = EM[hLen+1:]
seed = bytes(a ^ b for a, b in zip(maskedSeed, MGF1(maskedDB, hLen, HF)))
DB = bytes(a ^ b for a, b in zip(maskedDB, MGF1(seed, k - hLen - 1, HF)))
# DB[:hLen] should match lHash; rest is 0x00...0x01 || message
```

**Key insight:** Python's `or` short-circuits left-to-right. When expensive operations (PBKDF2, bcrypt, argon2) appear in chained conditions, the first condition becomes a timing oracle. RFC 8017 explicitly warns implementations must not let attackers distinguish error conditions — timing differences violate this.

**Detection:** RSA-OAEP with custom hash or slow KDF. Flask/Python backend. `/verify-token` or similar decryption endpoint returning generic errors. Timing differences between responses.

## Polynomial Hash with Trivial Root (Pragyan 2026)

**Pattern (!!Cand1esaNdCrypt0!!):** RSA signature scheme using polynomial hash `g(x,a,b) = x(x^2 + ax + b) mod P`.

**Vulnerability:** `g(0) = 0` for all parameters `a,b`. RSA signature of 0 is always 0 (`0^d mod n = 0`).

**Exploitation:** Craft message suffix so `bytes_to_long(prefix || suffix) = 0 (mod P)`:
```python
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF61  # 128-bit prime
# Compute required suffix value mod P
req = (-prefix_val * pow(256, suffix_len, P)) % P
# Brute-force partial bytes until all printable ASCII
while True:
    high = os.urandom(32).translate(printable_table)
    low_val = (req - int.from_bytes(high, 'big') * shift) % P
    low = low_val.to_bytes(16, 'big')
    if all(32 <= b <= 126 for b in low):
        suffix = high + low
        break
# Signature is simply 0
```

**General lesson:** Always check if hash function has trivial inputs (0, 1, -1). Factoring the polynomial often reveals these.

---

## Polynomial CRT in GF(2)[x] (Nullcon 2026)

**Pattern (Going in Circles, Nullcon 2026):** `r = flag mod f` where f is random GF(2) polynomial. Collect ~20 pairs, filter coprime, CRT combine.

See [advanced-math.md](advanced-math.md) for GF(2)[x] polynomial arithmetic and CRT implementation.

---

## Affine Cipher over Non-Prime Modulus (Nullcon 2026)

**Pattern (Matrixfun, Nullcon 2026):** `c = A @ p + b (mod m)` with composite m. Chosen-plaintext difference attack. For composite modulus, solve via CRT in each prime factor field separately.

See [advanced-math.md](advanced-math.md) for CRT approach and Gauss-Jordan implementation.
