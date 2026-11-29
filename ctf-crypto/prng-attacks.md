# CTF Crypto - PRNG Attacks (CTF-Era Techniques)

Advanced CTF-specific PRNG attacks from 2017 onward. For foundational PRNG recovery (MT19937, LCG parameter recovery, ChaCha20, V8 XorShift128+, password cracking), see [prng.md](prng.md).

## Table of Contents
- [Mersenne Twister Seed Recovery from Subset Sum (Tokyo Westerns 2017)](#mersenne-twister-seed-recovery-from-subset-sum-tokyo-westerns-2017)
- [MT19937 State Recovery via Constraint Propagation (HITCON 2017)](#mt19937-state-recovery-via-constraint-propagation-hitcon-2017)
- [Rule 86 Cellular Automaton PRNG Reversal via Z3 (Insomni'hack 2018)](#rule-86-cellular-automaton-prng-reversal-via-z3-insomnihack-2018)
- [Java LCG Seed Meet-in-the-Middle via Partial Modulo (P.W.N. CTF 2018)](#java-lcg-seed-meet-in-the-middle-via-partial-modulo-pwn-ctf-2018)
- [LCG Backward Stepping via Multiplicative Inverse (P.W.N. CTF 2018)](#lcg-backward-stepping-via-multiplicative-inverse-pwn-ctf-2018)
- [LFSR Bit-Fold Recovery from ASCII Parity (X-MAS CTF 2018)](#lfsr-bit-fold-recovery-from-ascii-parity-x-mas-ctf-2018)
- [Z3 Solve-Time Timing Oracle on PRNG (X-MAS CTF 2018)](#z3-solve-time-timing-oracle-on-prng-x-mas-ctf-2018)
- [randcrack-Fed DSA k Prediction (CSAW CTF 2018)](#randcrack-fed-dsa-k-prediction-csaw-ctf-2018)
- [Time-Seeded PRNG Offset via Format-String Global Write (FireShell 2019)](#time-seeded-prng-offset-via-format-string-global-write-fireshell-2019)
- [NTP-Poisoned PRNG State Leak via UUID XOR (RuCTFe 2018)](#ntp-poisoned-prng-state-leak-via-uuid-xor-ructfe-2018)
- [Truncated Multiplicative LCG mod 2^n With Unknown Multiplier: Stern, Not Coppersmith (Dreamhack 2026)](#truncated-multiplicative-lcg-mod-2n-with-unknown-multiplier-stern-not-coppersmith-dreamhack-2026)
- [SageMath `random_element()` on `GF(p^k)`: PRNG Consumption Differs by Version (KalmarCTF 2026)](#sagemath-random_element-on-gfpk-prng-consumption-differs-by-version-kalmarctf-2026)

---

## Mersenne Twister Seed Recovery from Subset Sum (Tokyo Westerns 2017)

**Pattern:** MT19937 seeded with a 32-bit value generates subset-sum problems (e.g., "which elements from this set sum to target?"). Solving small subset-sum problems leaks specific MT output values. Two recovered outputs at indices 0 and 227 are sufficient to invert the MT seeding process.

## MT19937 State Recovery via Constraint Propagation (HITCON 2017)

**Key insight:** MT19937's recurrence dependencies allow bidirectional constraint propagation — partial knowledge at multiple positions narrows candidates until the full 624-word state is determined. The number of partial observations needed scales inversely with bits leaked per observation: ~20 observations of 24+ bits each typically suffice.

## Rule 86 Cellular Automaton PRNG Reversal via Z3 (Insomni'hack 2018)

**Key insight:** Elementary cellular automata are NOT injective -- multiple preimages may exist. But Z3 handles the search efficiently by treating each cell as a boolean variable and each rule application as a CNF clause. For Rule 86 specifically, the DNF has 4 terms (bits 1,2,4,6 of rule number 86 = 01010110). Use `s.push()`/`s.pop()` to iteratively backtrack through rounds. This approach generalizes to any elementary CA rule used as a PRNG: encode the rule's truth table as a boolean formula, compose symbolically for N rounds, and constrain to the known output.

## Java LCG Seed Meet-in-the-Middle via Partial Modulo (P.W.N. CTF 2018)

**Pattern:** Java `Random` outputs are only visible mod 62 (e.g., characters in a password). Full 48-bit seed search is infeasible, but partial output still leaks the LSB (`output mod 2`) and the high bits can be recovered independently because Java's LCG takes `(seed*a + c) >> 16`. Split into `2^18` low-bit search and `2^30` high-bit search.

**Key insight:** Java's LCG discards the lowest 16 bits, so the low 18 bits only affect the LSB of each `nextInt()`. Split the seed at that boundary to turn an infeasible `2^48` search into two `2^18 + 2^30` passes.

## LCG Backward Stepping via Multiplicative Inverse (P.W.N. CTF 2018)

**Pattern:** After recovering a forward seed, step backward with the modular inverse of the multiplier: `prev = a^-1 * (state - c) mod m`. For Java: `a^-1 = -35320271006875` mod `2^48`.

## LFSR Bit-Fold Recovery from ASCII Parity (X-MAS CTF 2018)

**Pattern:** Custom PRNG XORs shifts of a 32-bit state into an 8-bit output byte. Observed bytes are ASCII (`top bit = 0`), so each observed byte leaks one parity bit of the internal state. Combine enough parity constraints via Gaussian elimination over GF(2) to recover state without brute force.

## Z3 Solve-Time Timing Oracle on PRNG (X-MAS CTF 2018)

**Pattern:** Cannot directly check a PRNG guess, but `Solver.check()` takes measurably longer for correct inputs because the constraint graph becomes UNSAT-hard instead of trivially SAT. Brute-force each character by timing Z3 with a tight timeout.

## randcrack-Fed DSA k Prediction (CSAW CTF 2018)

**Pattern:** DSA signing uses `random.randrange()` to pick `k`. If the server also exposes a "forgot password" endpoint that leaks Python `random` outputs, feed 624 × 32-bit samples to `randcrack`, predict the next `k`, and solve `x = (s*k - h) * r^-1 mod q` for the private key.

```python
from randcrack import RandCrack
rc = RandCrack()
for _ in range(624 // 2):
    v = getrand64()
    rc.submit(v & 0xffffffff); rc.submit(v >> 32)
k = rc.predict_randrange(2, q)
x = ((s*k - h) * pow(r, -1, q)) % q
```

## Time-Seeded PRNG Offset via Format-String Global Write (FireShell 2019)

**Pattern:** Server seeds `srand((time(0)/10) + bet)` where `bet` is a writable global. Use a format string primitive to set `bet`, then predict all subsequent `rand()` outputs offline with matching libc.

## NTP-Poisoned PRNG State Leak via UUID XOR (RuCTFe 2018)

**Pattern:** Server derives UUIDs as `uuid = time ^ hash_state`. Register a user with a custom NTP endpoint returning `0x00`; the returned UUID now equals `hash_state` directly. Future UUIDs are predictable: `target_uuid ^ hash_state = required_timestamp`.

## Truncated Multiplicative LCG mod 2^n With Unknown Multiplier: Stern, Not Coppersmith (Dreamhack 2026)

**Pattern:** `v_{i+1} = z * v_i mod 2^n` with secret `z`, increment 0, and only the top `n - l` bits of each state published.

- Eliminating `z` (`v_{i+1}^2 = v_i * v_{i+2}`, more generally `v_i v_j = v_k v_l` when `i + j = k + l`) gives a multivariate Coppersmith problem that stops working near `l/n = 0.4`, however many relations are added. At `l/n = 0.5` the degree-2 monomials are as large as the modulus. Symptom: `cuso` or a hand-built lattice reports no integer relations at any rank.
- Stern's algorithm (Attack 3 in Martinez, "Attacks on Pseudo Random Number Generators Hiding a Linear Structure", CT-RSA 2022) recovers only the multiplier and works up to `l/n <= 0.55`. With `d = r = 5`, nine consecutive outputs solve `n = 1024`, `l = 512` in about a second.

**Tool pitfalls from the same solve:** `cuso` needs `is_generator` renamed to `is_gen` on Sage 10.9; `flatter` built against Sage's own fplll can die with `agm.c:305 MPFR assertion failed`, so build it against the system fplll.

**Source:** https://zino.kr/blog/dreamhack-fauna-writeup

## SageMath `random_element()` on `GF(p^k)`: PRNG Consumption Differs by Version (KalmarCTF 2026)

When a challenge must be reproduced from a seed, match the Sage version before modelling the Mersenne Twister stream.

- **Sage 10.7 and earlier:** `GF(p^k).random_element()` goes through `vector_space().random_element()`, which calls `randrange(p)` once per coordinate, so `k` draws per element. For a 43-bit `p` each draw takes 32 + 11 bits of MT output, with rejection sampling.
- **During the 10.8 betas** (the writeup cites 10.8.beta9): with no arguments it became `self.from_integer(randrange(self.order()))`, one draw over the whole field order.

`random_matrix` over such a field inherits the difference.

**Source:** https://h4c.team/en/posts/23
