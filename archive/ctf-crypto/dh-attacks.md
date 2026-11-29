# CTF Crypto - Classic Diffie-Hellman Attacks (archived sections)

<!-- Moved out of ctf-crypto/dh-attacks.md by the diet (step 5). Each block below is the pre-diet text of
     one section or line range; reduced sections are archived whole, including the
     lines that stayed in the live file. See DIET_REPORT.md. -->

<!-- diet: reduce | concept | pre-diet lines 44-84 | Generic hand-rolled Pohlig-Hellman/BSGS code; kept the heading (SKILL.md anchor) and the one line with the retry-until-smooth pattern. The docstring's sympy pitfall is not a real fact: discrete_log(211, 2, 107) asks for log base 107 of 2, which does not exist (ord(107)=5). -->
## Pohlig-Hellman When p-1 Is Smooth

Same primitive as [advanced-math.md](advanced-math.md#baby-step-giant-step-for-general-dlp): factor `p-1`, solve DLP per prime-power subgroup via BSGS, CRT combine. CTF pattern is server regenerating weak `p` per connection: retry until smooth.

```python
def pohlig_hellman_dh(g, h, p):
    """Solve g^x = h mod p when p-1 is smooth.
    Hand-rolled BSGS per prime-power subgroup + sympy factorint/crt.
    (sympy.ntheory.discrete_log is NOT used: it raises "Log does not
    exist" on valid composite-order inputs, e.g. discrete_log(211, 2, 107).)
    """
    from math import isqrt
    from sympy import factorint
    from sympy.ntheory.modular import crt

    order = p - 1
    res, mod = [], []
    for prime, exp in factorint(order).items():
        pe = prime ** exp
        co = order // pe
        # BSGS on prime-power subgroup of order pe
        m = isqrt(pe) + 1
        base = pow(g, co, p)
        table, cur = {}, 1
        for j in range(m):
            table.setdefault(cur, j)
            cur = cur * base % p
        factor = pow(pow(base, -1, p), m, p)
        gamma = pow(h, co, p)
        xi = None
        for i in range(m):
            if gamma in table:
                xi = i * m + table[gamma]
                break
            gamma = gamma * factor % p
        res.append(xi)
        mod.append(pe)
    x, _ = crt(mod, res)
    return int(x % (p - 1))
```

<!-- diet: reduce | concept | pre-diet lines 85-127 | Textbook Lim-Lee confinement code and Sage note archived; kept the condition/technique line, the oracle shapes and the recognition line (safe prime leaks only 1 bit, membership test). -->
## Small-Subgroup Confinement / Lim-Lee (Static Key Recovery via CRT)

**When:** static server key `b` reused across sessions, `p-1 = q * h` with many small factors in `h`. Attacker sends element of small order `r | h`, server computes `S = element^b`, oracle (MAC/decrypt/encrypt with derived key) reveals `b mod r` by brute-forcing `r` candidates. Repeat for coprime `r_i`, CRT to full `b`. Lim-Lee 1997; RFC 2785.

```python
from sympy import factorint
from sympy.ntheory.modular import crt

def subgroup_generator(g, p, r):
    """Element of exact order r (r | p-1)."""
    assert (p - 1) % r == 0
    h = pow(g, (p - 1) // r, p)
    assert pow(h, r, p) == 1 and h != 1
    return h

def recover_mod_r(malicious_pub, r, oracle_derive_check):
    """Brute-force b mod r: try S_j = malicious_pub^j, check oracle."""
    for j in range(r):
        if oracle_derive_check(pow(malicious_pub, j, p)):
            return j
    return None

# Workflow: for each small prime factor r of (p-1)/q:
#   w = subgroup_generator(g, p, r)
#   send w as peer public key, server derives S = w^b
#   b_mod_r = recover_mod_r(w, r, lambda S: try_decrypt_or_verify(S))
# residues.append(b_mod_r); moduli.append(r)
# b, _ = crt(moduli, residues)  # if prod(moduli) > q, full key; else BSGS/Lambda remainder
```

**Oracle shapes:** server returns `HMAC(S, msg)` tag, encrypts known plaintext under `KDF(S)`, or success/failure on attacker ciphertext. The `r` candidates each give a candidate `KDF(S_j)`; the one the server accepts is `b mod r`.

**Mitigations (recognition):** safe prime `p = 2q+1` (only subgroup order 2, 1-bit leak), subgroup membership test `A^q == 1 mod p`, cofactor clearing, ephemeral keys (ECDHE/DHE limits collection to one session).

<details><summary>Sage fallback (optional)</summary>

```python
# Sage: subgroup element + Pohlig per factor is automatic via discrete_log on the subgroup
# w = g^((p-1)/r) mod p  (order r); b_mod_r = discrete_log(Mod(server_S, p), Mod(w, p))
```

</details>
