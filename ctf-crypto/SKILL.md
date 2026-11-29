---
name: ctf-crypto
description: Provides cryptography attack techniques for CTF challenges. Use when attacking encryption, hashing, signatures, ZKP, PRNG, or mathematical crypto problems involving RSA, AES, ECC, lattices, LWE, CVP, number theory, Coppersmith, Pollard, Wiener, padding oracle, GCM, key derivation, or stream/block cipher weaknesses.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash and Python 3.
allowed-tools: Bash Read Write Edit Glob Grep Task
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Cryptography

Index for crypto CTF challenges. Match what you observe to a row and read that file; the attacks and code live in the supporting files.

## When to Pivot

- If the real blocker is understanding a binary, obfuscated client, or weird VM, switch to `/ctf-reverse`.
- If the challenge is mostly packet carving, disk recovery, or stego extraction before any decryption starts, switch to `/ctf-forensics`.
- If the task is just implementing an exploit against a vulnerable network service after the crypto part is solved, switch to `/ctf-pwn` or `/ctf-web`.
- If the crypto challenge involves adversarial ML, model extraction, or neural-network-based ciphers, switch to `/ctf-ai-ml`.
- If the challenge is really an encoding puzzle, esoteric cipher, or polyglot trick rather than true cryptanalysis, switch to `/ctf-misc`.

## Rules

- **Trivial g:** Try `g = 0, 1, p-1` and peer values `A = 0, 1, p-1, p` first; unvalidated range checks give known-constant secrets. See [dh-attacks.md](dh-attacks.md#trivial-generator-values-g--0-1-p-1).
- **X25519 low-order:** Cofactor 8 + clamping means small-order `u` forces all-zero `K`; `u = 0, 1` always probe. Missing all-zero check = 1-2 query break. See [ecc-attacks.md](ecc-attacks.md#x25519-low-order-points--all-zero-check-rfc-7748).
- **Groth16 broken setup (delta==gamma):** Trivially forge: A=alpha, B=beta, C=-vk_x. Always check verifier constants first
- **Quick triage:** If the challenge gives modular linear equations plus a promise that the hidden quantity is small, sparse, biased, or only partially leaked, treat it as a lattice candidate first. See [lattice-and-lwe.md](lattice-and-lwe.md#quick-triage-is-this-a-lattice-problem).
- **SageMath (optional fallback):** `sage -python script.py` — only for collapsed Sage alternatives

## Observed Condition → File to Read

| Observed condition | Read |
|--------------------|------|
| Vigenere key-shape tips; XOR variants; deterministic OTP behind load-balanced backends; book cipher; homophonic (multi-character groups); Nihilist; flag semaphore photo | [classic-ciphers.md](classic-ciphers.md) |
| File claims to be PDF/PNG/ZIP but `file` reports "data" (XOR against expected magic bytes) | [classic-ciphers.md](classic-ciphers.md#xor-key-recovery-via-file-format-headers-metactf-flash-2026) |
| 5x5 grid with independent row/column permutations; image rows/columns shifted by per-strip offsets | [classic-ciphers.md](classic-ciphers.md) |
| Lorenz SZ40/42; book cipher brute force | [historical.md](historical.md) |
| AES-CFB-8 with static IV; CBC-MAC/OFB-MAC; AES-CTR with constant counter; AES-CBC nonce at a block boundary; custom SPN | [modern-ciphers.md](modern-ciphers.md) |
| AES-GCM with a repeated nonce (GHASH key recovery code), or GCM with derived keys | [modern-ciphers.md](modern-ciphers.md#aes-gcm-nonce-reuse--forbidden-attack) |
| Non-permutation S-box (`len(set(sbox)) < 256`); LCG partial output; Ascon-like reduced rounds | [modern-ciphers.md](modern-ciphers.md) |
| `c = A*x+b (mod M)` with M composite | [modern-ciphers.md](modern-ciphers.md#affine-cipher-over-composite-modulus-nullcon-2026) |
| XOR-based signature linear in secret blocks | [modern-ciphers.md](modern-ciphers.md#custom-linear-mac-forgery-nullcon-2026) |
| `CRC32(msg \|\| secret)` used as a signature; AES-CTR ciphertext with a CRC | [modern-ciphers.md](modern-ciphers.md#crc32-collision-based-signature-forgery-ictf-2013) |
| Integer overflow in key slot indexing allows selective key byte zeroing | [modern-ciphers.md](modern-ciphers.md#aes-key-recovery-via-byte-by-byte-zeroing-oracle-confidence-ctf-2017) |
| PDF signature over SHA-1 | [modern-ciphers.md](modern-ciphers.md) |
| OFB mode keyed by an RNG with bijective state transition; DES in OFB mode (weak keys) | [modern-ciphers-2.md](modern-ciphers-2.md#ofb-mode-with-invertible-rng-backward-decryption-bsidessf-2026) |
| AES key derived from `SHA256(public_key) XOR seed` | [modern-ciphers-2.md](modern-ciphers-2.md#weak-key-derivation-via-public-key-hash-xor-bsidessf-2026) |
| HMAC built on CRC | [modern-ciphers-2.md](modern-ciphers-2.md#hmac-crc-linearity-attack-boston-key-party-2016) |
| 4-round AES; custom AES S-Box with only 16 unique outputs | [modern-ciphers-2.md](modern-ciphers-2.md#square-attack-on-reduced-round-aes-0ctf-2016) |
| SRP login accepting `A = 0` or `A = n` | [modern-ciphers-2.md](modern-ciphers-2.md#srp-secure-remote-password-protocol-bypass-via-modular-arithmetic-asis-ctf-finals-2016) |
| Rabin `c = m^2 mod n` with LSB oracle; Blum-Goldwasser; GHASH over a prime modulus | [modern-ciphers-2.md](modern-ciphers-2.md#rabin-cryptosystem-lsb-parity-oracle-plaidctf-2016) |
| PBKDF2/HMAC with password longer than 64 bytes; many files needing identical MD5 (fastcol); hash time reversal via cycle detection | [modern-ciphers-2.md](modern-ciphers-2.md#pbkdf2-pre-hash-bypass-for-long-passwords-backdoorctf-2016) |
| Iterative custom hash leaking intermediate states | [modern-ciphers-3.md](modern-ciphers-3.md#custom-hash-state-reversal-via-known-intermediates-backdoorctf-2016) |
| ZIP with small files (≤ 6 bytes) and visible CRC32 | [modern-ciphers-3.md](modern-ciphers-3.md#crc32-brute-force-for-small-payloads-backdoorctf-2016) |
| RSA LSB oracle with sporadic errors | [modern-ciphers-3.md](modern-ciphers-3.md#noisy-rsa-lsb-oracle-with-post-hoc-error-correction-sharifctf-7-2016) |
| Sponge hash with rate < state size | [modern-ciphers-3.md](modern-ciphers-3.md#sponge-hash-collision-via-meet-in-the-middle-on-partial-state-bkp-2017) |
| CBC token with MAC embedded in the ciphertext (IV forgery + block truncation) | [modern-ciphers-3.md](modern-ciphers-3.md#cbc-iv-forgery--block-truncation-for-authentication-bypass-0ctf-2017) |
| Padding oracle on an encrypted parameter that reaches a shell command | [modern-ciphers-3.md](modern-ciphers-3.md#padding-oracle-to-cbc-bitflip-command-injection-bsidessf-2017) |
| SPN cipher with independent S-box positions | [modern-ciphers-3.md](modern-ciphers-3.md#spn-cipher-partial-key-recovery-via-s-box-intersection-sharifctf-7-2016) |
| AES-CFB IV from timestamp-seeded PRNG; AES-CBC UnicodeDecodeError side channel; XOR-aggregate SHA-256 | [modern-ciphers-3.md](modern-ciphers-3.md) |
| ChaCha20-Poly1305 with a repeated nonce; key-committing / partitioning oracle; SHA-3/Keccak, Ascon/Gimli/Sparkle sponge parameters; Trivium, Grain | [modern-ciphers-4.md](modern-ciphers-4.md) |
| LFSR filter with a linear annihilator; RC4 vs RC4A vs VMPC vs Spritz; Trivium / Grain / Mickey reduced rounds; keystream from run-length collisions | [stream-ciphers.md](stream-ciphers.md) |
| RC4 output to distinguish from random | [stream-ciphers.md](stream-ciphers.md#rc4-second-byte-bias-distinguisher-hackover-ctf-2015) |
| RSA with small d beyond Wiener (Boneh-Durfee, d < N^0.292); known bits of d; small CRT exponents (dp, dq < N^0.073); Williams p+1 / ECM; totient of the form (p^4-1)(q^4-1) | [rsa-attacks.md](rsa-attacks.md) |
| RSA with a known plaintext prefix (stereotyped message); restricted-digit primes; partially known prime | [rsa-attacks.md](rsa-attacks.md) |
| RSA e=3, each recipient applies a known affine transform `a_i*m+b_i` | [rsa-attacks.md](rsa-attacks.md#hastad-broadcast-attack-with-linear-padding----coppersmith-plaidctf-2017) |
| RSA PKCS#1 v1.5 padding validation oracle (0x00 0x02); threshold or OAEP timing oracle (Manger); polynomial hash with `g(0) = 0` | [rsa-attacks.md](rsa-attacks.md) |
| RSA where gcd(e,phi)>1; server accepts `p=q`; a multiple of `phi(n)` (e.g., `e*d-1`) is known | [rsa-attacks-2.md](rsa-attacks-2.md) |
| Partial PEM leak with dp/dq/qinv | [rsa-attacks-2.md](rsa-attacks-2.md#rsa-partial-key-recovery-from-dp-dq-qinv-0ctf-2016) |
| Faulty RSA-CRT signature | [rsa-attacks-2.md](rsa-attacks-2.md#rsa-crt-fault-attack--bit-flip-recovery-csaw-ctf-2016) |
| RSA decryption oracle that blacklists the target (multiplicative homomorphism) | [rsa-attacks-2.md](rsa-attacks-2.md#rsa-homomorphic-decryption-oracle-bypass-ectf-2016) |
| Many RSA moduli (batch GCD); `n` with many small prime factors; primes `p = kp*B + tp`; ROCA (CVE-2017-15361); `q = e^-1 mod p`; `n = p^2*q`; unknown modulus to recover; quaternion RSA | [rsa-attacks-2.md](rsa-attacks-2.md) |
| Leaked extra-subtraction counts in Montgomery multiplication | [rsa-attacks-2.md](rsa-attacks-2.md#rsa-timing-attack-on-montgomery-reduction-def-con-2017) |
| PKCS#1 v1.5 signature verification with e=3 | [rsa-attacks-2.md](rsa-attacks-2.md#bleichenbacher-low-exponent-rsa-signature-forgery-google-ctf-2017) |
| Need Coppersmith small roots without Sage (fpylll Howgrave-Graham lattice, beta / X / dimension settings); close private keys; structured primes | [coppersmith.md](coppersmith.md) |
| ECC with missing point validation (invalid curve table), anomalous curve (order = p), clock group, Ed25519 with a repeated nonce | [ecc-attacks.md](ecc-attacks.md) |
| Same `r` in two DSA signatures | [ecc-attacks.md](ecc-attacks.md#dsa-nonce-reuse-for-private-key-recovery-volgactf-2016) |
| DSA nonce `k` is small (e.g., 20-bit) | [ecc-attacks.md](ecc-attacks.md#dsa-limited-k-value-brute-force-asis-ctf-finals-2016) |
| DSA nonce `k` derives from `MD5(prefix+counter)` | [ecc-attacks.md](ecc-attacks.md#dsa-key-recovery-via-md5-collision-on-k-generation-confidence-ctf-2017) |
| Several ECC curves whose moduli may share a prime; Ed25519 with `key = master * uid mod l` | [ecc-attacks.md](ecc-attacks.md#ecc-shared-prime-factor-via-gcd-asis-ctf-finals-2016) |
| Finite-field DH with smooth `p-1` | [dh-attacks.md](dh-attacks.md#pohlig-hellman-when-p-1-is-smooth) |
| DH static key + composite `p-1` with small factors; static vs ephemeral, Logjam downgrade | [dh-attacks.md](dh-attacks.md#small-subgroup-confinement--lim-lee-static-key-recovery-via-crt) |
| General DLP in a group of smooth or small order; sparse / low Hamming weight exponent | [advanced-math.md](advanced-math.md#baby-step-giant-step-for-general-dlp) |
| Isogenies (SIDH / CSIDH); clock group `x^2+y^2=1`; GF(2)[x] polynomial CRT; LWE CVP solver with fpylll; affine cipher over a non-prime modulus; Hensel lifting mod p^k | [advanced-math.md](advanced-math.md) |
| String whose CRC must equal itself | [advanced-math.md](advanced-math.md#introspective-crc-via-gf2-linear-algebra-google-ctf-2017) |
| Need LLL / BKZ / Babai (fpylll) and an embedding to choose | [lattice-and-lwe.md](lattice-and-lwe.md#core-tools-lll-bkz-babai-cvp-svp-asis-ctf-finals-2015-ctfzone-2017) |
| Partial or biased ECDSA/Schnorr nonces | [lattice-and-lwe.md](lattice-and-lwe.md#hidden-number-problem-hnp-partial-nonce--biased-nonce-nullcon-hackim-2020-ledger-donjon-ctf-2020) |
| Top bits of `v * (t_i + u)^(-1) mod p` leaked, `u` and `v` both secret (MIDHNP) | [lattice-and-lwe.md](lattice-and-lwe.md#modular-inversion-double-hidden-number-problem-midhnp-via-coppersmith-2026) |
| LCG or affine recurrence leaking only high or low bits | [lattice-and-lwe.md](lattice-and-lwe.md#lcg-and-truncated-output-as-a-lattice-problem-x-mas-ctf-2018-fwordctf-2020) |
| LWE samples; polynomial or negacyclic structure (Ring-LWE / Module-LWE) | [lattice-and-lwe.md](lattice-and-lwe.md#ring-lwe--module-lwe-recognition-notes-plaidctf-2016-dicectf-2022) |
| Hidden subset or hidden subspace problem | [lattice-and-lwe.md](lattice-and-lwe.md#orthogonal-lattices-hssp--ahssp-style-recovery-zer0pts-ctf-2022) |
| Binary knapsack / low-density subset sum | [lattice-and-lwe.md](lattice-and-lwe.md#subset-sum--knapsack-via-lattice-reduction-hitcon-ctf-2017-backdoorctf-2023) |
| NTRU / NTRU Prime public key; GGH; Mersenne AJPS (`p = 2^n - 1`); more than 100 signatures leaking 1-4 nonce bits (BDD predicate / LadderLeak) | [lattice-ntru-ggh-mersenne.md](lattice-ntru-ggh-mersenne.md) |
| ML-KEM (Kyber) with q=3329, ML-DSA, Falcon; FO failure oracle; Kannan / Arora-Ge / estimator choice | [post-quantum.md](post-quantum.md) |
| ZKP for an impossible problem (3-coloring K4); garbled circuits; Shamir SSS with seeded or reused coefficients; MAYO fault injection; FROST threshold signatures; DV-SNARG; KZG pairing oracle | [zkp-and-advanced.md](zkp-and-advanced.md) |
| Bigram/trigram substitution as a constraint problem; `counter < N` check under concurrent requests | [zkp-and-advanced.md](zkp-and-advanced.md) |
| GF(2) matrix PRNG; middle-square; PCG; Blum-Blum-Shub; byte-by-byte oracle with random mode | [prng.md](prng.md) |
| Binary uses `srand(time(NULL))` + `rand()` | [prng.md](prng.md#c-srandrand-synchronization-via-python-ctypes) |
| 5-10 consecutive outputs of `Math.floor(CONST * Math.random())` (V8) | [prng.md](prng.md#v8-xorshift128-state-recovery-mathrandom-prediction) |
| Server exposes `random.random()` floats (3360+ observations) | [prng.md](prng.md) |
| `x = r * x * (1 - x)` keystream (logistic map) | [prng.md](prng.md#logistic-map--chaotic-prng-seed-recovery-bypass-ctf-2025) |
| MT seed recovery from sums, Java LCG with partial modulo, LCG to step backward, Rule 86 cellular automaton, DSA k from `random`, NTP-poisoned seed | [prng-attacks.md](prng-attacks.md) |
| Multiplicative LCG mod 2^n with unknown multiplier and half the bits truncated (Coppersmith finds nothing) | [prng-attacks.md](prng-attacks.md#truncated-multiplicative-lcg-mod-2n-with-unknown-multiplier-stern-not-coppersmith-dreamhack-2026) |
| Seeded SageMath `random_element()` / `random_matrix` over `GF(p^k)` to reproduce (Sage version matters) | [prng-attacks.md](prng-attacks.md#sagemath-random_element-on-gfpk-prng-consumption-differs-by-version-kalmarctf-2026) |
| Braid group DH | [exotic-crypto.md](exotic-crypto.md#braid-group-dh--alexander-polynomial-multiplicativity-dicectf-2026) |
| Tropical (min-plus) DH; Paillier (oracle size check); Hamming code interleaving; ElGamal universal re-encryption; ForkAES; faulty ChaCha rotate | [exotic-crypto.md](exotic-crypto.md) |
| Format-preserving encryption with 16-bit round key | [exotic-crypto.md](exotic-crypto.md#format-preserving-encryption-feistel-brute-force-bsidessf-2026) |
| Dodecahedron face permutations; Goldwasser-Micali ciphertexts used as key bits | [exotic-crypto.md](exotic-crypto.md#goldwasser-micali-ciphertext-replication-oracle-bsidessf-2026) |
| Simulated BB-84 without authenticated classical channels | [exotic-crypto-2.md](exotic-crypto-2.md#bb-84-quantum-key-distribution-mitm-attack-plaidctf-2017) |
| ElGamal with B=p-1 or over matrices; Paillier LSB oracle; differential privacy noise; OSS signatures; Cayley-Purser; BIP39 partial mnemonic; Asmuth-Bloom; Rabin with polynomial primes | [exotic-crypto-2.md](exotic-crypto-2.md) |
