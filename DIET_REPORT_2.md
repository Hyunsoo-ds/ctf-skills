# DIET_REPORT_2

`DIET_REPORT.md` 이후의 2차 작업 보고서입니다. 기준은 `main` = `327723d`, 작업 branch는 `diet-2`, 작업일은 2026-11-29입니다. 요청은 두 가지였습니다: (3) crypto, web, forensics, misc에 5단계 분류를 똑같이 적용, (4) 1차 보고서에 남아 있던 작은 정리 네 가지.

## 0. 결과 요약과 검증

- skill markdown 전체: **2,413 KB → 1,523 KB** (diet 전 원본 3,571 KB 대비 57% 감소).
- 네 skill의 reference 본문: 1,665 KB → 826 KB.
- `main`과 remote는 건드리지 않았습니다. push와 merge는 하지 않았습니다.

| 확인 항목 | 결과 |
|-----------|------|
| `python -m pytest tests/ -v` | 통과: 100 passed, 19 skipped (1차와 같음; repo 밖 venv의 python3로 실행) |
| `cd evals && npm run validate` | 통과: 세 config 모두 valid |
| 카테고리 SKILL.md 본문 150줄 이하 | 통과: 최대 132줄 (ctf-web) |
| 400줄 넘는 reference 파일 | 분류한 여섯 skill에는 없음. 분류하지 않은 ctf-ai-ml, ctf-osint, ctf-malware에 5개 남아 있음 |
| archive를 가리키는 링크 | skill 파일에는 없음 (README의 `archive/` 안내 링크 1개는 1차 후속 작업에서 넣은 것) |
| 줄 단위 무결성 | 69개 파일 모두, 원문의 모든 줄이 live 파일이나 archive에 있고 새로 생긴 줄 없음 (목차 항목 제외) |
| `scripts/verify_crypto_examples.py` | 남은 Python fence 74개 중 문법 오류로 새로 생긴 것 없음 (적용 전후 모두 실행) |

실행하지 않은 것: 유료 eval. 줄어든 reference와 새 index로 실제 풀이가 유지되는지는 측정하지 않았습니다.

## 1. 크기

| Skill | 원본 KB | 2차 전 KB | 2차 후 KB | 파일 수 (전 → 후) | SKILL.md 본문 줄 (전 → 후) |
|-------|--------:|----------:|----------:|------------------|---------------------------|
| ctf-pwn | 1,107 | 287 | 264 | 26 → 25 | 65 → 66 |
| ctf-reverse | 510 | 254 | 234 | 27 → 27 | 80 → 80 |
| ctf-crypto | 584 | 562 | 241 | 20 → 22 | 113 → 102 |
| ctf-web | 557 | 555 | 302 | 24 → 28 | 129 → 132 |
| ctf-forensics | 341 | 322 | 179 | 15 → 15 | 116 → 115 |
| ctf-misc | 261 | 250 | 121 | 15 → 15 | 62 → 57 |
| ctf-ai-ml | 70 | 68 | 68 | 4 → 4 | 29 → 29 |
| ctf-osint | 65 | 61 | 61 | 5 → 5 | 47 → 47 |
| ctf-malware | 46 | 42 | 42 | 5 → 5 | 38 → 38 |
| solve-challenge | 18 | 7 | 7 | 1 → 1 | 131 → 131 |
| ctf-writeup | 5 | 5 | 5 | 1 → 1 | 129 → 129 |
| **합계** | **3,571** | **2,413** | **1,523** | | |

원본 합계 3,571 KB에는 삭제된 `ctf-similar-search`(6 KB)가 들어 있습니다.

## 2. 한 일

| commit | 내용 |
|--------|------|
| `34b6957` | diet(follow-up): small cleanups from the report's open items |
| `c24270c` | diet: classify ctf-crypto, ctf-web, ctf-forensics and ctf-misc references |
| (이 commit) | README 수치와 범위 설명, 이 보고서 |

### 2.1 작은 정리 (4번)

- **`ctf-misc/ctfd-navigation.md`** → `archive/ctf-misc/`. index 행도 지웠습니다.
- **`ctf-pwn/SKILL.md`**: 표 뒤에 `scripts/`의 pwntools template 5개를 가리키는 한 줄을 넣었습니다. 규칙 문장의 줄 번호는 그대로입니다.
- **field-notes**: `ctf-pwn/field-notes.md`는 모든 항목이 다른 파일 절의 한 줄 사본이라 통째로 archive했습니다. `ctf-reverse/field-notes.md`는 다른 파일에 없는 5개 항목(`.pyc` header 크기, WASM, UPX, Tauri, xorshift 상수)만 남겼습니다(249줄 → 45줄). archive에는 diet 전 전체 파일을 넣었습니다. `ctf-web/field-notes.md`는 같은 성격의 파일이지만 이번 요청 범위(pwn, reverse)가 아니라 절 판정만 적용했습니다.
- **frontmatter**: `compatibility`에서 'internet access for tool installation'을 빼고, `allowed-tools`에서 WebFetch와 WebSearch를 뺐습니다. ctf-osint는 검색이 본업이라 그대로 뒀습니다. `allowed-tools`는 사전 승인 목록이라서, 빼도 도구 사용이 막히지는 않습니다. 대회 중 검색을 막으려면 실행 환경의 권한 설정에서 막아야 합니다. `CONTRIBUTING.md`의 frontmatter 예시도 맞췄습니다.

### 2.2 분류 방식 (3번)

- 69개 파일을 15개 묶음으로 나눠 sub-agent가 1차와 같은 기준으로 절마다 판정했습니다. 이번에는 대화 맥락을 물려받지 않는 새 agent에 기준을 문서로 전달했습니다(1차는 맥락을 물려받은 fork).
- 저는 모든 agent의 요약 보고, 2024년 이후 자료를 통째로 archive한 16건 전부, `advanced-math.md` 전체 판정을 직접 확인했습니다. 나머지 약 900건은 기계 검증(형식, 겹침, code fence, 보호 범위, test 의존 문자열)만 거쳤고 제가 하나씩 읽지는 않았습니다. 1차보다 검토 밀도가 낮습니다.
- 판정을 하나 뒤집었습니다: `advanced-math.md`의 GF(2)[x] 다항식 helper 절은 교과서 내용이지만, 남기기로 한 Nullcon 2026 Polynomial CRT 코드가 그 함수를 호출해서 남겼습니다.
- 건드리지 않도록 지정한 것: 지난주에 넣은 2026 자료(5개 파일), `Login Form Brute-Force` 절 전체(ctf-web 규칙이 가리킴), eval Rule F와 H가 인용하는 절의 제목과 문장, test가 문자열을 확인하는 절(`Audit-Hook`, `BASH_ENV`, `pngcheck`/`binwalk`).

## 3. archive로 옮긴 절

원문은 `archive/<skill>/<같은 파일 이름>`에 있습니다. 줄 번호는 적용 전 파일 기준이고, 이유는 판정 당시 기록한 영어 한 줄입니다. 파일 이름 옆의 수치는 판정 적용 직후 값이며 4절의 분할 전입니다.

### 3.1 ctf-crypto

archive 88건, reduce 159건, 옮긴 줄(빈 줄 제외) 6,764줄.

**`ctf-crypto/advanced-math.md`** (1137줄 → 572줄, 40 KB → 23 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 26-110 | Elliptic Curve Isogenies | reduce | 일반 개념 | Isogeny-graph basics, CM notes, stub pathfinding code and comment-only Sage sketch are textbook; kept the SIDH/Castryck-Decru stop rule (parameter shape, E0, script name) and the CSIDH vs SIDH vs volc |
| 111-189 | Pohlig-Hellman Attack (Weak ECC) | archive | 일반 개념 | Generic Pohlig-Hellman + BSGS script and Sage discrete_log loop; textbook, no specific facts. |
| 190-275 | Baby-Step Giant-Step for General DLP | reduce | 일반 개념 | Textbook BSGS/Pohlig-Hellman code; heading kept because SKILL.md and dh-attacks.md link to this anchor, with the one line giving the cost rule and the ~40-bit smoothness threshold. |
| 276-321 | LLL Algorithm for Approximate GCD | archive | 일반 개념 | Approximate-GCD lattice sketch; the 4x4 basis shown contains (0,0,0,-1) so it spans Z^4 and carries no usable layout; a model writes a correct ACD lattice unaided. |
| 322-373 | Merkle-Hellman Knapsack Cryptosystem via LLL (ASIS 2014) | archive | 일반 개념 | Classic Merkle-Hellman knapsack lattice (ASIS 2014); textbook and duplicated by the subset-sum section in lattice-and-lwe.md. |
| 507-523 | (절 내부) <details><summary>Sage fallback (optional)</summary> | archive | 일반 개념 | Sage small_roots fallback duplicating the fpylll block directly above (same relation, same X/beta). |
| 555-570 | (절 내부) <details><summary>Sage fallback (optional)</summary> | archive | 일반 개념 | Sage small_roots fallback duplicating the fpylll block directly above; the monic/beta/X notes stay in Key details. |
| 626-706 | Quaternion RSA | reduce | 풀이 기록 | SECCON 2023 RSA 4.0 / 0xL4ugh writeup; kept pattern, matrix layout, vector-part ratio invariant, the exact A/B elimination formulas and the p^2-1 order fact; archived generic CRT decrypt code, the why |
| 743-762 | RSA Signing Bug | archive | 일반 개념 | Signing with e instead of d plus integer e-th root; trivial textbook note. |
| 852-955 | LWE Lattice Attack via CVP (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026: kept the fpylll CVP/Babai solver (GSO.Mat babai + multiply_left, basis layout), endianness pitfall and layer notes; archived the challenge-specific SHA256/AES-GCM key-derivation code and Re |
| 1001-1058 | Introspective CRC via GF(2) Linear Algebra (Google CTF 2017) | reduce | 풀이 기록 | Google CTF 2017 writeup; code is a comment-level sketch plus a Sage duplicate; kept the Key insight line (CRC linear over GF(2), free variables for printable bytes). Heading is a SKILL.md anchor. |
| 1059-1106 | Baby-Step Giant-Step for Sparse/Low Hamming Weight Exponents (SEC-T CT | reduce | 풀이 기록 | SEC-T 2017 writeup; generic meet-in-the-middle script; kept the Key insight line with the C(n,k/2) complexity. |
| 1107-1137 | Hensel's Lemma: Polynomial Root Lifting mod p^k (CONFidence CTF 2019 T | reduce | 풀이 기록 | CONFidence 2019 writeup; Hensel lifting is textbook; kept the Key insight line with the reduce-mod-p^(i+1)-each-step pitfall and the CRT generalisation. |

**`ctf-crypto/classic-ciphers.md`** (652줄 → 119줄, 28 KB → 9 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 33-57 | (절 내부) **Known Plaintext Attack (most common in CTFs):** | archive | 일반 개념 | Vigenere decrypt + known-plaintext key derivation is textbook code |
| 59-127 | Kasiski Examination for Key Length | reduce | 일반 개념 | Kasiski + per-column frequency attack is textbook; keep only the CTF key-shape tips (padded/theme-derived/non-repeating key) |
| 128-143 | Atbash Cipher | archive | 일반 개념 | Atbash is textbook |
| 144-171 | Polybius Square Cipher (Qiwi-Infosec 2016) | archive | 일반 개념 | Polybius square decode is textbook; key insight has nothing challenge-specific |
| 172-192 | Substitution Cipher with Rotating Wheel | archive | 일반 개념 | Generic brute force of wheel rotations plus quipqiup pointer; model writes this unaided |
| 195-246 | Multi-Byte XOR Key Recovery via Frequency Analysis | archive | 일반 개념 | Repeating-key XOR key-length scoring and per-column brute force is textbook |
| 247-261 | Cascade XOR (First-Byte Brute Force) | archive | 일반 개념 | Cascade/chained XOR with first-byte brute force is trivial |
| 273-288 | Weak XOR Verification Brute Force (Pragyan 2026) | reduce | 풀이 기록 | 2026 but body is a generic retry loop; pattern + 1/256 condition lines carry everything |
| 289-309 | Deterministic OTP with Load-Balanced Backends (Pragyan 2026) | reduce | 풀이 기록 | 2026; keep pattern and the backend-matching step, drop trivial xor helpers and redundant key insight |
| 310-342 | OTP Key Reuse / Many-Time Pad XOR (BYPASS CTF 2025) | archive | 일반 개념 | Two-time pad / crib dragging is textbook despite the 2025 label |
| 351-403 | Variable-Length Homophonic Substitution (ASIS CTF Finals 2013) | reduce | 풀이 기록 | 2013 writeup; key insight states the unit-ngram collapse technique, rest is narrative and challenge data |
| 404-432 | Grid Permutation Cipher Keyspace Reduction (BSidesSF 2026) | reduce | 풀이 기록 | 2026; pattern line holds the n!^2 = 14,400 keyspace fact, code is a generic loop over an undefined helper |
| 437-459 | Variant A — Vertical Strip Shift (caesar1) | reduce | 풀이 기록 | 2026; shift formula and multiplier range stay, PIL loop is generic |
| 460-491 | Variant B — Horizontal Shift with ASCII Encoding (caesar2) | reduce | 풀이 기록 | 2026; keep the shift-encodes-ASCII fact and recognition line, PIL comparison code is generic |
| 492-550 | XOR Key Recovery via File Format Headers (MetaCTF Flash 2026) | reduce | 풀이 기록 | Known-plaintext XOR against file magic is textbook; keep the offset-mod-keylen statement and key-length trick, magic-byte table is common knowledge |
| 551-572 | 3D Vigenere Palindrome Symmetry Key Recovery (SECCON 2017) | reduce | 풀이 기록 | 2017 writeup; key insight carries the palindrome-key symmetric-sum reduction |
| 573-592 | Nihilist Cipher Double-Crib Key Recovery (Security Fest CTF 2018) | reduce | 풀이 기록 | 2018 writeup; key insight carries the repeated-letter crib and 1-5 coordinate pruning |
| 593-619 | 16-Byte XOR Block Cipher Structural Reversal (h4ckc0n 2018) | reduce | 풀이 기록 | 2018 writeup; one line on unkeyed XOR-only block structure being a linear system |
| 620-639 | Flag Semaphore Photo Decoding (DefCamp CTF 2018) | reduce | 풀이 기록 | 2018 writeup; pattern line has the letters/numbers shift poses, partial table defers to Wikipedia |
| 640-652 | Two-Byte Nibble Reassembly with Random Padding (Trend Micro 2018) | reduce | 풀이 기록 | 2018 writeup; key insight has the low-nibble rule and the recognition tell |

**`ctf-crypto/dh-attacks.md`** (134줄 → 62줄, 6 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 44-84 | Pohlig-Hellman When p-1 Is Smooth | reduce | 일반 개념 | Generic hand-rolled Pohlig-Hellman/BSGS code; kept the heading (SKILL.md anchor) and the one line with the retry-until-smooth pattern. The docstring's sympy pitfall is not a real fact: discrete_log(21 |
| 85-127 | Small-Subgroup Confinement / Lim-Lee (Static Key Recovery via CRT) | reduce | 일반 개념 | Textbook Lim-Lee confinement code and Sage note archived; kept the condition/technique line, the oracle shapes and the recognition line (safe prime leaks only 1 bit, membership test). |

**`ctf-crypto/ecc-attacks.md`** (958줄 → 100줄, 41 KB → 8 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 26-58 | Small Subgroup Attacks | archive | 일반 개념 | Textbook Pohlig-Hellman/small-subgroup statement plus basic ecdsa/Sage curve setup; nothing version- or challenge-specific. |
| 61-64 | (절 내부) If point validation is missing, send points on weaker curves. C | archive | 일반 개념 | Generic invalid-curve explanation (formulas ignore b, missing is_on_curve); the variant table below restates it. Heading stays because dh-attacks.md links #invalid-curve-attacks. |
| 65-242 | 5 Variant Table | reduce | 일반 개념 | Keep the 5-variant table (Codegate 2024 a=-3 3q trick, CUHK 2025, ISCTF 2025 fake generator) and the detection checklist; archive the generic Tonelli-Shanks / point-of-order / CRT script (mine_b_prime |
| 243-250 | Singular Curves | archive | 일반 개념 | Textbook: discriminant 0 -> cusp/node -> easy DLP. |
| 251-440 | Smart's Attack (Anomalous Curves) | reduce | 일반 개념 | Smart's attack is textbook; keep the one line with the order==p check and the Sage discrete_log note. Archived: 120-line pure-Python Jacobian-over-Z/p^2 implementation, standard Sage p-adic lift code, |
| 441-539 | HNP Cross-Link: ECDSA Truncated Nonces → Lattice (8-sig example) | archive | 일반 개념 | Duplicate of the HNP section in lattice-and-lwe.md (SKILL.md already routes partial nonces there). The lattice rows here never use r_i so the basis is wrong, the verify code contains placeholders, and |
| 540-617 | MOV Attack (Weil Pairing, embedding degree k≤6) | archive | 일반 개념 | Textbook MOV: embedding degree test and standard Sage weil_pairing reduction. |
| 618-637 | Twist Security & Twist Attacks | archive | 일반 개념 | Textbook twist order 2(p+1)-#E and x-only ladder twist attack; first line is garbled. |
| 638-668 | GLV / CM Endomorphism Leakage (d=-3/-4) | archive | 일반 개념 | Textbook GLV / j=0, j=1728 endomorphism facts and a generic j-invariant check. |
| 669-682 | ECC Fault Injection | archive | 일반 개념 | Generic fault-injection remark with comment-only pseudo code, no concrete facts. |
| 683-731 | Clock Group DLP via Pohlig-Hellman (LACTF 2026) | reduce | 풀이 기록 | LACTF 2026: keep pattern, group law and the p+1 vs p-1 order rule (the pitfall). Archived body is generic: square-and-multiply, gcd(x^2+y^2-1) to find p, comment-only Pohlig-Hellman steps, repeated id |
| 764-788 | ECDSA Nonce Reuse (BearCatCTF 2026) | archive | 일반 개념 | Textbook ECDSA nonce-reuse formula with the secp256k1 order; 2026 label but nothing beyond the standard recovery. |
| 789-806 | DSA Nonce Reuse for Private Key Recovery (VolgaCTF 2016) | reduce | 풀이 기록 | Textbook DSA nonce reuse; reduced instead of archived only because SKILL.md links this heading's anchor (same r in two ECDSA/DSA signatures). |
| 807-836 | DSA Limited k-Value Brute Force (ASIS CTF Finals 2016) | reduce | 풀이 기록 | ASIS 2016 writeup: keep the key insight (brute k1 alone via the r check, x follows directly); generic script goes. Anchor linked from SKILL.md. |
| 837-862 | ECC Shared Prime Factor via GCD (ASIS CTF Finals 2016) | reduce | 풀이 기록 | ASIS 2016 writeup: keep the key insight (filtered prime generator -> pairwise GCD); generic GCD loop goes. Anchor linked from SKILL.md. |
| 863-892 | DSA Key Recovery via MD5 Collision on k-Generation (CONFidence CTF 201 | reduce | 풀이 기록 | CONFidence 2017 writeup: Pattern line is the better single statement (k = MD5(prefix+counter) -> fastcoll prefix collision -> nonce reuse); script is basic fastcoll plus the standard formula. Anchor l |
| 893-910 | Ed25519 Same-Nonce Key Recovery (hxp 2018) | reduce | 풀이 기록 | hxp 2018 writeup: Pattern line carries the condition and the formula a = (S1-S2)/(h1-h2) mod L; code only repeats it with the well-known L. |
| 911-929 | Singular Curve ECDLP to Additive/Multiplicative Group (hxp 2018) | archive | 일반 개념 | hxp 2018 but the reusable statement is the textbook singular-curve cusp/node mapping; the Sage sketch is incomplete and labels the cusp map as nodal. |
| 930-958 | X25519 Low-Order Points + All-Zero Check (RFC 7748) | reduce | 일반 개념 | Heading must stay (SKILL.md rule link). Keep the cofactor/clamping/all-zero-check statement and the probe workflow; the code block is standard clamping plus an OR-loop and only lists u=0,1 (already in |

**`ctf-crypto/exotic-crypto-2.md`** (425줄 → 115줄, 20 KB → 8 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 23-51 | BB-84 Quantum Key Distribution MITM Attack (PlaidCTF 2017) | reduce | 풀이 기록 | 2017 writeup; key insight states unauthenticated-channel MITM with forced constant value |
| 52-70 | ElGamal Trivial DLP When B = p-1 (Hack.lu 2017) | reduce | 풀이 기록 | 2017 writeup; key insight gives key = (p-1)/2 when B = p-1 |
| 71-112 | Paillier LSB Oracle via Homomorphic Doubling (CODE BLUE 2017) | reduce | 풀이 기록 | 2017 writeup; key insight states ct^2 doubling LSB oracle and query count |
| 113-139 | Differential Privacy Laplace Noise Cancellation (Pwn2Win 2017) | reduce | 풀이 기록 | 2017 writeup; key insight has the averaging argument and sample numbers |
| 140-177 | Homomorphic Encryption Oracle Bit-Extraction (Tokyo Westerns 2017) | reduce | 풀이 기록 | 2017 writeup; key insight states overflow/halving bit extraction, code is pseudo-code |
| 178-198 | ElGamal over Matrices via Jordan Normal Form (SharifCTF 8) | reduce | 풀이 기록 | Fact-dense (jordan_form call, super-diagonal identity); only the References line goes |
| 199-218 | OSS (Ong-Schnorr-Shamir) Signature Forgery via Pollard's Method (Shari | reduce | 풀이 기록 | Keep exact Pollard composition identity and usage note; only the References line goes |
| 219-273 | Cayley-Purser Decryption Without Private Key (TJCTF 2018) | reduce | 풀이 기록 | Exotic: keep construction, the h(beta - alpha^-1) = alpha^-1*gamma - gamma*beta recovery and decryption formula; Sage duplicate and References go |
| 274-295 | BIP39 Partial-Mnemonic Brute Force via Checksum (SECCON 2018) | reduce | 풀이 기록 | 2018 writeup; pattern line has 11 bits/word and checksum validation, mnemonic-library loop is generic |
| 296-315 | Asmuth-Bloom Threshold Secret Sharing via CRT (X-MAS 2018) | reduce | 풀이 기록 | 2018 writeup; keep the (residue, modulus) recognition line, CRT call is textbook |
| 316-338 | Rabin Cryptosystem with Polynomial Primes (X-MAS 2018) | reduce | 풀이 기록 | 2018 writeup; pattern line states polynomial-prime structure and integer-root recovery |
| 339-359 | LCG Period Detection for Unlimited Output Prediction (X-MAS 2018) | archive | 일반 개념 | LCG cycle detection by waiting for a repeated output is textbook |
| 360-391 | Polynomial Coefficient Recovery via Vandermonde Linear System (X-MAS 2 | archive | 일반 개념 | Polynomial interpolation via Vandermonde solve is textbook |
| 392-425 | Rabin Decryption via Four-Roots CRT Combination (Pragyan CTF 2019) | archive | 일반 개념 | Rabin decryption with p,q = 3 mod 4 and four CRT roots is textbook; close primes via Fermat likewise |

**`ctf-crypto/exotic-crypto.md`** (784줄 → 246줄, 37 KB → 17 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 19-152 | Braid Group DH — Alexander Polynomial Multiplicativity (DiceCTF 2026) | reduce | 풀이 기록 | 2026 exotic: keep pattern, multiplicativity identity, short break script, denominator-clearing trick and checks; drop the challenge's own protocol source and References |
| 153-228 | Monotone Function Inversion with Partial Output | reduce | 풀이 기록 | Keep method text and the mp.prec vs mp.dps precision pitfall; code is a placeholder-laden illustration of the same steps |
| 262-293 | Paillier Cryptosystem Attack (SECCON 2015) | reduce | 풀이 기록 | 2015 writeup; keep the recover-n-from-sqrt(max) and n^2 validation steps, Paillier decryption is textbook |
| 294-325 | Hamming Code Error Correction with Helical Interleaving (Sharif CTF 20 | reduce | 풀이 기록 | 2016 writeup; keep Hamming(31,26) + helical dimension brute force steps and the 8-offset tip, code is a stub |
| 326-345 | ElGamal Universal Re-encryption (Sharif CTF 2016) | reduce | 풀이 기록 | 2016 writeup; tuple form and exponent transform r->2r, s->r+s are the whole trick |
| 346-382 | Paillier Oracle Size Bypass via Ciphertext Factoring (BSidesSF 2025) | reduce | 풀이 기록 | 2025 but body is textbook Paillier homomorphism plus binary search; keep condition and key insight |
| 383-426 | Format-Preserving Encryption Feistel Brute-Force (BSidesSF 2026) | reduce | 풀이 기록 | 2026; keep key split sizes and attack steps, code is an example Feistel with comment placeholders |
| 427-470 | Icosahedral Symmetry Group Cipher (BSidesSF 2026) | reduce | 풀이 기록 | 2026 exotic; keep order-120 / base-120 construction and lookup attack, code is a generic table lookup |
| 471-530 | Goldwasser-Micali Ciphertext Replication Oracle (BSidesSF 2026) | reduce | 풀이 기록 | 2026; keep pattern and replication vulnerability, GM basics are textbook and code uses placeholder helpers |
| 531-671 | ForkAES-5-2-2 Reflective Differential (BSidesSF 2026) | reduce | 풀이 기록 | 2026; keep structure, reflective-differential condition and fragility notes; AES S-box/round code is standard and attack code is a placeholder |
| 672-784 | GhostBlood — Faulty ChaCha ARX Rotate (BSidesSF 2026) | reduce | 풀이 기록 | 2026; keep pattern, fault enumeration idea, key insight, recognition and the cross-file pointer; standard ChaCha code and placeholder recovery go |

**`ctf-crypto/lattice-and-lwe.md`** (979줄 → 540줄, 34 KB → 23 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 62-92 | LLL | reduce | 일반 개념 | What LLL is / when to use it is textbook; kept the fpylll call block (from_matrix, in-place LLL.reduction); Sage duplicate archived. |
| 93-116 | BKZ | reduce | 일반 개념 | Generic BKZ prose and Sage duplicate archived; kept the block_size 20..35 range and the fpylll BKZ.reduction/BKZ.Param call. |
| 117-132 | Babai nearest plane | reduce | 일반 개념 | Generic Babai prose archived; kept the fpylll CVP.closest_vector call. |
| 133-144 | CVP vs SVP | archive | 일반 개념 | SVP vs CVP definitions; textbook. |
| 147-217 | (절 내부) **Pattern:** signatures or RNG equations leak a few bits of a h | archive | 일반 개념 | Generic HNP description, workflow list and an incomplete skeleton lattice (+ Sage copy); the exact layout lives in the ECDSA sub-section below. Key insight line 218 stays. |
| 220-307 | Minimal ECDSA partial-nonce workflow | reduce | 일반 개념 | Kept the derivation defining t_i/c_i, the exact q-scaled Kannan embedding (q*q diagonal, W and q*W corners) and the post-LLL row-scan rule; archived the Sage duplicate and the generic next-steps list. |
| 310-335 | (절 내부) **Pattern:** internal state follows an affine recurrence, but y | archive | 일반 개념 | Generic truncated-LCG description and when-to-use lists; Key insight line 336 stays under the SKILL.md-linked heading. |
| 338-414 | Minimal truncated-LCG workflow | archive | 일반 개념 | Textbook derivation plus a starter lattice whose basis never encodes the multiplier a (the short vector it targets is not short unless a is tiny); a model writes the standard truncated-LCG lattice una |
| 417-434 | (절 내부) **Pattern:** given `A`, `b`, modulus `q`, and the promise: | archive | 일반 개념 | Generic LWE definition and obvious checks. |
| 435-480 | Embedding-style lattice | reduce | 일반 개념 | Kept the fpylll basis layout [qI\|0; A^T\|I]; archived the Sage duplicate and the generic reduce/Babai bullet list. |
| 495-508 | (절 내부) You should suspect Ring-LWE / Module-LWE when: | archive | 일반 개념 | Generic Ring-LWE recognition and shortcut lists; the practical-advice pitfalls (NTT order, sign, centering) below stay. |
| 516-560 | Flattening Ring-LWE to plain LWE | reduce | 일반 개념 | Kept the negacyclic rotation-matrix code (sign convention is easy to get wrong); archived the Sage duplicate. |
| 567-648 | Orthogonal Lattices: HSSP / AHSSP Style Recovery (zer0pts CTF 2022) | reduce | 풀이 기록 | zer0pts 2022 HSSP: kept the two-stage workflow, the fpylll orthogonal-lattice layout and the Key insight line; archived pattern prose, Sage duplicate and when-to-use list. |
| 649-704 | Subset Sum / Knapsack via Lattice Reduction (HITCON CTF 2017, Backdoor | reduce | 풀이 기록 | Textbook knapsack lattice (HITCON 2017 / BackdoorCTF 2023); heading is a SKILL.md anchor so kept the fpylll layout block and the Key insight line only. |
| 916-936 | (절 내부) ```python | archive | 일반 개념 | BDD-predicate 'sketch' is an empty skeleton ('... fill ...', zero target); the thresholds, tool pointer and note lines around it stay. |

**`ctf-crypto/modern-ciphers-2.md`** (571줄 → 111줄, 29 KB → 10 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 30-50 | Blum-Goldwasser Bit-Extension Oracle (PlaidCTF 2013) | reduce | 풀이 기록 | PlaidCTF 2013 narrative with pseudo-code; kept the Key insight line (extend length by one bit, shift c, advance y by squaring, read LSB). |
| 51-77 | Hash Length Extension Attack (PlaidCTF 2014) | archive | 일반 개념 | Hash length extension with basic hashpump/hashpumpy usage; textbook per domain notes. |
| 78-108 | Compression Oracle / CRIME-Style Attack (BCTF 2015) | archive | 일반 개념 | CRIME-style compression length oracle; textbook. |
| 109-157 | Hash Function Time Reversal via Cycle Detection (BSidesSF 2025) | reduce | 풀이 기록 | BSidesSF 2025: kept the two-step method and the Key insight (backward N = forward L-N, ~2^32 cycle for 64-bit truncation, tail caveat); the Brent cycle-detection code is obviously generic. |
| 158-195 | OFB Mode with Invertible RNG Backward Decryption (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026: body is a placeholder LCG-inverse sketch; kept the Pattern line (known last block leaks RNG state, run invertible RNG backwards) and the When-to-recognize line. |
| 196-228 | Weak Key Derivation via Public Key Hash XOR (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026: challenge-specific script with hardcoded seed, technique is trivial; kept the Pattern line (AES key = SHA256(DER pubkey) XOR seed) and the When-to-recognize line. |
| 258-276 | Square Attack on Reduced-Round AES (0CTF 2016) | reduce | 풀이 기록 | 0CTF 2016; square/integral attack on 4-round AES is textbook cryptanalysis, kept the Pattern line as the single trigger+technique statement. |
| 277-303 | SRP (Secure Remote Password) Protocol Bypass via Modular Arithmetic (A | reduce | 풀이 기록 | ASIS Finals 2016; kept the Key insight line (A = k*N passes A!=0 / A!=N checks and zeroes the shared secret). |
| 304-333 | Modified AES S-Box Brute-Force Recovery (H4ckIT CTF 2016) | reduce | 풀이 기록 | H4ckIT 2016; kept the opening line with the count (3 swapped S-box entries, C(256,3)*2 = 5,527,040 candidates); C++ skeleton is generic. |
| 334-387 | AES-ECB Byte-at-a-Time Chosen Plaintext (ABCTF 2016) | archive | 일반 개념 | ECB byte-at-a-time; textbook per domain notes. |
| 388-415 | AES-ECB Cut-and-Paste Block Manipulation (NDH Quals 2016) | archive | 일반 개념 | ECB cut-and-paste; textbook per domain notes (JSON whitespace alignment is the only twist and is easily derived). |
| 416-442 | AES-CBC IV Bit-Flip Authentication Bypass (Google CTF 2016) | archive | 일반 개념 | CBC IV bit flip on block 0; textbook. |
| 443-475 | Rabin Cryptosystem LSB Parity Oracle (PlaidCTF 2016) | reduce | 풀이 기록 | PlaidCTF 2016; LSB-oracle binary search is textbook, kept the Key insight line for the Rabin twist (multiply ciphertext by 2^e = 4, log2(N) queries). |
| 476-492 | PBKDF2 Pre-Hash Bypass for Long Passwords (BackdoorCTF 2016) | reduce | 풀이 기록 | BackdoorCTF 2016; kept the Pattern line holding the fact (HMAC/PBKDF2 pre-hash keys longer than the 64-byte block, so SHA1(password) is an equivalent password). |
| 493-516 | MD5 Multi-Collision via Fastcol (BackdoorCTF 2016) | reduce | 풀이 기록 | BackdoorCTF 2016; kept the Key insight line (Merkle-Damgard collisions compose, k fastcoll runs give 2^k files); diagram and basic tool invocation go. |
| 517-543 | GHASH Key Recovery over Prime Modulus (nullcon HackIM 2019) | reduce | 풀이 기록 | nullcon 2019; kept the Key insight line (GHASH over a prime modulus is linear: H = (t1-t2)*inverse(m1-m2, n), ~256 queries for a 2-byte random nonce); script is challenge-specific. |
| 544-571 | SHA-1 Length Extension Plus AES-CBC Cookie Forgery (BSidesSF 2019) | reduce | 풀이 기록 | BSidesSF 2019 narrative; kept the Key insight line (length extension + re-encrypt with leaked AES key, later field wins) and the trailing See-also navigation line. |

**`ctf-crypto/modern-ciphers-3.md`** (518줄 → 87줄, 27 KB → 8 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 28-59 | Custom Hash State Reversal via Known Intermediates (BackdoorCTF 2016) | reduce | 풀이 기록 | BackdoorCTF 2016; kept the Key insight line (leaked intermediate states turn each 4-byte block into an independent brute force). |
| 60-81 | CRC32 Brute-Force for Small Payloads (BackdoorCTF 2016) | reduce | 풀이 기록 | BackdoorCTF 2016; kept the Key insight line (ZIP CRC32 is unencrypted, brute-force files of <= 6 printable bytes, expect multiple matches). |
| 82-108 | Noisy RSA LSB Oracle with Post-Hoc Error Correction (SharifCTF 7 2016) | reduce | 풀이 기록 | SharifCTF 7; kept the Pattern line (bad bytes localise an oracle error within ~8 queries, flip that answer and rerun); the LSB-oracle loop is textbook. |
| 109-140 | Sponge Hash Collision via Meet-in-the-Middle on Partial State (BKP 201 | reduce | 풀이 기록 | BKP 2017; kept the Key insight line (rate < state gives MITM on uncontrolled bytes, 2^48 -> 2^24 + 2^24). |
| 141-160 | CBC IV Forgery + Block Truncation for Authentication Bypass (0CTF 2017 | reduce | 풀이 기록 | 0CTF 2017; kept the Key insight line (CBC truncation is valid if the new last block has valid PKCS7, combine with IV manipulation of block 0). |
| 161-182 | Padding Oracle to CBC Bitflip Command Injection (BSidesSF 2017) | reduce | 풀이 기록 | BSidesSF 2017; chain of two textbook attacks, kept the Pattern line as the single statement (oracle recovers plaintext, bitflip injects shell metacharacters). |
| 183-208 | SPN Cipher Partial Key Recovery via S-box Intersection (SharifCTF 7 20 | reduce | 풀이 기록 | SharifCTF 7; kept the Key insight line (attack each S-box position independently, intersect candidates across pairs). |
| 209-235 | AES-CFB IV Recovery from Timestamp-Seeded PRNG (SHA2017) | reduce | 풀이 기록 | SHA2017; kept the Key insight line with the pitfalls (file mtime is the seed, Python 2 vs 3 random sequences differ, do not disturb mtime). |
| 236-259 | Three-Round XOR Protocol Key Cancellation (HITB 2017) | archive | 일반 개념 | Three-pass XOR exchange where c1^c2^c3 = msg is the textbook counterexample; nothing specific. |
| 260-284 | AES-CBC UnicodeDecodeError Side-Channel Oracle (Kaspersky 2017) | reduce | 풀이 기록 | Kaspersky 2017; kept the Key insight line (any distinguishable decode error, e.g. UTF-8 validity, works as a CBC decryption oracle). |
| 287-319 | (절 내부) **Pattern:** Find 256 files whose SHA-256 hashes form a basis f | archive | 풀이 기록 | 34C3 2017 parent body: Pattern line and both code blocks go (the sympy gauss_jordan_solve over rationals is not a real GF(2) solve); the Key insight line 320 stays as the one reusable statement. |
| 322-323 | (절 내부) **References:** 34C3 CTF 2017 | archive | 풀이 기록 | References line of the 34C3 parent section. |
| 326-340 | Custom MAC Forgery via XOR Block Cancellation with Key Rotation (Plaid | reduce | 풀이 기록 | PlaidCTF 2018; kept the Key insight line (periodic key stream lets identical blocks cancel across three queries). |
| 341-359 | Bit-by-Bit HMAC Key Recovery via XOR Plus Addition Arithmetic (Midnigh | reduce | 풀이 기록 | Midnight Sun 2018; kept the Pattern line because it has the exact condition sha256((key XOR msg) + msg) and the per-bit test with msg=2^i. |
| 360-384 | CBC IV Recovery from Block-2 Known Plaintext (RITSEC 2018) | reduce | 풀이 기록 | RITSEC 2018; kept the Key insight line (block 2 is IV-independent: recover the key there, then IV = D(ct0) XOR pt0). |
| 385-403 | Iterated SHA-256 Timing Oracle on Character Match (35C3 2018) | archive | 일반 개념 | Character-by-character timing oracle; textbook side channel with a generic loop. |
| 404-458 | GF(p) Linear-System AES Key Recovery from PCAP Matrix (35C3 Junior 201 | archive | 일반 개념 | Generic Gaussian elimination mod p plus basic tshark field dump; nothing reusable beyond 'linear system', which is textbook. |
| 459-476 | SHA-1 Length Extension with UTF-8 High-Byte Bypass (OTW Advent 2018) | reduce | 풀이 기록 | OTW Advent 2018; kept the Pattern line and the short block with the hlextend call signature and the 0x80 -> c2 80 rewrite (hashpumpy alternative, easy to get wrong). |
| 477-494 | Cross-Session Cube-Root Recovery via CRT (X-MAS 2018) | archive | 일반 개념 | Hastad broadcast for e=3 via CRT + iroot; textbook. |
| 495-518 | CBC Previous-Block Byte Flipping for Cookie Privilege Escalation (pico | archive | 일반 개념 | CBC previous-block bit flip on a cookie; textbook per domain notes. |

**`ctf-crypto/modern-ciphers-4.md`** (492줄 → 292줄, 24 KB → 17 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 121-207 | (절 내부) <details><summary>Sage / sympy fallback (no galois)</summary> | archive | 일반 개념 | Sympy fallback duplicates the main block but omits the 128-bit tag truncation correction (d in [-3,3], hi in 0..3) that the main block says is required; the 'test vectors' block holds placeholder ct/t |
| 221-286 | (절 내부) ```python | archive | 일반 개념 | Both code blocks are self-declared toy/illustrative: the LLL matrix has no relation to GHASH/Poly1305 and the fallback tests a tautology; no usable facts. |
| 355-373 | (절 내부) <details><summary>Sympy / manual fallback (padding illustration | archive | 일반 개념 | Fallback is an unfinished pad10*1 stub plus a toy 3x3 matrix; carries no facts beyond the tables above. |
| 465-488 | (절 내부) <details><summary>Sympy fallback (no galois)</summary> | archive | 일반 개념 | Sympy fallback repeats the toy 3-equation GF(2) system from the main block; no Trivium facts. |

**`ctf-crypto/modern-ciphers.md`** (754줄 → 230줄, 36 KB → 13 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 43-50 | ECB Pattern Leakage on Images | archive | 일반 개념 | ECB penguin: identical blocks leak image structure; textbook. |
| 51-71 | Padding Oracle Attack | archive | 일반 개념 | Textbook CBC padding oracle byte loop; duplicated by the later CBC Padding Oracle section. |
| 72-86 | CBC-MAC vs OFB-MAC Vulnerability | reduce | 일반 개념 | Non-standard OFB-MAC construct; kept the one Key insight line that defines the forgery, dropped the formula restatement and generic padding/bruteforce advice. |
| 99-123 | LCG Partial Output Recovery (0xFun 2026) | reduce | 풀이 기록 | 2026 heading but the body is two generic brute-force loops any model writes; kept the Key insight line (step by N through the modulus / brute-force hidden low bits and check next output). |
| 124-153 | Weak Hash Functions / GF(2) Gaussian Elimination | archive | 일반 개념 | XOR+rotation hash is GF(2)-linear plus a generic numpy GF(2) Gaussian solver; textbook. |
| 160-185 | AES-GCM with Derived Keys (EHAX 2026) | reduce | 풀이 기록 | 2026 heading but body is a generic SHA-256-derived-key AES-GCM decrypt; kept the Key insight line (MAC check failed means upstream secret or endianness is wrong). |
| 186-286 | AES-GCM Nonce Reuse / Forbidden Attack | reduce | 일반 개념 | GCM nonce-reuse outline is textbook; kept only the verified code block carrying the GHASH bit-reflected gmul (0xE1<<120, identity 1<<127), sqrt-by-squaring and 1-block H recovery. Sage stub with modul |
| 356-408 | CBC Padding Oracle Attack | archive | 일반 개념 | Textbook CBC padding oracle with generic script and basic PadBuster usage (the python padding_oracle API shown is also doubtful). |
| 409-456 | Bleichenbacher / PKCS#1 v1.5 RSA Padding Oracle | archive | 일반 개념 | Bleichenbacher outline with an incomplete skeleton and generic ROBOT/TLS-Attacker pointers; textbook. |
| 457-500 | Birthday Attack / Meet-in-the-Middle | archive | 일반 개념 | Birthday bound and 2DES meet-in-the-middle; textbook. |
| 501-563 | CRC32 Collision-Based Signature Forgery (iCTF 2013) | reduce | 풀이 기록 | iCTF 2013; CRC32 linearity and a 4-byte suffix forger are things the model writes itself; kept the Key insight line (suffix forces the register state so CRC32(msg\|\|secret) forges without the secret). |
| 564-593 | AES Key Recovery via Byte-by-Byte Zeroing Oracle (CONFidence CTF 2017) | reduce | 풀이 기록 | CONFidence 2017 narrative; kept the Key insight line (index*ENTRY_SIZE overflow zeroes all-but-one key byte, 256 guesses per byte). |
| 594-617 | AES-CTR Constant Counter / Repeating Keystream (SHA2017) | reduce | 풀이 기록 | SHA2017 narrative; kept the Pattern line because it carries the code smell (counter=lambda: secret makes CTR a 16-byte repeating XOR); crib-drag steps are generic. |
| 618-638 | Custom SPN Column-Wise XOR Brute-Force (Hack Dat Kiwi 2017) | reduce | 풀이 기록 | Hack Dat Kiwi 2017 narrative; kept the Key insight line (column-aligned XOR layer allows per-byte brute force with printable-text oracle). |
| 643-655 | (절 내부) ```python | archive | 풀이 기록 | hxp 2017 parent body: generic snippet, Key insight restating CRC linearity and References line go; the Pattern line 641 stays because it holds the exact affine identity CRC(A^B)=CRC(A)^CRC(B)^CRC(zero |
| 658-676 | AES-CBC Ciphertext Forging via Error-Message Decryption Oracle (Nuit d | reduce | 풀이 기록 | Nuit du Hack 2018 narrative; kept the Key insight line (error message leaks decrypted bytes, send zero blocks, XOR, build last block to first). |
| 677-699 | SHA-1 Chosen-Prefix Collision for PDF Signature Forgery (DEF CON Quals | reduce | 풀이 기록 | DEF CON Quals 2018 narrative; kept the Pattern line (sign(sha1(OCR'd PDF)) broken with shattered-style colliding PDFs). The cpc command line looks invented and the Key insight overstates chosen-prefix |
| 700-723 | Hash Chain Preimage Authentication Bypass (picoCTF 2017) | archive | 일반 개념 | Hash chain whose seed is public is computed forward; trivially derivable, nothing specific. |
| 724-754 | AES-CBC Nonce Strip via Block Boundary Alignment (Trend Micro 2018) | reduce | 풀이 기록 | Trend Micro 2018 narrative with a self-contained demo; kept the Key insight line (any CBC ciphertext slice is valid with the preceding block promoted to IV, strips a one-block header). |

**`ctf-crypto/prng-attacks.md`** (281줄 → 93줄, 14 KB → 8 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 21-55 | Mersenne Twister Seed Recovery from Subset Sum (Tokyo Westerns 2017) | reduce | 풀이 기록 | Tokyo Westerns 2017: Pattern line states condition and technique (32-bit seed, outputs at indices 0 and 227); the 2^32 Python brute-force loop and narrative go. |
| 56-96 | MT19937 State Recovery via Constraint Propagation (HITCON 2017) | reduce | 풀이 기록 | HITCON 2017: keep the key insight (bidirectional constraint propagation, ~20 observations of 24+ bits); pseudo code with undefined mt_twist/mt_untwist goes. |
| 97-126 | Rule 86 Cellular Automaton PRNG Reversal via Z3 (Insomni'hack 2018) | reduce | 풀이 기록 | Insomni'hack 2018: keep the key insight (non-injective CA, rule truth table as boolean formula, push/pop per round); the Z3 script is a generic template. |
| 127-148 | Java LCG Seed Meet-in-the-Middle via Partial Modulo (P.W.N. CTF 2018) | reduce | 풀이 기록 | P.W.N. 2018: the two prose lines carry the whole recipe (outputs mod 62 leak parity, low 18 bits then high 30 bits, 2^18 + 2^30); the pseudo code only restates it. |
| 149-164 | LCG Backward Stepping via Multiplicative Inverse (P.W.N. CTF 2018) | reduce | 풀이 기록 | P.W.N. 2018: Pattern line has the formula and the Java inverse constant (verified = pow(25214903917,-1,2^48)); the rest is textbook. |
| 165-184 | LFSR Bit-Fold Recovery from ASCII Parity (X-MAS CTF 2018) | reduce | 풀이 기록 | X-MAS 2018: Pattern line is the complete statement (ASCII top bit 0 gives one GF(2) equation per byte); code calls an undefined gf2_solve. |
| 185-206 | Z3 Solve-Time Timing Oracle on PRNG (X-MAS CTF 2018) | reduce | 풀이 기록 | X-MAS 2018: keep the pattern (solver time as oracle, tight timeout); the loop is generic. |
| 207-226 | randcrack-Fed DSA k Prediction (CSAW CTF 2018) | reduce | 풀이 기록 | CSAW 2018: keep pattern and the randcrack block (64-bit value submitted low half first, predict_randrange) as an API fact that is easy to get wrong; generic key insight and reference go. |
| 227-245 | Time-Seeded PRNG Offset via Format-String Global Write (FireShell 2019 | reduce | 풀이 기록 | FireShell 2019: keep the pattern (srand(time/10 + writable global)); ctypes snippet is generic and the address is challenge-specific. |
| 249-259 | (절 내부)  | archive | 풀이 기록 | RuCTFe 2018: Pattern line 248 stays as the single statement; comment-only steps, generic key insight and reference go. Plain range on purpose so that protected line 260 is in no range. |

**`ctf-crypto/prng.md`** (1110줄 → 219줄, 42 KB → 12 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 30-91 | Mersenne Twister (MT19937) State Recovery | archive | 일반 개념 | Generic MT19937 untemper with 624 outputs and a generic Z3 template. The only non-standard fact (getrandbits(63) layout) is stated wrongly: CPython gives mt1 \| ((mt2>>1)<<32), not (mt1<<31)\|(mt2>>1),  |
| 92-158 | MT State Recovery from random.random() Floats via GF(2) Matrix (PHD CT | reduce | 풀이 기록 | PHD 2012 writeup: keep the key insight (float = (a*2^27+b)/2^53, 8 usable bits per float, 3360+ observations, not_random library). The code is the not_random library's own rebuild routine and the atta |
| 159-193 | Time-Based Seed Attacks | archive | 일반 개념 | Textbook time-seeded PRNG brute force; the exiftool timezone and timestamp format belong to one challenge. |
| 194-258 | C srand/rand Synchronization via Python ctypes | reduce | 일반 개념 | Generic ctypes srand/rand synchronisation; keep the one statement (same libc via ctypes.CDLL, Python random is a different PRNG). Heading stays because SKILL.md links its anchor. |
| 259-266 | Layered Encryption Recovery | archive | 일반 개념 | Vague generic checklist with no concrete facts. |
| 267-315 | LCG Parameter Recovery Attack | archive | 일반 개념 | Generic LCG parameter recovery (library call) and a challenge-specific LCG-primes fragment using undefined helpers. |
| 316-334 | ChaCha20 Key Recovery | archive | 일반 개념 | Generic candidate-key brute-force loop; no ChaCha20-specific facts. |
| 335-363 | GF(2) Matrix PRNG Seed Recovery (0xFun 2026) | reduce | 풀이 기록 | 0xFun 2026 but the body is the standard unit-vector GF(2) matrix build; keep pattern, key insight and the go-straight-to-the-matrix identification line. |
| 364-391 | Middle-Square PRNG Brute Force (UTCTF 2024) | reduce | 풀이 기록 | UTCTF 2024: a 10^6 seed brute force of one challenge's generator; keep the pattern and the one-known-plaintext note. |
| 392-429 | Deterministic RNG from Flag Bytes + Hill Climbing (VuwCTF 2025) | reduce | 풀이 기록 | VuwCTF 2025: keep pattern and attack statement; the render() function and hill-climb loop are specific to this one challenge and carry no reusable facts. |
| 444-451 | RSA Key Reuse / Replay (UTCTF 2024) | archive | 일반 개념 | Trivial replay observation (static keys across rounds), not PRNG-related, nothing specific. |
| 452-494 | Logistic Map / Chaotic PRNG Seed Recovery (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025; heading stays (SKILL.md anchor). Keep pattern, key insight and the r / packing / seed variations; the decrypt and seed-guess script is generic. |
| 624-667 | Password Cracking Strategy | reduce | 도구 기본 사용법 | Basic hashcat modes, attack order and password patterns go; keep the VuwCTF 2025 hash$hex_salt fact (salt must be hex-decoded before SHA256(password + salt)). |
| 668-775 | PCG Family — Permuted Congruential Generator (XSH-RR / XSL-RR / DXSM) | reduce | 일반 개념 | Constants here are wrong: 25492914187169442445 is a 65-bit value and does not reproduce numpy PCG64 (real multiplier 0x2360ed051fc65da44385df649fccf645, checked against numpy); XSH-RR 64/32 rotate is  |
| 776-886 | xoroshiro / xoshiro Family — Constants & Scramblers | archive | 일반 개념 | Constant table is wrong where it matters: xoroshiro128+/** use 24,16,37 (or 55,14,36), not 23,17,26 / 24,16,22; xoshiro256** scrambles s1 not s0; V8 xs128p is xorshift128+ and outputs state0. Z3 code  |
| 887-985 | Blum-Blum-Shub (BBS) — LSB Hardness & Parity Trap | reduce | 풀이 기록 | Keep the 4-step checklist (even-n parity trap, small n, multi-bit leak, hard case); textbook BBS definition, placeholder solver code for HTB Bloom and a Sage fallback using undefined helpers go. |
| 986-1110 | Chaotic Maps — Henon & Arnold Cat Map (Image Scrambling) | archive | 일반 개념 | Textbook Henon map and Arnold cat map (matrix, inverse) with generic brute-force loops scored on the PNG header; nothing version- or challenge-specific. |

**`ctf-crypto/rsa-attacks-2.md`** (1020줄 → 223줄, 46 KB → 16 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 102-147 | Factoring n from Multiple of phi(n) (BearCatCTF 2026) | reduce | 풀이 기록 | 2026 challenge, but the body is the textbook factor-n-from-a-multiple-of-phi (Miller-Rabin square root) algorithm; keep the key insight with the leak condition. |
| 148-164 | RSA Signature Forgery via Multiplicative Homomorphism (MMA CTF 2015) | archive | 일반 개념 | Basic textbook RSA multiplicative-homomorphism signature forgery; nothing challenge-specific. |
| 165-191 | Weak RSA Key Generation via Base Representation (Sharif CTF 2016) | reduce | 풀이 기록 | Sharif CTF 2016 writeup; keep the prime structure p = kp*B + tp with its bounds and the three-step mixed-radix recovery. Code is an unfinished loop and the key insight is vague. |
| 192-227 | RSA with gcd(e, phi(n)) > 1 (CSAW 2015) | reduce | 풀이 기록 | CSAW 2015 writeup; keep the one-line technique (divide e by the gcd, then take the g-th root). Script is generic. |
| 228-262 | Batch GCD for Shared Prime Factoring (BSidesSF 2025) | reduce | 풀이 기록 | Batch GCD is textbook and the script is a naive product gcd; keep the patterned-prime Coppersmith note and the key insight (heading is linked from within the file). |
| 263-339 | Implicit Factoring via Shared LSB/MSB — Implicit Factoring (Implicit f | archive | 일반 개념 | Implicit factoring: both code blocks are placeholders returning None, and the stated threshold (t > 2*alpha*n, '>512 bits for balanced RSA-1024') contradicts May-Ritzenhofen (t > 2*bitlen(q), unbalanc |
| 340-359 | RSA Partial Key Recovery from dp dq qinv (0CTF 2016) | reduce | 풀이 기록 | 0CTF 2016 writeup; keep the Pattern line with p = (dp*e - 1)/k + 1 for k < e. Loop is generic. |
| 360-385 | RSA-CRT Fault Attack / Bit-Flip Recovery (CSAW CTF 2016) | reduce | 풀이 기록 | CSAW CTF 2016 writeup; keep the key insight that the faulty/valid signature ratio identifies the flipped bit of d. Code is generic and its bit bookkeeping is unreliable. |
| 386-409 | RSA Homomorphic Decryption Oracle Bypass (ECTF 2016) | reduce | 풀이 기록 | ECTF 2016 writeup of the basic blinding trick; keep one line so the SKILL.md-linked heading still states the technique. |
| 410-445 | RSA with Small Prime Factors and CRT Decomposition (Hack The Vote 2016 | reduce | 풀이 기록 | Hack The Vote 2016 writeup; keep the per-prime-power decrypt plus CRT statement. Script is generic. |
| 446-476 | RSA Timing Attack on Montgomery Reduction (DEF CON 2017) | reduce | 풀이 기록 | DEF CON 2017 writeup; keep the key insight on leaked extra-subtraction counts. Code is pseudo-code with undefined helpers. |
| 477-502 | Bleichenbacher Low-Exponent RSA Signature Forgery (Google CTF 2017) | reduce | 풀이 기록 | Google CTF 2017 writeup of Bleichenbacher 2006 e=3 forgery; keep the condition line with CVE-2006-4339. Cube-root script is generic. |
| 503-579 | Coppersmith Small Roots for Linearly Related Primes (Tokyo Westerns 20 | reduce | 풀이 기록 | Tokyo Westerns 2017 writeup; keep the delta < N^(1/4) bound and the q_approx safety-margin pitfall. The Python block is a brute-force toy that cannot handle X=2^512 and has broken indentation. |
| 597-598 | (절 내부) **References:** EasyCTF IV (2018) | archive | 풀이 기록 | References line only; the ROCA tool commands, prime structure and CVE stay. |
| 601-614 | RSA Signature Bypass with e=1 and Crafted Modulus (BackdoorCTF 2018) | reduce | 풀이 기록 | BackdoorCTF 2018 writeup; the Pattern line states the condition and the n = signature - PKCS1_pad(message) construction. |
| 615-665 | Dependent-Prime RSA: q = e^-1 mod p (TokyoWesterns CTF 4th 2018) | reduce | 풀이 기록 | TokyoWesterns 2018 writeup; the Pattern line carries the full derivation e*n = p*(k*p+1) with 0 < k < e. Quadratic-solving code follows directly. |
| 666-686 | RSA Three-Key Pairwise GCD Triangle (Trend Micro 2018) | archive | 일반 개념 | Three pairwise gcd calls; plain textbook shared-prime factoring. |
| 687-706 | RSA n = p^2*q Schmidt-Samoa Variant (ASIS Finals 2018) | reduce | 풀이 기록 | ASIS Finals 2018 writeup; keep the Pattern line (totient p*(p-1)*(q-1), reduce to mod q when gcd(e,phi) != 1). Code is challenge-specific without context. |
| 707-723 | Modulus Recovery via GCD of Encryption Residuals (X-MAS CTF 2018) | reduce | 풀이 기록 | X-MAS CTF 2018 writeup; the Pattern line states the hidden-modulus condition and the gcd(m^e - enc(m)) technique. |
| 724-738 | Textbook RSA Negation via encrypt(-1) (X-MAS CTF 2018) | reduce | 풀이 기록 | X-MAS CTF 2018 writeup; keep the one-line negation variant of the blacklist bypass. |
| 739-755 | Poly-Exponent RSA: GCD of p^p Combinations (ASIS Finals 2018) | archive | 일반 개념 | Reusable sentence is plain 'take the gcd of two multiples of the secret'; the snippet is unusable without the challenge definitions. |
| 756-782 | Biased LSB Oracle with Mode-of-Runs Recovery (CSAW CTF 2018) | reduce | 풀이 기록 | CSAW CTF 2018 writeup; the Pattern line states the noisy-oracle condition and per-byte mode voting across runs. |
| 783-863 | LSB Oracle Binary Search (Clean Parity Oracle) — LSB oracle binary-sea | archive | 일반 개념 | Textbook LSB parity-oracle binary search; the code is self-contradictory (unfinished comments, a malformed pow call). |
| 864-881 | Cube-Root Wraparound via AES-CTR Length Hint (hxp 2018) | reduce | 풀이 기록 | hxp 2018 writeup; the Pattern line carries the length hint, the inverse(2,n)^k rescale and the iroot(c + k*n) search. |
| 882-903 | RSA p = next_prime(2^k + small) Shared-Prime Batch GCD (ASIS Finals 20 | reduce | 풀이 기록 | ASIS Finals 2018 writeup; keep the low-entropy next_prime neighbourhood insight. Pairwise gcd loop is generic. |
| 904-920 | PNG Encryption Bounded by 512-bit Key → Trailer Replacement (ASIS Fina | reduce | 풀이 기록 | ASIS Finals 2018 writeup; keep the key-size-caps-affected-bytes insight. Snippet is pseudo-code. |
| 921-936 | Modulus Recovery via Plaintext Malleability (X-MAS 2018) | reduce | 풀이 기록 | X-MAS 2018 writeup; the Pattern line states N = 2m - (2m mod N). The snippet reduces by m1 and is wrong. |
| 937-952 | RSA CRT d_p NULL-Byte Overflow Primes Leak (P.W.N. CTF 2018) | reduce | 풀이 기록 | P.W.N. CTF 2018 writeup; keep the d_p = 0 condition and the three-line snippet holding the correct gcd(sig - 1, N) formula (the prose says gcd(sig, N)). |
| 953-970 | Textbook RSA Signature Blinding via Message Factoring (P.W.N. CTF 2018 | archive | 일반 개념 | Duplicate of the basic unpadded-RSA signature homomorphism trick. |
| 971-988 | Last-Byte Modulus Overwrite via strlen-1 Null Truncation (OTW Advent 2 | reduce | 풀이 기록 | OTW Advent 2018 writeup; the Pattern line states the strlen-1 underwrite into the last byte of N and that the corrupted modulus is factorable. |
| 989-1020 | CRC32 Collision Oracle + RSA Homomorphic Signature Forgery (BSidesSF 2 | reduce | 풀이 기록 | BSidesSF 2019 writeup; keep the key insight (factor the digest into CRC-sized pieces, realise each with crchack, multiply signatures). Script depends on challenge helpers. |

**`ctf-crypto/rsa-attacks.md`** (1282줄 → 234줄, 57 KB → 17 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 42-66 | Small Public Exponent (Cube Root) | archive | 일반 개념 | Textbook small-e integer root with a generic gmpy2.iroot script. |
| 67-97 | Common Modulus Attack | archive | 일반 개념 | Textbook common-modulus attack via Bezout coefficients. |
| 98-137 | Wiener's Attack (Small Private Exponent) | archive | 일반 개념 | Textbook Wiener continued-fraction attack; d < N^0.25 bound is common knowledge. |
| 138-211 | Boneh-Durfee Attack (Small Private Exponent beyond Wiener, d < N^0.292 | reduce | 일반 개념 | Keep the bound d < N^0.292, polynomial f(x,y)=(N+1+y)x+1 mod e, X/Y bounds and m/t/dimension tuning; the fpylll block is a stub that raises NotImplementedError and the Sage block calls a bivariate sma |
| 212-291 | Partial Key Exposure: Known Bits of d (MSB/LSB via Coppersmith) | reduce | 일반 개념 | Keep the d = known + 2^t*x formulation, k < e enumeration, lattice size and 2024/2025 references; both code blocks are placeholders with unfinished '???' arithmetic. |
| 292-318 | Pollard's p-1 Factorization | archive | 일반 개념 | Textbook Pollard p-1 with generic script. |
| 319-407 | Williams p+1 Factorization and ECM Chain | reduce | 일반 개념 | Williams p+1 and the p-1/p+1/ECM chain are standard; keep the one line with the triage order, GMP-ECM B1/curve sizing and the 2025 reference. Sage fallback computes an unreduced Lucas number and is un |
| 408-441 | Hastad's Broadcast Attack | archive | 일반 개념 | Textbook Hastad broadcast (CRT then integer root). |
| 442-555 | Hastad Broadcast Attack with Linear Padding -- Coppersmith (PlaidCTF 2 | reduce | 풀이 기록 | PlaidCTF 2017 writeup; keep the key insight stating the affine-padding condition and CRT-combined degree-e polynomial. The pure-Python block is a stub raising NotImplementedError; the Sage recipe is s |
| 556-686 | Stereotyped Coppersmith Attack (Single Modulus, Known Prefix) — Stereo | reduce | 일반 개념 | Stereotyped message attack is textbook; keep the line with the \|x\| < n^(1/e) bound and the Hastad-vs-stereotyped distinction. The 100-line inline hg_matrix duplicates advanced-math.md. |
| 687-749 | Small-CRT Attack: dp, dq < N^0.073 — Small CRT dp,dq (small CRT dp) | reduce | 일반 개념 | Keep the dp,dq < N^0.073 (improved N^0.122) bounds, bit sizes and triage rule; the fpylll block only prints a message and the Sage block uses a nonexistent bivariate small_roots. |
| 750-833 | Custom Totient Checklist: phi=(p^4-1)(q^4-1) and Variant Totients | reduce | 일반 개념 | Keep the two-case statement (n=p^k*q needs the real totient; a made-up phi that is a multiple of lambda(n) changes nothing, L3ak 2025). The audit_phi brute-force script and repeated key insight are ge |
| 836-900 | (절 내부) **Pattern:** Server decrypts RSA PKCS#1 v1.5 and leaks whether  | archive | 일반 개념 | Parent-section body: Bleichenbacher 1998 pattern text and skeleton code that returns the initial interval without narrowing; the kept key-insight line (901) carries the query count and oracle distinct |
| 905-995 | Franklin-Reiter Related Message Attack on RSA e=3 (N1CTF 2018) | reduce | 풀이 기록 | N1CTF 2018 writeup of textbook Franklin-Reiter; keep the one-line condition (heading is linked from SKILL.md). Polynomial GCD mod n code is generic. |
| 996-1059 | Coppersmith Attack on Linearly-Related RSA Primes (ASIS CTF 2018) | reduce | 풀이 기록 | ASIS CTF 2018 writeup; keep the q ~ k*p => q ~ sqrt(k*n) insight. The fpylll block is a stub, and the Sage small_roots(beta=0.5) recipe is repeated in the kept LACTF 2026 section. |
| 1060-1079 | RSA with Consecutive Primes (Fermat Factorization) | archive | 일반 개념 | Textbook Fermat / close-primes factoring. |
| 1080-1096 | Multi-Prime RSA | archive | 일반 개념 | Textbook multi-prime RSA: factor, totient, decrypt. |
| 1153-1241 | Manger's Attack on RSA-OAEP via Timing Oracle (HTB Early Bird) | reduce | 풀이 기록 | Keep the short-circuit timing-oracle condition, the exact three-step Manger formulas, the MGF1 OAEP decode recipe and detection notes; timing calibration and retry wrappers are generic. |

**`ctf-crypto/stream-ciphers.md`** (766줄 → 133줄, 33 KB → 10 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 27-29 | (절 내부) Linear Feedback Shift Registers generate keystreams from an ini | archive | 일반 개념 | Generic LFSR definition and detection hints |
| 31-118 | Berlekamp-Massey Algorithm | archive | 일반 개념 | Berlekamp-Massey over GF(2) plus Fibonacci stepping is textbook; Sage berlekamp_massey call is well known |
| 119-143 | Correlation Attack | archive | 일반 개념 | Siegenthaler-style correlation attack outline is textbook |
| 144-200 | Known-Plaintext on LFSR Keystream | archive | 일반 개념 | Solving LFSR taps from 2L keystream bits by GF(2) linear algebra is textbook |
| 219-305 | Galois LFSR Tap Recovery via Autocorrelation (BSidesSF 2026) | reduce | 풀이 기록 | 2026; key insight has the exact tap_mask = (state>>1)^next identity and the length test, code and header table follow directly from it |
| 306-326 | RC4 Second-Byte Bias Distinguisher (Hackover CTF 2015) | reduce | 풀이 기록 | 2015 writeup; keep the bias probability and sample-count line |
| 327-346 | XOR Consecutive Byte Correlation Attack (Defcamp 2015) | reduce | 풀이 기록 | 2015 writeup; one-line statement of consecutive-byte XOR cancelling key material |
| 347-374 | Fibonacci Stream Cipher Position-Shifting Oracle (EKOPARTY 2017) | reduce | 풀이 기록 | 2017 writeup; key insight states the controllable-position oracle condition |
| 375-416 | Z3 Constraint Solving for Custom Stream Ciphers (Tokyo Westerns 2017) | archive | 일반 개념 | Generic Z3 model of an additive recurrence; nothing beyond 'use Z3 with known prefix' |
| 417-445 | Keystream Recovery via Run-Length Encoding Collisions (Google CTF Qual | reduce | 풀이 기록 | 2018 writeup; key insight states the many-to-one post-processing hash-oracle leak |
| 446-485 | LFSR Filter Linear Annihilator Attack (Hack.lu 2018) | reduce | 풀이 기록 | 2018 writeup; pattern line states the low-degree annihilator condition; code is a comment skeleton |
| 486-501 | Hostname-as-XOR-Key Leaked via DNS Capture (SECCON 2018) | reduce | 풀이 기록 | 2018 writeup; keep the pcap/DNS key-leak lesson |
| 502-628 | RC4 Family — RC4 vs RC4A vs VMPC vs Spritz | reduce | 일반 개념 | Keep variant table, bias note and per-variant attack notes; RC4/RC4A reference code, simplified Spritz stub and Sage stub are generic or placeholders |
| 629-766 | eSTREAM Portfolio — Trivium / Grain / Mickey (Reduced-Round Z3) | reduce | 일반 개념 | Keep parameter table, Trivium tap equations, nonlinearity note, Grain init line and checklist; Z3/Grain/Mickey code is admitted placeholder (non-working) |

**`ctf-crypto/zkp-and-advanced.md`** (475줄 → 373줄, 21 KB → 18 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 32-40 | Graph 3-Coloring | archive | 도구 기본 사용법 | One-line networkx greedy_color call; basic tool usage. |
| 41-118 | Z3 SMT Solver Guide | archive | 일반 개념 | Generic Z3 tutorial (Solver/BitVec basics, BPF constraint example, bits-to-flag, when-to-use list). |
| 460-475 | Shamir Secret Sharing with Reused Polynomial Coefficients (PoliCTF 201 | reduce | 풀이 기록 | PoliCTF 2017 writeup; kept the Key insight line (reused coefficients cancel on share subtraction). |

### 3.2 ctf-web

archive 121건, reduce 167건, 옮긴 줄(빈 줄 제외) 4,760줄.

**`ctf-web/auth-and-access-2.md`** (82줄 → 27줄, 5 KB → 3 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 13-39 | std::unordered_set Bucket Collision Auth Bypass (Hackover 2018) | reduce | 풀이 기록 | Hackover 2018; pattern line carries the bucket-collision + MAX_LOOKUPS condition, rest is generic flood loop |
| 40-54 | nodeprep.prepare Homograph Username Collision (HCTF 2018) | reduce | 풀이 기록 | HCTF 2018; pattern line carries nodeprep.prepare and U+1D2C |
| 55-70 | SRP A=0, A=N Auth Bypass (OTW Advent 2018) | reduce | 풀이 기록 | OTW Advent 2018; textbook SRP zero-key, keep the one pattern line because SKILL.md routes to it |
| 71-82 | ArangoDB AQL MERGE Injection for Privilege Escalation (P.W.N. CTF 2018 | reduce | 풀이 기록 | P.W.N. CTF 2018; pattern line carries the exact AQL MERGE payload |

**`ctf-web/auth-and-access.md`** (1337줄 → 732줄, 59 KB → 36 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 41-80 | Modern Auth & Access Patterns (2025/2026) | archive | 일반 개념 | Generic prose on email canonicalization, WebAuthn challenge binding, cookie scope and WS revalidation; no payloads, versions or product facts |
| 81-92 | Password/Secret Inference from Public Data | reduce | 풀이 기록 | 0xClinic writeup; keep the pattern line and the national-ID field layout, drop the generic flow |
| 601-615 | Weak Signature/Hash Validation Bypass | archive | 일반 개념 | Truncated hash comparison is visible on any source read; nothing specific |
| 616-629 | Client-Side Access Gate Bypass | archive | 일반 개념 | Client-side JS gate bypass is textbook |
| 632-650 | Blind NoSQL with Binary Search | reduce | 일반 개념 | Generic $where binary-search loop; keep only the pitfall on why plain boolean injection fails |
| 651-656 | Cookie Manipulation | archive | 일반 개념 | Textbook cookie tampering one-liners |
| 657-681 | Public Admin Login Route Cookie Seeding (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026 but body is generic curl/ffuf; keep the pattern line |
| 682-687 | Host Header Bypass | archive | 일반 개념 | Textbook Host header spoof |
| 688-705 | Broken Auth: Always-True Hash Check (0xFun 2026) | reduce | 풀이 기록 | 0xFun 2026 but body is a trivial code-review bug; keep the pattern line |
| 706-754 | Affine Cipher OTP Brute-Force (UTCTF 2026) | reduce | 풀이 기록 | Affine keyspace 12x26 is textbook and the script generic; keep pattern and recognition lines |
| 755-793 | TOTP Recovery via PHP srand(time()) Seed Weakness (TUM CTF 2016) | reduce | 풀이 기록 | TUM CTF 2016 writeup; keep the key insight, drop the generic seed loop |
| 813-841 | Custom Linear MAC/Signature Forgery (Nullcon 2026) | reduce | 풀이 기록 | Nullcon 2026; keep pattern, attack steps and key insight, drop pseudo-code that calls undefined helpers |
| 842-848 | Hidden API Endpoints | reduce | 일반 개념 | JS-bundle endpoint hunting is already in SKILL.md; keep the authenticated-fuzzing / routes-outside-/api tip |
| 873-916 | Express.js Middleware Route Bypass via %2F (srdnlenCTF 2026) | reduce | 풀이 기록 | Keep the Express-vs-nginx %2F parser differential, key insight and detection; curl pair and vulnerable-pattern block repeat them |
| 917-943 | IDOR on Unauthenticated WIP Endpoints (srdnlenCTF 2026) | reduce | 풀이 기록 | Generic IDOR recon; keep the all-zero UUID hint and the key insight |
| 944-967 | HTTP TRACE Method Bypass (BYPASS CTF 2025) | archive | 일반 개념 | HTTP verb tampering is textbook and SKILL.md already says to try TRACE |
| 968-1003 | LLM/AI Chatbot Jailbreak (BYPASS CTF 2025) | reduce | 풀이 기록 | Standard jailbreak prompt list and generic loop; keep role-delimiter injection item and the session-rotation insight |
| 1004-1072 | LLM Jailbreak with Safety Model Category Gaps (UTCTF 2026) | reduce | 풀이 기록 | UTCTF 2026; keep pattern, extraction techniques, flag-format note, category analysis and key insight; drop the generic pwntools script |
| 1077-1120 | (절 내부) ```python | archive | 풀이 기록 | HITCON 2017 parent intro: pattern line 1075 stays; commented pseudo-script, normalization table and restated key insight go |
| 1122-1159 | Open Redirect Chains | archive | 일반 개념 | Open redirect bypass list and OAuth chaining are textbook |
| 1160-1211 | Subdomain Takeover | archive | 일반 개념 | Subdomain takeover procedure and can-i-take-over-xyz fingerprints are textbook |
| 1216-1260 | (절 내부) **Reconnaissance:** | archive | 풀이 기록 | 29c3 2012 parent intro: pattern line 1214 stays; generic recon commands and md5 session guess loop go |
| 1262-1304 | JA4/JA4H TLS and HTTP Fingerprint Matching (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026; keep pattern, attack approach, key insight, recognition and tool flags; drop JA4/JA4H definitions, generic header dict and References |
| 1305-1337 | Colon/Newline Injection in String-Separator Serialization (Evlz CTF 20 | reduce | 풀이 기록 | Evlz 2019 writeup; keep key insight and the trailing pointer to auth-and-access-2.md |

**`ctf-web/auth-infra.md`** (368줄 → 99줄, 17 KB → 5 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 21-69 | Modern OAuth/OIDC & Infra Additions (2025/2026) | archive | 일반 개념 | Generic and partly defensive prose on OAuth aliasing, redirect_uri, state/nonce, IdP tokens, callback binding; the one fact (not_configured_action: skip) is repeated in the kept IdP section |
| 70-129 | OAuth/OIDC Exploitation | archive | 일반 개념 | Textbook redirect_uri abuse, alg:none ID token and state CSRF |
| 130-165 | CORS Misconfiguration | archive | 일반 개념 | Textbook CORS origin reflection test and fetch exploit |
| 166-179 | Git History Credential Leakage (Barrier HTB) | archive | 도구 기본 사용법 | Basic git log -p -S usage |
| 180-192 | CI/CD Variable Credential Theft (Barrier HTB) | archive | 일반 개념 | CI/CD variable locations in GitLab/GitHub/Jenkins are common knowledge |
| 207-220 | SAML SSO Flow Automation (Barrier HTB) | reduce | 풀이 기록 | Generic SAML flow steps; keep the RelayState pitfall |
| 241-256 | Login Page Poisoning for Credential Harvesting (Watcher HTB) | reduce | 풀이 기록 | Generic PHP credential logger; keep the wait-for-automated-logins line |
| 292-309 | Base64 Decode Leniency and Parameter Override for Signature Bypass (BC | reduce | 풀이 기록 | BCTF 2016; first line states both parser quirks, the block is commentary |
| 310-368 | Hash Length Extension Attack (ASIS CTF 2017) | reduce | 풀이 기록 | Textbook length extension with standard hashpumpy/hash_extender usage; keep cross-link and key insight |

**`ctf-web/auth-jwt.md`** (224줄 → 81줄, 11 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 17-56 | Modern JWT/JWE Additions (2025/2026) | archive | 일반 개념 | Generic prose; JWE forgery and kid/jku/jwk are covered concretely elsewhere in the file, the rest is defensive advice |
| 57-59 | Algorithm None | archive | 일반 개념 | Textbook alg:none |
| 60-67 | Algorithm Confusion (RS256 to HS256) | archive | 일반 개념 | Textbook RS256-to-HS256 confusion |
| 74-87 | Unverified Signature (Crypto-Cat) | archive | 일반 개념 | Textbook unverified-signature payload swap |
| 88-107 | JWK Header Injection (Crypto-Cat) | archive | 일반 개념 | Textbook embedded-JWK forgery (PortSwigger lab level) |
| 108-123 | JKU Header Injection (Crypto-Cat) | archive | 일반 개념 | Textbook jku forgery |
| 124-141 | KID Path Traversal (Crypto-Cat) | reduce | 풀이 기록 | Textbook kid traversal; keep only the compact payload variants list |
| 196-224 | AES Cookie Length-Field Truncation + CRC32 Swap (DefCamp 2018) | reduce | 풀이 기록 | DefCamp 2018; pattern line carries cookie layout and truncation+CRC trick, script is challenge-specific |

**`ctf-web/client-side-advanced.md`** (784줄 → 254줄, 39 KB → 18 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 29-73 | Modern Browser Trust Boundary Additions (2025/2026) | archive | 일반 개념 | Generic postMessage/blob/OAuth state/open-redirect checklists; nothing specific despite the 2025/2026 label |
| 165-189 | Client-Side HMAC Bypass via Leaked JS Secret (Codegate 2013) | archive | 일반 개념 | Client-side signing secret in JS is textbook; key insight has nothing specific |
| 190-204 | Terminal Control Character Obfuscation (SECCON 2015) | reduce | 풀이 기록 | Keep the one-line backspace (0x08) hiding fact; socket script is generic |
| 205-233 | CSP Bypass via Cloud Function Whitelisted Domain (BSidesSF 2025) | reduce | 풀이 기록 | Keep the whitelisted cloud domains, steps, deploy command and key insight; the exfil function body is generic |
| 234-283 | CSP Nonce Bypass via base Tag Hijacking (BSidesSF 2026) | reduce | 풀이 기록 | Missing base-uri with nonce CSP is a textbook bypass; body obviously generic despite 2026; keep key insight |
| 284-324 | XSSI via JSONP Callback with Cloud Function Exfiltration (BSidesSF 202 | reduce | 풀이 기록 | JSONP/XSSI is textbook and the scripts are generic; keep the recognition line that states the chain |
| 338-359 | Cross-Origin XSS via Shared Parent Domain Cookie Injection (0CTF 2017) | reduce | 풀이 기록 | Keep key insight (parent-domain cookie XSS + iframe restores overridden XMLHttpRequest) |
| 360-413 | Chrome Unicode URL Normalization Bypass (RCTF 2017) | reduce | 풀이 기록 | Keep the concrete Unicode->ASCII mapping table and key insight; fuzz script and scenario are generic |
| 414-433 | XSS Dot-Filter Bypass via Decimal IP and Bracket Notation (33C3 CTF 20 | reduce | 풀이 기록 | Pattern line states all three dot-free techniques; example block repeats it |
| 434-487 | XSS via Referer Header Injection (Tokyo Westerns 2017) | reduce | 풀이 기록 | Keep key insight (Referer reflected into meta refresh; WebRTC ICE leaks internal IP); snippets are standard |
| 488-563 | Java hashCode() Collision for Auth Bypass (CSAW 2017) | reduce | 풀이 기록 | Java hashCode collisions are textbook; keep the condition line and the known collision pairs |
| 566-622 | (절 내부) **Pattern:** Define a custom `@font-face` per character with a  | archive | 풀이 기록 | Harekaze 2018 body: pattern line (duplicated by the kept key insight), CSS sample, generator and Flask logger are all generic; limitations and key insight stay |
| 639-704 | postMessage Null Origin Bypass via data URI Iframe (BackdoorCTF 2018) | reduce | 풀이 기록 | Keep key insight (data: URI / sandboxed iframe gives null origin); three near-identical exploit variants are generic |
| 705-724 | CSP Bypass via Attacker-Controlled Mime Type for Same-Origin Scripts ( | reduce | 풀이 기록 | Fact-dense (attacker-chosen Content-Type, jscript, two-request comment splice); only the References line goes |
| 725-745 | React Component State Extraction via __reactInternalInstance$ (RCTF 20 | reduce | 풀이 기록 | Fact-dense (__reactInternalInstance$ / __reactFiber$ paths per React version); only the References line goes |
| 746-784 | CloudFlare Cache Poisoning via .js Username + Stored Self-XSS (CONFide | reduce | 풀이 기록 | Keep pattern (self-XSS attribute payload + .js username) and key insight; script and References go |

**`ctf-web/client-side.md`** (572줄 → 223줄, 24 KB → 11 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 37-79 | Modern Browser & Client-Side Additions (2025/2026) | archive | 일반 개념 | Generic postMessage/opener/blob/trust-boundary advice with mitigations; no payload, version or condition despite the 2025/2026 label |
| 80-110 | XSS Payloads | archive | 일반 개념 | Textbook XSS payload list (alert, cookie fetch, case mixing, entities) |
| 111-117 | DOMPurify Bypass via Trusted Backend Routes | archive | 일반 개념 | Generic 'call the backend API directly to skip frontend sanitising' |
| 125-137 | Client-Side Path Traversal (CSPT) | reduce | 일반 개념 | CSPT explanation and sample fetch are textbook; keep the exploit URL and the first/last parameter-pollution condition |
| 146-169 | X-Forwarded-Host CDN Template Fetch Poisoning (CSAW 2018) | reduce | 풀이 기록 | CSAW 2018 writeup; keep the unkeyed-header list line, drop narrative, generic request script and References |
| 170-186 | Hidden DOM Elements | archive | 일반 개념 | Generic DOM query for hidden elements |
| 221-245 | DOM XSS via jQuery Hashchange (Crypto-Cat) | reduce | 풀이 기록 | PortSwigger/Crypto-Cat lab; keep the condition line and the iframe hashchange payload |
| 309-331 | CSS/JS Paywall Bypass | archive | 일반 개념 | Client-side overlay paywall: curl/view-source advice is obvious; body is generic despite the 2026 label |
| 332-388 | JPEG+HTML Polyglot XSS (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026 but body is a generic PIL polyglot script and SHA-256 PoW loop; keep pattern, ranked exfil methods (self-upload) and key insight |
| 401-434 | AngularJS 1.x Sandbox Escape via charAt/trim Override (Google CTF 2017 | reduce | 풀이 기록 | Keep the version-specific AngularJS sandbox escape payloads and key insight; drop step narrative and detection |
| 435-477 | Admin Bot javascript: URL Scheme Bypass (DiceCTF 2026) | reduce | 풀이 기록 | DiceCTF 2026 but body is generic (new URL() accepts javascript:); keep pattern, CSP/SRI note and key insight; drop challenge curl and fix |
| 478-559 | XS-Leak via Image Load Timing + GraphQL CSRF (HTB GrandMonty) | reduce | 풀이 기록 | HTB writeup; keep the key insight (GraphQL GET + image onerror timing as SLEEP oracle from localhost bot); scripts are generic timing/extraction loops |
| 560-572 | jQuery `$(location.hash)` CSS Selector Timing Leak (hxp 2018) | reduce | 풀이 기록 | Fact-dense (nested :has() selector timing payload and thresholds); only the References line goes |

**`ctf-web/cves.md`** (408줄 → 359줄, 21 KB → 19 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 301-330 | CVE-2012-0053: Apache HttpOnly Cookie Leak via 400 Bad Request (RC3 CT | reduce | 풀이 기록 | Classic 2012 CVE; key insight carries version boundary and behaviour; XHR script is generic |
| 331-361 | CVE-2014-9735: WordPress RevSlider Upload + MySQL load_file() SSH Pivo | reduce | 풀이 기록 | Keep affected version, release_log.txt fingerprint and key insight (module names, load_file pivot); challenge-specific shell transcript and References go |

**`ctf-web/field-notes.md`** (642줄 → 464줄, 43 KB → 34 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 74-85 | Reconnaissance | reduce | 일반 개념 | Generic recon checklist; keep the 404-asset-with-data note and the feroxbuster socks5h onion invocation |
| 86-103 | SQL Injection Quick Reference | reduce | 일반 개념 | Classic payload list is textbook; keep the one-line filter/WAF specifics and routing to sql-injection.md / server-side-exec*.md |
| 104-118 | XSS Quick Reference | reduce | 일반 개념 | Basic XSS payloads are textbook; keep the dot-filter, parent-domain cookie and AngularJS charAt/trim specifics |
| 123-141 | Path Traversal / LFI Quick Reference | reduce | 일반 개념 | Basic traversal encodings are textbook; keep 8.3 short names, parse_url @ / double-@ discrepancy, /dev/fd trick, os.path.join footgun |
| 142-155 | JWT Quick Reference | archive | 일반 개념 | Standard JWT attack checklist (alg none, RS256->HS256, jwk/jku/kid); detail lives in auth-jwt.md |
| 156-176 | SSTI Quick Reference | reduce | 일반 개념 | Standard Jinja2/EJS/Mako/Twig payloads are textbook (and the Twig-vs-Jinja2 7*'7' note is stated backwards); keep the 2026 quote-filter and ERB Sequel::DATABASES lines |
| 183-195 | SSRF Quick Reference | reduce | 일반 개념 | Loopback alias list is textbook; keep rebinder URL, Host-header SSRF and ES Groovy pre-5.0 notes |
| 196-208 | Command Injection Quick Reference | reduce | 일반 개념 | Separator list is textbook; keep brace-expansion and 2026 git newline-injection lines |
| 209-220 | XXE Quick Reference | reduce | 일반 개념 | Basic XXE and php://filter entity are textbook; keep DOCX [Content_Types].xml vector |
| 221-226 | PHP Type Juggling Quick Reference | archive | 일반 개념 | PHP loose comparison / magic hash / strcmp array is textbook |
| 227-232 | PHP File Inclusion / LFI Quick Reference | archive | 일반 개념 | php://filter base64 source leak and null-byte truncation are textbook |
| 249-252 | Java Deserialization | archive | 일반 개념 | ysoserial basics are textbook |
| 253-256 | Python Pickle Deserialization | archive | 일반 개념 | pickle __reduce__ RCE is textbook |
| 257-260 | Race Conditions (Time-of-Check to Time-of-Use) | archive | 일반 개념 | Generic TOCTOU race description |
| 448-451 | Apache mod_status Information Disclosure | archive | 일반 개념 | /server-status disclosure is textbook; one generic line |
| 452-455 | Open Redirect Chains | archive | 일반 개념 | Generic open-redirect + OAuth token theft line |
| 456-461 | Subdomain Takeover | archive | 일반 개념 | Generic dangling-CNAME takeover line; trailing pointer duplicates SKILL.md routing |
| 483-486 | Flask/Werkzeug Debug Mode | archive | 일반 개념 | Generic Werkzeug PIN / session-forge pointer with no specifics |
| 487-490 | XXE with External DTD Filter Bypass | archive | 일반 개념 | External DTD XXE is textbook; pointer only |
| 491-494 | JSFuck Decoding | archive | 일반 개념 | JSFuck decoding by dropping the final call and toString is well known |
| 507-510 | HTTP Request Smuggling via Cache Proxy | archive | 일반 개념 | Vague one-line pointer with no payload or condition |
| 511-514 | Path Traversal: URL-Encoded Slash Bypass | archive | 일반 개념 | %2f route-matching bypass is common knowledge; pointer only |
| 527-530 | ZIP Upload with PHP Webshell | archive | 일반 개념 | Zip containing .php extracted to webroot is textbook despite the 2026 source |
| 539-542 | CSS/JS Paywall Bypass | archive | 일반 개념 | View-source bypass of a CSS overlay is trivial |
| 555-558 | HTTP TRACE Method Bypass | archive | 일반 개념 | HTTP verb tampering is textbook despite the 2025 source |
| 559-562 | LLM/AI Chatbot Jailbreak | archive | 일반 개념 | Generic chatbot jailbreak advice with no specifics |
| 603-606 | Client-Side HMAC Bypass via Leaked JS Secret (Codegate 2013) | archive | 일반 개념 | Hardcoded client-side secret extraction is textbook |

**`ctf-web/node-and-prototype.md`** (200줄 → 133줄, 7 KB → 5 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 20-41 | Prototype Pollution Basics | archive | 일반 개념 | Textbook prototype pollution intro and vectors; library list is repeated in kept sections |
| 103-109 | CommonJS Escape | archive | 일반 개념 | Textbook constructor.constructor -> mainModule.require escape |
| 115-155 | Full Chain: Prototype Pollution to VM Escape RCE (4llD4y) | reduce | 풀이 기록 | Keep the three-step architecture; the script only recombines the flatnest payload and spawn_sync escape kept above |

**`ctf-web/pat-reference.md`** (294줄 → 57줄, 13 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 9-18 | How to use this index | archive | 일반 개념 | Prose about local vs bulk payloads; nothing an agent needs beyond the category map |
| 42-143 | Exemplar payloads (offline-safe, attributed) | archive | 일반 개념 | Two or three textbook payloads per class (OR 1=1, alert(1), {{7*7}}, ../etc/passwd); directory names are in the category map (except CRLF Injection/) |
| 144-184 | Search recipes (bulk PAT) | reduce | 도구 기본 사용법 | Plain grep -R examples are basic usage; keep the list of per-category Intruder/ wordlist folders |
| 185-197 | Relationship to local technique files | archive | 일반 개념 | Generic prose/table on when to use local notes vs PAT |
| 205-246 | Installation | archive | 도구 기본 사용법 | Install / update / symlink instructions; tools are preinstalled |
| 247-283 | Usage from agent (lazy on-demand clone) | reduce | 도구 기본 사용법 | Keep only the two-line on-demand clone at the expected path (PAT was absent at both paths on this machine); fallback script and grep/Glob examples are basic |
| 284-289 | License & attribution | archive | 일반 개념 | Licence paragraph duplicates the attribution in the intro blockquote |
| 290-294 | Cross-references | archive | 일반 개념 | Back-reference list, meta only |

**`ctf-web/python-requests.md`** (492줄 → 188줄, 20 KB → 8 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 7-17 | 1. When to Use — Intruder vs Repeater Workflow | archive | 일반 개념 | Repeater-vs-Intruder prose and table; generic workflow advice |
| 18-37 | 2. Setup — Session Scaffold, Proxy, Verify | archive | 도구 기본 사용법 | Plain requests.Session scaffold; proxy/verify lines are repeated in section 11 which stays |
| 38-62 | 3. Intruder — Sync Baseline (Correct Before Fast) | archive | 도구 기본 사용법 | Straightforward sequential fuzz loop a model writes unaided |
| 63-92 | 4. Intruder — ThreadPoolExecutor (30 Workers, Per-Thread Session) | reduce | 도구 기본 사용법 | Generic ThreadPoolExecutor loop; keep the Session-not-thread-safe pitfall line |
| 152-241 | 7. Generator/Yield Feeds — wordlist_stream, pat_stream, blind_sqli, di | reduce | 도구 기본 사용법 | Generic yield/zip/product generators (pat_stream duplicates load_pat, also in scripts/async_fuzz.py); keep the summary line on streaming and attack-type mapping |
| 295-324 | 9. Grep — Match / Extract / Payloads Helpers | archive | 도구 기본 사용법 | Trivial re.findall / re.search / count wrappers |
| 388-416 | 12. Collaborator vs Interactsh Fallback Poll | archive | 도구 기본 사용법 | Placeholder Collaborator/Interactsh polling with made-up poll URLs; no real API facts |
| 417-446 | 13. Rate-Limit / Backoff & Error Handling (Retries) | archive | 도구 기본 사용법 | Second 429/Retry-After backoff helper; duplicates section 10 which stays |
| 447-492 | 14. Proxy, Redirects, Timeouts & Putting It Together | archive | 도구 기본 사용법 | End-to-end demo re-implementing the earlier helpers inline; proxy settings stay in section 11 |

**`ctf-web/server-side-2.md`** (337줄 → 127줄, 15 KB → 7 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 30-36 | Basic XXE | archive | 일반 개념 | Basic file:// XXE is textbook. |
| 45-77 | XXE via DOCX/Office XML Upload (School CTF 2016) | reduce | 풀이 기록 | School CTF 2016 DOCX XXE; kept key insight ([Content_Types].xml injection point), unzip/zip walkthrough is generic. |
| 78-97 | SVG XXE via svglib to PNG Pipeline (P.W.N. CTF 2018) | reduce | 풀이 기록 | P.W.N. CTF 2018 SVG-to-PNG XXE; kept key insight (entity rendered into pixels), SVG payload is standard. |
| 98-111 | XML Injection via X-Forwarded-For Header (Pwn2Win 2016) | reduce | 풀이 기록 | Pwn2Win 2016 XML injection via header; kept key insight (first-match duplicate tag). |
| 112-135 | PHP Variable Variables ($$var) Abuse (bugs_bunny 2017) | reduce | 풀이 기록 | bugs_bunny 2017 $$key = $$value aliasing; kept key insight. |
| 136-169 | PHP uniqid() Predictable Filename (EKOPARTY 2017) | reduce | 풀이 기록 | EKOPARTY 2017 uniqid(); kept the fact line (first 8 hex = unix seconds), brute-force loop is generic. |
| 170-199 | Sequential Regex Replacement Bypass (Tokyo Westerns 2017) | archive | 일반 개념 | Nested-keyword bypass of sequential/single-pass replacement is textbook and the example is muddled. |
| 202-208 | Newline Bypass | archive | 일반 개념 | %0a newline as command separator is textbook (also covered by the kept BSidesSF 2026 section). |
| 209-212 | Incomplete Blocklist Bypass | archive | 일반 개념 | Alternative file readers and ; ` $() separators are textbook. |
| 213-229 | Sendmail Parameter Injection via CGI (SECCON 2015) | reduce | 풀이 기록 | SECCON 2015 sendmail injection; kept the exact ' -bp\|cmd # payloads and the line explaining -bp, dropped the vulnerable-code restatement. |
| 290-305 | Introspection and Schema Discovery | archive | 일반 개념 | Standard GraphQL introspection queries. |
| 306-320 | Query Batching and Aliasing for Rate Limit Bypass | archive | 일반 개념 | Alias/array batching for rate-limit bypass is standard GraphQL technique. |
| 321-337 | String Interpolation Injection | reduce | 일반 개념 | Generic string-interpolation injection example; kept the key insight summarising the three surfaces and the file footer link. |

**`ctf-web/server-side-advanced-2.md`** (559줄 → 297줄, 26 KB → 14 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 143-164 | SQLite File Path Traversal to Bypass String Equality (Codegate 2013) | archive | 일반 개념 | String-equality check bypassed by /../ in a path is textbook; nothing version-specific |
| 185-206 | Base64-Encoded Path Traversal (Sharif CTF 2016) | archive | 일반 개념 | Base64-encoding a traversal payload is trivial |
| 207-233 | Windows 8.3 Short Filename Path Traversal Bypass (Tokyo Westerns 2016) | reduce | 풀이 기록 | Keep one-line 8.3 short-name bypass statement; generation rules are known |
| 234-258 | URL parse_url() @ Symbol Bypass (EKOPARTY CTF 2016) | archive | 일반 개념 | Single-@ userinfo confusion is textbook (and the kept 33C3 double-@ line covers the parser differential) |
| 259-312 | PHP zip:// Wrapper LFI via PNG/ZIP Polyglot (PlaidCTF 2016) | reduce | 풀이 기록 | Keep zip://...%23s include form and key insight (PNG palette as ZIP carrier); script is a placeholder skeleton |
| 313-348 | XSS to SSTI Chain via Flask Error Pages (SECUINSIDE 2016) | reduce | 풀이 기록 | Keep key insight (config.from_object loads arbitrary module into config; localhost-only error page via XSS) |
| 349-372 | INSERT INTO Dual-Field SQLi Column Shift (CyberSecurityRumble 2016) | reduce | 풀이 기록 | Keep key insight (open concat( in length-limited field, close in unlimited field) |
| 373-397 | Session Cookie Forgery via Timestamp-Seeded PRNG (CyberSecurityRumble  | archive | 일반 개념 | Timestamp-seeded PRNG session token prediction is textbook |
| 398-420 | SSRF via parse_url/curl URL Parsing Discrepancy (33C3 CTF 2016) | reduce | 풀이 기록 | Pattern line carries the exact double-@ URL and the parse_url vs curl behaviour; rest repeats it |
| 421-441 | LaTeX RCE via mpost Restricted write18 Bypass (33C3 CTF 2016) | reduce | 풀이 기록 | Keep pattern and exact mpost -tex payload; key insight repeats the pattern |
| 488-491 | (절 내부) **Detection:** SSRF vulnerability + internal service on port 92 | archive | 풀이 기록 | ES detection/key-insight lines repeat the pattern line; payload blocks (sandbox-bypass script, source= GET form) stay |
| 494-559 | Rogue MySQL Server LOAD DATA LOCAL File Read (VolgaCTF 2018) | reduce | 풀이 기록 | Keep pattern and the rogue-server script with exact greeting/OK/file-request packet bytes; how-it-works, file list and insight are textbook |

**`ctf-web/server-side-advanced-3.md`** (125줄 → 54줄, 7 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 17-38 | WAV Polyglot Upload Bypass via .wave Extension (PlaidCTF 2018) | reduce | 풀이 기록 | Keep pattern (.wave has no Apache MIME mapping, script-src self) and the RIFF=1/* polyglot layout |
| 39-55 | Multi-Slash URL Parser `path.startswith` Bypass (CSAW 2018 Finals) | reduce | 풀이 기록 | Keep key insight with the permutations to test |
| 56-75 | Xalan XSLT math:random() Seed Guess (35C3 2018) | reduce | 풀이 기록 | Keep pattern (Xalan math:random = srand(time), 3-seed brute force); C loop is generic |
| 76-94 | SoapClient _user_agent CRLF Method Smuggling (35C3 2018) | reduce | 풀이 기록 | Fact-dense: SoapClient user_agent CRLF smuggling string and _user_agent/_cookies gadgets; only References line goes |
| 95-108 | `gopher://` No-Host URL Scheme Bypass (35C3 2018) | reduce | 풀이 기록 | Keep pattern (scheme check skipped when host empty) and gopher:/// example; insight repeats it |
| 109-125 | SSRF Credential Leak via Attacker-Specified Outbound URL (ASIS Finals  | archive | 일반 개념 | Server attaching Basic credentials to attacker-chosen URL is textbook |

**`ctf-web/server-side-advanced-4.md`** (480줄 → 276줄, 22 KB → 14 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 61-100 | MongoDB Regex Injection / $where Blind Oracle (Nullcon 2026) | reduce | 풀이 기록 | 2026 section: keep regex-breakout payload and detection probes; binary-search extraction loop is generic |
| 121-140 | ZIP Upload with PHP Webshell (Nullcon 2026) | archive | 일반 개념 | ZIP upload extracted into webroot with a PHP shell is textbook; variants are standard upload-bypass list |
| 141-156 | basename() Bypass for Hidden Files (Nullcon 2026) | reduce | 풀이 기록 | Keep key insight (basename() does not block dotfiles/backup files); curl demo is challenge narrative |
| 157-198 | wget CRLF Injection for SSRF-to-SMTP (SECCON 2017) | reduce | 풀이 기록 | Keep version boundary (wget < 1.17.1) and exact CRLF URL with port-at-end pitfall; script and insight repeat it |
| 199-261 | Gopher SSRF to MySQL Blind SQLi (34C3 CTF 2017, AceBear 2018) | reduce | 풀이 기록 | Keep key insight (replay captured auth+query packets via gopher, passwordless account, double-encode); script has truncated auth packet and a generic blind loop |
| 355-373 | Step 5 — Post-RCE enumeration | archive | 일반 개념 | Post-RCE Node enumeration one-liners are generic |
| 374-395 | Step 6 — Lateral movement to internal services | reduce | 풀이 기록 | Keep section-level key insight, chain summary and detection lines that live under this heading; nc lateral-movement snippet is generic |
| 396-426 | AMQP/TLS Interception via sslsplit + arpspoof (TAMUctf 2019) | reduce | 풀이 기록 | Keep arpspoof/iptables/sslsplit command line, mitmproxy raw-TCP patch and key insight; narrative pattern and References go |
| 427-446 | CairoSVG XXE via Oversized width= (BSidesSF 2019) | reduce | 풀이 기록 | Keep CairoSVG entity-in-<text> behaviour, width bound (~20000, max ~34000) and SVG payload; narrative and repeat insight go |
| 447-480 | Bazaar (.bzr) Repository Reconstruction via bzr check Loop (STEM CTF 2 | reduce | 풀이 기록 | Keep pattern and reconstruction script (exact .bzr paths, index extensions, bzr check loop); insight and References go |

**`ctf-web/server-side-advanced.md`** (378줄 → 179줄, 16 KB → 9 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 80-94 | Zip Symlink Path Traversal (UTCTF 2024) | archive | 일반 개념 | Zip symlink upload (zip -y) is textbook; nothing specific beyond the standard trick |
| 100-102 | Double URL Encoding | archive | 일반 개념 | Double URL encoding is textbook |
| 103-107 | Python os.path.join | archive | 일반 개념 | os.path.join absolute-path behaviour is textbook |
| 108-162 | Nginx Alias Traversal to Leak .env (VolgaCTF 2018) | reduce | 풀이 기록 | Keep the location/alias trailing-slash condition line; configs, requests script and path checklist are derivable |
| 163-201 | Unicode Homoglyph Path Traversal U+2E2E (CSAW 2017) | reduce | 풀이 기록 | Keep U+2E2E pattern line with exact bytes and the homoglyph table; curl/requests demos and generic insight go |
| 202-249 | Ruby Regexp.escape Multibyte Character Bypass (Square CTF 2017) | reduce | 풀이 기록 | Keep pattern line (0xBF 0x5C GBK lead byte eats Regexp.escape backslash); long commented walk-through repeats it |
| 250-284 | /dev/fd Symlink to Bypass /proc Filter (Google CTF 2017) | reduce | 풀이 기록 | Keep key insight (/dev/fd -> /proc/self/fd, ../ pivot, /dev/stdin etc.); curl lists are derivable |
| 285-334 | Flask/Werkzeug Debug Mode Exploitation | reduce | 풀이 기록 | 2026 section: keep Werkzeug console PIN/cookie computation and gopher console request (exact salts/params); flask-unsign basics are generic tool usage |

**`ctf-web/server-side-deser.md`** (443줄 → 57줄, 22 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 21-60 | Java Deserialization (ysoserial) | archive | 일반 개념 | What Java deserialization is plus basic ysoserial invocation and chain names without conditions: textbook |
| 61-100 | Python Pickle Deserialization | archive | 일반 개념 | Basic pickle __reduce__ RCE and generic restricted-unpickler notes: textbook |
| 101-144 | Race Conditions (Time-of-Check to Time-of-Use) | archive | 일반 개념 | Generic race-condition explanation and asyncio/parallel loop: textbook |
| 145-169 | Pickle Chaining via STOP Opcode Stripping (VolgaCTF 2013) | reduce | 풀이 기록 | Keep key insight (strip STOP to chain pickles; dup2 socket fd before os.system) |
| 170-189 | Java XMLDecoder Deserialization RCE (HackIM 2016) | archive | 일반 개념 | XMLDecoder Runtime.exec XML payload is textbook |
| 190-254 | .NET JSON TypeNameHandling Deserialization (DefCamp 2017) | reduce | 풀이 기록 | Keep key insight ($type can target app-specific classes, ysoserial.net); ObjectDataProvider payload and basic ysoserial.net usage are textbook |
| 259-272 | (절 내부) ```php | archive | 풀이 기록 | Payload snippet and step-by-step are derivable from the kept pattern (257) and key insight (273) lines |
| 277-330 | PHP SoapClient CRLF SSRF via __call() Deserialization (N1CTF 2018) | reduce | 풀이 기록 | Keep pattern and the exact CRLF uri smuggling string; python wrapper duplicates it, rest is explanation |
| 331-367 | Java TiedMapEntry + LazyMap + Reflection HashMap Patch (Trend Micro 20 | reduce | 풀이 기록 | Keep chain composition (pattern) and the LazyMap-resolves-on-put pitfall with reflection fix (key insight) |
| 368-389 | Werkzeug SecureCookie Pickle RCE after SECRET_KEY Leak (CSAW 2018 Fina | reduce | 풀이 기록 | Keep pattern (werkzeug.contrib.securecookie pickles; SECRET_KEY leak -> RCE); payload is basic __reduce__ |
| 390-414 | PHP unserialize + Double URL Encoding curl LFI (FireShell CTF 2019) | reduce | 풀이 기록 | Keep key insight incl. s:<len> must match byte count after first URL decode |
| 415-443 | Python Pickle RCE Wrapped in ROT13(Base64) (TAMUctf 2019) | archive | 일반 개념 | Obfuscation wrapper around pickle (rot13/base64) is trivial |

**`ctf-web/server-side-exec-2.md`** (800줄 → 223줄, 39 KB → 17 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 39-63 | SQLi Keyword Fragmentation Bypass (SecuInside 2013) | reduce | 풀이 기록 | SecuInside 2013; nested-keyword bypass is textbook, kept the one line with the cross-keyword variant (unload_fileon). |
| 64-75 | SQL WHERE Bypass via ORDER BY CASE (Sharif CTF 2016) | reduce | 풀이 기록 | Sharif CTF 2016; kept key insight (ORDER BY CASE as a filter substitute). |
| 76-96 | SQL Injection via DNS Records (PlaidCTF 2014) | reduce | 풀이 기록 | PlaidCTF 2014; kept key insight (PTR/TXT records as SQLi channel). |
| 129-134 | Pickle Chaining via STOP Opcode Stripping (VolgaCTF 2013) | archive | 일반 개념 | Stub duplicating server-side-deser.md; the file intro already points there. |
| 135-140 | Java Deserialization (ysoserial) | archive | 일반 개념 | Stub duplicating server-side-deser.md; textbook ysoserial pointer. |
| 141-146 | Python Pickle Deserialization | archive | 일반 개념 | Stub duplicating server-side-deser.md; textbook pickle __reduce__. |
| 147-154 | Race Conditions (Time-of-Check to Time-of-Use) | archive | 일반 개념 | Stub duplicating server-side-deser.md; textbook race-condition summary. |
| 155-216 | PHP7 OPcache Binary Webshell + LD_PRELOAD disable_functions Bypass (AL | reduce | 풀이 기록 | ALICTF 2016; kept OPcache file_cache path layout, system_id patch offsets, DUMPFILE payload, the putenv+mail LD_PRELOAD statement and key insight; dropped the standard geteuid-hook C and PHP boilerpla |
| 217-232 | Wget GET Parameter Filename Trick for PHP Shell Upload (SECUINSIDE 201 | reduce | 풀이 기록 | SECUINSIDE 2016; kept the %3f access line and key insight (wget keeps query in filename vs parse_url path check). |
| 233-248 | Tar Filename Command Injection (CyberSecurityRumble 2016) | archive | 일반 개념 | Shell metacharacters in archive filenames is plain command injection. |
| 253-324 | (절 내부) **Step 1: Create PNG/PHP polyglot** | archive | 일반 개념 | 2026 section but the body is obviously generic (append PHP after IEND, double-extension list, PHP file-function cheat sheet); pattern, key insight, when-to-recognize and reference lines stay. |
| 333-407 | PHP BMP Pixel Webshell with Filename Truncation (Nuit du Hack CTF 2018 | reduce | 풀이 기록 | Nuit du Hack 2018; pattern line has the truncation arithmetic ('A'*46+'.php.JPG' at a 50-char limit) and BMP pixel idea, script is generic. |
| 408-441 | Editor Backup File Source Disclosure (h4ckc0n 2017) | archive | 일반 개념 | Editor backup/swap file names and vim -r are textbook recon. |
| 442-477 | date -f Arbitrary File Read (Can-CWIC 2017) | reduce | 풀이 기록 | Can-CWIC 2017; kept key insight (GNU date -f leaks file lines through error messages). |
| 478-509 | Apache mod_rewrite PATH_INFO Bypass (EKOPARTY 2017) | reduce | 풀이 기록 | EKOPARTY 2017; kept key insight (/index.php/path PATH_INFO vs RewriteRule ordering). |
| 510-549 | PHP ReDoS to Skip Code Execution (CODE BLUE 2017) | reduce | 풀이 기록 | CODE BLUE 2017; kept key insight (preg_match returns false on backtrack blowup, gated side effects skipped). |
| 550-622 | Custom Serializer Integer Overflow 256 to 0 Length (Codegate 2018) | reduce | 풀이 기록 | Codegate 2018; pattern line states the 1-byte length wrap 256->0 and field spill, exploit script and helper are generic. |
| 623-644 | Unanchored Regex Command Injection (picoCTF 2018) | archive | 일반 개념 | Missing $ anchor plus ;cmd is textbook. |
| 645-663 | Jinja2 SSTI via globals.__self__.exec() String Concat Bypass (InCTF 20 | reduce | 풀이 기록 | InCTF 2018; filter-specific payloads and key insight stay, only the References line goes. |
| 664-687 | web.py reparam() eval + __subclasses__ with Blanked Builtins (HITCON 2 | reduce | 풀이 기록 | HITCON 2018; web.py reparam sink and payload stay, only the References line goes. |
| 688-719 | Redis Lua Injection via redis.call() (HumanCTF 2018) | reduce | 풀이 기록 | HumanCTF 2018; kept pattern and the exact breakout payload, dropped vulnerable-code restatement, requests script and hardening advice. |
| 720-734 | PHP create_function String Interpolation RCE (FireShell 2019) | reduce | 풀이 기록 | FireShell 2019; pattern line holds the create_function sink and payload. |
| 735-751 | php://input + NULL Byte + ~Bitwise base64 Filter Bypass (DefCamp 2018) | reduce | 풀이 기록 | DefCamp 2018; exact %00 + php://input + ~ payload stays, only the References line goes. |
| 752-766 | EXIF ImageDescription Shell Injection via exiftool (OTW Advent 2018) | reduce | 풀이 기록 | OTW Advent 2018; kept key insight (metadata fields as shell injection vector). |
| 767-783 | .phar Extension Bypass for PHP Upload Blacklists (35C3 2018) | reduce | 풀이 기록 | 35C3 2018; kept the PHP handler extension list. |
| 784-800 | vsftpd 2.3.4 Smiley-Face Backdoor (P.W.N. CTF 2018) | reduce | 풀이 기록 | vsftpd 2.3.4 :) backdoor on port 6200 is textbook; kept the one line naming the backdoored-release set and the file footer link. |

**`ctf-web/server-side-exec.md`** (457줄 → 272줄, 21 KB → 15 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 41-47 | instance_eval Breakout | archive | 일반 개념 | Quote-and-comment breakout of an eval'd template is generic injection. |
| 56-65 | Exfiltration | reduce | 일반 개념 | Exfil snippet is challenge-specific boilerplate; kept the key-insight line for the Ruby section. |
| 66-89 | Ruby ObjectSpace Memory Scanning for Flag Extraction (Tokyo Westerns 2 | reduce | 풀이 기록 | Tokyo Westerns 2016; kept key insight (ObjectSpace.each_object(String) heap scan), send/method tricks are standard Ruby. |
| 90-100 | Perl open() RCE | archive | 일반 개념 | Perl 2-arg open() pipe RCE is textbook. |
| 147-169 | PHP preg_replace /e Modifier RCE (PlaidCTF 2014) | reduce | 풀이 기록 | PlaidCTF 2014 preg_replace /e; kept key insight with PHP 5.5/7.0 version boundary, rest is textbook. |
| 170-201 | PHP Backtick Eval Under Character Limit (EasyCTF 2017) | reduce | 풀이 기록 | EasyCTF 2017 length-limited eval; kept the short-payload block and key insight, dropped the redundant (and inconsistent) character-count table. |
| 263-267 | .htaccess Upload Bypass | archive | 일반 개념 | .htaccess AddType upload is textbook. |
| 268-271 | PHP Log Poisoning | archive | 일반 개념 | User-Agent log poisoning + LFI is textbook. |
| 284-288 | ZipSlip + SQLi | archive | 일반 개념 | One vague line with no specifics. |
| 289-298 | PHP Deserialization from Cookies | archive | 일반 개념 | PHP unserialize cookie tampering is textbook. |
| 299-318 | PHP extract() / register_globals Variable Overwrite (SecuInside 2013) | reduce | 풀이 기록 | SecuInside 2013 extract(); kept key insight (overwrite DB connection params to attacker MySQL). |
| 319-339 | XPath Blind Injection (BaltCTF 2013) | reduce | 풀이 기록 | BaltCTF 2013 XPath blind injection; kept key insight, extraction loop is generic. |
| 340-350 | API Filter/Query Parameter Injection | archive | 일반 개념 | Adding extra fields to a JSON filter is generic parameter tampering, example is challenge-specific. |
| 351-362 | HTTP Response Header Data Hiding | archive | 일반 개념 | Check response headers with curl -I is basic recon. |
| 363-372 | WebSocket Mass Assignment | archive | 일반 개념 | Mass assignment via extra JSON fields is textbook. |
| 413-433 | PHP eval() Function-Regex Bypass via current(getallheaders()) (RCTF 20 | reduce | 풀이 기록 | RCTF 2018; body is the exact (?R) regex and current(getallheaders()) bypass, only the References line goes. |
| 434-457 | Python f-string Format Injection Blind Extraction (Meepwn CTF Quals 20 | reduce | 풀이 기록 | Meepwn 2018; kept pattern, the {FLAG>'c' or 14:x} oracle block, key insight and the file footer link; dropped filler sentence and reference. |

**`ctf-web/server-side.md`** (630줄 → 265줄, 30 KB → 16 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 36-81 | PHP Type Juggling | reduce | 일반 개념 | Loose-comparison table, JSON 0 and strcmp[] bypass are textbook; kept the magic-hash values and the one-line checklist. |
| 82-121 | PHP File Inclusion / php://filter | reduce | 일반 개념 | Basic LFI, php://filter base64 read and common LFI targets are textbook; kept the filter-chain RCE stub that field-notes links to. |
| 128-165 | Python str.format() Attribute Traversal (PlaidCTF 2017) | reduce | 풀이 기록 | PlaidCTF 2017 writeup of str.format attribute traversal; kept the key-insight line, payload listing is standard. |
| 218-235 | Mako SSTI | reduce | 일반 개념 | Mako runs plain Python in ${} / <% %>; kept the key-insight line, payloads are what any model writes. |
| 256-306 | Vue.js Template Injection via toString.constructor (VolgaCTF 2018) | reduce | 풀이 기록 | VolgaCTF 2018 Vue template injection; kept key insight (toString.constructor(code)()), probe loop and payload variants are generic. |
| 324-374 | Smarty SSTI via CVE-2017-1000480 Comment Injection (Insomni'hack 2018) | reduce | 풀이 기록 | Insomni'hack 2018 Smarty CVE-2017-1000480; the pattern line holds version bound, condition and the */code;/* payload, the rest is narrative and a generic requests script. |
| 375-420 | PHP hash_hmac Returns NULL with Array Input (AceBear 2018) | reduce | 풀이 기록 | AceBear 2018; kept the PHP block showing hash_hmac(array) -> NULL -> empty-key HMAC and the key insight, dropped the generic solve script and raw request. |
| 423-453 | Host Header SSRF (MireaCTF) | reduce | 풀이 기록 | MireaCTF Host-header SSRF; kept key insight, Flask stub server and curl are boilerplate. |
| 470-485 | Unescaped-Dot Regex Allowlist Bypass (Meepwn CTF Quals 2018) | reduce | 풀이 기록 | Meepwn 2018 unescaped-dot allowlist; pattern line states condition and technique, rest repeats it. |
| 486-506 | SNI-Based FTP Protocol Smuggling via HTTPS (PlaidCTF 2018) | reduce | 풀이 기록 | PlaidCTF 2018 SNI-to-FTP smuggling; kept pattern, hostname/SNI layout block and key insight, dropped step narrative and reference. |
| 507-521 | Apache mod_vhost_alias Docroot Override via Host Header (RCTF 2018) | reduce | 풀이 기록 | RCTF 2018 mod_vhost_alias; pattern line carries VirtualDocumentRoot %0 condition and the Host traversal, rest is narrative and hardening advice. |
| 522-536 | Recursive-Replace Traversal `....//` (35C3 2018) | archive | 일반 개념 | ....// against a single-pass ../ strip is textbook path-traversal filter evasion. |
| 537-550 | PHP (int) Cast Leading-Number Traversal (35C3 2018) | reduce | 풀이 기록 | 35C3 2018; pattern line states the (int)-cast prefix check with raw string reuse and the payload shape. |
| 551-566 | strpos Substring-Match Blacklist Bypass (TUCTF 2018) | reduce | 풀이 기록 | TUCTF 2018; the substring blacklist itself is trivial, kept only the strpos()==true offset-0 quirk. |
| 567-604 | User-Agent-Gated robots.txt (TAMUctf 2019) | reduce | 풀이 기록 | TAMUctf 2019 UA-gated robots.txt; kept key insight, curl loop is generic. |

**`ctf-web/sql-injection.md`** (790줄 → 182줄, 38 KB → 14 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 38-45 | Backslash Escape Quote Bypass | archive | 일반 개념 | Classic backslash-eats-quote login bypass; in every SQLi cheat sheet, model writes it unaided |
| 46-52 | Hex Encoding for Quote Bypass | archive | 일반 개념 | 0x hex string literal instead of quotes is textbook MySQL |
| 53-81 | Second-Order SQL Injection | archive | 일반 개념 | Textbook second-order SQLi explanation with a generic register/change-password script |
| 82-91 | SQLi LIKE Character Brute-Force | archive | 일반 개념 | Generic LIKE prefix brute-force loop |
| 92-115 | MySQL Column Truncation (VolgaCTF 2014) | reduce | 풀이 기록 | VolgaCTF 2014 writeup; key-insight line carries PAD SPACE + VARCHAR truncation and the MySQL 8.0 NO_PAD boundary |
| 116-123 | SQLi to SSTI Chain | archive | 일반 개념 | Hex-encode a Jinja2 payload into a UNION column; generic chain a model composes itself |
| 130-150 | WAF Bypass via XML Entity Encoding (Crypto-Cat) | reduce | 풀이 기록 | Named lab writeup; keep the WAF-vs-XML-parser condition and the sqlmap hexentities tamper pitfall, entity table is derivable |
| 151-172 | SQLi via EXIF Metadata Injection (29c3 CTF 2012) | reduce | 풀이 기록 | 29c3 2012 writeup; Pattern line states condition + technique, exiftool commands are basic usage |
| 183-210 | SQL Injection via QR Code Input (H4ckIT CTF 2016) | reduce | 풀이 기록 | H4ckIT 2016 writeup; generic qrcode script, key insight keeps the tab-for-space detail |
| 211-233 | SQL Double-Keyword Filter Bypass (DefCamp CTF 2016) | reduce | 풀이 기록 | DefCamp 2016 writeup; nested-keyword list is textbook, keep the single-pass filter condition line |
| 234-255 | MySQL Session Variable for Dual-Value Injection (MeePwn CTF 2017) | reduce | 풀이 기록 | MeePwn 2017 writeup; keep exact @var CASE expression and the key insight, drop the scenario narrative |
| 256-277 | PHP PCRE Backtrack Limit WAF Bypass (SECUINSIDE 2017) | reduce | 풀이 기록 | SECUINSIDE 2017 writeup; key insight has the pcre.backtrack_limit default and false-vs-0 condition |
| 278-318 | information_schema.processlist Race Condition Leak (SECUINSIDE 2017) | reduce | 풀이 기록 | SECUINSIDE 2017 writeup; generic threading race script, key insight states processlist.INFO race |
| 319-360 | SQL BETWEEN Operator Tautology Bypass (DefCamp 2017) | reduce | 풀이 기록 | DefCamp 2017 writeup; key insight states the BETWEEN col AND col tautology and when it applies |
| 361-416 | Host Header SQL Injection with PROCEDURE ANALYSE() (DefCamp 2017, MySQ | reduce | 풀이 기록 | DefCamp 2017 writeup; keep PROCEDURE ANALYSE output field layout and the version-boundary key insight, drop generic Host-header curl/requests |
| 417-455 | SQLite Blind SQLi via randomblob() Timing (SECCON 2017) | reduce | 풀이 기록 | SECCON 2017 writeup; generic timing loop, key insight keeps randomblob(N) as SQLite sleep with the magnitude |
| 458-487 | (절 내부) **Pattern:** When user input passes through `vsprintf()` twice  | archive | 풀이 기록 | AceBear 2018 narrative and generic requests script of the vsprintf parent section; key-insight line 489 (39 + %1$c) stays |
| 493-531 | SQL INSERT ON DUPLICATE KEY UPDATE Password Overwrite (Midnight Sun CT | reduce | 풀이 기록 | Midnight Sun 2018 writeup; keep exact ON DUPLICATE KEY UPDATE injection syntax block and key insight, drop requests script |
| 532-584 | MySQL innodb_table_stats as information_schema Alternative (N1CTF 2018 | reduce | 풀이 기록 | N1CTF 2018 writeup; keep the list of information_schema alternatives (table + column names, 5.7+ note) and key insight, drop generic blind loop |
| 585-616 | SQLi Inline Comment Multi-Field Split (picoCTF 2018) | reduce | 풀이 기록 | picoCTF 2018 writeup; Pattern line is the better single statement (/* in username, */ in password) |
| 617-638 | PHP Full-Width Dollar Regex Anchor Bypass (Hack.lu CTF 2018) | reduce | 풀이 기록 | Hack.lu 2018 writeup; Pattern line carries the exact U+FF04 full-width dollar fact |
| 639-675 | MySQL REGEXP Byte-by-Byte Oracle + Backtick Comment Bypass (BSides Del | reduce | 풀이 기록 | BSides Delhi 2018 writeup; keep the exact filter-specific payload block and key insight, drop generic extraction loop |
| 676-703 | LDAP Filter Breakout with Wildcard Injection (CSAW 2018) | reduce | 풀이 기록 | CSAW 2018 writeup; LDAP filter injection is textbook, key insight keeps the payload variants |
| 704-727 | PHP parse_str() Variable Injection (TokyoWesterns 2018) | archive | 일반 개념 | parse_str()/extract() variable overwrite is textbook PHP auditing knowledge; nothing version- or filter-specific |
| 728-743 | ExpressionEngine FileManager ORDER BY Sort-Key SQLi (35C3 2018) | reduce | 풀이 기록 | 35C3 2018 writeup; keep product-specific tbl_sort -> order_by sink and the exact payload |
| 744-766 | SQLite UNION via X-Forwarded-For with PHPSESSID Oracle (NCSC 2019) | reduce | 풀이 기록 | NCSC 2019 writeup; challenge-specific curl lines go, key insight keeps header-into-session-query + sqlite_master columns |
| 767-790 | Quote-Adjacent UNION Keyword Filter Bypass (TAMUctf 2019) | reduce | 풀이 기록 | TAMUctf 2019 writeup; key insight lists the quote-adjacent / versioned-comment / paren variants |

**`ctf-web/tools-mcp.md`** (677줄 → 477줄, 35 KB → 24 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 43-48 | (절 내부) Many web challenges require a *real browser*: DOM XSS that only | archive | 일반 개념 | Generic what-is/when-to-use prose; file intro already states it |
| 50-64 | Setup | archive | 도구 기본 사용법 | Installation/launch block; tools are preinstalled |
| 119-146 | Reproducing the Admin Bot (DOM XSS) | archive | 일반 개념 | Generic use-the-browser-as-admin-bot prose; tool names/params are in Core Tools |
| 147-171 | DOM, Console & Network Inspection | reduce | 도구 기본 사용법 | Keep call cheat-sheet with exact parameters; prose repeats the two-call network point from Core Tools |
| 172-188 | Authenticated Flows & File Upload | reduce | 도구 기본 사용법 | Keep call sequence (context persists across calls); prose is generic |
| 189-208 | When to Use Playwright MCP vs curl | archive | 일반 개념 | Generic when-to-use table; proxy pairing already in file intro |
| 211-223 | (절 내부) Some web challenges are won on the wire: byte-exact requests, H | archive | 일반 개념 | Generic what-is/when-to-use prose |
| 225-268 | Setup | reduce | 도구 기본 사용법 | Installation block goes; keep the two silent-failure traps (tools absent if Burp was down at agent start; SSE endpoint is base URL, /sse 404s) |
| 499-548 | Mining Proxy History | reduce | 도구 기본 사용법 | Keep all behaviour facts; closing key-insight paragraph is restated when-to-use prose |
| 549-597 | Collaborator: Blind SSRF / XXE / OOB | reduce | 도구 기본 사용법 | Keep tool I/O, payloadId/customData limits, polling note; intro and closing prose are generic |
| 598-629 | Scanner, Encoding & Utilities | reduce | 도구 기본 사용법 | Keep traps (read-only scanner, characterSet literal alphabet, intercept state); closing prose is generic |
| 630-653 | Fast Path: Zero to Flag | reduce | 도구 기본 사용법 | Keep ordered call list; closing paragraph is generic |
| 654-677 | When to Use Burp MCP vs curl vs Playwright MCP | archive | 일반 개념 | When-to-use table and summary restate limits already stated in the kept sections |

**`ctf-web/web3.md`** (396줄 → 207줄, 17 KB → 10 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 29-54 | Auth Implementation (Python) | reduce | 일반 개념 | Standard eth_account personal_sign login script; keep the lowercase-address pitfall and bundle.js note |
| 110-118 | Solidity bytes32 String Encoding | archive | 일반 개념 | bytes32 left-aligned ASCII with zero padding is basic Solidity; the example is one challenge's string |
| 119-133 | Complete Exploit Flow (House of Illusions) | archive | 풀이 기록 | House of Illusions command transcript: plain forge create / cast send calls, the insights live in the sections above |
| 134-181 | Delegatecall Storage Context Abuse (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026 but body is textbook delegatecall storage-layout abuse with generic contract and cast commands; keep key insight |
| 288-363 | Reentrancy Attack - DAO Pattern (DefCamp 2017) | archive | 일반 개념 | Textbook reentrancy: vulnerable bank, attacker contract, CEI fix |
| 364-384 | Signature and Randomness Weaknesses | archive | 일반 개념 | Generic ecrecover malleability/replay, predictable randomness and nonce-reuse advice |

### 3.3 ctf-forensics

archive 41건, reduce 126건, 옮긴 줄(빈 줄 제외) 3,191줄.

**`ctf-forensics/3d-printing.md`** (121줄 → 86줄, 4 KB → 3 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 86-98 | G-code Analysis Tips | archive | 도구 기본 사용법 | Generic grep/awk one-liners over G-code |
| 99-112 | G-code Side View Visualization (0xFun 2026) | reduce | 풀이 기록 | 2026 but body is a duplicated grep line plus a generic lesson; keep the pattern (plot X vs Z with Y filtering) |
| 113-121 | Uncommon File Magic Bytes | archive | 일반 개념 | GCDE and qoif magics duplicate the sections above; OggS/RIFF/%PDF are textbook |

**`ctf-forensics/disk-advanced.md`** (497줄 → 229줄, 21 KB → 11 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 23-49 | Deleted Partition Recovery | archive | 도구 기본 사용법 | fdisk/testdisk/kpartx/mount walkthrough; textbook partition recovery |
| 100-111 | Windows Minidump String Carving (0xFun 2026) | archive | 일반 개념 | strings -a \| grep on a minidump; nothing specific beyond the textbook step |
| 112-125 | VMDK Sparse Parsing (0xFun 2026) | reduce | 풀이 기록 | 0xFun 2026 but body is a generic step list with no offsets; keep the condition line (split sparse VMDK needs GD/GT traversal) and the do-not-assume-mountable lesson |
| 126-137 | Memory Dump String Carving (Pragyan 2026) | archive | 일반 개념 | strings \| grep for env vars in a memory dump; textbook |
| 138-152 | Memory Dump Malware Extraction + XOR (VuwCTF 2025) | reduce | 풀이 기록 | VuwCTF 2025 writeup; keep the lesson (reverse the extracted binary, string tables can be decoys, XOR key may be hundreds of bytes); challenge cipher and generic XOR snippet go |
| 209-245 | WordPerfect Macro XOR Extraction (srdnlenCTF 2026) | reduce | 풀이 기록 | srdnlenCTF 2026 writeup; keep the .wcm insight with the (bb+kb)-2*(bb&kb)==XOR identity; per-position XOR brute-force script is generic |
| 246-282 | Minidump ISO 9660 Recovery + XOR Key (srdnlenCTF 2026) | reduce | 풀이 기록 | srdnlenCTF 2026 writeup; keep the technique chain and the iterate-local-headers insight; ZIP local header parser is standard format knowledge |
| 283-341 | APFS Snapshot Historical File Recovery (srdnlenCTF 2026) | reduce | 풀이 기록 | srdnlenCTF 2026; keep APSB/XID scan with header offsets and the icat -f apfs -P apfs -B invocation plus key insight; challenge-specific PBKDF2/AES decryption with a hardcoded key goes |
| 342-378 | RAID 5 Disk Recovery via XOR (Crypto-Cat) | reduce | 일반 개념 | Textbook RAID 5 XOR parity; reduced instead of archived because SKILL.md links to this heading |
| 379-413 | HFS+ Resource Fork Hidden Binary Recovery (CONFidence CTF 2017) | reduce | 풀이 기록 | CONFidence 2017 writeup; key insight names resource fork, HFSExplorer, 010 Editor HFS template and .fseventsd; dd walkthrough goes |
| 414-464 | Kyoto Cabinet Hash Database Forensics via Incremental Key Insertion (A | reduce | 풀이 기록 | ASIS 2018 writeup; keep KCPH magic + kchashmgr list/set probe loop (rare tool invocation) and the key insight; duplicate Python version goes |
| 465-493 | SQLite Edit History Reconstruction from Diff Table (Google CTF 2017) | reduce | 풀이 기록 | Google CTF 2017 writeup; keep the replay-diffs-and-check-every-intermediate-state insight; replay loop is generic |

**`ctf-forensics/disk-and-memory.md`** (529줄 → 207줄, 22 KB → 11 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 26-47 | Memory Forensics (Volatility 3) | reduce | 도구 기본 사용법 | Basic Volatility 3 plugin list; keep only the mftparser (Vol2) vs windows.mftscan (Vol3) naming pitfall |
| 48-64 | Disk Image Analysis | archive | 도구 기본 사용법 | mount -o loop,ro, fls/icat, photorec/foremost defaults; textbook |
| 65-84 | VM Forensics (OVA/VMDK) | archive | 도구 기본 사용법 | OVA is tar, 7z on VMDK, standard registry hive locations; textbook |
| 111-149 | GIMP Raw Memory Dump Visual Inspection (INShAck 2018) | reduce | 풀이 기록 | INShAck 2018; well-known GIMP raw-image trick, key insight states it; PIL scan loop is generic (heading is a SKILL.md link target) |
| 150-160 | Coredump Analysis | archive | 도구 기본 사용법 | Four basic gdb commands on a core file |
| 161-236 | Windows KAPE Triage Analysis (UTCTF 2026) | reduce | 풀이 기록 | UTCTF 2026 label but body is standard Windows artifact knowledge (and lists PSReadLine under AppData/Local, real path is Roaming); keep the triage-order insight; heading is a SKILL.md link target |
| 266-297 | Android Forensics | reduce | 일반 개념 | Textbook adb/apktool/abe and /data/data layout; reduced not archived because SKILL.md links to this heading |
| 298-329 | Container Forensics (Docker) | reduce | 일반 개념 | Basic docker save/history/export/dive usage; reduced not archived because SKILL.md links to this heading |
| 330-353 | Cloud Storage Forensics (AWS S3 / GCP / Azure) | reduce | 일반 개념 | Basic aws/gsutil/az listing commands; keep the versioning insight (list-object-versions); heading is a SKILL.md link target |
| 354-392 | BSON (Binary JSON) Format Reconstruction (IceCTF 2016) | reduce | 풀이 기록 | IceCTF 2016 writeup; key insight carries the 4-byte LE size header fix and bson.decode_all; chunk-reassembly script is generic |
| 430-452 | Volatility mftparser Offset-Based Deleted File Recovery (BSides Delhi  | reduce | 풀이 기록 | BSides Delhi 2018; keep the mftparser --offset/--dump-dir invocation and the insight with the 0x16 in-use flag and resident-size limit; pattern prose and References go |
| 453-471 | Brotli Blob Detection via ASCII-Art Signature (ASIS Finals 2018) | reduce | 풀이 기록 | ASIS Finals 2018; keep the trial-decompression insight for magic-less compressors; snippet is trivial |
| 472-489 | corkami/pocs MD5 PDF Collision Generation (35C3 2018) | reduce | 풀이 기록 | 35C3 2018; keep the insight (fastcoll vs hashclash chosen-prefix cost, corkami pocs/collisions scaffolds); the command pipeline is approximate |

**`ctf-forensics/disk-recovery.md`** (699줄 → 229줄, 31 KB → 14 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 28-60 | LUKS Master Key Recovery from Memory Dump (Hack.lu 2015) | reduce | 풀이 기록 | Hack.lu 2015; keep the cryptsetup luksAddKey --master-key-file recipe, the aeskeyfind insight and companion tools; aeskeyfind/xxd basics go |
| 61-91 | PRNG Timestamp Seed Brute-Force for Encryption Key Recovery (CSAW 2015 | archive | 일반 개념 | Textbook time-seeded PRNG brute-force with a placeholder RNG class; insight is generic |
| 92-121 | VBA Macro Encoded Binary Recovery (Sharif CTF 2016) | archive | 일반 개념 | Duplicate of the linux-forensics VBA cell-data section (same Sharif 2016 challenge, same (v-78)/3 formula); generic openpyxl loop |
| 122-145 | FemtoZip Shared Dictionary Decompression (Sharif CTF 2016) | reduce | 풀이 기록 | Sharif 2016; keep the rare-tool facts (repo, fzip --model --decompress) and identification insight; grep over output goes |
| 204-240 | Nested Matryoshka Filesystem Extraction (BSidesSF 2025) | reduce | 풀이 기록 | BSidesSF 2025 but the script is a generic file-type dispatch loop; keep the filesystem list (AFFS/HFS), losetup --offset note and driver insight |
| 241-276 | Anti-Carving via Null Byte Interleaving (BSidesSF 2024) | reduce | 풀이 기록 | BSidesSF 2024; keep the condition, the xfs_db -c inode/print + dd extent extraction and the size-doubling detection insight; byte-skipping snippets are trivial |
| 277-331 | BTRFS Subvolume/Snapshot Recovery (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026 label but body is standard btrfs usage (and passes a device to 'subvolume list', which needs a mount point); key insight keeps subvolume list and -o subvol=; heading is a SKILL.md link t |
| 332-381 | FAT16 Free Space Data Recovery (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026; keep pattern, the boot-sector/FAT parser with BPB offsets and the key insight; recognition prose and References go |
| 382-415 | FAT16 Deleted File Recovery via Sleuth Kit (MetaCTF Flash 2026) | reduce | 풀이 기록 | MetaCTF Flash 2026 label but textbook fls -d / icat recovery; key insight keeps 0xE5 marker and both commands; heading is a SKILL.md link target |
| 416-451 | Ext2 Orphaned Inode Recovery via fsck (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026 label but textbook e2fsck -> lost+found; key insight keeps it; heading is a SKILL.md link target |
| 452-499 | Corrupted ZIP Repair via Header Field Manipulation (PlaidCTF 2017) | reduce | 풀이 기록 | PlaidCTF 2017; key insight carries both filename-length offsets (LFH 26, CD 28) and the raw-deflate fallback; script goes |
| 500-531 | Recovering Deleted .git Repository from FAT Image (Square CTF 2017) | archive | 일반 개념 | Textbook fls/icat recovery plus git fsck; same technique as the FAT16 Sleuth Kit section |
| 532-561 | DNSSEC Key Recovery from Git Commit History (Hack.lu 2017) | reduce | 풀이 기록 | Hack.lu 2017; key insight carries git log --diff-filter=D and git show <commit>^:<path>; walkthrough goes |
| 562-593 | XZ Stream Header Repair via CRC32 Reconstruction (Hackover 2018) | reduce | 풀이 기록 | Hackover 2018; pattern line has the exact 12-byte header layout (magic, 2 flag bytes, LE CRC32); the script reads flags at EOF-6 (real position is EOF-4) so it goes |
| 594-611 | ZipCrypto Known-Plaintext Cracking via bkcrack (Codegate 2019) | reduce | 풀이 기록 | Codegate 2019; keep the 12-byte condition, the bkcrack -C/-c/-p/-P and -k/-d invocations and the insight; only References go |
| 612-628 | SQLite Serial-Type Byte Forensics (RITSEC 2018) | reduce | 풀이 기록 | RITSEC 2018; pattern line carries the serial-type rule (>=13, length (type-13)/2); snippet is hardcoded challenge offsets |
| 629-657 | Recursive Binwalk Chain PNG->PDF->DOCX->PNG->Base64 (TAMUctf 2019) | reduce | 풀이 기록 | TAMUctf 2019; keep the insight (binwalk --dd='.*', OOXML are ZIPs, data after %%EOF); layer walkthrough goes |
| 658-695 | Regex-Password Nested Zip Chain with exrex (UTCTF 2019) | reduce | 풀이 기록 | UTCTF 2019; keep the exrex insight; extraction loop is generic |

**`ctf-forensics/linux-forensics.md`** (512줄 → 218줄, 19 KB → 10 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 27-41 | Log Analysis | archive | 도구 기본 사용법 | grep/sort/uniq log one-liners; textbook |
| 42-64 | Linux Attack Chain Forensics | archive | 일반 개념 | Generic evidence-source list (auth.log, bash_history, find -newer, tshark tftp) with no reusable fact |
| 65-87 | Docker Image Forensics (Pragyan 2026) | reduce | 풀이 기록 | Pragyan 2026 label but standard Docker knowledge; key insight names the config blob and its history array; steps repeat it |
| 126-141 | Firefox Browser History (places.sqlite) | archive | 도구 기본 사용법 | Basic moz_places query; the Firefox subsection under Browser Artifact Analysis covers it |
| 178-195 | TLS Traffic Decryption via Weak RSA | reduce | 일반 개념 | Textbook RSA-key-exchange decryption flow; keep the condition line (TLS_RSA_*, no PFS) because SKILL.md and network.md:107 point here |
| 196-214 | ROT18 Decoding | archive | 일반 개념 | Textbook ROT13+ROT5; the SKILL.md index row already states the whole fact |
| 215-224 | Common Encodings | archive | 도구 기본 사용법 | base64 -d / xxd -r -p / tr ROT13 |
| 225-239 | Git Directory Recovery (UTCTF 2024) | reduce | 풀이 기록 | UTCTF 2024 label but generic exposed-.git dumping; keep the tool pointer (internetwache/GitTools gitdumper.sh) |
| 240-287 | KeePass Database Extraction and Cracking (H7CTF 2025) | reduce | 풀이 기록 | H7CTF 2025; keep the KDBX4/Argon2 fork facts, keepass4brute, hashcat mode and cewl invocation plus insight; netcat transfer and open-in-KeePassXC steps go |
| 288-313 | Git Reflog and fsck for Squashed Commit Recovery (BearCatCTF 2026) | reduce | 풀이 기록 | BearCatCTF 2026 label but standard git reflog/fsck usage; key insight keeps the mechanism and gc expiry; exact --no-reflogs command is in the SKILL.md index row |
| 316-343 | Chrome/Chromium | archive | 도구 기본 사용법 | Basic Chrome SQLite queries and profile paths; the WebKit-epoch fact survives in the parent's key insight line (372) |
| 376-420 | Corrupted Git Blob Repair via Byte Brute-Force (CSAW CTF 2015) | reduce | 풀이 기록 | CSAW 2015; keep the insight (expected SHA-1 known from tree, single byte brute-forceable); script is generic; heading is a SKILL.md link target |
| 421-439 | VBA Macro Forensics - Excel Cell Data to ELF Binary (Sharif CTF 2016) | reduce | 풀이 기록 | Sharif 2016, quoted by an eval rule: heading, formula line, the never-execute-the-macro rule and detection stay; trivial CSV loop goes |
| 440-484 | Ethereum / Blockchain Transaction Tracing (Defenit CTF 2020) | reduce | 풀이 기록 | Defenit 2020; keep the tumbler heuristics insight; Etherscan loop and tool list are generic |

**`ctf-forensics/network-advanced.md`** (587줄 → 321줄, 26 KB → 17 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 26-64 | Packet Interval Timing-Based Encoding (EHAX 2026) | reduce | 풀이 기록 | 2026 but body is a generic scapy inter-arrival-time to bits loop; keep pattern, identification, key insight and scale tip |
| 117-135 | (절 내부) **Decoding workflow:** | archive | 일반 개념 | Generic scapy loop taking the last character of each qname; pattern/identification/variants lines above and below stay |
| 143-146 | (절 내부) **Key insight:** DNS exfiltration often hides data in query nam | archive | 일반 개념 | Generic DNS exfiltration explanation and detection bullets (textbook DNS tunneling) |
| 182-237 | Multi-Layer PCAP with XOR + ZIP (UTCTF 2026) | reduce | 풀이 기록 | 2026; keep pattern, the 5-step workflow and the printability-merge key insight; the script is a generic XOR/merge skeleton with undefined inputs and the indicators repeat the workflow |
| 369-394 | ICMP Payload Steganography with Byte Rotation (HackIM 2016) | reduce | 풀이 기록 | Generic scapy ICMP payload concat + byte shift; keep key insight |
| 395-426 | Packet Reconstruction via Checksum Validation (Break In 2016) | reduce | 풀이 기록 | Textbook ones'-complement checksum code and brute force; keep key insight |
| 427-461 | dnscat2 Traffic Reassembly from DNS PCAP (BSidesSF 2017) | reduce | 풀이 기록 | Generic scapy qname reassembly; keep key insight with the 9-byte dnscat2 header and retransmission dedup facts |
| 462-483 | Unreferenced PDF Objects with Hidden Pages (SharifCTF 7 2016) | reduce | 풀이 기록 | Generic qpdf/strings commands and manual /Kids edit narrative; keep key insight incl. mutool clean -d / qpdf --show-object |
| 500-518 | RADIUS Shared Secret Cracking (UConn CyberSEED 2017) | reduce | 풀이 기록 | Keep the one-sentence technique (radius2john.pl -> john -> Wireshark shared secret) and the tool location; commands restate it |
| 519-562 | RC4 Stream Identification in Shellcode PCAP (CODE BLUE 2017) | reduce | 풀이 기록 | Textbook RC4 implementation and stream concat; keep key insight and the See-also navigation line |
| 563-587 | ICMP Ping Time-Delay Covert Channel (DefCamp 2018) | reduce | 풀이 기록 | Generic scapy request/reply pairing; keep the pattern line with the exact latency bins (<200 ms filler, 200-1000 ms = 0, >1000 ms = 1) |

**`ctf-forensics/network.md`** (645줄 → 184줄, 22 KB → 9 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 28-73 | tcpdump Quick Reference | archive | 도구 기본 사용법 | Basic tcpdump capture/read flags and BPF filters; default usage only |
| 74-126 | TLS/SSL Decryption via Keylog File | reduce | 도구 기본 사용법 | Keep NSS keylog line format, the tshark tls.keys_list option with the RSA-kex-only pitfall, and the certificate field extraction; SSLKEYLOGFILE how-to and handshake recap are textbook |
| 127-144 | Wireshark Basics | archive | 도구 기본 사용법 | Basic Wireshark display filters, Export Objects and tshark defaults |
| 145-157 | Port Scan Analysis | archive | 도구 기본 사용법 | Basic tshark conversation stats and SYN-ACK filter |
| 158-170 | Gateway/Device via MAC OUI | archive | 도구 기본 사용법 | Basic ARP field extraction and OUI vendor lookup |
| 171-196 | WordPress Reconnaissance | archive | 도구 기본 사용법 | Generic tshark/grep recon filters for WPScan traffic; nothing version- or format-specific |
| 197-221 | Post-Exploitation Traffic | archive | 도구 기본 사용법 | Generic conv/follow-stream workflow and well-known reverse-shell banners |
| 222-237 | Credential Extraction | archive | 일반 개념 | Well-known credential file locations and a grep for 'password' |
| 310-317 | Email Headers | archive | 일반 개념 | Three generic bullets on email headers |
| 337-361 | BCD Encoding in UDP (VuwCTF 2025) | reduce | 풀이 기록 | 2025 but body is a generic BCD nibble decoder; keep the pattern and the 3:2 framing statement |
| 362-398 | HTTP File Upload Exfiltration in PCAP (MetaCTF 2026) | reduce | 풀이 기록 | 2026 but body is entirely generic tshark triage/export-objects; keep the one reusable lesson line |
| 399-425 | TLS Master Key Extraction from Coredump (PlaidCTF 2014) | reduce | 풀이 기록 | Keep the OpenSSL ssl_session_st layout insight and the 'RSA Session-ID/Master-Key' key-log line format; narrative steps go |
| 426-482 | Split Archive Reassembly from HTTP Transfers (ASIS CTF Finals 2013) | reduce | 풀이 기록 | 2013 writeup narrative with challenge-specific filenames/password; keep key insight (order from directory-listing mtimes) |
| 483-517 | WPA/WEP WiFi Decryption from PCAP (DefCamp CTF 2016) | reduce | 풀이 기록 | Basic aircrack-ng/airdecap-ng usage; keep key insight (multiple key changes, IPP job-name fields) |
| 518-564 | Corrupted PCAP Repair with pcapfix (CSAW CTF 2016) | reduce | 풀이 기록 | Basic pcapfix usage and generic header patch script; keep key insight with 24-byte pcap header layout |
| 565-595 | SAP Dialog Protocol Decryption from PCAP (GreHack CTF 2016) | reduce | 풀이 기록 | GUI walkthrough and stub code; keep key insight naming the tools (Cain, pysap, SAP dissector) |
| 596-623 | DNS Exfiltration Oracle via Binary Response Probing (ASIS CTF Finals 2 | reduce | 풀이 기록 | Generic dnspython bit-by-bit loop; keep the sentence stating the NOERROR/NXDOMAIN prefix oracle |
| 624-645 | ICMP Echo Payload Length as Covert Channel (TokyoWesterns CTF 4th 2018 | reduce | 풀이 기록 | Generic scapy one-liner; keep key insight (metadata-field covert channels, icmp.data_len) and the See-also navigation line |

**`ctf-forensics/peripheral-capture.md`** (287줄 → 117줄, 12 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 15-108 | USB HID Mouse/Pen Drawing Recovery (EHAX 2026) | reduce | 풀이 기록 | 2026; keep pattern, 7-byte report layout table, key techniques and the pen-down/flip-Y and mouse-vs-keyboard notes; the PIL renderer and the AWK delta extractor are generic parsing/drawing code |
| 165-198 | USB Keyboard LED Morse Code Exfiltration (BITSCTF 2017) | reduce | 풀이 기록 | Keep pattern (0x01/0x03 LED values, >300 ms = dash) and key insight (SET_REPORT, usb.transfer_type == 0x02 host->device); script uses a challenge-specific raw offset |
| 199-236 | USB HID Keyboard Arrow Key Navigation Tracking (HackIT 2017) | reduce | 풀이 기록 | Keep the technique sentence and the arrow-key usage IDs (0x4F-0x52); skeleton decode loop is generic |
| 237-263 | Bluetooth RFCOMM Packet Reassembly (HITCON 2018) | reduce | 풀이 기록 | Challenge-specific EV3 reassembly script; keep key insight with btrfcomm/btl2cap filters and sort-by-order/group advice |
| 264-287 | GBA USB URB_INTERRUPT Framebuffer Extraction (hxp 2018) | reduce | 풀이 기록 | Keep pattern line with the framebuffer constants (240x160 RGB565, 76800 bytes, block type 6); conversion loop is generic |

**`ctf-forensics/signals-and-hardware.md`** (719줄 → 367줄, 29 KB → 17 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 120-157 | Voyager Golden Record Audio (0xFun 2026) | reduce | 풀이 기록 | 2026 but body is a generic sync-pulse/scan-line resampler any model can write; keep the pattern line |
| 158-200 | Side-Channel Power Analysis (EHAX 2026) | reduce | 풀이 기록 | 2026; generic numpy argmax-over-guesses (generic DPA); keep pattern, the data-shape description and the leak-point key insight |
| 201-263 | Saleae Logic 2 UART Decode (EHAX 2026) | reduce | 풀이 기록 | 2026; keep .sal file structure, binary header layout, delta encoding and the pitfalls list; the UART decode block is an incomplete generic skeleton |
| 437-486 | Caps-Lock LED Morse Code Extraction from Video (STEM CTF 2018) | reduce | 풀이 기록 | Generic OpenCV pixel-sampling loop and standard Morse table; keep key insight |
| 506-559 | I2C Bus Protocol Decoding (EKOPARTY CTF 2016) | archive | 일반 개념 | Textbook I2C framing (START/STOP, sample on SCL rising edge, 9th-bit ACK) and a generic decoder; key insight has nothing specific |
| 560-607 | IBM-29 Punched Card OCR (EKOPARTY CTF 2016) | reduce | 풀이 기록 | Map in the block is a partial stub and the grid-sampling loop is generic; keep key insight (12x80 grid, calibrate spacing, light = hole) |
| 608-656 | Serial UART Data Decoding from WAV Audio (EasyCTF 2017) | reduce | 풀이 기록 | Generic UART-from-samples decoder; keep key insight (square wave in audio, determine baud/frame format, LSB-first, start-bit resync) |
| 657-697 | USB MIDI Launchpad Traffic Reconstruction (Sthack 2017) | reduce | 풀이 기록 | Generic scapy loop; keep key insight with the Launchpad mapping (key = row*16 + col, 0x90/0x80, all-off separates characters) |
| 698-719 | Tektronix Logic-Analyzer CSV Clock-Edge Extraction (35C3 2018) | reduce | 풀이 기록 | Generic CSV rising-edge sampler; keep key insight |

**`ctf-forensics/steganography.md`** (694줄 → 357줄, 30 KB → 18 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 32-45 | Quick Tools | archive | 도구 기본 사용법 | Default steghide/zsteg/stegsolve/stegseek invocations; nothing non-default. |
| 46-68 | Binary Border Steganography | reduce | 풀이 기록 | PascalCTF 2026 border stego: kept the pattern line; the clockwise border reader is a generic PIL loop. |
| 69-89 | Multi-Layer PDF Steganography (Pragyan 2026) | archive | 일반 개념 | Generic PDF layer checklist (strings, XOR with keywords, data after %%EOF, ROT18); textbook despite the 2026 tag. |
| 147-154 | (절 내부) **Comprehensive PDF flag hunt checklist:** | archive | 일반 개념 | Generic PDF flag-hunt checklist that repeats the six specific techniques kept above it. |
| 168-201 | APNG (Animated PNG) Frame Extraction (IceCTF 2016) | reduce | 풀이 기록 | IceCTF 2016: kept the tool names (tweakpng/apngdis) and the acTL/fcTL/fdAT key insight; detection and frame-dump scripts are generic. |
| 304-324 | GIF Frame Differential + Morse Code (BaltCTF 2013) | reduce | 풀이 기록 | BaltCTF 2013: kept the key insight (compare -fuzz 10%, dot size = dit/dah); frame extraction loop is basic ImageMagick. |
| 337-363 | Spreadsheet Frequency Analysis Binary Recovery (Sharif CTF 2016) | reduce | 풀이 기록 | Sharif CTF 2016: kept the technique sentence and the 256-unique-values trigger; Counter-based mapping script is generic. |
| 422-445 | (절 내부) **Extraction:** | archive | 일반 개념 | Generic regex strip of ANSI escapes plus a col -b diff; the kept pattern and key-insight lines state the technique. |
| 455-484 | Autostereogram / Magic Eye Solving (BSidesSF 2026) | reduce | 풀이 기록 | Shift-and-difference stereogram solve is long-known and the numpy body is generic; kept the autocorrelation shift tip and the key insight. |
| 485-517 | Two-Layer Byte+Line Interleaving (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026: kept pattern and key insight (.ppnngg, bytes then scanlines); the even/odd slicing code is trivial. |
| 518-546 | Multi-Stream Video Container Steganography (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026: kept the pattern line (second video stream 0:1, AV1); ffprobe and ffmpeg -map usage is basic. |
| 551-579 | (절 내부) 1. Extract the custom `scRT` chunk data from the PNG | archive | 풀이 기록 | OpenCTF 2016 narrative: generic chunk-walk script (parser already kept under PNG Chunk Reordering), per-layer steps and the challenge's own XOR keys. |
| 583-583 | (절 내부) **Key insight:** Custom PNG chunks (non-standard 4-letter types | archive | 일반 개념 | Key insight restates the kept pattern and shortcut lines in general terms. |
| 587-637 | QR Code Reconstruction from Curved Glass Reflection in Video (PlaidCTF | reduce | 풀이 기록 | PlaidCTF 2018: kept the key insight (high ECC plus known-prefix repair); steps and the manual grid renderer are narrative/generic. |
| 638-662 | GIF Palette Manipulation for QR Code Reconstruction (3DSCTF 2017) | reduce | 풀이 기록 | 3DSCTF 2017: kept the key insight (one frame per pixel, palette entry is the colour, frame count is a perfect square); PIL loop is generic. |
| 663-680 | Angecryption: AES-CBC Encrypting One Valid File into Another (34C3 CTF | reduce | 풀이 기록 | 34C3 CTF 2017: kept the key insight on when to try Angecryption; the AES-CBC snippet is boilerplate. |
| 681-694 | SVG Micro-Coordinate Steganography (SharifCTF 8) | reduce | 풀이 기록 | SharifCTF 8: kept the key insight (micro-range coordinates, scale and translate); the viewBox snippet is generic SVG. |

**`ctf-forensics/stego-advanced-2.md`** (475줄 → 208줄, 21 KB → 11 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 21-65 | Video Frame Accumulation for Hidden Image (ASIS CTF Finals 2013) | reduce | 풀이 기록 | ASIS CTF Finals 2013: kept the key insight (per-pixel maximum over all frames); ffmpeg and numpy accumulation are generic. |
| 66-88 | Reversed Audio Hidden Message (ASIS CTF Finals 2013) | archive | 일반 개념 | Reversing audio with sox/ffmpeg/Audacity is textbook. |
| 89-122 | Video Frame Averaging for Hidden Content (SECCON 2015) | reduce | 풀이 기록 | SECCON 2015: kept the key insight; averaging and equalize snippets are generic numpy/PIL. |
| 267-294 | MJPEG Extra Bytes After FFD9 Steganography (PoliCTF 2017) | reduce | 풀이 기록 | PoliCTF 2017: kept the key insight (bytes after each frame's FFD9 in an MJPEG stream); split loop is generic. |
| 295-329 | EXIF Zlib Data with Non-Default LSB Pixel Pattern (ASIS CTF Finals 201 | reduce | 풀이 기록 | ASIS CTF Finals 2017: kept the intro line (EXIF ImageDescription base64+zlib, 78 9C magic, Stegano triangular_numbers generator); the fenced block is mostly generic exiftool/base64/zlib steps. |
| 330-365 | PDF Cross-Reference Table Covert Channel (SEC-T CTF 2017) | reduce | 풀이 기록 | SEC-T CTF 2017: kept the definition (xref generation numbers other than 0/65535 read as hex, maybe reversed); the xref scraping script is generic. |
| 366-392 | ANSI Escape Code Steganography in Network Capture (Square CTF 2017) | reduce | 풀이 기록 | Square CTF 2017: kept the technique line (render the raw stream with more / less -r); tshark follow commands and the escape-code list are standard. |
| 393-431 | Pixel-Wise ECB Deduplication for Image Recovery (BackdoorCTF 2017) | reduce | 풀이 기록 | BackdoorCTF 2017: kept the technique line; the script is an unfinished generic lookup-table sketch. |
| 432-475 | Multi-Color QR Code Binary Mapping Brute Force (STEM CTF 2019) | reduce | 풀이 기록 | STEM CTF 2019: kept the pattern line (try all 2^N colour-to-bit partitions with zbarimg); brute-force script is generic. |

**`ctf-forensics/stego-advanced.md`** (481줄 → 206줄, 20 KB → 9 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 86-104 | DTMF Audio Decoding | reduce | 일반 개념 | Kept the sox -> multimon-ng pipeline (raw 22050 Hz s16 mono is required and easy to get wrong); octal-to-ASCII post-processing is generic. |
| 105-154 | Custom Frequency DTMF / Dual-Tone Keypad Encoding (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026: kept pattern, identification (standard DTMF 697-1633 Hz) and key insight; the code is a generic FFT-window skeleton and the grid in it is only this challenge's example. |
| 198-230 | Cross-Channel Multi-Bit LSB Steganography (ApoorvCTF 2026) | reduce | 풀이 기록 | ApoorvCTF 2026: kept the pattern (R bit 0, G bit 1, B bit 2) and the key insight listing the rotations to try; extraction loop is generic PIL. |
| 231-276 | Audio FFT Musical Note Identification (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025: kept the key insight (note letter names spell the answer); FFT peak picking and the note-frequency table are standard. |
| 277-298 | Audio Metadata Octal Encoding (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025: kept the key insight (underscore-separated digits 0-7 -> octal -> base64); decode snippet is trivial. |
| 299-350 | Nested Tar Archive with Whitespace Encoding (UTCTF 2026) | reduce | 풀이 기록 | UTCTF 2026 but the body is generic: recursive tar extraction and space/tab bit decoding; kept the key insight. |
| 351-394 | DeepSound Audio Steganography with Password Cracking (INShAck 2018) | reduce | 풀이 기록 | INShAck 2018: kept the pattern line and the deepsound2john.py location (john bleeding-jumbo, run/); the 'detection' block is comments only and the rest repeats. |
| 395-420 | Audio Waveform Binary Encoding (BackdoorCTF 2013) | reduce | 풀이 기록 | BackdoorCTF 2013: kept the pattern line; windowed threshold script is generic. |
| 421-438 | Audio Spectrogram Hidden QR Code (BaltCTF 2013) | archive | 일반 개념 | Basic spectrogram viewing (sox spectrogram, Sonic Visualiser) with no specific constants. |
| 439-461 | Byte-Reversed .docx ZIP Bidirectional Archive (Security Fest CTF 2018) | reduce | 풀이 기록 | Security Fest CTF 2018: kept the pattern line (whole file byte-reversed is also a valid ZIP); the explanation of ZIP central directory is textbook. |
| 462-481 | MIDI Note-On/Note-Off Pitch Pair Encoding (X-MAS CTF 2018) | reduce | 풀이 기록 | X-MAS CTF 2018: kept the pattern line with both encodings (on+off, (on<<4)\|off); mido loop is generic. |

**`ctf-forensics/stego-image.md`** (691줄 → 317줄, 30 KB → 16 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 83-118 | BMP Bitplane QR Code Extraction + Steghide (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025: kept the attack chain and the 'bit 1, not bit 0' pitfall; the bitplane dump is a generic numpy loop. |
| 119-189 | Image Jigsaw Puzzle Reassembly via Edge Matching (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025: kept the key insight; the 60-line greedy edge-matching script is generic. |
| 230-257 | PNG Unused Palette Entry Steganography (ApoorvCTF 2026) | reduce | 풀이 기록 | ApoorvCTF 2026: kept the pattern (unused PLTE indices, red channel) and the key insight with hint words; the getpalette loop is generic PIL. |
| 258-310 | QR Code Tile Reconstruction (UTCTF 2026) | reduce | 풀이 기록 | UTCTF 2026: kept the key insight; edge signatures and permutation brute force with zbarimg are generic. |
| 363-383 | JPEG Thumbnail Pixel-to-Text Mapping (RuCTF 2013) | reduce | 풀이 기록 | RuCTF 2013: kept the key insight (exiftool -b -ThumbnailImage, dark pixels as selection mask). |
| 384-404 | Conditional LSB Extraction — Near-Black Pixel Filter (BaltCTF 2013) | reduce | 풀이 기록 | BaltCTF 2013: kept the key insight (filter carrier pixels by value range before LSB); loop is generic. |
| 446-466 | RGB Parity Steganography (Break In 2016) | reduce | 풀이 기록 | Break In 2016: kept the one-line definition (R+G+B parity, even=white, odd=black); loop is generic. |
| 467-502 | Pixel Coordinate Chain Steganography (H4ckIT CTF 2016) | reduce | 풀이 기록 | H4ckIT CTF 2016: kept the R=data, G/B=next-pixel definition and the recognition line; traversal code is generic. |
| 507-543 | (절 내부) ```python | archive | 풀이 기록 | H4ckIT CTF 2016: generic frame-diff loop and a key insight that restates the kept intro line. |
| 547-573 | JPEG Single-Bit-Flip Brute Force with OCR (SECCON 2017) | reduce | 풀이 기록 | SECCON 2017: kept the key insight (8*size search space, 0xFF stuffing rule locates the corruption); brute-force and OCR loops are generic. |
| 574-609 | GIF Frame PLTE Chunk Concatenation to ELF (IceCTF 2018) | reduce | 풀이 기록 | IceCTF 2018: kept the pattern line (per-frame PLTE bodies concatenate to an ELF); chunk walker duplicates the parser kept elsewhere. |
| 610-631 | Nested-Resize QR Overlay at Survivor Pixels (SECCON 2018) | reduce | 풀이 기록 | SECCON 2018: kept the pattern line with the exact survivor indices (10i+7, 10j+7) for the 500->250->100->50 PIL NEAREST chain; the snippet builds the trap rather than solving it. |
| 632-647 | ImageMagick +append Puzzle Stitching + gaps Solver (X-MAS CTF 2018) | reduce | 풀이 기록 | X-MAS CTF 2018: kept the pattern and the convert +append / gaps --size commands (non-obvious tool); key insight and reference are narrative. |
| 648-668 | Steghide Passphrase in JPEG Header Metadata (Saudi/Oman CTF 2019) | reduce | 풀이 기록 | Saudi/Oman CTF 2019: kept the key insight (hex-view the first ~256 bytes for a passphrase exiftool does not surface). |
| 669-691 | Corrupted PNG Magic and Lowercase Chunk Repair (Pragyan CTF 2019) | reduce | 풀이 기록 | Pragyan CTF 2019: kept the pattern line with the correct 8-byte magic and the lowercase-chunk-name fact; repair commands are trivial. |

**`ctf-forensics/windows.md`** (627줄 → 358줄, 22 KB → 14 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 31-66 | Windows Event Logs (.evtx) | reduce | 도구 기본 사용법 | Keep the event-ID table; python-evtx iteration boilerplate goes |
| 69-78 | (절 내부) ```bash | archive | 도구 기본 사용법 | rip.pl -p all and the four hive names; textbook |
| 80-96 | OEMInformation Backdoor Detection | reduce | 일반 개념 | Keep the key path and the SupportURL-to-C2 indicator; python-registry value dump is generic |
| 97-132 | SAM Database Analysis | reduce | 도구 기본 사용법 | Keep the impacket LocalOperations/SAMHashes offline dump (API easy to get wrong); file locations, MD4 NTLM snippet, hashcat -m 1000 and RID list are textbook |
| 133-155 | Recycle Bin Forensics | reduce | 일반 개념 | Keep location and $R/$I roles; strings and xxd -r -p examples go |
| 156-171 | Browser History | archive | 도구 기본 사용법 | Basic sqlite3 query on the Edge History database |
| 184-195 | Hosts File Hidden Data | archive | 일반 개념 | Well-known path plus 'xxd the file'; nothing specific |
| 222-293 | NTFS Alternate Data Streams | reduce | 일반 개념 | Keep the Sleuth Kit/getfattr enumeration block (fls colon notation, icat inode-type-id) and key insight; PowerShell live commands, pytsk3 walk, recognition prose and References go; heading is a SKILL. |
| 500-547 | Windows Memory Forensics: certutil Base64 ZIP Recovery (SEC-T CTF 2017 | reduce | 풀이 기록 | SEC-T 2017; keep the UEsD (base64 of PK\x03) memory-signature insight; Vol2 walkthrough and decode loop are generic |
| 548-575 | NTFS EFSTMPWP Folder as cipher.exe Wipe Artifact (Security Fest CTF 20 | reduce | 풀이 기록 | Security Fest 2018; keep the wipe-tool fingerprint insight (EFSTMPWP, sdelete, BleachBit); mount/find walkthrough goes |
| 576-593 | Volatility clipboard Plugin for Copy-Paste Secret Recovery (OtterCTF 2 | reduce | 풀이 기록 | OtterCTF 2018; keep the pattern line (no windows.clipboard in Vol3) and the vadyarascan/memmap equivalents; generic insight and References go |
| 594-627 | Volatility Credential Recovery Toolkit (OtterCTF 2018) | archive | 일반 개념 | Volatility 2 basic plugin shopping list (hashdump, printkey, memdump, netscan, pstree); textbook |

### 3.4 ctf-misc

archive 72건, reduce 81건, 옮긴 줄(빈 줄 제외) 2,392줄.

**`ctf-misc/audio.md`** (283줄 → 24줄, 14 KB → 2 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 18-28 | Prerequisites | archive | 도구 기본 사용법 | Install block; tools are preinstalled. |
| 29-47 | Spectrogram Analysis | archive | 도구 기본 사용법 | Generic sox spectrogram viewing. |
| 48-67 | SSTV Decoding | archive | 도구 기본 사용법 | Generic SSTV description and qsstv GUI launch. |
| 72-76 | (절 내부) 1. Separating all audio channels | archive | 일반 개념 | Generic five-step outline of Morse extraction. |
| 86-242 | Complete Python Extraction Script | archive | 일반 개념 | 157-line generic envelope/threshold/Morse-table script a model can write; the constants that matter are in Key Insight. |
| 243-256 | Parameter Tuning | archive | 일반 개념 | Tuning table for the archived script's variables. |
| 257-264 | Variations | archive | 일반 개념 | Generic variations that refer to the archived script. |
| 265-270 | Reference | archive | 풀이 기록 | Narrative of the one source challenge. |
| 271-283 | Future Techniques | archive | 일반 개념 | Generic list of other audio-stego methods and pointers already present in the SKILL.md index. |

**`ctf-misc/bashjails.md`** (363줄 → 190줄, 16 KB → 9 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 24-55 | Identifying the Jail | archive | 일반 개념 | Generic per-character probing loop and advice. |
| 102-137 | Internal Service Discovery (Post-Shell) | reduce | 일반 개념 | /proc/*/cmdline enumeration and /dev/tcp connect are standard; kept the one-line reminder that the flag is often served by a localhost process. |
| 168-180 | Privilege Escalation Checklist (Post-Shell) | archive | 일반 개념 | Standard post-shell privesc checklist (SUID, capabilities, writable PATH). |
| 181-202 | HISTFILE Trick for Restricted Shell File Reads (BCTF 2016) | reduce | 풀이 기록 | Kept the three exact file-read methods (HISTFILE, bash -v, ctypes.sh dlcall); the key-insight line only repeats them. |
| 203-227 | Bash Jail Bypass via $'...' Octal Encoding (34C3 CTF 2017) | reduce | 풀이 기록 | Kept the octal $'...' payload and the key insight; the env-substring example is specific to that box's variables. |
| 228-249 | LD_PRELOAD Hook via rbash-Allowed Variable Set (OTW Advent 2018) | reduce | 풀이 기록 | LD_PRELOAD constructor hook is textbook; kept the Pattern line (VAR=value prefix still allowed for permitted binaries). |
| 250-272 | /dev/tcp Exfiltration from Minimal Command Set (OTW Advent 2018) | reduce | 풀이 기록 | Kept the condition + /dev/tcp syntax line and the exec 3<> bidirectional form; listener and references go. |
| 273-292 | Layer-by-Layer Echo-Only Bash Escape (Insomnihack 2019) | reduce | 풀이 기록 | Kept the allowed-charset pattern, payload sketch and key insight; only the References line goes. |
| 293-320 | Closed-Stdout Jail with \r Truncation (Insomnihack 2019) | reduce | 풀이 기록 | Key-insight line carries 1>&0 and cat -A/od -c; the walkthrough repeats it. |
| 321-360 | 2024 Hardening Note — rbash Is NOT a Security Boundary | reduce | 일반 개념 | Kept the BASH_ENV/ENV/SHELLOPTS vector with its non-interactive-bash caveat and the key insight; container detection and mitigation lists are generic. |
| 361-363 | References | archive | 풀이 기록 | References-only section; filter and payload are already in the HashCashSlash section. |

**`ctf-misc/dns.md`** (255줄 → 108줄, 9 KB → 5 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 79-113 | DNS Rebinding | archive | 일반 개념 | DNS rebinding explanation and a dnslib alternating resolver are textbook. |
| 114-147 | DNS Tunneling / Exfiltration | archive | 도구 기본 사용법 | Basic tshark DNS field extraction and base32 reassembly. |
| 148-169 | DNS Round-Robin A Record Enumeration (EKOPARTY 2017) | reduce | 풀이 기록 | 2017 writeup; key insight (query repeatedly, dedupe, direct Host-header requests) kept. |
| 170-204 | DNS Maze Traversal (hxp CTF 2017) | reduce | 풀이 기록 | 2017 writeup; key insight describes the record layout and BFS; the script is a generic BFS. |
| 205-226 | DNS Enumeration Quick Reference | archive | 도구 기본 사용법 | Basic dig AXFR / brute-force / reverse-sweep commands. |
| 227-255 | TCP Fast Open SYN-Payload Command Injection (Insomnihack 2019) | reduce | 풀이 기록 | Kept the Pattern line and the snippet with MSG_FASTOPEN=0x20000000, tcp_fastopen=5 and the Scapy SYN+data form; key insight repeats the pattern. |

**`ctf-misc/encodings-advanced.md`** (561줄 → 167줄, 23 KB → 10 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 22-33 | Verilog/HDL | archive | 일반 개념 | toy Verilog-to-Python translation; no facts |
| 34-66 | Gray Code Cyclic Encoding (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026: kept pattern, the rotate-start-by-ROT-offset insight and the wheel bit-order mapping; textbook Gray properties and n^(n>>1) code go |
| 67-86 | Binary Tree Key Encoding | reduce | 일반 개념 | kept the encoding rule (0 -> 2j+1, 1 -> 2j+2); the inverse walk is derivable |
| 87-105 | RTF Custom Tag Data Extraction (VolgaCTF 2013) | reduce | 풀이 기록 | VolgaCTF 2013: kept key insight (\* ignorable destinations plus grep); regex-sort-base64 script goes |
| 137-176 | (절 내부) Some challenges require decoding 25+ sequential layers of diffe | archive | 일반 개념 | generic try-every-decoder loop for layered encodings (parent intro only; both ### children are decided separately) |
| 178-210 | QR Polyglot Workflow — PNG/JAR/ZIP Overlap | reduce | 도구 기본 사용법 | kept pattern, the binwalk/pngcheck/7z/zsteg workflow with the tail-after-IEND pitfall and key insight (tests assert pngcheck/binwalk); placeholder References go |
| 211-235 | Brainfuck Dual-Interpreter — bf_eval==eval Equality Craft via Ellipsis | reduce | 풀이 기록 | kept the key-insight line (bf_eval(x)==eval(x) gate, Ellipsis bridge); the code block is speculative commentary, not a working payload |
| 236-270 | RFC 4042 UTF-9 Decoding (SECCON 2015) | reduce | 풀이 기록 | SECCON 2015: kept the RFC 4042 UTF-9 layout facts (9-bit units, MSB continuation, low 8 bits data); decoder is derivable |
| 273-297 | (절 내부) Narrow images (7-8 pixels wide) may encode ASCII characters as  | archive | 일반 개념 | generic PIL pixel-row-to-bits loop (parent intro only); the key-insight line 299 stays |
| 303-359 | Hexadecimal Sudoku + QR Assembly (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026 but body is a stock backtracking Sudoku solver; kept the pattern line (4 QR quadrants, 16x16 hex Sudoku, main diagonal as hex bytes) |
| 360-398 | TOPKEK Binary Encoding (Hack The Vote 2016) | reduce | 풀이 기록 | Hack The Vote 2016: kept key insight with the full scheme (KEK=0, TOP=1, ! count = repeats); decoder goes |
| 431-460 | DTMF Audio with Multi-Tap Phone Keypad Decoding (h4ckc0n 2017) | reduce | 풀이 기록 | h4ckc0n 2017: kept pattern (DTMF digits then multi-tap); keypad table is textbook |
| 461-491 | Music Note Interval Steganography (DefCamp 2017) | reduce | 풀이 기록 | DefCamp 2017: kept pattern (D-major scale degree = nibble, note pairs = byte); demo script goes |
| 492-526 | Ruby Array#unpack Buffer Under-Read CVE-2018-8778 (Codegate 2019) | reduce | 풀이 기록 | Codegate 2019: kept pattern with version bound (pre-2.5.1) and the @N signed-wrap condition; socket script and References go |
| 527-561 | Binary Grid Text to QR Image + XOR Key (Pragyan CTF 2019) | reduce | 풀이 기록 | Pragyan 2019: kept pattern (0/1 text -> square grid -> QR -> hex -> repeating-key XOR); render script goes |

**`ctf-misc/encodings.md`** (512줄 → 100줄, 19 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 35-40 | Base64 | archive | 도구 기본 사용법 | base64 -d and its charset; textbook |
| 41-46 | Base32 | archive | 도구 기본 사용법 | base32 -d and its charset; textbook |
| 47-51 | Hex | archive | 도구 기본 사용법 | xxd -r -p; textbook |
| 52-71 | IEEE 754 Floating Point Encoding | reduce | 일반 개념 | generic struct.pack demo; kept the one recognition line (number list -> float32 bytes spell ASCII) |
| 72-86 | UTF-16 Endianness Reversal (LACTF 2026) | reduce | 풀이 기록 | LACTF 2026 but body is the standard encode/decode mojibake fix; kept the pattern line |
| 87-99 | BCD (Binary-Coded Decimal) Encoding (VuwCTF 2025) | reduce | 풀이 기록 | VuwCTF 2025 but body is a trivial nibble decoder; kept the pattern line (name hints byte ratio, nibble per digit) |
| 100-204 | Multi-Layer Encoding Detection (0xFun 2026) | reduce | 풀이 기록 | 0xFun 2026: 90-line generic auto-decode loop goes; kept the hex-before-base64 rule with compression magics and the troll-flag marker pitfall |
| 205-210 | URL Encoding | archive | 도구 기본 사용법 | urllib.parse.unquote; textbook |
| 211-217 | ROT13 / Caesar | archive | 도구 기본 사용법 | ROT13 with tr; textbook |
| 218-230 | Caesar Brute Force | archive | 일반 개념 | Caesar brute-force loop; textbook |
| 233-239 | Basic Commands | archive | 도구 기본 사용법 | basic zbarimg/qrencode usage |
| 246-269 | Repairing Damaged QR | archive | 일반 개념 | generic numpy binarise/crop script; carries no QR repair facts |
| 270-282 | Finder Pattern Template | archive | 일반 개념 | 7x7 finder pattern matrix; textbook |
| 294-333 | QR Code Chunk Reassembly via Indexed Directories (UTCTF 2026) | reduce | 풀이 기록 | UTCTF 2026 but body is a generic sort-and-stitch script; kept the pattern line (directory names are base64 chunk indices) |
| 334-365 | Multi-Stage URL Encoding Chain (UTCTF 2026) | reduce | 풀이 기록 | UTCTF 2026 but body is base64/hex/ROT13 hops; kept the pattern line |
| 368-374 | (절 내부) \| Language \| Pattern \| | archive | 일반 개념 | generic esolang recognition table |
| 376-424 | Whitespace Language Parser (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025: kept pattern, the S/T/L instruction-encoding table and the identification line with interpreter link; generic parser loop goes |
| 425-466 | Custom Brainfuck Variants (Themed Esolangs) | reduce | 일반 개념 | word-substituted Brainfuck; kept pattern and the swap +/- or </> tip; mapping table and frequency boilerplate are derivable |
| 467-489 | Multi-Layer Esoteric Language Chains (Break In 2016) | reduce | 풀이 기록 | Break In 2016: kept key insight (PNG without stego -> try Piet); basic npiet/malbolge invocations go |
| 490-512 | base65536 CJK Unicode Binary Encoding (IceCTF 2018) | reduce | 풀이 기록 | IceCTF 2018: kept pattern (CJK wall = base65536, package names) and the line naming sibling encodings base1024/2048/32768; install commands and References go |

**`ctf-misc/field-notes.md`** (195줄 → 72줄, 7 KB → 3 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 3-9 | General Tips | archive | 일반 개념 | Generic tips. |
| 10-26 | IEEE-754 Float Encoding (Data Hiding) | archive | 일반 개념 | struct.pack float-to-bytes reinterpretation is textbook. |
| 62-74 | SUID Binary Exploitation (0xFun 2026) | archive | 일반 개념 | find -perm -4000 plus GTFOBins lookup is textbook despite the 2026 tag. |
| 75-90 | Linux Privilege Escalation Quick Checks | archive | 일반 개념 | Basic privesc checks (GECOS, getfacl, sudo -l, docker group). |
| 91-109 | Docker Group Privilege Escalation (H7CTF 2025) | archive | 일반 개념 | Docker-group host mount is textbook despite the 2025 tag. |
| 110-117 | Keyboard Shift Cipher | archive | 일반 개념 | Keyboard shift cipher: pointer to dCode only. |
| 118-125 | Pigpen / Masonic Cipher | archive | 일반 개념 | Pigpen cipher: generic description. |
| 126-139 | ASCII in Numeric Data Columns | archive | 일반 개념 | chr() over a CSV column is trivial. |
| 140-148 | Backdoor Detection in Source Code | archive | 일반 개념 | Generic backdoor patterns (strncmp prefix -> system). |
| 185-195 | Cipher Identification Workflow | archive | 일반 개념 | Generic cipher identification list. |

**`ctf-misc/games-and-vms-2.md`** (254줄 → 51줄, 10 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 15-54 | Cookie Checkpoint Game Brute-Forcing (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025 but body is a generic requests loop; kept key insight (cookies as save states) |
| 55-78 | Flask Session Cookie Game State Leakage (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025: kept pattern with flask-unsign -d; the rest is textbook Flask cookie decoding |
| 79-108 | WebSocket Game Manipulation + Cryptic Hint Decoding (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025: kept key insight (set player state in console, call verify function); hint trivia goes |
| 109-134 | Server Time-Only Validation Bypass (BYPASS CTF 2025) | reduce | 풀이 기록 | BYPASS CTF 2025: kept key insight (start, sleep, call win endpoint); generic requests script goes |
| 135-169 | De Bruijn Sequence for Substring Coverage (BearCatCTF 2026) | reduce | 풀이 기록 | BearCatCTF 2026 but the generator is the textbook de Bruijn algorithm; kept key insight (linearise with n-1 chars, length k^n+n-1) and detection |
| 170-217 | Brainfuck Interpreter Instrumentation (BearCatCTF 2026) | reduce | 풀이 기록 | BearCatCTF 2026 but body is a stock BF interpreter and brute loop; kept key insight (watch the validation-progress cell, per-char brute force) |
| 218-242 | WASM Linear Memory Manipulation (BearCatCTF 2026) | reduce | 풀이 기록 | BearCatCTF 2026: kept pattern, key insight (patch linear memory at runtime, wasm-objdump -x for offsets) and detection; challenge-specific offsets go |
| 243-254 | References | reduce | 풀이 기록 | challenge-name index goes; the See-also navigation line stays |

**`ctf-misc/games-and-vms-3.md`** (690줄 → 281줄, 32 KB → 17 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 35-47 | memfd_create Packed Binaries | archive | 일반 개념 | RC4 decrypt snippet and the standard memfd_create dump advice |
| 48-120 | Multi-Phase Interactive Crypto Game (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026: kept pattern, phase structure, the HMAC binding-token format and key insights; textbook gf256_mul (0x11b) and lru_cache game-tree template go |
| 121-175 | Emulator ROM-Switching State Preservation (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026 but the body restates one idea four times around a generic pwntools loop; kept the pattern line (/load swaps ROM, keeps registers/RAM/PC) |
| 176-197 | Python Marshal Code Injection (iCTF 2013) | reduce | 풀이 기록 | iCTF 2013: kept key insight (marshal.loads of code objects = code execution with server globals) |
| 198-220 | Benford's Law Frequency Distribution Bypass (iCTF 2013) | reduce | 풀이 기록 | iCTF 2013: kept pattern (server checks digit frequency against Benford, craft compliant input); formula is textbook |
| 221-260 | Parallel Connection Oracle Relay (Hack.lu 2015) | reduce | 풀이 기록 | Hack.lu 2015: kept the 3-step sacrifice-one-connection scheme; threading boilerplate goes |
| 261-296 | Nonogram Solver to QR Code Pipeline (SECCON 2015) | reduce | 풀이 기록 | SECCON 2015: kept key insight incl. the quiet-zone pitfall; pseudo-pipeline goes |
| 297-325 | 100 Prisoners Problem / Cycle-Following Strategy (Sharif CTF 2016) | archive | 일반 개념 | classic 100 prisoners cycle-following with 1-ln2; textbook, no challenge specifics |
| 404-446 | BuildKit Daemon Exploitation for Build Secrets (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026: kept everything technical (buildctl flags, secret mount, ; false trick, recognition); real-world aside and References go |
| 449-463 | Privileged Container Breakout | archive | 일반 개념 | privileged container host-mount/nsenter breakout; textbook |
| 464-479 | Docker Socket Escape | archive | 일반 개념 | docker.sock escape via CLI or API; textbook |
| 507-529 | 15-Puzzle Solvability as Bit Encoder (SharifCTF 8) | reduce | 풀이 기록 | SharifCTF 8: kept key insight (solvability parity = 1 bit per puzzle); inversion counter is textbook |
| 530-555 | Taint Analysis Bypass in Custom Language via Type Coercion (PlaidCTF 2 | reduce | 풀이 기록 | PlaidCTF 2018: kept pattern (if secrecy follows return type, function coercion hides side effects); code is in the challenge's private language |
| 556-585 | Shredded Document Pixel-Edge Reassembly Under Time Pressure (Nuit du H | reduce | 풀이 기록 | Nuit du Hack 2018: kept pattern (edge bitmasks, XOR/popcount distance, greedy placement, OCR) |
| 586-601 | References | archive | 풀이 기록 | challenge-name index with no facts |
| 602-622 | Levenshtein Distance Oracle Attack (SunshineCTF 2016) | reduce | 풀이 기록 | SunshineCTF 2016: kept the 3-step oracle strategy (empty string, repeated char, binary search positions) |
| 623-640 | SECCOMP Bypass via High-Bit File Descriptor Trick (33C3 CTF 2016) | reduce | 풀이 기록 | 33C3 2016: kept pattern (close(0x8000000000000002), 64-bit compare vs int truncation) and the general width-mismatch insight; code repeats it |
| 641-662 | rvim Jail Escape via Custom vimrc with Python3 Execution (BKP 2017) | reduce | 풀이 기록 | BKP 2017: kept pattern (rvim -u vimrc with :python3) and key insight (check :version for +python3/+lua/+ruby) |
| 663-690 | Restricted vim Escape via CTRL-W F and netrw File Browser (TokyoWester | reduce | 풀이 기록 | TokyoWesterns 2018: kept pattern, keystroke block and key insight; only the References line goes; trailing See-also lines stay |

**`ctf-misc/games-and-vms-4.md`** (230줄 → 46줄, 11 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 20-46 | XSLT as Turing-Complete VM for Binary Search (35C3 2018) | reduce | 풀이 기록 | 35C3 2018: kept pattern (XSLT choose/call-template recursion as VM, binary-search oracle); XSLT skeleton is generic |
| 47-61 | JavaScript MAX_SAFE_INTEGER Successor Equality (35C3 2018) | archive | 일반 개념 | 2^53 float boundary x+1===x; textbook |
| 62-79 | Binary Search Oracle in Comparison-Only DSL (35C3 2018) | archive | 일반 개념 | bitwise binary search over a comparison oracle; textbook |
| 80-97 | Blind SQLi via Script-Engine Timeout Error (35C3 2018) | reduce | 풀이 기록 | 35C3 2018: kept pattern (conditional pause inside eval, timeout as boolean) |
| 98-115 | OEIS Sequence Lookup Automation for Recurrence Puzzles (X-MAS CTF 2018 | reduce | 풀이 기록 | X-MAS 2018: kept pattern (query OEIS search for the next term, PoW wrapper) |
| 116-135 | QR Code Reassembly from Format-String Structural Constraints (Square C | reduce | 풀이 기록 | Square CTF 2018: kept pattern with the QR invariants (finder, timing, dark module, 32 valid 15-bit format strings); pseudocode goes |
| 136-158 | Matrix Exponentiation for Fibonacci-Like Recurrence (Pwn2Win 2018) | archive | 일반 개념 | 2x2 matrix exponentiation for linear recurrences; textbook |
| 159-176 | Tribonacci Recurrence for Frog Jump Counting (FireShell 2019) | archive | 일반 개념 | tribonacci stair-climbing recurrence; textbook |
| 177-199 | Selenium + Tesseract for Dynamic Font CAPTCHA (Square CTF 2018) | reduce | 풀이 기록 | Square CTF 2018: kept pattern (Selenium screenshot, Tesseract, x->* and {->( fixes) and the cmap fallback pointer |
| 200-216 | Brainfuck Decodes Piet Image URL — Multi-Layer Polyglot (RITSEC 2018) | reduce | 풀이 기록 | RITSEC 2018: kept pattern (bf -> URL -> thumbnail border as Piet -> npiet) |
| 217-230 | Bytebeat Synth Code Recognition for Hidden Audio (RITSEC 2018) | reduce | 풀이 기록 | RITSEC 2018: kept pattern with interpreter URL and the recognition signature |

**`ctf-misc/games-and-vms.md`** (530줄 → 212줄, 21 KB → 10 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 31-70 | WASM Game Exploitation via Patching | reduce | 풀이 기록 | Pragyan 2026: kept pattern, key insight and the WAT patch facts (bestScore -1000->1000, i64.lt_s->i64.gt_s); challenge-specific JS driver and repeated lesson go |
| 117-132 | PyInstaller Extraction | archive | 도구 기본 사용법 | basic pyinstxtractor usage plus a 4-step opcode-remap outline with no specifics |
| 133-149 | Marshal Code Analysis | archive | 도구 기본 사용법 | basic marshal.load/dis and co_consts/co_names tips |
| 168-177 | (절 내부) ```python | archive | 일반 개념 | basic Z3 BitVec template (parent intro only) |
| 179-199 | YARA Rules with Z3 | archive | 일반 개념 | Z3 template again with literal-byte and range constraints; nothing YARA-specific |
| 200-211 | Type Systems as Constraints | reduce | 일반 개념 | kept the idea (type-level puzzle: do not compile, extract constraints and solve with Z3); the regex is challenge-specific |
| 212-264 | Z3 SAT Solving for Boolean Logic Gate Networks (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026 but body is a stock gate-network-to-Z3 translation; kept the pattern line |
| 283-291 | K8s Privilege Escalation Checklist | archive | 일반 개념 | generic K8s privesc checklist (kubectl auth can-i etc.); the LACTF chain above stays |
| 298-316 | Finding Exploitable Values | archive | 일반 개념 | search loop for float remainders; the worked 0.56 example in Exploitation Strategy stays |
| 338-343 | Why It Works | archive | 일반 개념 | float64 precision explanation; textbook |
| 344-350 | Red Flags in Challenges | archive | 일반 개념 | recognition bullets already implied by the pattern line |
| 351-378 | Quick Test Script | archive | 일반 개념 | generic search script duplicating the strategy section |
| 379-419 | Custom Assembly Language Sandbox Escape (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026: kept pattern, the instruction-level MRO chain and filter bypasses; generic 5-point approach list goes |
| 420-454 | Lua Sandbox Escape via Function Name Injection (CSAW CTF 2016) | reduce | 풀이 기록 | CSAW 2016: standard Lua sandbox bypass list; kept key insight (table lookup, concat, io.popen, loadstring) |
| 455-472 | Ruby Sandbox Escape via TracePoint.trace (HITCON 2017) | reduce | 풀이 기록 | HITCON 2017: kept pattern and the 3-line TracePoint.trace(:c_call) payload; repeated explanation goes |
| 473-517 | Pixel-Sampling BFS Maze Auto-Solver (HackCon 2018) | reduce | 풀이 기록 | HackCon 2018: kept key insight (sample one pixel at each cell centre, then BFS); stock BFS script and References go |
| 518-530 | References | reduce | 풀이 기록 | challenge-name index goes; the See-also navigation lines to parts 2 and 3 stay |

**`ctf-misc/linux-privesc.md`** (333줄 → 238줄, 18 KB → 13 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 177-192 | NFS Share Exploitation for Sensitive Data (Slonik HTB) | archive | 일반 개념 | showmount -e / mount -t nfs is basic enumeration. |
| 213-227 | Squid Proxy Pivoting to Internal Services (Bamboo HTB) | archive | 일반 개념 | curl -x through Squid on 3128 to reach 127.0.0.1 services is basic proxy pivoting. |
| 255-271 | sudo file -m Magic File Directory Traversal (OTW Advent 2018) | reduce | 풀이 기록 | Kept the file -m pattern, exact invocation and the -i -r chain; the GTFOBins-style insight and References go. |
| 272-291 | CVE-2018-19788 — polkit UID Integer Overflow → Systemd RCE (OTW Advent | reduce | 풀이 기록 | Well-known CVE; Pattern line keeps the UID > INT_MAX condition, the constant and the systemctl step. |
| 292-311 | Sudo Glob Path + Symlink Confused Deputy via vim (STEM CTF 2019) | reduce | 풀이 기록 | Pattern line states the sudoers glob rule and the symlink trick; the rest is walkthrough and defence notes. |
| 312-333 | TOCTOU Symlink Swap Race on FileChecker (STEM CTF 2019) | archive | 일반 개념 | stat()/open() TOCTOU symlink-swap race with two bash loops is textbook. |

**`ctf-misc/pyjails.md`** (1091줄 → 670줄, 44 KB → 30 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 52-64 | Identifying Jail Type | archive | 일반 개념 | Generic error-message-to-filter-type table; any model derives this from the error text. |
| 65-99 | Systematic Enumeration | archive | 일반 개념 | Generic probe lists and a brute-force loop for enumerating what a jail blocks. |
| 100-136 | Oracle-Based Challenges | archive | 일반 개념 | Binary/linear search over a comparison oracle is textbook; the L/Q/S naming is already in the SKILL.md index row. |
| 137-148 | Building Strings Without Concat | archive | 일반 개념 | Hex-escape string building is textbook. |
| 151-156 | Via Class Hierarchy | archive | 일반 개념 | Classic __mro__/__subclasses__ walk in outline. |
| 157-161 | Compile Bypass | archive | 일반 개념 | exec(compile(__import__('os')...)) is textbook. |
| 162-212 | Unicode Bypass — NFKC Normalization | reduce | 일반 개념 | NFKC identifier normalisation is well known; kept the PEP statement and the pitfall that getattr/vars/__dict__ do not normalise. The table's codepoint labels are wrong (U+1D41F is bold f, superscripts |
| 213-220 | Getattr Alternatives | archive | 일반 개념 | format-string attribute access and vars() are textbook getattr substitutes. |
| 252-287 | Mastermind-Style Jails | archive | 일반 개념 | Mastermind-style position/character search loops are generic. |
| 288-308 | Server Communication | archive | 일반 개념 | pwntools connect/send/recv boilerplate. |
| 309-325 | Magic File ReDoS | reduce | 일반 개념 | Kept the evil magic-file regex line; the timing helper is a generic requests stopwatch. |
| 455-468 | When __loader__ Is Not Available | archive | 일반 개념 | f.__globals__['__builtins__'] / C.__init__.__globals__ is textbook; References line goes with it. |
| 518-537 | Python eval() Jail Escape via Tuple Injection (Codegate 2018) | reduce | 풀이 기록 | 2018 writeup; key-insight line carries tuple injection via commas, \x5f underscore bypass and stored-variable eval. |
| 538-558 | Python f-string Config Injection via Stored eval (INShAck 2018) | reduce | 풀이 기록 | 2018 writeup; the Pattern line holds the full two-key recipe (heading is linked from SKILL.md and stays). |
| 559-569 | Hints Cheat Sheet | archive | 일반 개념 | Hint-to-meaning table for specific old challenges; points at sections that are archived. |
| 570-594 | func_globals to Module Chain Traversal (PlaidCTF 2013) | reduce | 풀이 기록 | 2013 writeup of the classic subclasses walk; kept the one line naming the catch_warnings -> linecache -> os chain and the index-varies caveat. |
| 617-649 | Python Name Mangling and Attribute Access (Tokyo Westerns 2017) | archive | 일반 개념 | Name mangling, co_consts and __doc__ are plain textbook Python; nothing challenge-specific survives. |
| 650-665 | Multi-Stage Payload with Class Attribute Persistence (PlaidCTF 2013) | reduce | 풀이 기록 | 2013 writeup; key insight (class attributes persist across eval calls, split payload over submissions) kept. |
| 666-690 | Restricted vim Escape via K (man) to :!sh (TokyoWesterns CTF 4th 2018) | reduce | 풀이 기록 | 2018 writeup; key-insight line keeps the K/keywordprg -> man -> less chain, other child-spawning commands and LESSSECURE=1. |
| 691-721 | dir() Attribute Lookup Escape Bypassing __class__ Blocklist (InCTF 201 | reduce | 풀이 기록 | 2018 writeup; Pattern line states the substring filter and the dir()-index + getattr technique. |

**`ctf-misc/rf-sdr.md`** (91줄 → 63줄, 4 KB → 3 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 10-37 | Analysis Pipeline | archive | 일반 개념 | Generic numpy load / FFT / mix-to-baseband / FIR pipeline; the \|x\|^2 symbol-rate trick is restated in Key Insights. |

### 3.5 파일 간 안내 문장

내용이 어긋난 'See also / For X, see Y' 문장 43줄(세 `disk-*` 파일의 `## See Also` 절 포함)을 같은 이름의 archive 파일 끝으로 옮겼습니다. archive된 절을 가리키던 링크 4곳(`ctf-crypto/rsa-attacks.md` 목차 1줄, `ctf-web/field-notes.md` 2곳, `ctf-web/auth-infra.md` 1줄)도 지웠습니다.

## 4. 파일 분할 (400줄 초과)

| 원래 파일 | 옮긴 곳 | 옮긴 절 |
|-----------|---------|---------|
| `ctf-web/auth-and-access.md` | `ctf-web/login-bruteforce-modes.md` | Login Form Brute-Force 안의 `#### Mode 2: HTTP Basic Auth`, `#### Mode 3: Frontend-Encrypted Password` (절 하나가 508줄이라 둘로 나눔) |
| `ctf-web/auth-and-access.md` | `ctf-web/login-bruteforce.md` | Login Form Brute-Force |
| `ctf-web/tools-mcp.md` | `ctf-web/tools-mcp-burp.md` | Burp Suite MCP (Wire-Level Exploitation) |
| `ctf-web/field-notes.md` | `ctf-web/modern-web-patterns.md` | Modern Web CTF Patterns (2025/2026) |
| `ctf-crypto/lattice-and-lwe.md` | `ctf-crypto/lattice-ntru-ggh-mersenne.md` | NTRU Lattice Recovery (G1) -- NTRU / NTRU Prime / Kyber Flattening; GGH Embedding / CVP Closest Vector (G2); Mersenne AJPS / MLHRSP Small Roots (G3) -- p = 2^n -1; BDD Predicate / LadderLeak -- Below HNP (G6/G17) |
| `ctf-crypto/advanced-math.md` | `ctf-crypto/coppersmith.md` | Coppersmith via Howgrave-Graham Lattice (fpylll primary); Coppersmith's Method (Close Private Keys); Coppersmith's Method (Structured Primes, LACTF 2026) |
| `ctf-crypto/advanced-math.md` | `ctf-crypto/rsa-attacks-2.md` | Quaternion RSA |
| `ctf-misc/pyjails.md` | `ctf-misc/pyjails-restricted-charset.md` | Decorator-Based Escape (No Call, No Quotes, No Equals); Restricted Character Repunit Decomposition (BearCatCTF 2026); Restricted Charset Number Generation (PlaidCTF 2013); Filter'd Length-Limit Re-evaluation (JailCTF 2024 — M=14); Modern Filter Trio: impossible / one / primal |

분할 때문에 고친 문장: `ctf-web/SKILL.md`의 brute-force 규칙이 가리키는 파일 이름(`auth-and-access.md` → `login-bruteforce.md`, `login-bruteforce-modes.md`), 본문에 파일 이름으로 적힌 Coppersmith와 NTRU/GGH/Mersenne 위치 4곳(`coppersmith.md`, `lattice-ntru-ggh-mersenne.md`), `ctf-reverse/tools-mcp-ghidra.md`의 Burp 링크 1곳. 문장의 다른 부분은 그대로입니다.

## 5. 판단이 어려워 남긴 항목과 확인이 필요한 내용

### 5.1 판단 보류로 남긴 절

| 파일 | 줄 (적용 전) | 절 | 이유 |
|------|--------------|----|------|
| `ctf-crypto/advanced-math.md` | 707-742 | Polynomial Arithmetic in GF(2)[x] | Textbook GF(2)[x] helpers, but the kept Nullcon 2026 Polynomial CRT section calls poly_add/poly_mul from here; left in place so that code still has its helpers. |
| `ctf-crypto/advanced-math.md` | 793-818 | Polynomial CRT in GF(2)[x] (Nullcon 2026) | Nullcon 2026 (recent, leans keep) but the body is generic polynomial CRT and its code calls poly_mul/poly_add from the GF(2)[x] section archived above (poly_xgcd/poly_mod were never defined anywhere). |
| `ctf-crypto/exotic-crypto.md` | 229-261 | Tropical Semiring Residuation Attack (BearCatCTF 2026) | 2026 exotic scheme; the residuation formula lives inside the short code block, so the section is kept whole rather than reduced to prose |
| `ctf-crypto/historical.md` | 9-89 | Lorenz SZ40/42 (Tunny) Cipher | Delta-attack outline (lines 23-65) is partly reconstructible, but it carries wheel periods, the 2,313,472 candidate count and stepping rules next to the pitfalls list and ITA2 code table; kept whole |
| `ctf-crypto/lattice-and-lwe.md` | 848-900 | Mersenne AJPS / MLHRSP Small Roots (G3) -- p = 2^n -1 | 2024 material (ePrint 2024/2080, n=11213 w=10) so left whole, but the code is a non-functional skeleton returning None; the only facts are in prose and comments (s=5, 6x6, xi~0.14, BKZ 20). |
| `ctf-crypto/lattice-and-lwe.md` | 955-962 | (절 내부) - Can I write the unknown as "small secret" or "small err | Checklist is generic and repeats Quick Triage / Common Failure Modes, so it would be archived, but its section ends on protected line 963; left in place rather than orphan the heading. |
| `ctf-crypto/modern-ciphers-4.md` | 217-219 | (절 내부) **Pattern (Partitioning Oracle, 2020–2023):** Many real A | Recent-topic prose kept, but the lattice framing and the citations look unreliable (the published attack builds multi-key collisions by polynomial interpolation over GF(2^128); authors are Len, Grubbs, Ristenpart). Owner may want to rewrite |
| `ctf-crypto/modern-ciphers-4.md` | 298-305 | (절 내부) \| Primitive \| State \| Rate $r$ \| Capacity $c$ \| Rounds \|  | Parameter table kept per domain notes, but some cells look wrong or dated (Sparkle/Esch256 row: rate/capacity and step counts, stray '2^130-like?'; Ascon rows follow the v1.2 big-endian/0x80 convention, not NIST SP 800-232). |
| `ctf-crypto/modern-ciphers.md` | 35-42 | AES-CFB-8 Static IV State Forging | CFB-8 static-IV shift-register forging is close to textbook (Zerologon-style), but the section is already just two lines and is a SKILL.md trigger; left in place. |
| `ctf-crypto/rsa-attacks-2.md` | 67-101 | RSA Cube Root CRT when gcd(e, phi) > 1 (BearCatCTF 2026) | Technique (per-prime e-th roots plus CRT enumeration) is well known, but it is 2026 material and the sympy nthroot_mod(all_roots=True)/crt calls are a compact recipe; left whole. |
| `ctf-crypto/stream-ciphers.md` | 209-218 | Common LFSR Lengths and Polynomials | Model likely knows these primitive polynomials, but exact tap sets are easy to get wrong and the table is 10 lines |
| `ctf-crypto/zkp-and-advanced.md` | 200-231 | Garbled Circuits: AES Key Recovery via Metadata Leakage (srdnlen | srdnlenCTF 2026 (recent, kept whole); the code block is partly a stub (garble_and returns undefined names) but the attack steps and gate count 1360 are specific. |
| `ctf-forensics/disk-advanced.md` | 153-208 | Linux Ransomware Memory-Key Recovery (MetaCTF 2026) | MetaCTF 2026: mixed generic steps (unzip -l, strings) and a reusable recipe (anchored raw-memory candidate scan with magic-byte validation when linux.* plugins return empty); left whole for recency |
| `ctf-forensics/disk-and-memory.md` | 237-265 | PowerShell Ransomware Analysis | No key-insight line; mostly generic but carries the power_dump.py pointer and the Get-Random 24-char key regex, and SKILL.md routes 'PowerShell ransomware in a minidump' here |
| `ctf-forensics/network-advanced.md` | 65-85 | NTLMv2 Hash Cracking from PCAP (Pragyan 2026) | Kept whole: 2026, and the block carries the exact NTProofStr computation inputs (identity = upper(user)+domain as-is, challenge+blob) that are easy to get wrong |
| `ctf-forensics/network-advanced.md` | 269-297 | SMB RID Recycling via LSARPC (Midnight 2026) | RID cycling itself is well known, but 2026 section with exact tshark fields (smb2.cmd, dcerpc.cn_bind_to_str) and it sets up the Timeroasting section; left whole |
| `ctf-forensics/network-advanced.md` | 484-499 | RDP Session Decryption via Extracted PKCS12 Key (HITB 2017) | Short; the Wireshark RSA-keys entry (port 3389, protocol tpkt) and openssl pkcs12 -nocerts -nodes flags are exact settings, left whole |
| `ctf-forensics/network.md` | 318-336 | USB HID Stenography/Chord PCAP (UTCTF 2024) | 2024 section, short; the Plover stenography-dictionary mapping is the non-obvious fact, left whole per recency rule |
| `ctf-forensics/peripheral-capture.md` | 109-164 | USB HID Keyboard Capture Decoding (EKOPARTY CTF 2016) | Kept whole: the block is the HID usage-ID keycode map plus report byte layout and shift mask, which the domain notes list as facts to keep |
| `ctf-forensics/signals-and-hardware.md` | 272-330 | Keyboard Acoustic Side-Channel (ApoorvCTF 2026) | Kept whole: 2026 and the code carries the tuned parameters the key insight calls critical (10 ms window, 175 ms min separation, 20 MFCC mean+std, KNN k=5) |
| `ctf-forensics/signals-and-hardware.md` | 487-505 | Linux input_event Keylogger Dump Parsing (Pwn2Win 2016) | Short and fact-bearing (24-byte struct input_event, '<QQHHi', EV_KEY/value filter); left whole although the key insight repeats the first line |
| `ctf-forensics/steganography.md` | 202-239 | PNG Height/CRC Manipulation for Hidden Content (H4ckIT CTF 2016) | A model writes the IHDR height/CRC brute force from memory, but the domain notes list IHDR layout and CRC coverage as keep facts and the code block carries exactly those offsets; SKILL.md also links here. |
| `ctf-forensics/stego-advanced-2.md` | 237-266 | High-Resolution SSTV Custom FM Demodulation (PlaidCTF 2017) | PlaidCTF 2017 (old) but the arccos + derivative FM demodulation and the 1500-2300 Hz pixel mapping are an exact, unusual transform that the code block carries; left whole. |
| `ctf-misc/dns.md` | 38-65 | DNSSEC NSEC Walking | The walker is a generic loop, but it is Nullcon 2026 material and the domain notes list NSEC walking as keep. |
| `ctf-misc/encodings.md` | 240-245 | QR Structure | only finder size and the 4v+17 formula, which a model knows; left in because the domain notes list QR version/layout facts as keep and it is 4 lines |
| `ctf-misc/field-notes.md` | 35-44 | SHA-256 Length Extension Attack | Length extension is textbook, but the hlextend call and argument order are easy to get wrong; kept. |
| `ctf-misc/linux-privesc.md` | 126-144 | PostgreSQL COPY TO PROGRAM RCE (Slonik HTB) | COPY TO PROGRAM + pg_read_file is known to a model, but the domain notes list it as keep and SKILL.md links this heading. |
| `ctf-misc/linux-privesc.md` | 161-176 | SSH Unix Socket Tunneling (Slonik HTB) | ssh -L port:/unix/socket with -T -fN under a /bin/false shell: known but easy to get wrong; left in place. |
| `ctf-misc/pyjails.md` | 221-237 | Walrus Operator Reassignment | Walrus reassignment of the jail's allowed-charset variable plus octal escapes: short and tied to one restriction, though a model likely knows it; payload text is sloppy. |
| `ctf-misc/pyjails.md` | 595-616 | Restricted Charset Number Generation (PlaidCTF 2013) | 2013 section but the recursive ~/<</[]<[]/{}<[] generator is the exact payload for a no-alphanumeric jail (Python 2 only: {}<[] raises TypeError on 3); kept whole. |
| `ctf-web/auth-jwt.md` | 68-73 | Weak Secret Brute-Force | Weak-secret cracking is textbook, but hashcat -m 16500 and flask-unsign are tool facts the domain notes say to keep; 6 lines |
| `ctf-web/auth-jwt.md` | 142-150 | JWT Balance Replay (MetaShop Pattern) | MetaShop writeup, but the five steps are the technique itself and only 9 lines |
| `ctf-web/client-side-advanced.md` | 137-164 | PBKDF2 Prefix Timing Oracle via postMessage (UNbreakable 2026) | UNbreakable 2026; probe loop is generic pseudo-code but recent and short, left whole |
| `ctf-web/client-side-advanced.md` | 325-337 | CSP Bypass via link prefetch (Boston Key Party 2016) | link prefetch / meta refresh scriptless exfil is widely known and partly outdated in current Chrome; short, left whole |
| `ctf-web/client-side.md` | 187-203 | React-Controlled Input Programmatic Filling | React native value setter + input/change events: widely known but an API detail that is easy to get wrong; left whole |
| `ctf-web/client-side.md` | 204-211 | Magic Link + Redirect Chain XSS | Three-line magic-link login-CSRF to self-XSS idea; terse and cheap, left in place |
| `ctf-web/client-side.md` | 389-400 | JSFuck Decoding | JSFuck decode trick (strip trailing () and toString) is known, but short and 2026; left whole |
| `ctf-web/cves.md` | 215-235 | CVE-2024-28184: WeasyPrint Attachment SSRF / File Read | pdfdetach commands are basic tool usage, but they are the extraction step for the blind oracle; left whole |
| `ctf-web/cves.md` | 362-374 | Detection Checklist | Detection checklist duplicates the sections above but works as a trigger index; its last line (374) is protected, so left whole |
| `ctf-web/field-notes.md` | 286-443 | Modern Web CTF Patterns (2025/2026) | Kept whole on the recency instruction, but every subsection is generic checklist prose with no CVE, version, challenge name or exact payload; strong candidate for archive if the owner agrees |
| `ctf-web/python-requests.md` | 242-294 | 8. Processing Chain — 14 Rules + Final URL-Encode | Custom 14-rule processing chain kept per domain note; a model could write it and scripts/async_fuzz.py already ships apply_processing |
| `ctf-web/python-requests.md` | 359-387 | 11. Header/Param Spray, Cookie/JWT, Proxy (Burp 127.0.0.1:8080) | Plain session code, kept only as the single remaining carrier of proxy/verify/cookie/bearer settings and the header-spray recipe |
| `ctf-web/server-side-2.md` | 37-44 | OOB XXE with External DTD | OOB XXE with external DTD is well known, but the nested &#x25; parameter-entity syntax is easy to get wrong and it is 8 lines; left in place. |
| `ctf-web/server-side-advanced.md` | 335-365 | XXE with External DTD Filter Bypass | 2026 section; external-DTD technique is textbook but the filter-only-on-upload condition and webhook.site token/default_content API are specific; left whole |
| `ctf-web/server-side-exec.md` | 135-146 | Server-Side JS eval Blocklist Bypass | ['con'+'structor'] is close to textbook, but it is a specific keyword-blocklist bypass payload and short; left in place. |
| `ctf-web/server-side-exec.md` | 224-240 | Prolog Injection (PoliCTF 2015) | PoliCTF 2015 Prolog injection is niche and nearly every line is payload or predicate names; left whole rather than cutting one line. |
| `ctf-web/server-side.md` | 168-181 | Jinja2 RCE | Basic Jinja2 RCE is textbook, but the block also carries the no-quotes bytes([0x6f,0x73]).decode() bypass and code blocks are all-or-nothing; left in place. |
| `ctf-web/server-side.md` | 236-255 | Twig SSTI | Version-specific Twig chains (1.x _self.env, 3.x map filter) kept whole. NOTE factual error on lines 241 and 254: {{7*'7'}} gives 49 in Twig and 7777777 in Jinja2, the file states the reverse. |
| `ctf-web/web3.md` | 206-245 | Phantom Market Unresolve + Force-Funding (DiceCTF 2026) | DiceCTF 2026 challenge-specific drain cycle; narrative-heavy but recent and has EIP-6780 / .call gotchas, left whole |
| `ctf-web/web3.md` | 385-396 | Web3 CTF Tips | Tips mix basics (cast usage, faucets) with facts (contract nonce starts at 1, CREATE address derivation, mapping slot); left whole |

### 5.2 원문에 틀렸을 수 있는 내용 (작성 시점에는 고치지 않음)

> 이 목록의 live 항목은 이후 확인을 거쳐 일부를 고쳤습니다. 결과는 8절에 있습니다.

판정 중 agent가 기억에 비춰 틀렸다고 지적한 것입니다. 대부분 명세와 대조하지 않은 지적이므로 확인이 필요합니다. 이번 작업은 삭제와 이동만 했고 내용은 고치지 않았습니다.

- **live 파일에 남아 있음** `ctf-web/server-side.md`: `{{7*'7'}}` 결과가 Twig는 `7777777`, Jinja2는 `49`라고 적혀 있는데 반대라는 지적입니다 (Jinja2가 `7777777`).
- **live** `ctf-crypto/ecc-attacks.md`: invalid-curve 표와 checklist의 twist order 식, 표 3행의 `d = y/x`.
- **live** `ctf-crypto/stream-ciphers.md`: MICKEY state 크기와 init clock 수, Grain-128a init 320, RC4A / VMPC / Spritz 표의 행.
- **live** `ctf-crypto/modern-ciphers-4.md`: partitioning-oracle의 lattice 서술과 인용, sponge 표의 Sparkle과 Ascon 행.
- **live** `ctf-forensics/linux-forensics.md`: KeePass 'Argon2 = mode 13400'.
- **live** `ctf-misc/pyjails.md`: 𝐩를 U+1D41F로 표기한 줄 (실제 U+1D429라는 지적).
- **live** `ctf-crypto/rsa-attacks.md` 72행: 다른 파일을 `modern-ciphers.md:409`처럼 줄 번호로 인용합니다. 그 줄 번호는 이제 맞지 않습니다.
- **archive로 간 것 (틀렸다는 이유가 판정에 반영됨)**: `prng.md`의 PCG multiplier와 xoroshiro/xoshiro 상수, MT19937 `getrandbits(63)` 설명, `rsa-attacks-2.md`의 implicit factoring 문턱값, `dh-attacks.md` docstring의 sympy pitfall, `advanced-math.md`의 approximate-GCD basis, `lattice-and-lwe.md`의 truncated-LCG basis.
- **archive로 간 것 (틀렸지만 판정 이유는 아님)**: KAPE tree의 PSReadLine 경로(`Local` → 실제는 `Roaming`), XZ script의 flags 위치(EOF-6 → EOF-4), BTRFS `subvolume list` 인자, `ctf-web/field-notes.md`의 Twig/Jinja2 줄.

### 5.3 그 밖에 알아 둘 점

- **ctf-ai-ml, ctf-osint, ctf-malware는 분류하지 않았습니다.** 요청 범위가 아니었습니다. 합쳐서 168 KB이고 400줄 넘는 파일이 5개 있습니다.
- **`ctf-web/modern-web-patterns.md`** (157줄): 2025/2026 표시가 붙은 checklist입니다. 판정 agent는 payload나 버전이 없는 일반 서술이라 archive가 맞다고 봤지만 최근 자료 기준에 따라 남겼습니다.
- **`ctf-web/field-notes.md`** (305줄): 다른 파일을 한 줄로 요약하는 catalog입니다. pwn과 reverse에서 한 것처럼 중복 항목을 통째로 뺄 수 있습니다.
- **중복 절**: `ctf-crypto/rsa-attacks.md`와 `advanced-math.md`에 같은 제목의 절이 셋 있습니다(Manger, Polynomial CRT in GF(2)[x], Affine Cipher over Non-Prime Modulus). 원본부터 그랬고 그대로 뒀습니다.
- **stub code**: crypto의 fpylll 예시 일부는 `NotImplementedError`나 `???`가 든 placeholder였고, 그런 블록은 archive로 갔습니다. Sage 설치 여부는 확인하지 않고 'Sage가 있다'고 가정한 판정이 있습니다(Smart's attack의 순수 Python 구현을 뺀 것).
- **reduce 후 문장 연결**: 코드 블록이 빠지면서 '아래 코드처럼'으로 끝나는 문장이 남은 곳이 있습니다(예: `ctf-forensics/peripheral-capture.md`의 'Then render with SVG…'). 내용을 고치지 않는 원칙에 따라 그대로 뒀습니다.
- **README**: 수치와 범위 문장만 고쳤습니다. skill 표의 'Covers' 설명은 1차 후속 작업 때 문장 그대로입니다.

## 6. test와 eval

- 2차 작업에서 `tests/`와 `evals/`는 고치지 않았습니다. eval 규칙 주석의 SKILL.md 줄 번호(Rule A~H)는 모두 그대로 맞습니다.
- test가 문자열을 확인하는 세 파일(`pyjails.md`의 `Audit-Hook`, `bashjails.md`의 `BASH_ENV`, `encodings-advanced.md`의 `pngcheck`/`binwalk`)은 해당 절을 남겨 통과합니다. `pyjails.md`를 나눌 때 Audit-Hook 절은 원래 파일에 뒀습니다.

## 7. 되돌리는 방법

1차와 같습니다. `archive/<skill>/<파일>`의 `<!-- diet: ... -->` 주석 아래 블록이 절의 원문입니다. 파일 전체는 `git checkout main -- <path>`로 되돌릴 수 있습니다.

## 8. 사실 수정 (후속, 2026-11-29)

5.2절에서 live 파일에 남아 있다고 적은 항목을 하나씩 확인했습니다. 실행이나 문서로 확인된 것만 고쳤고, 확인하지 못한 것은 그대로 뒀습니다. 이 절의 수정은 '삭제와 이동만' 원칙의 예외이며 사용자 요청에 따른 것입니다.

### 8.1 고친 것

| 파일 | 원래 내용 | 고친 내용 | 확인 방법 |
|------|-----------|-----------|-----------|
| `ctf-web/server-side.md` (2곳) | `{{7*'7'}}`가 Twig에서 `7777777`, Jinja2에서 `49` | Twig `49`, Jinja2 `7777777` | Jinja2 3.1.6에서 직접 렌더링해 `7777777` 확인, PHP 8.3에서 `7*"7"`이 `49`임을 확인. Kettle의 SSTI whitepaper(Black Hat US 2015)도 같은 값을 적습니다. Twig 자체는 설치돼 있지 않아 실행하지 못했습니다 |
| `ctf-misc/pyjails.md` | `𝐩`를 U+1D41F로 표기 | U+1D429 | 파일 안의 글자를 Python `unicodedata`로 확인 (U+1D41F는 bold small f) |
| `ctf-forensics/linux-forensics.md` | hashcat `-m 13400`을 Argon2용이라고 설명 | KDBX v4는 hashcat 7.1.0 이상의 `-m 34300`(Argon2) 또는 `-m 34301`(AES-KDF), `-m 13400`은 KDBX v2/v3 | hashcat 7.1.0 release notes(KDBX v4 추가, 그전에는 v2/v3만 지원), hashcat issue #4614(34300, 34301 모드 이름) |
| `ctf-crypto/ecc-attacks.md` | cusp `y^2=x^3`에서 `dP=(d^2,d^3)`, `d = y/x` | `dP=(d^-2,d^-3)`, `d = x/y` | 소수체에서 직접 스칼라 곱을 계산해 세 값의 `d`로 확인 |
| `ctf-crypto/ecc-attacks.md` (2곳) | twist order를 `p+1-#E`, 확인 명령을 `factor(p+1-t)`로 표기 | `2(p+1)-#E`, `factor(p+1+t)` | 작은 소수에서 곡선과 twist의 점 개수를 직접 세어 `#E + #E' = 2p+2` 확인 |
| `ctf-crypto/stream-ciphers.md` | Grain-128a 초기화 320 clock (표, 본문, checklist) | 256 | Grain-128a 명세를 인용한 문헌(Wikipedia, Lund 대학 자료)의 '256 times without producing keystream' |
| `ctf-crypto/stream-ciphers.md` | MICKEY 2.0 state 211 bit(100+111), init 211; MICKEY-128 2.0 state 260, init 260 | MICKEY 2.0: 100-bit register 둘(200 bit), preclock 100. MICKEY-128 2.0: 160-bit register 둘(320 bit), preclock 160. IV 길이는 0~80 / 0~128 | ePrint 2014/262의 MICKEY 계열 명세 요약(register 길이 100/160, INIT 알고리즘) |
| `ctf-crypto/stream-ciphers.md` | VMPC KSA와 PRGA 식 | 설계자 페이지의 식: KSA는 `s=P[s+P[n]+K[i]]; swap` 768회(key, 그다음 IV), PRGA는 `s=P[s+P[n]]`, 출력 `P[P[P[s]]+1]`, swap, `n++`. 공격 메모의 KSA 식도 같이 수정 | vmpcfunction.com의 Table 1, Table 2 |
| `ctf-crypto/stream-ciphers.md` | Spritz update에 `a+=w` 포함 | `a+=w` 삭제 | Spritz 의사코드를 실은 arXiv 1502.01763의 Update 함수 |
| `ctf-crypto/stream-ciphers.md` | RC4A가 `S1`, `S2`를 번갈아 쓰고 독립적으로 복구 가능하다는 설명 | 출력이 서로 다른 쪽 배열에서 나옴(`S2[S1[i]+S1[j1]]`, `S1[S2[i]+S2[j2]]`), 두 배열을 함께 모델링해야 함 | RC4A 구조를 설명한 Springer 논문(RC4A와 VMPC 공격, 2005)의 의사코드 |
| `ctf-crypto/modern-ciphers-4.md` | 인용 'Len–Meyer–Springer', 'Albertini et al. Key-Committing AEAD (2023)' | 'Len, Grubbs, Ristenpart (USENIX Security 2021)', 'Albertini et al. How to Abuse and Fix Authenticated Encryption Without Key Commitment (USENIX Security 2022)' | USENIX 발표 페이지 |
| `ctf-crypto/modern-ciphers-4.md` | sponge 표의 Sparkle 행: rate 256, capacity 128, 10/7 step | Esch256은 Sparkle384 위에서 rate 128, capacity 256, 11(big)/7(slim) step. Sparkle256은 10/7 | Sparkle 공식 페이지의 step 수, 구현 문서의 Esch256 rate 16 byte. capacity 256은 384-128로 계산한 값 |
| `ctf-crypto/rsa-attacks.md` | `modern-ciphers.md:409`를 줄 번호로 인용 (2곳) | 줄 번호 인용 삭제 | 가리키던 절이 archive로 가서 live 파일에 없음 |

### 8.2 확인하지 못해 그대로 둔 것

- `ctf-crypto/modern-ciphers-4.md`: partitioning oracle을 lattice로 푼다는 서술과 세 번째 인용('Grubbs et al. Contrived Ciphertext Splitting'). 해당 제목의 논문을 찾지 못했습니다. Sparkle 행의 padding(`0x1F`), 같은 절의 'Sparkle ARX `0x9e3779b9`'와 'Ascon/Esch are BE words'도 확인하지 못했습니다. Ascon 행은 명세와 대조하지 않았습니다.
- `ctf-crypto/stream-ciphers.md`: 'VMPC 첫 byte는 uniform, Spritz에는 RC4 bias가 없다'는 구분 실험 설명, Spritz 공격 메모, 표의 'CTF reduced' 열.
- `ctf-forensics/linux-forensics.md`: `ivanmrsulja/keepass2john` fork가 만드는 hash가 hashcat 34300 형식과 맞는지는 확인하지 않았습니다. 모드 번호만 고쳤습니다.
- 1차 보고서(`DIET_REPORT.md` 5.2절)의 pwn 항목은 이번 범위가 아니라 건드리지 않았습니다: `kernel-bypass.md`의 CET Shadow Stack 절, `.fini_array`와 Full RELRO, `argv[0]` stack-smash leak.

