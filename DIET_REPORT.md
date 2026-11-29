# DIET_REPORT

`diet` branch 작업 보고서입니다. 기준 commit은 `main` = `20d182d`, 작업일은 2026-11-27입니다.

> 2026-11-29 이후의 2차 작업(crypto, web, forensics, misc 분류와 작은 정리)은 [`DIET_REPORT_2.md`](DIET_REPORT_2.md)에 있습니다. 이 문서의 5.2절 항목 중 `ctf-misc/ctfd-navigation.md`, field-notes 중복, frontmatter, `ctf-pwn/scripts/`는 그때 처리했습니다.

## 0. 결과 요약과 검증

- 풀이 에이전트가 읽을 수 있는 skill markdown: **3,571 KB → 2,388 KB** (33% 감소).
- ctf-pwn: 1,107 KB → 278 KB, ctf-reverse: 510 KB → 253 KB.
- 6개 단계가 각각 별도 commit으로 있고, 그 뒤에 추가 요청 commit이 1개 있습니다 (`git log --oneline main..diet`).
- `main`과 remote는 건드리지 않았고, push와 merge도 하지 않았습니다. 이 repo에는 `upstream` remote가 없고 `origin`만 있습니다.

끝내기 전 확인 네 가지:

| 확인 항목 | 결과 |
|-----------|------|
| `python -m pytest tests/ -v` | 통과: 100 passed, 19 skipped (baseline은 99 passed, 19 skipped; test 1개 추가) |
| `cd evals && npm ci && npm run validate` | 통과: 세 config 모두 `Configuration is valid.` |
| 카테고리 skill의 SKILL.md 본문 150줄 이하 | 통과: 최대 129줄 (ctf-web) |
| `archive/` 밖에서 `archive/`를 가리키는 링크 없음 | 통과: 이 보고서 외에는 `archive/` 문자열이 없습니다 |

테스트 실행 방식에 대한 주의:

- 이 장비에는 `python` 실행 파일이 없고 시스템 `python3`(3.12.3)에는 pytest가 없습니다. repo 밖 임시 venv에 pytest 9.2.0을 설치해 `python -m pytest tests/ -v`를 실행했습니다. CI는 Python 3.14를 씁니다.
- 19개 skip은 `main`에도 있는 선택 의존성 skip입니다 (sympy/gmpy2/fpylll/galois, pwntools, r2 + cc, aiohttp). 이 환경에서는 해당 snippet test가 실행되지 않았습니다.
- 유료 eval(`npm run eval:*`)은 지시대로 실행하지 않았습니다. 따라서 index로 바뀐 SKILL.md에서 routing과 rule-following이 실제로 유지되는지는 측정하지 않았습니다.
- CI에 있던 markdownlint와 lychee link checker는 로컬에서 실행하지 않았습니다. 이후 사용자 요청으로 CI 자체를 지웠습니다: `.github/workflows/`, `.github/labeler.yml`, `.github/codeql/`, `.github/dependabot.yml`, `.lychee.toml`, 그리고 Pages workflow 전용이던 `scripts/generate_catalog.py`. `.markdownlint-cli2.yaml`과 `.pre-commit-config.yaml`은 로컬 pre-commit용으로 남겼습니다.

## 1. 크기와 SKILL.md 줄 수

크기는 skill 디렉터리 아래 모든 `*.md`의 byte 합입니다. 본문 줄 수는 frontmatter를 닫는 `---` 다음부터 셉니다.

| Skill | before KB | after KB | before 파일 | after 파일 | SKILL.md before (본문) | SKILL.md after (본문) |
|-------|----------:|---------:|-----------:|----------:|-----------------------:|----------------------:|
| ctf-pwn | 1,107 | 278 | 66 | 26 | 228 (218) | 75 (65) |
| ctf-reverse | 510 | 253 | 23 | 27 | 197 (187) | 90 (80) |
| ctf-crypto | 584 | 558 | 20 | 20 | 333 (323) | 120 (110) |
| ctf-web | 557 | 551 | 24 | 24 | 245 (235) | 139 (129) |
| ctf-forensics | 341 | 319 | 15 | 15 | 380 (370) | 124 (114) |
| ctf-misc | 261 | 249 | 14 | 15 | 514 (504) | 71 (61) |
| ctf-ai-ml | 70 | 67 | 4 | 4 | 118 (108) | 38 (28) |
| ctf-osint | 65 | 60 | 5 | 5 | 199 (189) | 56 (46) |
| ctf-malware | 46 | 42 | 5 | 5 | 183 (173) | 48 (38) |
| solve-challenge | 18 | 7 | 2 | 1 | 230 (219) | 142 (131) |
| ctf-similar-search | 6 | 삭제 | 1 | 삭제 | 175 (164) | 삭제 |
| ctf-writeup | 5 | 5 | 1 | 1 | 140 (129) | 141 (129) |
| **합계** | **3,571** | **2,388** | | | | |

`archive/`에는 98개 파일, 1,466 KB가 있습니다. tests와 eval staging은 `SKILL.md`가 있는 최상위 디렉터리만 읽으므로 archive를 읽지 않습니다. archive 안에는 `SKILL.md`라는 이름의 파일이 없습니다. skill 설치 도구가 repo를 통째로 복사하는 경우 archive가 디스크에 함께 놓이는지는 확인하지 않았습니다.

5단계를 적용하지 않은 skill:

- ctf-crypto, ctf-web, ctf-forensics, ctf-misc, ctf-ai-ml, ctf-osint, ctf-malware의 reference 파일은 지시서 범위(5단계는 pwn과 reverse만)에 따라 내용 분류를 하지 않았습니다. 이 skill들의 크기 감소는 SKILL.md를 index로 바꾼 데서만 나왔습니다. 400줄 넘는 reference 파일도 그대로 있습니다 (예: `ctf-web/auth-and-access.md` 1,337줄, `ctf-crypto/rsa-attacks.md` 1,282줄).

## 2. 단계별 수행 내용

| 단계 | commit | 내용 |
|------|--------|------|
| 1 | `bdff8ae` | branch 생성, baseline 측정 기록 |
| 2 | `86e3239` | `ctf-similar-search/` 삭제와 참조 제거, `solve-challenge`의 Environment Setup / Step 0 / Step 5 삭제, `difficulty-routing.md`의 모델 이름과 Codex execution 절 삭제, `ctf-writeup`에 `disable-model-invocation: true` |
| 3 | `ed1b64b` | `ctf-pwn/pwnable-tw/`(44개 파일)를 `archive/ctf-pwn/pwnable-tw/`로 이동, 9개 SKILL.md의 `## Prerequisites` 삭제 |
| 4 | `a0081e6` | 9개 카테고리 SKILL.md를 '관찰한 조건 → 읽을 파일' index로 교체 |
| 5 | `92f684c` | ctf-pwn과 ctf-reverse reference 43개 파일을 절 단위로 판정해 archive, 400줄 초과 파일 분할, index 갱신 |
| 6 | `eff7f02` | README 파일 수, eval case와 coverage test, 이 보고서 |
| 추가 | `d77e36c` | 사용자 추가 요청: `solve-challenge/difficulty-routing.md`를 archive로 옮기고 참조 제거 |
| 추가 | (이 commit) | 사용자 추가 요청: CI 삭제, README·CONTRIBUTING·`evals/README.md`·설치 script 주석을 현재 상태에 맞춤. 이후 `main`에 fast-forward merge |

### 5단계 판정을 한 방식

- 43개 파일(약 1 MB)을 9개 묶음으로 나눠 병렬 sub-agent(같은 모델)가 지시서의 분류 기준 표로 절마다 판정했고, 결과는 `파일, 줄 범위, 처리, 유형, 이유` 형식의 manifest로만 받았습니다.
- 저는 manifest 전체를 제목과 이유 단위로 검토했습니다. ctf-pwn은 유지되는 줄까지 확인했고, ctf-reverse는 통째로 archive되는 절과 판단 보류 항목 위주로 확인했습니다. 모든 절의 본문을 제가 한 줄씩 다시 읽지는 않았습니다.
- 적용은 script가 했습니다. 줄 단위로만 옮기고, 유지한 줄은 바이트 그대로입니다. 적용 후 pre-diet의 모든 줄이 live 파일이나 archive 파일 중 한 곳에 있고 새로 생긴 줄이 없음을 확인했습니다 (예외: 목차(TOC) 항목은 해당 제목이 빠지면 지웠습니다).
- 처리 종류는 세 가지입니다. `archive`는 절 전체 이동, `reduce`는 제목과 유지할 줄만 남기고 나머지 이동(archive에는 절 전체 원문 보관), `keep/unsure`는 판단이 어려워 남긴 것입니다.

## 3. archive로 옮긴 파일과 절

### 3.1 파일과 디렉터리 단위

| 옮긴 것 | 위치 | 유형 | 이유 |
|---------|------|------|------|
| `ctf-pwn/pwnable-tw/` (44개 파일, 616 KB) | `archive/ctf-pwn/pwnable-tw/` | 특정 문제의 풀이 기록 | 지시서 3단계 지정 |
| `solve-challenge/difficulty-routing.md` (7 KB) | `archive/solve-challenge/difficulty-routing.md` | 범위 밖 | 6단계 이후 사용자 요청. 모델과 effort는 상위 관리 시스템이 정합니다. signal 목록, tier별 예산, stop-loss 규칙, escalation packet, submission governor가 함께 빠졌습니다 |
| 9개 카테고리 SKILL.md의 index 이전 본문 | `archive/<skill>/SKILL.pre-index.md` | 기법 요약 나열 | 4단계에서 지운 요약, 키워드 목록, quick-start 명령을 되돌릴 수 있게 원문 보관. 파일 이름이 `SKILL.md`가 아니라서 skill로 인식되지 않습니다 |

그냥 지운 것 (지시서 지정): `ctf-similar-search/`, `solve-challenge`의 세 절, `difficulty-routing.md`의 Codex execution 절, 9개 `## Prerequisites` 절. git history에서만 복구할 수 있습니다.

### 3.2 ctf-pwn 절 목록

archive 46건, reduce 144건, 옮긴 줄(빈 줄 제외) 3,709줄입니다. 원문은 `archive/ctf-pwn/<같은 파일 이름>`에 있습니다. 줄 번호는 pre-diet 파일 기준이고, 이유는 판정 당시 기록한 영어 한 줄입니다. 파일 이름 옆의 줄 수와 크기는 판정 적용 직후 값이며, 4절의 분할과 3.4절의 안내 문장 정리 전입니다.

**`ctf-pwn/advanced-exploits-2.md`** (581줄 → 552줄, 30 KB → 29 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 511-581 | atexit PTR_MANGLE Secret Recovery via Arbitrary Read (0x00CTF 2017) | reduce | 풀이 기록 | 0x00CTF 2017 narrative; kept PTR_MANGLE internals (ROL17, fs:[0x30]), the remote _dl_fini discovery via ld.so scan and lea opcode decode, and the recognition notes; archived the generic ror/rol forge script. |

**`ctf-pwn/advanced-exploits-3.md`** (599줄 → 321줄, 32 KB → 22 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 77-110 | Game AI Arithmetic Mean OOB Read (BSidesSF 2024) | reduce | 풀이 기록 | BSidesSF 2024; kept the mean-as-divide-by-2 OOB condition, the C snippet and the Key insight; archived the generic offset brute-force loop. |
| 111-151 | Arbitrary Read/Write to Shell via GOT Overwrite (BSidesSF 2026) | reduce | 풀이 기록 | 2026 but obviously generic: given arbitrary read+write, leak GOT and overwrite strtoll with system. Kept the Key insight line on choosing the GOT entry. |
| 152-207 | Stack Leak via __environ and memcpy Overflow (BSidesSF 2026) | reduce | 풀이 기록 | Kept the read-only-primitive pattern, the six-step chain (memcpy as write, EOF to trigger return) and the Key insight; archived the placeholder script and the textbook __environ explanation. |
| 356-403 | Game Level Format Signed/Unsigned Coordinate Mismatch (BSidesSF 2026) | reduce | 풀이 기록 | Signed/unsigned index confusion is a textbook class; script is specific to this game's level format. Kept the Key insight and recognition lines. |
| 404-434 | File Descriptor Inheritance via Missing O_CLOEXEC (BSidesSF 2026) | reduce | 풀이 기록 | Kept the Key insight (missing MFD_CLOEXEC/O_CLOEXEC + /proc/self/fd + quote-splitting strstr bypass) and recognition line; archived narrative and script. |
| 435-468 | Sign Extension Integer Underflow in Metadata Parsing (BSidesSF 2026) | reduce | 풀이 기록 | Generic sign-extension OOB read with a placeholder loop; kept the Key insight line. |
| 478-506 | (절 내부) ```python | archive | 일반 개념 | Skeleton pwntools script (find_gadget + placeholder chain) adds nothing over the numbered steps and Key insight, which stay. |
| 516-543 | 4-Byte Shellcode with Timing Side-Channel via Persistent Registers (Google CTF | reduce | 풀이 기록 | Google CTF 2017; kept the pattern, the three exact 4-byte instruction choices and the Key insight; archived recognition/reference lines. |
| 544-575 | CRC Oracle as Arbitrary Read Primitive (ASIS CTF 2017) | reduce | 풀이 기록 | ASIS 2017 narrative with a generic lookup-table script; kept the Key insight line. |
| 576-599 | UTF-8 Case Conversion Buffer Overflow (HITB CTF 2017) | reduce | 풀이 기록 | HITB 2017; Key insight line carries the concrete fact (U+0587 expands 2->4 bytes under g_utf8_strup); kept it and the trailing cross-file pointers. |

**`ctf-pwn/advanced-exploits-4.md`** (590줄 → 153줄, 30 KB → 12 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 25-76 | Windows SEH Overwrite + pushad VirtualAlloc ROP (RainbowTwo HTB) | reduce | 풀이 기록 | HTB RainbowTwo walkthrough; kept the Windows-specific facts (pushad VirtualAlloc frame args, IAT-relative resolution, detached-process flags) and the pushad register-order insight |
| 77-97 | SeDebugPrivilege to SYSTEM (RainbowTwo HTB) | reduce | 풀이 기록 | HTB RainbowTwo privesc narrative with Meterpreter basics; kept the 'SeDebugPrivilege even when Disabled -> SYSTEM via migration' line |
| 98-141 | ARM Buffer Overflow with Thumb Shellcode (HackIM 2016) | archive | 일반 개념 | Generic ARM/Thumb shellcode primer (PC/LR, Thumb bit, execve=11/dup2=63, qemu-arm + gdb-multiarch); model writes this without the file |
| 142-155 | Forth Interpreter Command Execution (32C3 2015) | reduce | 풀이 기록 | 32C3 one-off; kept the condition (Forth exposes `system` word) and the list of other dangerous words; example commands archived |
| 216-250 | Single-Bit-Flip Exploitation Primitive (PlaidCTF 2016) | reduce | 풀이 기록 | PlaidCTF 2016 butterfly walkthrough with challenge addresses; kept the bit-flip target-priority insight |
| 251-301 | Game of Life Shellcode Evolution via Still-Lifes (DEF CON Quals 2016) | reduce | 풀이 기록 | DEF CON Quals 2016 b3s23 walkthrough; grid/still-life specifics are bound to that binary; kept the key insight |
| 302-336 | UAF via Menu-Driven strdup/free Ordering (PlaidCTF 2016) | reduce | 풀이 기록 | PlaidCTF 2016 unix_time_formatter script; kept the strdup/free-then-return-to-menu UAF insight |
| 337-357 | mmap/munmap Size Mismatch UAF for Thread Stack Overlap (0CTF 2017) | reduce | 풀이 기록 | 0CTF 2017 UploadCenter narrative; kept the over-unmap -> thread stack overlap insight |
| 358-379 | Premature Global Index Update for Out-of-Bounds Stack Write (BKP 2017) | reduce | 풀이 기록 | BKP 2017 memo narrative; kept the index-committed-before-validation insight |
| 380-396 | strcspn as Indirect Null Byte Injection (BSidesSF 2017) | reduce | 풀이 기록 | BSidesSF 2017 walkthrough; kept the strcspn + NUL write as indirect null-byte injection insight |
| 397-442 | Windows CFG Bypass Using system() as Valid Call Target (Insomni'hack 2017) | reduce | 풀이 기록 | Insomni'hack 2017 sketch exploit; kept the CFG fact (system() is a valid call target; comma/^ cmd.exe tricks) and the recognition line (dumpbin/winchecksec) |
| 443-483 | Neural Network Output as Function Pointer Index OOB (SwampCTF 2018) | reduce | 풀이 기록 | SwampCTF 2018 walkthrough with challenge address/index; kept the NN-output-as-index insight |
| 484-522 | Shellcode Unique-Byte Limit Bypass via Counter Overflow (Blaze CTF 2018) | reduce | 풀이 기록 | Blaze CTF 2018 walkthrough; kept the Pattern line (condition + technique) and the three trailing cross-file pointers that sit inside this section's range |
| 523-552 | ARM64 getusershell() as x0 Setup Gadget for system() (HITCON 2018) | reduce | 풀이 기록 | HITCON 2018 generic pwntools script; kept the ARM64 arg-setup insight (getusershell/getenv/getpwuid/tmpnam return pointer in x0) |
| 553-590 | OOB Dispatch Table Read via Attacker-Controlled rdx Index (TAMUctf 2019) | reduce | 풀이 기록 | TAMUctf 2019 pwn6 script with challenge gadget addresses; kept the unbounded dispatch-table read insight |

**`ctf-pwn/advanced-exploits-5.md`** (119줄 → 22줄, 6 KB → 3 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 12-49 | Chip-8 Emulator Out-of-Bounds Memory for ret2libc (IceCTF 2018) | reduce | 풀이 기록 | IceCTF 2018 walkthrough with tuned offsets; kept the narrow-buffer/wide-index-register emulator insight |
| 50-87 | Double-Precision Float Quicksort Canary Repositioning (CSAW 2018) | reduce | 풀이 기록 | CSAW 2018 doubletrouble script; kept the sort-as-write (IEEE-754 collision) insight |
| 88-119 | Bloom Filter abs(INT_MIN) Negative Index OOB Write (DragonCTF Teaser 2018) | reduce | 풀이 기록 | DragonCTF Teaser 2018 walkthrough + FNV brute-force; kept the abs(INT_MIN) % size negative index fact |

**`ctf-pwn/advanced-exploits.md`** (773줄 → 462줄, 35 KB → 23 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 100-109 | Double win() Call Pattern (VuwCTF 2025) | archive | 일반 개념 | Calling win() twice by stacking two return addresses is trivially derivable; nothing version- or constraint-specific. |
| 110-119 | DNS Record Buffer Overflow | reduce | 풀이 기록 | Challenge narrative (undated); kept the one-line pattern (many AAAA records overflow the DNS response parser's stack buffer). |
| 158-201 | Format String with Encoding Constraints + RWX .fini_array Hijack | reduce | 일반 개념 | 2026 section kept except the generic 19-byte execve shellcode listing, which any model can write; base85 arg-numbering convergence loop and .fini_array route stay. |
| 202-215 | Custom Canary Preservation | archive | 일반 개념 | Overflow that rewrites a known static canary value is textbook; challenge-specific 'BIRD' payload only. |
| 216-236 | Integer Truncation via Order of Operations (CSAW 2015) | reduce | 풀이 기록 | CSAW 2015 narrative; kept the Key insight line (division before multiplication truncates). |
| 237-247 | Signed Integer Bypass (Negative Quantity) | reduce | 풀이 기록 | Textbook negative-quantity bypass; kept the one-line pattern so the heading (linked from overflow-basics.md) still carries the condition. |
| 270-288 | Global Buffer Overflow (CSV Injection) | reduce | 풀이 기록 | Challenge-specific spreadsheet script archived; kept the pattern and the four-step delimiter-overflow technique. |
| 398-412 | Path Traversal Sanitizer Bypass | reduce | 풀이 기록 | Kept the sanitizer-skip condition and the doubled-character bypass; /proc/self/fd/N note is textbook. |
| 413-466 | Timing Attack for Character-by-Character Flag Recovery (RC3 CTF 2016) | archive | 일반 개념 | Per-character timing side channel with a generic socket loop (RC3 2016) is textbook; no target-specific facts. |
| 548-589 | Motorola 68000 (m68k) Two-Stage Shellcode (HackIT 2017) | reduce | 풀이 기록 | HackIT 2017 narrative; kept m68k syscall convention/numbers and the 14-byte stage-1 with opcode encodings, archived the standard dup2+execve stage 2. |
| 590-625 | DOS COM Real Mode Shellcode (SEC-T CTF 2017) | reduce | 풀이 기록 | SEC-T 2017 narrative; Key insight line already carries the int 0x21 ah=3d/3f/09 facts and the writable-code-segment condition. |
| 626-666 | Seccomp BPF X-Register Addressing Mode Bypass (HITCON 2017) | reduce | 풀이 기록 | HITCON 2017 narrative; kept the tool pitfall (disassemblers missing BPF opcode 0x1d JEQ X) and the raw-bytecode detection snippet, archived the trivial rax==rdx ROP. |
| 667-699 | Custom Printf Format Specifier Arginfo Overwrite (Hack.lu 2017) | reduce | 풀이 기록 | Hack.lu 2017 narrative; the Pattern line states the full condition and technique (arginfo overwrite, printf_info.precision 26739 = "sh"). |
| 700-733 | Game Genie-Style 6-Char Code for Arbitrary Binary Patching (BSidesSF 2019) | reduce | 풀이 기록 | BSidesSF 2019 challenge-specific bit layout and alphabet; kept the Key insight line. |
| 734-773 | Go Slice Capacity Aliasing via Struct-by-Value Copy (CONFidence Teaser 2019) | reduce | 풀이 기록 | CONFidence 2019 narrative on well-known Go slice aliasing; kept the Key insight line and the trailing cross-file pointers. |

**`ctf-pwn/advanced.md`** (326줄 → 108줄, 14 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 36-58 | Conditional Buffer Address Restrictions | reduce | 일반 개념 | keep the seccomp address-compare conditions and the read-high / rep movsb / write-low bypass sentence; the nasm listing is derivable |
| 59-81 | Shellcode Construction Without Relocations (pwntools) | reduce | 도구 기본 사용법 | keep the pwntools asm() forward-label pitfall line; jmp-call-pop shellcode is textbook |
| 96-101 | rdx Control in ROP Chains | archive | 일반 개념 | pointer-only stub to rop-and-shellcode.md, no content |
| 102-128 | Use-After-Free (UAF) Exploitation | archive | 일반 개념 | classic same-size UAF callback overwrite; textbook |
| 129-145 | JIT Compilation Exploits | reduce | 풀이 기록 | Santa's Christmas Calculator writeup; keep Pattern line and the two technique steps (shellcode in operand bytes, 2-byte jmp chaining) |
| 146-157 | Esoteric Language GOT Overwrite | reduce | 풀이 기록 | Pikalang writeup; keep Pattern line (unbounded BF tape = arbitrary r/w), GOT overwrite steps are textbook |
| 158-169 | Heap Overlap via Base Conversion | reduce | 풀이 기록 | Santa's Base Converter writeup; keep Pattern line |
| 170-179 | Tree Data Structure Stack Underallocation | reduce | 풀이 기록 | Christmas Trees writeup; keep the Vulnerability line (stack sized for balanced tree) |
| 180-224 | ret2dlresolve | reduce | 일반 개념 | ret2dlresolve and pwntools Ret2dlresolvePayload are textbook; keep the RELRO requirement line |
| 225-245 | Kernel Exploitation | reduce | 일반 개념 | quick-reference bullets duplicate kernel.md; keep the two CONFIG_SLAB_* condition lines |
| 246-260 | 9-Byte test+je Timing Leak (hxp 2018) | reduce | 풀이 기록 | hxp 2018 yunospace writeup; keep Pattern line and the exact 9-byte test/je encoding |
| 261-276 | RtlCaptureContext Deterministic Windows Stack Leak (Insomnihack 2017) | reduce | 풀이 기록 | Insomnihack 2017 writeup; keep Pattern line (RtlCaptureContext writes Rsp into user CONTEXT) |
| 277-301 | IEEE 754 Double-as-Shellcode via Exponent Fixing (Kaspersky 2018) | reduce | 풀이 기록 | Kaspersky 2018 writeup; keep key insight (exponent fixed at bias+52 makes doubles lossless integers) |
| 302-326 | PIE Bypass via Consistent glibc Load Base 0x56555000 (TAMUctf 2019) | reduce | 풀이 기록 | TAMUctf 2019 writeup; keep key insight (0x56555000 i386 PIE base, enumerate mappings before assuming a leak is needed) |

**`ctf-pwn/attack-playbook.md`** (89줄 → 31줄, 6 KB → 2 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 5-21 | Recon | archive | 일반 개념 | Generic input/privilege-boundary recon checklist a model writes unaided. |
| 22-44 | Leak Selection | archive | 일반 개념 | Generic table of leak sources per secret (libc/heap/stack/canary) and ways to leak; no version-specific content. |
| 60-66 | (절 내부) Payload selection: | archive | 일반 개념 | Generic payload-selection bullets (ROP/SROP/one_gadget/system); the version-conditioned write-target table above and the external links below stay. |
| 80-89 | Payload Checklist | archive | 일반 개념 | Generic payload checklist (pivot, alignment, shellcode, partial overwrite, seccomp, TLS). |

**`ctf-pwn/field-notes.md`** (245줄 → 210줄, 26 KB → 23 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 62-63 | (절 내부) - tcache poisoning (glibc 2.26+), fastbin dup / double free | archive | 일반 개념 | generic list of heap attack names |
| 65-65 | (절 내부) - **Classic unlink**: Corrupt adjacent chunk metadata, trigger backward | archive | 일반 개념 | classic unlink one-liner; textbook and its target section in heap-techniques.md is archived |
| 69-71 | (절 내부) - Check glibc version: `strings libc.so.6 \| grep GLIBC` | archive | 일반 개념 | basic version check command and generic leak/feng-shui reminders |
| 74-78 | (절 내부) **House of Orange:** Corrupt top chunk size → large malloc forces sysma | archive | 일반 개념 | House of Orange/Spirit/Lore outline one-liners; textbook, constraints stay in heap-techniques.md |
| 108-110 | Double win() Call | archive | 일반 개념 | double win() call: trivial, nothing specific |
| 141-143 | Protocol Stack Bleeding | archive | 일반 개념 | Heartbleed-style length over-read; textbook |
| 144-146 | Timing Attack Flag Recovery | archive | 일반 개념 | per-character timing attack; textbook |
| 159-161 | Custom Canary Preservation | archive | 일반 개념 | overflow preserving a known custom canary; textbook |
| 222-224 | SeDebugPrivilege to SYSTEM | archive | 도구 기본 사용법 | SeDebugPrivilege + meterpreter migrate; basic tool usage |
| 243-245 | Useful Commands | archive | 도구 기본 사용법 | list of basic tool names |

**`ctf-pwn/format-string.md`** (694줄 → 176줄, 32 KB → 12 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 27-96 | Format String Basics | archive | 일반 개념 | Format string basics: %p leaks, %n family sizes, fmtstr_payload, offset 6 + N/8, GOT target choice |
| 127-135 | (절 내부) **Stack layout discovery (find your input offset):** | archive | 일반 개념 | Generic stack layout discovery with %N$p inside the argument-retargeting section |
| 136-181 | Blind Pwn (No Binary Provided) | archive | 일반 개념 | Generic blind format-string workflow (leak stack, dump GOT, libc.rip); the listed stack offsets are challenge-specific |
| 182-202 | Format String with Filter Bypass | reduce | 풀이 기록 | Cvexec filter bypass; kept the %%%p sentence, generic %hhn loop goes |
| 203-220 | Format String Canary + PIE Leak | archive | 일반 개념 | Leak canary + PIE with %p then overflow: textbook two-stage |
| 267-307 | Format String for Game State Manipulation (UTCTF 2026) | reduce | 풀이 기록 | UTCTF 2026 but the body is plain %Nc%M$n onto a stack pointer; kept pattern and key insight |
| 308-328 | Format String Saved EBP Overwrite for .bss Pivot (PlaidCTF 2015) | reduce | 풀이 기록 | PlaidCTF 2015 EBP; kept the .bss-buffer saved-EBP pivot insight |
| 329-349 | argv[0] Overwrite for Stack Smash Info Leak (HITCON CTF 2015) | reduce | 풀이 기록 | HITCON 2015 argv[0] stack-smash leak; kept key insight |
| 350-371 | Format String .fini_array Loop for Multi-Stage Exploitation (Codegate 2016) | reduce | 풀이 기록 | Codegate 2016 .fini_array loop + __stack_chk_fail re-entry; kept key insight |
| 372-416 | __printf_chk Bypass with Sequential %p (VolgaCTF 2017) | reduce | 풀이 기록 | VolgaCTF 2017; kept the __printf_chk restrictions/bypass condition and recognition lines, generic script goes |
| 417-461 | Leak + GOT Overwrite in Single printf Call (picoCTF 2017) | reduce | 풀이 기록 | picoCTF 2017 leak + exit@GOT write in one printf; kept key insight |
| 462-495 | Objective-C %@ Format Specifier Exploitation (SHA2017) | reduce | 풀이 기록 | SHA2017 Objective-C %@; kept the objc_msg_lookup mechanism ([rdi+8]==0 reaches call rax) and key insight, placeholder payload goes |
| 496-525 | strlen Integer Truncation Bypass (ASIS CTF Finals 2017) | reduce | 풀이 기록 | ASIS Finals 2017 int8_t strlen truncation; kept key insight |
| 526-578 | printf_function_table Overwrite via Buffer Overflow (34C3 CTF 2017) | reduce | 풀이 기록 | 34C3 2017; kept the glibc internals (__printf_function_table / __printf_arginfo_table / __libc_argv / _fortify_fail) and key insight, placeholder code goes |
| 579-615 | scanf Format String on Stack Overwrite (TUCTF 2017) | reduce | 풀이 기록 | TUCTF 2017 scanf format on stack; kept key insight |
| 616-664 | Format String Exploit Through ROT13 Encoding (SunshineCTF 2018) | reduce | 풀이 기록 | SunshineCTF 2018 ROT13 pre-encoding; kept key insight |
| 665-681 | Format String in HTTP User-Agent for PIE Leak (X-MAS CTF 2018) | reduce | 풀이 기록 | X-MAS CTF 2018 User-Agent format string; kept key insight |
| 682-694 | Null-Byte Address Fragmentation in Small Buffers (FireShell 2019) | reduce | 풀이 기록 | FireShell 2019 directives-before-address; kept key insight |

**`ctf-pwn/heap-fsop.md`** (279줄 → 83줄, 15 KB → 7 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 16-58 | Fastbin stdout Vtable Two-Stage Hijack for PIE + Full RELRO (ASIS CTF 2017) | reduce | 풀이 기록 | ASIS 2017 writeup; keep the key-insight line (0x7f fake fastbin size in stdout + two-stage gets/system vtable); script is a generic glibc 2.23 fastbin dup |
| 59-97 | _IO_buf_base Null Byte Overwrite for stdin Hijack (Tokyo Westerns 2017) | reduce | 풀이 기록 | Tokyo Westerns 2017 writeup; Pattern line states condition+technique (_IO_buf_base LSB null -> _short_buf); pseudo-code blocks restate it |
| 129-158 | Unsorted Bin Attack on stdin _IO_buf_end (HITCON 2017) | reduce | 풀이 기록 | HITCON 2017 writeup; Pattern line carries the whole chain (unsorted bin attack on stdin _IO_buf_end -> scanf overwrites __malloc_hook); commented chain repeats it |
| 159-197 | Unsorted Bin Corruption via mp_ Structure (HITCON 2017) | reduce | 풀이 기록 | HITCON 2017 writeup; keep Pattern line (1/16 brute-force condition) and the malloc_par layout block with field offsets; generic exploitation script goes |
| 198-257 | realloc(ptr, 0) as free() for UAF (AceBear 2018) | reduce | 풀이 기록 | AceBear 2018 writeup; realloc(ptr,0)==free is general knowledge, keep the key-insight line only |
| 258-279 | Single-Byte Reference Counter Wraparound to UAF (WhiteHat Grand Prix 2018) | reduce | 풀이 기록 | WhiteHat GP 2018 writeup; Pattern line states uint8_t refcount wrap after 256 addrefs -> UAF; sketch is illustrative |

**`ctf-pwn/heap-techniques-2.md`** (333줄 → 59줄, 20 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 22-56 | UAF Vtable Pointer Encoding Shell Argument (BCTF 2017) | reduce | 풀이 기록 | BCTF 2017 writeup; keep key insight (object address 0x..6873 doubles as 'sh' argument) |
| 57-98 | Uninitialized Chunk Residue Pointer Leak (picoCTF 2018) | archive | 일반 개념 | picoCTF 2018 writeup; uninitialised struct field leaking stale heap pointer is textbook with nothing specific |
| 99-147 | tcache strcpy Null-Byte Overflow + Backward Consolidation (HITCON 2018) | reduce | 풀이 기록 | HITCON 2018 Children Tcache writeup; keep key insight (strcpy NUL clears next PREV_INUSE in tcache era, 0xda residue, >0x408 sizes) |
| 148-171 | Adjacent-Struct fn-Pointer Overflow for Libc Leak + GOT Overwrite (RITSEC 2018 | reduce | 풀이 기록 | RITSEC 2018 writeup; keep key insight (cgo C structs next to Go buffers) |
| 172-193 | Hidden Menu Option 1337 for Tcache Poisoning (FireShell 2019) | reduce | 풀이 기록 | FireShell 2019 writeup; keep key insight (undocumented numeric menu options) |
| 194-216 | Tcache Double-Free + Fake _IO_FILE Vtable Stdout Hijack (BCTF 2018) | reduce | 풀이 기록 | BCTF 2018 writeup; Pattern line states tcache double-free -> stdout vtable -> _IO_file_overflow=system chain |
| 217-236 | Tcache-to-Fastbin Promotion Cross-Bin Attack (BCTF 2018) | reduce | 풀이 기록 | BCTF 2018 writeup; Pattern line states the tight-budget condition and tcache/fastbin promotion technique |
| 237-264 | 6-Bit Index OOB + written_bytes Accumulator for Fn-Pointer Increment (Codegate | reduce | 풀이 기록 | Codegate 2019 archiver writeup; keep generalised key insight (in-struct counter as pointer-increment shim) |
| 265-287 | IS_MMAPED Bit-Flip for Unsorted Bin Leak on Calloc'd Chunk (0CTF 2017) | reduce | 풀이 기록 | 0CTF 2017 babyheap writeup; keep key insight (IS_MMAPED makes calloc skip memset, fd/bk leak survives) |
| 288-312 | Filename-Regex-Constrained Fastbin via LSB-Only Heap Pointer Overwrite (BSides | reduce | 풀이 기록 | BSidesSF 2019 writeup; keep key insight (LSB-only pointer overwrite under charset filter) |
| 313-333 | Custom Allocator Unsafe Unlink to GOT (DEF CON Qualifier 2014) | reduce | 풀이 기록 | DEF CON Quals 2014 writeup; keep key insight (custom allocator without safe-unlink, jmp +8 over write slot) |

**`ctf-pwn/heap-techniques.md`** (747줄 → 476줄, 37 KB → 26 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 153-211 | Heap Exploitation | archive | 일반 개념 | generic heap bullet list (tcache poisoning, fastbin dup, feng shui, uninitialised leaks) plus Codegate 2013 grooming walkthrough whose reusable sentence is textbook |
| 238-259 | talloc Pool Header Forgery for Arbitrary Read/Write (Boston Key Party 2016) | reduce | 풀이 기록 | Boston Key Party 2016 writeup; keep Pattern line and the talloc pool/chunk header field-name block; steps and key insight are generic |
| 260-305 | Classic Heap Unlink Attack (Crypto-Cat) | archive | 일반 개념 | classic dlmalloc unlink write-what-where; textbook, pre-tcache glibc only |
| 339-362 | House of Orange | reduce | 일반 개념 | House of Orange outline is textbook; keep the top-chunk size constraints and the glibc <2.26 boundary lines |
| 363-392 | House of Spirit | reduce | 일반 개념 | House of Spirit outline is textbook; keep the free() size / next-size validation constraint line |
| 393-422 | House of Lore | reduce | 일반 개념 | House of Lore outline is textbook; keep the victim->bk->fd == victim check line |
| 423-455 | House of Force (CSAW CTF 2016) | reduce | 풀이 기록 | CSAW 2016 writeup; keep key-insight line with requirements and the glibc <2.29 boundary; script is challenge-specific |
| 456-497 | tcache Stashing Unlink Attack | reduce | 일반 개념 | tcache stashing unlink walkthrough matches how2heap; keep the bck->fd = bin write-primitive line and the glibc 2.29+ requirement line |
| 498-519 | Unsafe Unlink to BSS + Top Chunk Consolidation (SECCON 2016) | reduce | 풀이 기록 | SECCON 2016 writeup; Pattern line holds the fake-chunk size formula and the BSS/top-chunk consolidation technique |

**`ctf-pwn/kernel-bypass.md`** (502줄 → 295줄, 20 KB → 14 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 27-52 | KASLR Bypass via Stack Leak (hxp CTF 2020) | reduce | 풀이 기록 | hxp CTF 2020 leak code with challenge indices (duplicate of kernel.md); kept the list of KASLR leak sources and their conditions (kptr_restrict, dmesg_restrict, oops) |
| 127-147 | Method 2: Signal Handler (SIGSEGV) | reduce | 일반 개념 | Generic sigaction boilerplate archived; kept the two lines describing the SIGSEGV-handler KPTI bypass and why it works |
| 242-253 | SMEP / SMAP Bypass | reduce | 일반 개념 | SMEP/SMAP definitions and bypasses are textbook and repeated in the Quick Reference table below; kept the CR4-pinning condition |
| 291-327 | Initramfs and virtio-9p Workflow | reduce | 도구 기본 사용법 | Generic cpio extract/rebuild commands archived; kept the virtio-9p QEMU flags/mount options and the /init modifications for debugging |
| 359-480 | Exploit Templates | archive | 일반 개념 | Full kROP and ret2usr templates are the standard hxp/lkmidas skeleton with placeholder addresses; the version-sensitive parts (KPTI trampoline +22, gadget constraints) are kept in their own sections |
| 481-502 | Exploit Delivery | archive | 도구 기본 사용법 | musl-gcc/strip/gzip/base64/upx delivery recipe is common knowledge; the setxattr path pitfall is also stated in kernel.md |

**`ctf-pwn/kernel.md`** (700줄 → 429줄, 32 KB → 22 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 45-59 | (절 내부) Standard QEMU launch script for kernel challenge debugging: | archive | 도구 기본 사용법 | Stock QEMU launch command (boilerplate); the flag notes and mitigation-disable flags right after it are kept |
| 71-81 | Extracting vmlinux | archive | 도구 기본 사용법 | Basic extract-vmlinux + ROPgadget usage |
| 212-268 | Kernel Stack Overflow and Canary Leak | reduce | 풀이 기록 | hxp CTF 2020 hackme / K3RN3LCTF 2021 walkthroughs with challenge-specific indices (leak[16], leak[38], MaxBuffer ioctl); kept the reusable insight line |
| 271-308 | ret2usr (No SMEP/SMAP) | reduce | 일반 개념 | Textbook ret2usr inline-asm template (duplicated in kernel-bypass.md); kept the applicability condition line and the heading (link target) |
| 309-352 | Kernel ROP with prepare_kernel_cred / commit_creds | reduce | 일반 개념 | Textbook prepare_kernel_cred/commit_creds chain with example addresses; kept the condition line, the `mov rdi, rax` gadget constraint and the ropr invocation (non-default flags) |
| 353-391 | Saving and Restoring Userland State | reduce | 일반 개념 | Standard save_state()/spawn_shell() snippet; kept the iretq frame register values (CS=0x33, SS=0x2b) |
| 394-426 | Technique Overview | reduce | 일반 개념 | Step-by-step shell commands are well known; kept definition, requirements (CONFIG_STATIC_USERMODEHELPER), kernel call chain and the non-printable-4-bytes condition |
| 493-514 | Kernel Heap Overflow via kmalloc Size Mismatch (PlaidCTF 2013) | reduce | 풀이 기록 | PlaidCTF 2013 walkthrough; kept the struct file / f_op in kmalloc-256 insight |
| 563-599 | User-Kernel-Hypervisor Chain via I/O Port Hypercalls (HITCON 2018) | reduce | 풀이 기록 | HITCON 2018 Abyss three-layer narrative with placeholder script; kept the I/O-port-as-hypercall insight |
| 600-619 | ACPI DSDT Shellcode Injection for Privilege Escalation (hxp 2018) | reduce | 풀이 기록 | hxp 2018 Green Computing; kept the ASL OperationRegion/Field snippet (hard-to-recall syntax) and the key insight; narrative + reference archived |
| 620-640 | ARM fcntl64 set_fs() CVE-2015-8966 Pipe Exfil (Insomnihack 2019) | reduce | 풀이 기록 | Insomnihack 2019 walkthrough; kept the Pattern line (CVE-2015-8966 missing set_fs restore + pipe shim) |

**`ctf-pwn/kernel-techniques.md`** (366줄 → 250줄, 19 KB → 13 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 86-128 | (절 내부) **How it works:** | archive | 일반 개념 | Standard userfaultfd how-it-works list and register/handler boilerplate; intro, page-split trick and the uffd-disabled alternatives stay |
| 287-341 | Kernel addr_limit Bypass via Failed File Open (Midnight Sun CTF 2018) | reduce | 풀이 기록 | Midnight Sun 2018 walkthrough with challenge addresses; kept the addr_limit-not-restored-on-error-path insight (heading is a link target) |
| 342-366 | Custom binfmt Loader OOB Read + clear_user for Privesc (CONFidence Teaser 2019 | reduce | 풀이 기록 | CONFidence 2019 p4fmt script; kept the binfmt-loader-before-install_exec_creds insight and audit checklist |

**`ctf-pwn/overflow-basics.md`** (611줄 → 223줄, 26 KB → 12 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 30-145 | Stack Buffer Overflow | archive | 일반 개념 | Textbook stack BOF: cyclic offset, ret2win with pop rdi, movaps alignment ret, rbp-N+8 offset math, ROPgadget basics, unaligned gadgets in immediates (ROPgadget/pwntools find them anyway) |
| 146-189 | Struct Pointer Overwrite (Heap Menu Challenges) | reduce | 일반 개념 | Generic struct-pointer-overwrite walkthrough; kept the one-line pattern and the GOT-target pitfall (do not overwrite entries the win function itself calls) with its table |
| 190-193 | Signed Integer Bypass (Negative Quantity) | archive | 일반 개념 | Stub for negative-quantity signed bypass: textbook, only points at advanced-exploits.md |
| 254-312 | Stack Canary Byte-by-Byte Brute Force on Forking Servers | archive | 일반 개념 | Canary byte-by-byte brute force on forking servers is textbook, script is generic |
| 319-355 | Protocol Length Field Stack Bleeding (EKOPARTY CTF 2016) | reduce | 풀이 기록 | EKOPARTY 2016 Heartbleed-style overread; kept the reusable client-supplied-length sentence |
| 443-478 | Stack Canary Null-Byte Overwrite Leak (CSAW 2017) | reduce | 풀이 기록 | CSAW 2017 canary null-byte overwrite leak; kept key insight, generic script goes |
| 479-498 | Empty-Token strncmp(n=0) MAC Bypass (UCSB iCTF 2018) | reduce | 풀이 기록 | UCSB iCTF 2018 strncmp(n=0); kept key insight |
| 499-517 | Return Address LSB Overwrite + read() Chaining (TUCTF 2018) | reduce | 풀이 기록 | TUCTF 2018 one-byte ret overwrite to re-enter read(); kept key insight, challenge addresses go |
| 518-533 | Canary Trailing-Byte Leak via Padding One Byte Past Null (hxp 2018) | reduce | 풀이 기록 | hxp 2018 canary leak past leading null; kept key insight |
| 534-549 | Index-Only Bounds Check + Stride OOB Write (P.W.N. CTF 2018) | reduce | 풀이 기록 | P.W.N. CTF 2018 index-vs-stride bounds check; kept key insight |
| 550-566 | Signed Index Negative OOB to Preceding GOT (P.W.N. CTF 2018) | reduce | 풀이 기록 | P.W.N. CTF 2018 signed index negative OOB; kept key insight |
| 567-580 | PIE Same-Page Function Pivot via Single-Byte Overwrite (P.W.N. CTF 2018) | reduce | 풀이 기록 | P.W.N. CTF 2018 same-page single-byte PIE pivot; kept key insight |
| 581-611 | scanf Format-Error Skip for Canary Preservation (nullcon HackIM 2019) | reduce | 풀이 기록 | nullcon HackIM 2019 babypwn; kept the scanf lone '-' skip-without-write insight, challenge script goes |

**`ctf-pwn/rop-advanced.md`** (729줄 → 321줄, 32 KB → 17 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 199-216 | .fini_array Hijack | archive | 일반 개념 | .fini_array hijack basics, textbook |
| 217-258 | pwntools Template | archive | 도구 기본 사용법 | Basic pwntools template and corefile-based cyclic offset finder |
| 259-324 | ret2vdso — Using Kernel vDSO Gadgets (HTB Nowhere to go) | reduce | 풀이 기록 | HTB 'Nowhere to go' ret2vdso walkthrough with kernel-specific offsets; kept the condition, the AT_SYSINFO_EHDR (0x21) fact and detection |
| 325-349 | Vsyscall ROP for PIE Bypass (Hack.lu 2015) | reduce | 풀이 기록 | Hack.lu 2015; kept the fixed vsyscall addresses and the kernel emulation / vsyscall=none caveats, generic payload goes |
| 350-389 | x32 ABI Syscall Number Aliasing for Seccomp Bypass (BCTF 2017) | reduce | 풀이 기록 | BCTF 2017; kept the x32 bit 0x40000000 fact, CONFIG_X86_X32 condition, AUDIT_ARCH check and modern-policy caveat; generic chain goes |
| 390-462 | Time-Based Blind Shellcode When write() Blocked (DEF CON 2017) | reduce | 풀이 기록 | DEF CON 2017 timing side-channel shellcode; kept key insight, generic script goes |
| 463-527 | JIT-ROP: Scan for syscall Byte in Leaked libc Function (Codegate 2018) | reduce | 풀이 기록 | Codegate 2018; kept the sentence on scanning read() for 0f 05 and using read()'s return value for rax |
| 528-626 | ret2dl_resolve 64-bit (Codegate 2018) | reduce | 풀이 기록 | Codegate 2018 64-bit ret2dl_resolve; kept the forged Elf64_Sym/Rela layout, the l_info[DT_VERSYM] (link_map+0x1c8) bypass and the trigger chain; textbook resolver explanation and References go |
| 627-653 | Prime-Only ROP via Goldbach Decomposition (PlaidCTF 2018) | reduce | 풀이 기록 | PlaidCTF 2018 prime-only ROP; kept key insight |
| 654-669 | Imperfect-Gadget Stack Pivot (RITSEC 2018) | reduce | 풀이 기록 | RITSEC 2018 noisy pivot gadget; kept key insight |
| 670-686 | _fini_array Double-Entry Staged ROP (Insomnihack 2019) | reduce | 풀이 기록 | Insomnihack 2019 onewrite; kept the _fini_array two-entry re-entry insight |
| 687-721 | ret2libc via Statically-Linked libc + Embedded /bin/sh String (TAMUctf 2019) | reduce | 풀이 기록 | TAMUctf 2019 static-binary ret2libc; kept key insight, challenge addresses go |
| 722-729 | Useful Commands | archive | 도구 기본 사용법 | Default invocations of one_gadget/ropper/ROPgadget/seccomp-tools |

**`ctf-pwn/rop-and-shellcode.md`** (659줄 → 128줄, 28 KB → 10 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 30-50 | (절 내부) ```python | archive | 일반 개념 | Basic pwntools puts@GOT leak template |
| 51-79 | Two-Stage ret2libc (Leak + Shell) | reduce | 일반 개념 | Two-stage ret2libc is textbook; kept the block carrying the return-target pitfall (return to the 'call vuln' instruction, not main/vuln); no-newline leak parsing goes |
| 80-112 | Raw Syscall ROP (When system() Fails) | reduce | 일반 개념 | Generic execve syscall chain goes; kept the CET/IBT condition and the 'pop rdx; ret is rare, use pop rdx; pop rbx; ret' gadget constraint |
| 134-156 | Shell Interaction After execve | archive | 일반 개념 | Generic pwntools timing/sendline advice after execve |
| 157-209 | ret2csu — __libc_csu_init Gadgets (Crypto-Cat) | reduce | 일반 개념 | ret2csu is textbook; kept when-to-use and the gadget constraints (edi is 32-bit only, call goes through [r12+rbx*8] so r12 must point at a GOT entry) |
| 210-262 | Bad Character Bypass via XOR Encoding in ROP (Crypto-Cat) | archive | 일반 개념 | ROP Emporium badchars XOR encode/decode walkthrough, textbook |
| 263-328 | Exotic x86 Gadgets — BEXTR/XLAT/STOSB/PEXT (Crypto-Cat) | reduce | 풀이 기록 | ROP Emporium fluff (questionableGadgets) walkthrough; kept when-to-use and key insight |
| 329-366 | Stack Pivot via xchg rax,esp (Crypto-Cat) | reduce | 일반 개념 | ROP Emporium pivot walkthrough; kept when-to-use and the 32-bit truncation limit of xchg rax,esp (pivot target must be below 4GB) |
| 367-400 | sprintf() Gadget Chaining for Bad Character Bypass (PlaidCTF 2013) | reduce | 풀이 기록 | PlaidCTF 2013 sprintf byte-copy chain; kept key insight |
| 401-440 | DynELF Automated Libc Discovery (RC3 CTF 2016) | reduce | 풀이 기록 | RC3 2016 DynELF basic usage; kept the requirement sentence |
| 441-468 | Constrained Shellcode in Small Buffers (TUM CTF 2016) | reduce | 풀이 기록 | TUM CTF 2016 15-byte shellcode; kept the size tricks + AES-CBC IV crafting sentence |
| 469-503 | Stack Canary XOR Epilogue as RDX Zeroing Gadget (VolgaCTF 2017) | reduce | 풀이 기록 | VolgaCTF 2017; kept the constrained gadget (canary epilogue xor rdx, fs:28h zeroes rdx) and how to find it |
| 504-544 | Minimal Shellcode with Pre-Initialized Registers (Square CTF 2017) | reduce | 풀이 기록 | Square CTF 2017 pre-initialised registers; kept key insight |
| 545-583 | Unique-Byte Shellcode via syscall RIP to RCX (HITCON 2017) | reduce | 풀이 기록 | HITCON 2017 unique-byte stager; kept the syscall-copies-RIP-to-RCX insight |
| 584-621 | stub_execveat Syscall as execve Alternative (ASIS CTF 2018) | reduce | 풀이 기록 | ASIS 2018; kept the sentence with the stub_execveat number 322/0x142 reached via read() return value |
| 622-659 | Alphanumeric Shellcode Bootstrap via push/pop When rax=0 (nullcon HackIM 2019) | reduce | 풀이 기록 | nullcon HackIM 2019 easy-shell; kept pattern line (names the alnum encoder tool and its rax requirement) and key insight (push r12; pop rax bytes, padding_len) |

**`ctf-pwn/sandbox-escape.md`** (313줄 → 98줄, 15 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 37-76 | FUSE/CUSE Character Device Exploitation | reduce | 일반 개념 | Backdoor example code, echo exploitation and textbook /etc/passwd privesc archived; kept the FUSE/CUSE definition, root-daemon insight and identification markers (cuse_lowlevel_main, fuse_main, DEVNAME=) |
| 77-85 | Busybox/Restricted Shell Escalation | archive | 일반 개념 | Generic 'write /etc/passwd or sudoers to get root' advice; textbook |
| 86-112 | Shell Tricks | archive | 일반 개념 | Socket-fd shell redirection (exec <&3; sh >&3), ls /proc/self/fd; standard trick a model writes unaided |
| 143-160 | process_vm_readv Failure as Sandbox Escape (0CTF 2016) | reduce | 풀이 기록 | 0CTF 2016 one-off; kept the Pattern line (process_vm_readv failure path unhandled -> path check bypass) |
| 161-180 | Named Pipe mkfifo for File Size Check Bypass (Nuit du Hack 2016) | reduce | 풀이 기록 | Nuit du Hack 2016 narrative; kept the FIFO st_size=0 fact |
| 181-217 | Lua Integer Underflow via Game Logic (ASIS CTF Finals 2017) | reduce | 풀이 기록 | ASIS Finals 2017 game-logic walkthrough with pseudo-code; kept the uncapped sequential percentage reduction insight |
| 218-263 | CPU Emulator Print Opcode Python eval Injection (Midnight Sun CTF 2018) | reduce | 풀이 기록 | Midnight Sun 2018 walkthrough with placeholder opcodes; kept the Pattern line containing the eval-injection payload |
| 264-299 | Unicorn Emulator Syscall Blacklist Bypass via sysenter and Uncommon Syscalls ( | reduce | 풀이 기록 | Meepwn 2018 walkthrough; kept the insight listing uncovered entry paths (sysenter/syscall) and equivalent syscalls (dup3/openat/pread64/sendfile/writev/mmap2) |
| 300-313 | Custom VM swap Pointer Self-Overwrite (HITCON 2018) | reduce | 풀이 기록 | HITCON 2018 Abyss narrative; kept the VM-state-pointer-addressable insight |

**`ctf-pwn/tools-mcp.md`** (235줄 → 200줄, 12 KB → 10 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 21-28 | (절 내부) **Setup:** | archive | 도구 기본 사용법 | Install/registration commands for mcp-windbg; tools are preinstalled in the solver environment. |
| 190-198 | (절 내부) **Key insight:** the MCP's value is not "WinDbg without the GUI" — it i | archive | 도구 기본 사용법 | Closing prose that restates the section (scan memory, watchpoints, patch, fix symbols first); all specifics remain in the loops above. |
| 202-235 | IDA / Ghidra MCP for Exploit Development | reduce | 도구 기본 사용법 | Kept the pointer to the reverse MCP reference and the exact pwn-specific tool calls; archived the generic 'where MCP helps' prose and closing insight. |

### 3.3 ctf-reverse 절 목록

archive 170건, reduce 122건, 옮긴 줄(빈 줄 제외) 5,389줄입니다. 원문은 `archive/ctf-reverse/<같은 파일 이름>`에 있습니다. 줄 번호는 pre-diet 파일 기준이고, 이유는 판정 당시 기록한 영어 한 줄입니다. 파일 이름 옆의 줄 수와 크기는 판정 적용 직후 값이며, 4절의 분할과 3.4절의 안내 문장 정리 전입니다.

**`ctf-reverse/anti-analysis-ctf.md`** (204줄 → 51줄, 11 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 15-37 | SIGILL Handler for Execution Mode Switching (Hack.lu 2015) | reduce | 풀이 기록 | Hack.lu 2015: kept key insight (early SIGILL/SIGSEGV/SIGTRAP handlers => custom dispatch; handle SIGILL nostop pass); archived narrative and handler sketch |
| 38-55 | SIGFPE Signal Handler Side-Channel via strace Counting (PlaidCTF 2017) | reduce | 풀이 기록 | PlaidCTF 2017: kept key insight (count signals with strace -e signal=SIGFPE as per-char oracle); archived shell loop |
| 56-188 | Instruction Trace Inversion with Keystone and Unicorn (MeePwn CTF 2017) | reduce | 풀이 기록 | MeePwn 2017 + THC 2018 + Google CTF 2018 children decided together: kept each key insight and the non-default strace invocation (-f -e trace=process_vm_writev -e write=all); archived IDAPython/Keystone/Unicorn  |
| 189-204 | ConfuserEx Dynamic Module Dump via Constructor Breakpoint (Kaspersky 2018) | reduce | 풀이 기록 | Kaspersky 2018: kept the pattern sentence (break on <Module> .cctor in dnSpy, Save Module, de4dot); archived UI click-path and References |

**`ctf-reverse/anti-analysis.md`** (693줄 → 225줄, 23 KB → 9 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 51-95 | ptrace-Based | archive | 일반 개념 | PTRACE_TRACEME self-check, double-ptrace and standard bypasses (LD_PRELOAD, patch, catch syscall); textbook |
| 96-122 | /proc Filesystem Checks | archive | 일반 개념 | TracerPid / /proc/self/maps checks and bypasses; textbook |
| 123-154 | Timing-Based Detection | archive | 일반 개념 | rdtsc / clock_gettime timing checks and bypasses; textbook |
| 155-181 | Signal-Based Anti-Debug | archive | 일반 개념 | SIGTRAP/SIGALRM/SIGSEGV handler tricks and gdb handle commands; textbook |
| 182-202 | Syscall-Level Evasion | reduce | 일반 개념 | Kept the direct-syscall snippet with the syscall number (101 = ptrace on x86_64) and the bypass sentence; archived basic gdb catch-syscall commands |
| 254-276 | TLS Callbacks | archive | 일반 개념 | TLS callbacks run before entry point; textbook, no offsets |
| 277-294 | Hardware Breakpoint Detection | archive | 일반 개념 | DR0-DR3 detection via GetThreadContext; textbook |
| 295-309 | Software Breakpoint Detection (INT3 Scanning) | archive | 일반 개념 | INT3 (0xCC) scan / checksum; textbook |
| 310-323 | Exception-Based Anti-Debug | archive | 일반 개념 | UnhandledExceptionFilter and INT 2D tricks; textbook |
| 369-378 | Timing-Based VM Detection | archive | 일반 개념 | rdtsc around cpuid VM-exit timing; textbook |
| 390-410 | Resource Checks (CPU Count, RAM, Disk) | archive | 일반 개념 | CPU count / RAM / disk sandbox checks; textbook |
| 413-463 | Frida Detection | reduce | 일반 개념 | Kept the detection list (port 27042, gmain/gdbus thread names, frida-* pipes, maps strings); archived generic Interceptor.attach strstr hook |
| 477-513 | Code Integrity / Self-Hashing | archive | 일반 개념 | Self-CRC/hash integrity checks and generic bypass list; textbook |
| 514-594 | Anti-Disassembly Techniques | archive | 일반 개념 | Opaque predicates, junk bytes, jump-in-the-middle, chunking, OLLVM overview, MBA identities and tool names; textbook (MBA has its own file) |
| 597-605 | Universal Bypass Checklist | archive | 일반 개념 | Generic bypass checklist |
| 606-618 | Layered Anti-Debug (Real-World Pattern) | archive | 일반 개념 | Generic layered anti-debug description |
| 640-666 | Trap-Flag Self-Check with cmovz Patcher (Hack.lu 2018) | reduce | 풀이 기록 | Hack.lu 2018: kept key insight (pushf/pop/and 0x100 TF check; use hbreak, not stepi); archived asm and gdb transcript |
| 667-693 | SIGFPE Handler for mprotect Code Mutation (Hack.lu 2018) | reduce | 풀이 기록 | Hack.lu 2018: kept key insight (SIGFPE handler + mprotect mutation; strace -e signal=SIGFPE, diff .text); archived handler sketch and gdb commands |

**`ctf-reverse/field-notes.md`** (376줄 → 251줄, 32 KB → 22 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 110-112 | Android APK | archive | 도구 기본 사용법 | apktool/jadx default usage |
| 116-119 | .NET | archive | 도구 기본 사용법 | names of dnSpy/ILSpy only |
| 120-125 | Packed (UPX) | reduce | 도구 기본 사용법 | upx -d is basic; kept the tampered-UPX-metadata pitfall line |
| 129-144 | Anti-Debugging Bypass | archive | 일반 개념 | standard anti-debug check list and generic bypass; pointer to anti-analysis.md only |
| 153-158 | (절 내부) 1. Identify structure: registers, memory, IP | archive | 일반 개념 | generic five-step VM reversing checklist |
| 163-165 | Python Bytecode Reversing | archive | 일반 개념 | generic pointer sentence with no specifics |
| 169-171 | Malware Anti-Analysis Bypass via Patching | archive | 일반 개념 | flipping JNZ/JZ and patching checks is textbook |
| 172-174 | Expected Values Tables | archive | 일반 개념 | locating .rodata comparison tables is textbook |
| 178-180 | Iterative Solver Pattern | archive | 일반 개념 | byte-by-byte iterative solving / lookup inversion is textbook |
| 184-186 | Multi-Stage Shellcode Loaders | archive | 일반 개념 | generic nested XOR-decode shellcode loader handling |
| 187-189 | Timing Side-Channel Attack | archive | 일반 개념 | timing side-channel byte-by-byte recovery is textbook |
| 196-198 | Unstripped Binary Information Leaks | archive | 일반 개념 | strings/file/readelf checks for debug info are textbook |
| 199-201 | Custom Mangle Function Reversing | archive | 일반 개념 | generic 'write the inverse function' note |
| 205-207 | Position-Based Transformation Reversing | archive | 일반 개념 | undoing a per-index offset is textbook |
| 208-210 | Hex-Encoded String Comparison | archive | 일반 개념 | hex compare decoded with xxd -r -p is textbook |
| 288-290 | Go Binary Reversing | archive | 일반 개념 | generic Go reversing summary (GoReSym, ptr/len strings) |
| 297-299 | Rust Binary Reversing | archive | 일반 개념 | generic Rust reversing summary (rustfilt, panic strings) |
| 300-302 | Frida Dynamic Instrumentation | archive | 도구 기본 사용법 | Frida basic usage summary |
| 306-308 | angr Symbolic Execution | archive | 도구 기본 사용법 | angr basic usage summary |
| 309-311 | Qiling Emulation | archive | 도구 기본 사용법 | Qiling overview summary |
| 312-314 | VMProtect / Themida Analysis | archive | 일반 개념 | generic VMProtect/Themida overview |
| 315-317 | Binary Diffing | archive | 도구 기본 사용법 | BinDiff/Diaphora overview |
| 318-320 | Advanced GDB (pwndbg, rr) | archive | 도구 기본 사용법 | pwndbg/rr basic command summary |
| 321-323 | macOS / iOS Reversing | archive | 도구 기본 사용법 | macOS/iOS basic tool summary |
| 324-326 | Embedded / IoT Firmware RE | archive | 도구 기본 사용법 | binwalk/unsquashfs/qemu-arm basic summary |
| 327-329 | Kernel Driver Reversing | archive | 일반 개념 | generic kernel driver reversing summary |
| 330-332 | Game Engine Reversing | archive | 도구 기본 사용법 | generic game-engine tool summary |
| 333-335 | Swift / Kotlin Binary Reversing | archive | 일반 개념 | generic Swift/Kotlin reversing summary |

**`ctf-reverse/languages-compiled.md`** (671줄 → 150줄, 27 KB → 9 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 39-57 | Recognition | archive | 일반 개념 | Go binary recognition via go.buildid / runtime.* strings; textbook |
| 58-91 | Symbol Recovery | archive | 도구 기본 사용법 | Basic GoReSym / golang-loader / redress invocation with default options |
| 92-122 | Go Memory Layout | archive | 일반 개념 | Go string/slice/interface layouts are common knowledge |
| 123-142 | Goroutine and Concurrency Analysis | archive | 일반 개념 | runtime.newproc / chansend1 / chanrecv1 mapping and GDB goroutine commands; textbook |
| 143-174 | Common Go Patterns in Decompilation | archive | 일반 개념 | defer/err/concat patterns and stdlib package names; generic |
| 175-199 | Go Binary Reversing Workflow | reduce | 일반 개념 | Generic numbered workflow and detection archived; kept embed.FS (Go 1.16+) note and the one-line key insight (GoReSym first; Ghidra misses {ptr,len} strings without golang-loader) |
| 200-235 | Go Binary UUID Patching for C2 Client Enumeration (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026 see-two: kept pattern, approach (go version -m for -ldflags -X values) and key insight; archived generic bytes.replace patch script and References |
| 240-256 | Rust Recognition | archive | 일반 개념 | Rust recognition strings; textbook |
| 257-271 | Symbol Demangling | archive | 도구 기본 사용법 | rustfilt / c++filt basic usage and install command |
| 272-322 | Common Rust Patterns in Decompilation | reduce | 일반 개념 | Option/Result/String/iterator/panic notes are generic; kept the Vec layout block because it carries the field-order-not-guaranteed-per-compiler-version pitfall |
| 323-338 | Rust-Specific Analysis Tools | reduce | 도구 기본 사용법 | cargo-bloat is irrelevant basic usage; kept the one-line panic-strings/monomorphization insight |
| 339-360 | Swift Binary Reversing | archive | 일반 개념 | Swift quick reference duplicating platforms.md (stub with link); generic demangle/runtime notes |
| 361-415 | Kotlin / JVM Binary Reversing | archive | 일반 개념 | Kotlin/JVM and Kotlin/Native overview: jadx/cfr basics, coroutine state machines, konan strings; textbook |
| 416-534 | D Language Binary Reversing (CSAW CTF 2016) | reduce | 풀이 기록 | D (CSAW 2016) + two Haskell child writeups decided together: kept D key insight; Haskell recognition facts (Z-encoding, rbx=R1/r14=R2), hsdecomp (python2) command block, and both key-insight lines; archived nar |
| 539-551 | vtable Reconstruction | archive | 일반 개념 | C++ vtable layout and dispatch pattern; textbook |
| 552-562 | RTTI (Run-Time Type Information) | archive | 일반 개념 | RTTI / typeinfo basics; textbook |
| 582-612 | Rust Lifetime Escape via Compiler Bug #25860 (Hack.lu 2018) | reduce | 풀이 기록 | Hack.lu 2018: kept pattern naming rust-lang/rust#25860 and the grep-soundness-bugs-after-pinned-version insight; archived PoC code and References |
| 613-633 | Rust #[no_mangle] libc Override for seccomp Bypass (Hack.lu 2018) | reduce | 풀이 기록 | Hack.lu 2018: kept the #[no_mangle] extern "C" libc-symbol shadowing insight; archived narrative and snippet |
| 634-651 | Rust xmmword Constant Extraction via IDAPython (Insomnihack 2019) | reduce | 풀이 기록 | Insomnihack 2019: kept key insight (expected value left in .rodata as xmmword); archived challenge-specific IDAPython loop |
| 652-671 | Nuitka-Compiled Python — Module Stub Injection (X-MAS CTF 2018) | reduce | 풀이 기록 | X-MAS CTF 2018: kept sys.path module-stub shimming insight (Nuitka/PyInstaller/Py2Exe); archived tracer stub and narrative |

**`ctf-reverse/languages.md`** (553줄 → 223줄, 23 KB → 12 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 32-61 | Python Bytecode Reversing (dis.dis output) | archive | 일반 개념 | Generic dis.dis reading (LOAD_CONST/BINARY_XOR/COMPARE_OP) and split-index XOR inversion; textbook, no version-specific facts |
| 62-81 | Python Opcode Remapping | reduce | 일반 개념 | Opcode-remap recovery steps are generic; kept the use-the-challenge-interpreter shortcut, the uncompyle6 (2.x-3.8) vs pycdc (3.9+) version boundary, and the one-line summary |
| 114-125 | DOS Stub Analysis | archive | 일반 개념 | DOS stub may hold 16-bit code; run in DOSBox / load as 16-bit - general knowledge |
| 199-239 | Brainfuck Character-by-Character Static Analysis (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026: kept pattern, variations, detection and key insight; archived the generic count-the-plus extraction script and References |
| 240-293 | Brainfuck Side-Channel via Read Count Oracle (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026: kept pattern (read-count oracle) and key insight; archived a generic BF interpreter/brute-force script |
| 294-332 | Brainfuck Comparison Idiom Detection (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026: kept pattern with the exact equality idiom string, key insight and idiom list; archived the instrumented-interpreter sketch |
| 333-347 | UEFI Binary Analysis | archive | 일반 개념 | UEFI = PE32+, extract with 7z and load in Ghidra; generic |
| 348-364 | Transpilation to C | archive | 일반 개념 | Transpile VM bytecode to C and compile -O3; generic strategy any model can state |
| 365-405 | Code Coverage Side-Channel Attack | reduce | 풀이 기록 | Nullcon 2026 Coverup: kept pattern, XDebug coverage flags/how-it-works, key insight; archived pseudo-code filter loop |
| 406-444 | Functional Language Reversing (OPAL) | reduce | 풀이 기록 | Nullcon 2026 Opalist: kept OPAL recognition markers and the aggregate-brute-force lesson; archived generic invert-the-pipeline steps and challenge script |
| 445-467 | Python Version-Specific Bytecode (VuwCTF 2025) | reduce | 풀이 기록 | VuwCTF 2025: kept exact-version build + dis one-liner (alpha opcodes differ, [16:] header skip); archived challenge-specific squared-ASCII check |
| 468-495 | Non-Bijective Substitution Cipher Reversing | reduce | 풀이 기록 | Nullcon 2026 Coverup: kept pattern and disambiguation strategies; archived trivial collision-detection / reverse-lookup snippets |
| 496-518 | FRACTRAN Program Inversion (Boston Key Party 2016) | reduce | 풀이 기록 | BKP 2016 FRACTRAN: kept the invert-by-swapping-fractions / prime-exponent I/O sentence; archived explanation and step function |
| 519-553 | GNU Make Turing Machine Simulator (Hack.lu 2018) | reduce | 풀이 기록 | Hack.lu 2018 Makefile Turing machine: kept key insight (make -n / make -d, busy-beaver lookup); archived challenge table and simulator |

**`ctf-reverse/languages-platforms.md`** (592줄 → 223줄, 28 KB → 15 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 70-88 | Rust serde_json Schema Recovery | reduce | 풀이 기록 | PascalCTF 2026: kept pattern and serde Visitor approach (visit_* -> type mapping); archived challenge JSON and flag-is-key-concatenation note |
| 89-128 | Android JNI RegisterNatives Obfuscation (HTB WonderSMS) | reduce | 풀이 기록 | HTB WonderSMS: RegisterNatives/JNI_OnLoad is well-known; kept the one-line key insight only |
| 129-181 | Android DEX Runtime Bytecode Patching via /proc/self/maps (Google CTF 2017) | reduce | 풀이 기록 | Google CTF 2017 + Codegate 2018 child: kept both key insights (incl. Dalvik API<21-only condition); archived narrative, XOR patch script and Java stub |
| 216-249 | Verilog/Hardware Reverse Engineering (srdnlenCTF 2026) | reduce | 풀이 기록 | srdnlenCTF 2026 Verilog: kept pattern, approach, key insight, detection; archived challenge-specific cycle counts and tap values |
| 261-296 | Ruby/Perl Polyglot Constraint Satisfaction (BearCatCTF 2026) | reduce | 풀이 기록 | BearCatCTF 2026 polyglot: kept pattern, Ruby =begin/=end vs Perl POD =cut facts, key insight, detection; archived challenge constraints and generic inversion-table code |
| 297-346 | Electron App + Native Binary Reversing (RootAccess2026) | reduce | 풀이 기록 | RootAccess2026 Electron: asar extraction is basic tool usage and the cipher is challenge-specific; kept pattern, key insight, detection |
| 347-392 | Node.js npm Package Runtime Introspection (RootAccess2026) | reduce | 풀이 기록 | RootAccess2026 npm: kept pattern, key insight (getOwnPropertyNames introspection), detection; archived generic enumeration script |
| 393-412 | Frida Android Certificate Pinning Bypass (h1702ctf 2017) | reduce | 풀이 기록 | h1702ctf 2017: kept one-line insight (call native JNI methods via Frida instead of bypassing pinning); archived challenge classes |
| 413-427 | Android Anti-Debug: TracerPid, su Binary, System Properties (h1702ctf 2017) | reduce | 풀이 기록 | h1702ctf 2017: TracerPid/su/system-property checks are textbook; kept one-line insight |
| 428-448 | Android Log-Based Key Extraction (HackIT 2017) | archive | 일반 개념 | HackIT 2017 writeup whose only reusable sentence is 'verbose logging leaks key material' - plain textbook; adb logcat grep is basic |
| 449-474 | Native JNI Key Extraction via Memory Dump and Smali Patching (HackIT 2017) | reduce | 풀이 기록 | HackIT 2017: kept one-line insight (dump decrypted key, patch smali); archived basic apktool d/b steps |
| 475-500 | IBM AS/400 SAVF File EBCDIC Decoding (EKOPARTY 2017) | reduce | 풀이 기록 | EKOPARTY 2017 SAVF: kept EBCDIC insight line; archived challenge-specific take-2-skip-2 filter script |
| 501-533 | Intel SGX Enclave Reverse Engineering (Pwn2Win 2017) | reduce | 풀이 기록 | Pwn2Win 2017 SGX: kept ECALL-table workflow incl. ECDH P-256 -> CMAC-AES-128 -> AES-128-GCM derivation facts and key insight; archived generic cryptography snippet |
| 534-558 | Glulx Interactive Fiction Bytecode Matrix Validation (PlaidCTF 2018) | reduce | 풀이 기록 | PlaidCTF 2018 Glulx: kept workflow (glulxd/glulxe, .DictTable, Z_2^32) and key insight; archived challenge narrative and Sage snippet |
| 559-592 | Android Smali Injection to Defeat LocalBroadcastManager (TAMUctf 2019) | reduce | 풀이 기록 | TAMUctf 2019: kept LocalBroadcastManager-not-reachable-from-adb / smali-relocation insight; archived challenge smali and standard apktool/jarsigner steps |

**`ctf-reverse/mba-simplification.md`** (90줄 → 75줄, 4 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 5-13 | (절 내부) Mixed Boolean-Arithmetic (MBA) obfuscation rewrites simple operations ( | archive | 일반 개념 | General MBA explanation and the textbook (x^y)+2*(x&y)==x+y identity |
| 86-90 | Ecosystem Map | archive | 일반 개념 | Link list of well-known MBA tools/papers |

**`ctf-reverse/patterns-ctf-2.md`** (397줄 → 178줄, 19 KB → 11 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 65-116 | Embedded ZIP + XOR License Decryption (MetaCTF 2026) | reduce | 풀이 기록 | MetaCTF 2026 but body is generic PK-magic carve + XOR; keep pattern and lesson lines |
| 155-175 | Prefix Hash Brute-Force (Nullcon 2026) | reduce | 풀이 기록 | Nullcon 2026 but body is a trivial per-prefix brute-force loop; keep pattern, insight, detection |
| 176-245 | CVP/LLL Lattice for Constrained Integer Validation (HTB ShadowLabyrinth) | reduce | 풀이 기록 | HTB challenge writeup; keep the 'constrained linear system = CVP/LLL' sentence and detection, drop generic Sage template and challenge phase narrative |
| 289-346 | GF(2^8) Gaussian Elimination for Flag Recovery (ApoorvCTF 2026) | reduce | 풀이 기록 | ApoorvCTF 2026 but body is textbook GF(2^8) mul/inverse and Gaussian elimination; keep pattern, insight and detection constants (0x1b/0x11b) |
| 347-397 | ROP Chain Obfuscation in Modified Binary (PlaidCTF 2016) | reduce | 풀이 기록 | PlaidCTF 2016 writeup; keep the ROPfuscation analysis sentence and the cross-file pointer |

**`ctf-reverse/patterns-ctf-3.md`** (797줄 → 313줄, 38 KB → 20 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 30-65 | Z3 for Single-Line Python Boolean Circuit (BearCatCTF 2026) | reduce | 풀이 기록 | BearCatCTF 2026; keep pattern, identification, insight and detection; drop the skeletal generic Z3 snippet |
| 115-151 | Morse Code from Keyboard LEDs via ioctl (PlaidCTF 2013) | reduce | 풀이 기록 | PlaidCTF 2013 writeup; keep the KDSETLED / strace -e ioctl sentence |
| 152-173 | C++ Destructor-Hidden Validation (Defcamp 2015) | reduce | 풀이 기록 | Defcamp 2015 writeup; keep the check-destructors/.fini_array/__cxa_atexit sentence |
| 174-194 | Syscall Side-Effect Memory Corruption (Hack.lu 2015) | reduce | 풀이 기록 | Hack.lu 2015 writeup; keep the rt_sigprocmask side-effect mechanism and insight, drop the challenge memory layout |
| 263-304 | Burrows-Wheeler Transform Inversion without Terminator (ASIS CTF Finals 2016) | reduce | 풀이 기록 | ASIS Finals 2016 writeup; keep the terminator-less BWT = n candidates sentence |
| 305-348 | OpenType Font Ligature Exploitation for Hidden Messages (Hack The Vote 2016) | reduce | 풀이 기록 | Hack The Vote 2016 writeup; keep the GSUB ligature / ttx sentence |
| 399-464 | Instruction Counter as Cryptographic State (MetaCTF Flash 2026) | reduce | 풀이 기록 | MetaCTF Flash 2026; keep pattern, identification, insight, recognition and alternatives; drop the generic Unicorn byte-brute template |
| 465-488 | Thread Race Condition with Signed Integer Overflow (Codegate 2017) | reduce | 풀이 기록 | Codegate 2017 writeup; keep the cdqe sign-extension overflow sentence |
| 489-511 | ESP32/Xtensa Firmware Reversing with ROM Symbol Map (Insomni'hack 2017) | reduce | 풀이 기록 | Insomni'hack 2017 writeup; keep r2 xtensa flags + ROM linker-script symbol loading and the insight, drop challenge narrative |
| 512-541 | Batch Crackme Automation via objdump Pattern Extraction (DEF CON 2017) | reduce | 풀이 기록 | DEF CON 2017 writeup; keep the mass-crackme objdump-scripting sentence |
| 542-568 | Fork + Pipe + Dead Branch Anti-Analysis (RCTF 2017) | reduce | 풀이 기록 | RCTF 2017 writeup; keep the fork+pipe / dead-branch sentence |
| 569-594 | Time-Locked Binary with Date-Based Key (Hack.lu 2017) | reduce | 풀이 기록 | Hack.lu 2017 writeup; keep the date-comparison / faketime sentence |
| 595-626 | ARM Code in Image Pixels via UnicornJS (Hack.lu 2017) | reduce | 풀이 기록 | Hack.lu 2017 writeup; keep the code-in-pixels + emulator-library sentence |
| 627-671 | x86 16-bit MBR psadbw Constraint Solving (CSAW 2017) | reduce | 풀이 기록 | CSAW 2017 writeup; keep the psadbw sum-of-absolute-differences sentence |
| 672-698 | TensorFlow DNN Inversion by Inverting Sigmoid Layers (N1CTF 2018) | reduce | 풀이 기록 | N1CTF 2018 writeup; keep the layer-by-layer inversion sentence |
| 699-721 | BPF Filter Analysis via JIT Compilation to x64 Assembly (Midnight Sun CTF 2018 | reduce | 풀이 기록 | Midnight Sun 2018 writeup; keep bpf_jit_enable sentence and sock_filter/SO_ATTACH_FILTER detection |
| 722-743 | Single-Byte XOR ROM Deobfuscation Sweep (X-MAS CTF 2018) | archive | 일반 개념 | X-MAS 2018 tag but content is the textbook 256-key single-byte XOR sweep |
| 744-759 | WebKit Array.slice OOB CVE-2016-4622 (Codegate 2019) | reduce | 풀이 기록 | Codegate 2019 writeup; keep the diff-vendored-engine-source sentence |
| 760-797 | Multi-Modulus CRT Keygen with Matrix Lookup Password (Pragyan CTF 2019) | reduce | 풀이 기록 | Pragyan 2019 writeup; keep the CRT insight and the cross-file pointer |

**`ctf-reverse/patterns-ctf.md`** (670줄 → 482줄, 30 KB → 24 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 25-54 | Hidden Emulator Opcodes + LD_PRELOAD Key Extraction (0xFun 2026) | reduce | 풀이 기록 | 0xFun 2026 but body is the standard LD_PRELOAD EVP_DecryptInit_ex hook; keep pattern + technique steps, drop generic hook code |
| 106-115 | Shellcode in Data Section via mmap RWX (VuwCTF 2025) | archive | 일반 개념 | VuwCTF 2025 but content is textbook mmap RWX + XOR'd shellcode |
| 124-133 | Byte-at-a-Time Block Cipher Attack (UTCTF 2024) | archive | 일반 개념 | UTCTF 2024 but content is the textbook no-diffusion byte-at-a-time attack |
| 218-252 | Two-Stage Loader: RC4 Gate + VM Constraints (srdnlenCTF 2026) | reduce | 풀이 기록 | srdnlenCTF 2026; body is a textbook RC4 implementation and generic VM steps; keep pattern + insight (uninitialised VM memory = zeros) |
| 446-479 | Backdoored Shared Library Detection via String Diffing (Hack.lu CTF 2012) | reduce | 풀이 기록 | Hack.lu 2012 writeup; keep the ldd non-standard libc / suid-vs-GDB sentence |
| 522-595 | Hash-Resolved Imports / No-Import Ransomware (BSidesSF 2026) | reduce | 풀이 기록 | BSidesSF 2026; keep pattern, identification, hash-constant list and insight; drop generic LD_PRELOAD hook, docker run and AES-CBC decrypt code |
| 637-670 | VM Trace Diffing Instead of Full Disassembly (CONFidence CTF 2019 Teaser) | reduce | 풀이 기록 | CONFidence 2019 writeup; keep the trace-diffing sentence and the cross-file pointer, drop challenge tracer and moduli |

**`ctf-reverse/patterns.md`** (572줄 → 99줄, 20 KB → 4 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 54-59 | Analysis Steps | archive | 일반 개념 | Generic VM analysis steps (find registers/IP, reverse dispatcher, write disassembler) |
| 60-73 | Common VM Patterns | archive | 일반 개념 | Generic opcode switch example; no specific opcode table |
| 74-78 | RVA-Based Opcode Dispatching | archive | 일반 개념 | Textbook threaded/handler-address VM dispatch description |
| 79-98 | State Machine VMs (90K+ states) | archive | 일반 개념 | Generic BFS over a state machine plus generic custom-VM summary sentence |
| 99-146 | Custom VM Reverse Engineering via Fuzzing and Instruction Set Discovery (hxp C | reduce | 풀이 기록 | hxp CTF 2017 writeup; keep the black-box ISA fuzzing sentence, drop challenge ISA table and XTEA-from-AND/OR/NOT helper code |
| 147-206 | Anti-Debugging Techniques | archive | 일반 개념 | Textbook anti-debug checks, r2 breakpoint bypass, ptrace LD_PRELOAD hook, basic pwntools elf.asm patching |
| 207-229 | Nanomites | archive | 일반 개념 | General nanomite explanation (signal/debug-event handlers, fork+ptrace parent as CPU) |
| 230-249 | Self-Modifying Code | archive | 일반 개념 | Generic self-modifying XOR decrypt loop with known-opcode key recovery |
| 250-314 | Known-Plaintext XOR (Flag Prefix) | archive | 일반 개념 | Generic repeating-key XOR known-prefix recovery incl. index-XOR variant; solve scripts are textbook |
| 336-356 | LLVM (Low Level Virtual Machine) Obfuscation (Control Flow Flattening) | archive | 일반 개념 | Generic control-flow-flattening description and state-variable tracing |
| 359-372 | Fisher-Yates Shuffle (Xorshift32) | archive | 일반 개념 | Generic Fisher-Yates + xorshift32 implementation; identifying constants kept in 'Identifying Patterns' |
| 373-387 | Xorshift64* Keystream | archive | 일반 개념 | Generic xorshift64* implementation; identifying constants kept in 'Identifying Patterns' |
| 397-422 | SECCOMP/BPF Filter Analysis | archive | 일반 개념 | seccomp-tools dump default usage plus generic z3 template |
| 423-438 | Exception Handler Obfuscation | archive | 일반 개념 | General SEH/VEH obfuscation description, no version- or layout-specific facts |
| 439-456 | Memory Dump Analysis | archive | 일반 개념 | Generic /proc/self/mem dump note and function-prologue known-plaintext XOR |
| 457-471 | Byte-Wise Uniform Transforms | archive | 일반 개념 | Textbook byte-wise independent transform lookup-table attack |
| 504-517 | Custom Mangle Function Reversing | archive | 일반 개념 | Challenge-named but purely generic 'write the inverse function' advice |
| 518-534 | Position-Based Transformation Reversing | archive | 일반 개념 | PascalCTF 2026 but body is a trivial position add/sub inverse loop |
| 535-545 | Hex-Encoded String Comparison | archive | 일반 개념 | Trivial hex constant decode with xxd |
| 546-572 | Signal-Based Binary Exploration | reduce | 풀이 기록 | Challenge-named pattern (Signal Signal Little Star); keep pattern line + sigaction-hook DFS steps and the cross-file pointer, drop identification list and interposer code |

**`ctf-reverse/patterns-runtime.md`** (274줄 → 90줄, 12 KB → 5 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 19-49 | Malware Anti-Analysis Bypass via Patching | archive | 일반 개념 | Generic anti-analysis patch table (flip JNZ/JZ) and basic Ghidra GUI patching steps |
| 50-69 | Multi-Stage Shellcode Loaders | archive | 일반 개념 | Generic staged shellcode debugging workflow |
| 70-96 | Timing Side-Channel Attack | archive | 일반 개념 | Textbook per-character timing side-channel loop |
| 155-173 | INT3 Patch + Coredump Brute-Force Oracle (Pwn2Win 2016) | reduce | 풀이 기록 | Pwn2Win 2016 writeup; keep the INT3-patch + coredump oracle sentence, drop the shell loop |
| 176-186 | (절 내부) Binary uses Unix signals for flow control: `main()` sends SIGINT to its | archive | 풀이 기록 | Nuit du Hack 2016 narrative and LD_PRELOAD signal() stub; key-insight line 187 stays under the heading |
| 191-244 | printf Format String VM Decompilation to Z3 (SECCON 2017) | reduce | 풀이 기록 | SECCON 2017 writeup; keep the %hhn format-string-VM decompile-to-Z3 sentence, drop generic steps and z3 template |
| 245-274 | Quadtree Recursive Image Format Parser (Google CTF Quals 2018) | reduce | 풀이 기록 | Google CTF Quals 2018 writeup; keep the proprietary-format (quadtree/LZ77/Huffman) heuristic, drop the parser |

**`ctf-reverse/platforms-hardware.md`** (387줄 → 117줄, 16 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 21-52 | HD44780 LCD Controller GPIO Reconstruction (32C3 2015) | reduce | 풀이 기록 | 32C3 2015 writeup; kept signal/edge steps with the HD44780 DRAM line-address map and the key-insight line, dropped the generic decode script |
| 53-104 | RISC-V (Advanced) | archive | 일반 개념 | RISC-V bitmanip/crypto mnemonic lists, M/S/U modes with CSRs, and OpenOCD/qemu -g basics are textbook |
| 105-198 | ARM64/AArch64 Reversing and Exploitation | reduce | 일반 개념 | AArch64 setup, calling convention and prologue idioms are textbook; kept the constrained LDP-gadget ROP block and key insight |
| 230-269 | EFM32 ARM Microcontroller MMIO AES (SEC-T CTF 2017) | reduce | 풀이 기록 | SEC-T 2017 writeup; kept flat-binary/Thumb IDA setup, EFM32 AES MMIO register map and key insight; dropped generic AES-ECB script |
| 270-308 | MBR/Bootloader Reversing with QEMU + GDB (Square CTF 2017) | archive | 일반 개념 | qemu -s -S + gdb at 0x7c00 with i8086 arch and NOP-patching a jump is textbook; key insight has nothing specific |
| 309-333 | Game Boy ROM Z80 Analysis in bgb Debugger (Square CTF 2017) | reduce | 풀이 기록 | Square CTF 2017 writeup; kept the key-insight sentence (SM83, (hl)-indirect compares expose expected byte) |
| 334-368 | KVM Guest Analysis via ioctl + KVM_EXIT_HLT Block Chaining (CSAW 2018) | reduce | 풀이 기록 | CSAW 2018 writeup; challenge-specific addresses and scripts go, kept the KVM_EXIT_HLT/ioctl-trace insight |
| 369-387 | Coreboot ROM XOR-Pair Bit-Flip Address Discovery (Hack.lu 2018) | reduce | 풀이 기록 | Hack.lu 2018 writeup; kept the XOR-pair single-bit-flip insight |

**`ctf-reverse/platforms.md`** (664줄 → 127줄, 22 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 38-63 | Mach-O Binary Format | archive | 일반 개념 | Mach-O load commands/segments and otool/lipo basics are textbook |
| 64-83 | Code Signing & Entitlements | reduce | 도구 기본 사용법 | codesign basic usage is textbook; kept only the re-sign-after-patch pitfall line |
| 84-114 | Objective-C Runtime RE | archive | 일반 개념 | objc_msgSend dispatch, class-dump and selector xrefs are textbook |
| 115-149 | Swift Binary Reversing | reduce | 일반 개념 | detection/demangle commands are basic; kept runtime function names, String/Array layout facts and Ghidra section names |
| 150-192 | iOS App Analysis | archive | 일반 개념 | IPA unzip, cryptid check, frida-ios-dump and generic jailbreak-detection Frida hook are textbook |
| 209-241 | Firmware Extraction | archive | 도구 기본 사용법 | binwalk default usage and generic UART/JTAG/SPI overview |
| 242-267 | Firmware Unpacking | archive | 도구 기본 사용법 | default invocations of unsquashfs/jefferson/ubireader/cpio/dtc |
| 268-303 | Architecture-Specific Notes | archive | 일반 개념 | ARM/Thumb, MIPS delay slots and qemu-user basics are textbook |
| 326-421 | Kernel Driver Reversing | archive | 일반 개념 | generic .ko/file_operations/ioctl skeleton, QEMU+GDB kernel debug, eBPF register model and Windows driver API names are textbook |
| 424-462 | Unreal Engine | reduce | 일반 개념 | pak/asset tool pointers and Blueprint overview are generic; kept the UE C++ block with FString/FName struct layout |
| 463-494 | Unity (Beyond IL2CPP) | archive | 도구 기본 사용법 | dnSpy/ILSpy on Assembly-CSharp.dll and asset extractor list are textbook |
| 495-524 | Anti-Cheat Analysis | archive | 일반 개념 | generic overview of EAC/BattlEye/VAC with no actionable specifics |
| 525-544 | Lua-Scripted Games | archive | 도구 기본 사용법 | basic luadec/unluac/luajit -bl usage |
| 545-578 | Automotive / CAN Bus RE | archive | 일반 개념 | can-utils basics and well-known UDS service IDs are textbook |
| 579-597 | RISC-V QEMU Execution with GLIBC Symbol Version Patching (Pwn2Win 2018) | reduce | 풀이 기록 | Pwn2Win 2018 writeup; kept the sentence on patching both the GLIBC version string and its hash |
| 598-616 | APK Certificate SHA-256 as AES Key (ASIS Finals 2018) | reduce | 풀이 기록 | ASIS Finals 2018 writeup; kept the Pattern sentence (AES key = SHA-256 of signing cert, recoverable offline) |
| 617-634 | Moxie ISA Custom Opcode Discovery (SECCON 2018) | reduce | 풀이 기록 | SECCON 2018 writeup; challenge-specific opcodes/xorshift go, reusable sentence kept |
| 635-652 | Unity APK Assembly-CSharp.dll Runtime Patch (SECCON 2018) | reduce | 풀이 기록 | SECCON 2018 writeup; kept the Pattern sentence with DLL path and patch/repack/resign flow |
| 653-664 | Il2CppDumper for Unity IL2CPP Metadata Recovery (SECCON 2018) | reduce | 풀이 기록 | SECCON 2018 writeup; kept the Pattern sentence naming libil2cpp.so + global-metadata.dat path |

**`ctf-reverse/radare2-r2pipe.md`** (290줄 → 230줄, 17 KB → 16 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 80-111 | (절 내부) prints the pseudocode. `pdg @ sym.check`, verbatim: | archive | 일반 개념 | Verbatim pdg output for the toy check/main functions is illustration only; ABI-matching install facts and the pdgj 'code' key stay |
| 124-151 | (절 내부) ```c | archive | 일반 개념 | C source of the toy decrypt target is illustration only; the ESIL recipe, addresses and verified caveats stay |

**`ctf-reverse/tools-advanced-2.md`** (421줄 → 59줄, 14 KB → 3 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 24-163 | Advanced GDB Techniques | archive | 도구 기본 사용법 | gdb Python Breakpoint subclass, brute-force skeleton, conditional breakpoints, watchpoints, rr, pwndbg/GEF command lists and install lines: default usage a model can write |
| 164-211 | Advanced Ghidra Scripting | archive | 도구 기본 사용법 | Standard Ghidra Jython scripting (getInstructions loop, DecompInterface) a model can write; the snippet also carries a typo (result.depiledFunction) |
| 214-232 | Binary Ninja Patching (Python API) | archive | 도구 기본 사용법 | Binary Ninja bv.write byte patching; basic usage |
| 261-307 | GDB Constraint Extraction with ILP/LP Solver (BackdoorCTF 2017) | reduce | 풀이 기록 | BackdoorCTF 2017 writeup; keep the technique sentence (position-encoded input + logged comparisons -> ILP with PuLP/Gurobi) |
| 308-337 | GDB Position-Encoded Input with Zero Flag Monitoring (EKOPARTY 2017) | reduce | 풀이 기록 | EKOPARTY 2017 writeup; keep the key-insight sentence (input[i]=i plus ZF monitoring) |
| 338-383 | LD_PRELOAD to Dump Execute-Only Binary (BackdoorCTF 2017) | reduce | 풀이 기록 | BackdoorCTF 2017 writeup; keep the key-insight sentence (execute-only binary dumped via LD_PRELOAD constructor reading /proc/self/mem) |
| 384-421 | PEDA current_inst Bit-by-Bit Flag Scraper (CONFidence CTF 2019 Teaser) | reduce | 풀이 기록 | CONFidence 2019 writeup with challenge-specific addresses; keep the key-insight sentence (per-bit f_i(bit)==const oracle scraped with PEDA current_inst + si/ni) |

**`ctf-reverse/tools-advanced.md`** (407줄 → 121줄, 12 KB → 3 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 32-98 | VMProtect Analysis | archive | 일반 개념 | VMProtect recognition (.vmp0/.vmp1), handler taxonomy, tool names and 'trace instead of devirtualize' advice are general knowledge |
| 99-125 | Themida / WinLicense Analysis | archive | 일반 개념 | Themida recognition and the standard ScyllaHide/Scylla dump workflow (GUI, Windows) are general knowledge |
| 126-162 | Binary Diffing | archive | 도구 기본 사용법 | BinDiff/Diaphora basic GUI workflow |
| 165-180 | D-810 (IDA) | archive | 도구 기본 사용법 | D-810 capability list and GUI install/usage; basic |
| 181-192 | GOOMBA (Ghidra) | archive | 도구 기본 사용법 | GOOMBA description and GUI install/usage; basic |
| 224-269 | Qiling Framework (Emulation) | archive | 도구 기본 사용법 | Duplicate of the Qiling coverage in tools-emulation.md (whose hook_address/set_syscall block is kept); feature lists are general knowledge |
| 270-317 | Triton (Dynamic Symbolic Execution) | reduce | 도구 기본 사용법 | Keep the Triton emulation-loop API snippet (exact calls are easy to get wrong); archive the generic description and Triton-vs-angr table |
| 318-344 | Manticore (Symbolic Execution) | reduce | 도구 기본 사용법 | Keep the Manticore hook/solve API snippet; archive generic description |
| 345-368 | Rizin / Cutter | archive | 도구 기본 사용법 | Rizin/Cutter are r2-compatible; basic commands and feature list |
| 369-389 | RetDec (Retargetable Decompiler) | reduce | 도구 기본 사용법 | Keep the retdec-decompiler block (--select-ranges, output file names); archive generic description |
| 390-407 | Custom VM Bytecode Lifting to LLVM IR (Google CTF 2017) | reduce | 풀이 기록 | Google CTF 2017 writeup; keep the one reusable sentence (lift VM bytecode to LLVM IR, let -O3 simplify) |

**`ctf-reverse/tools-dynamic.md`** (695줄 → 116줄, 25 KB → 7 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 44-51 | Installation | archive | 도구 기본 사용법 | pip install frida-tools |
| 52-84 | Basic Function Hooking | archive | 도구 기본 사용법 | Basic Interceptor.attach on strcmp and frida -p/-f invocations |
| 85-119 | Anti-Debug Bypass | archive | 도구 기본 사용법 | Basic ptrace/IsDebuggerPresent/clock_gettime Interceptor hooks |
| 120-142 | Memory Scanning and Patching | archive | 도구 기본 사용법 | Basic Memory.scan and Memory.patchCode usage |
| 143-153 | Function Replacement | archive | 도구 기본 사용법 | Basic Interceptor.replace + NativeCallback |
| 154-173 | Tracing and Stalker | archive | 도구 기본 사용법 | Basic Stalker.follow transform template |
| 205-232 | Frida for Android/iOS | archive | 도구 기본 사용법 | Basic frida-server push and Java.perform hook, plus generic 'when to use Frida' prose |
| 233-285 | Frida Memoization for Recursive Function Speedup (hxp CTF 2017) | reduce | 풀이 기록 | hxp CTF 2017 writeup; keep the key-insight sentence (memoize a recursive function by setting rax and rip in onEnter) |
| 290-295 | angr Installation | archive | 도구 기본 사용법 | pip install angr |
| 296-319 | Basic Path Exploration | archive | 도구 기본 사용법 | Basic angr find/avoid template |
| 320-355 | Symbolic Input with Constraints | archive | 도구 기본 사용법 | Standard symbolic stdin + printable/prefix constraints template |
| 356-380 | Hook Functions to Simplify Analysis | archive | 도구 기본 사용법 | Basic proj.hook / SimProcedure / hook_symbol usage |
| 381-394 | Exploring from Specific Address | archive | 도구 기본 사용법 | Basic blank_state + regs/memory setup |
| 395-424 | Common Patterns and Tips | archive | 도구 기본 사용법 | argv input, multiple find/avoid, find-by-stdout lambda: standard angr idioms |
| 450-473 | angr CFG Recovery | archive | 도구 기본 사용법 | Basic CFGFast usage and generic 'when to use angr' prose |
| 474-520 | lldb (LLVM Debugger) | archive | 도구 기본 사용법 | Basic lldb commands and a minimal SB API script |
| 521-561 | x64dbg (Windows Debugger) | archive | 도구 기본 사용법 | x64dbg GUI shortcuts and workflow (Windows GUI debugger, general knowledge) |
| 562-593 | GDB Register Side-Channel on putchar() (picoCTF 2018) | reduce | 풀이 기록 | picoCTF 2018 writeup; keep the key-insight sentence (breakpoint on the output function and print the first-arg register to skip artificial sleeps) |
| 594-618 | radare2 Visual Panels for Custom VM Tracing (OTW Advent 2018) | reduce | 풀이 기록 | OTW Advent 2018 writeup; keep the pattern sentence (r2 V! panels to watch VM pc/stack/heap) and the e io.cache=true note |
| 619-639 | libSegFault.so Register Dump at Crash (OTW Advent 2018) | reduce | 풀이 기록 | OTW Advent 2018 writeup; keep the pattern sentence and the libSegFault.so LD_PRELOAD paths |
| 640-661 | r2pipe Binary Walking + DP Constraint Solver (OTW Advent 2018) | reduce | 풀이 기록 | OTW Advent 2018 writeup; keep the pattern sentence (walk every block via r2pipe, build constraint graph, DP + backtracking) |
| 662-695 | GDB Commands at strcmp to Recover Dynamic XOR Key (TAMUctf 2019) | reduce | 풀이 기록 | TAMUctf 2019 writeup; keep the key-insight sentence (break at the final strcmp, known-plaintext run leaks the keystream) |

**`ctf-reverse/tools-emulation.md`** (319줄 → 108줄, 13 KB → 6 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 26-33 | Qiling Installation | archive | 도구 기본 사용법 | pip install qiling + rootfs clone |
| 34-53 | Basic Usage | archive | 도구 기본 사용법 | Basic Qiling constructor/run calls for ELF/PE/ARM |
| 78-108 | Input Fuzzing with Qiling | archive | 도구 기본 사용법 | Trivial per-candidate Qiling brute-force loop and generic advantages/when-to-use prose |
| 109-133 | Triton (Dynamic Symbolic Execution) | archive | 도구 기본 사용법 | Abridged duplicate of the Triton snippet kept in tools-advanced.md |
| 165-240 | Intel Pin Instruction Counting with Genetic Algorithm (hxp CTF 2017) | reduce | 풀이 기록 | hxp CTF 2017 writeup; keep the key-insight sentence and the modified-inscount (count only at the success-branch address) note with its Pin API block; archive the generic genetic-algorithm code |
| 241-254 | Opcode-Only Trace Reconstruction (0CTF 2016) | reduce | 풀이 기록 | 0CTF 2016 writeup; keep the one sentence stating condition and technique (opcode-only trace -> sort/dedup, branch decisions leak ordering) |
| 259-291 | (절 내부) ```c | archive | 풀이 기록 | EKOPARTY 2017: time()/rand() LD_PRELOAD shim code and brute-force loop are textbook; the technique sentence at line 257 stays |
| 293-319 | LD_PRELOAD memcmp Side-Channel for Byte-by-Byte Bruteforce (Blaze CTF 2018) | reduce | 풀이 기록 | Blaze CTF 2018 writeup; keep the pattern sentence (LD_PRELOAD memcmp returning match count as a byte-by-byte oracle) |

**`ctf-reverse/tools.md`** (574줄 → 219줄, 16 KB → 7 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 54-95 | GDB | archive | 도구 기본 사용법 | Basic gdb commands (run/break/si/x, PIE start-then-break, -ex one-liner); default usage any model can write |
| 98-110 | Basic Session | archive | 도구 기본 사용법 | Basic interactive r2 session (aaa/afl/pdf/db/dc); the r2pipe pitfall subsection below stays |
| 131-135 | Headless Analysis | archive | 도구 기본 사용법 | Single default analyzeHeadless invocation; basic usage |
| 156-162 | MCP Commands | archive | 도구 기본 사용법 | List of Ghidra MCP tool names; covered in depth by tools-mcp.md |
| 165-183 | Basic Setup | archive | 도구 기본 사용법 | Unicorn hello-world (mem_map/mem_write/emu_start); basic, and unicorn-emulation.md covers it |
| 215-224 | Register Tracing Hook | archive | 도구 기본 사용법 | Basic UC_HOOK_CODE register print hook |
| 225-238 | Track Register Changes | archive | 도구 기본 사용법 | Basic UC_HOOK_CODE register-change hook; trivial variation of the previous one |
| 241-250 | Disassembly | archive | 도구 기본 사용법 | marshal.load + dis.dis on a .pyc; basic usage |
| 251-257 | Extract Constants | archive | 도구 기본 사용법 | dis.get_instructions LOAD_CONST loop; basic usage |
| 281-295 | WASM Analysis | archive | 도구 기본 사용법 | wasm2c + gcc and the w2c_/wasm_rt_trap naming; default usage a model knows |
| 298-304 | Extraction | archive | 도구 기본 사용법 | apktool/jadx/unzip default invocations |
| 305-310 | Key Locations | archive | 일반 개념 | Standard APK layout (strings.xml, manifest, classes.dex) |
| 311-316 | Search | archive | 도구 기본 사용법 | grep/strings for flag in decoded APK |
| 357-361 | Tools | archive | 일반 개념 | Plain list of .NET decompilers (dnSpy/ILSpy/dotPeek) |
| 367-398 | Two-Stage XOR + AES-CBC Decode Pattern (Codegate 2013) | reduce | 풀이 기록 | Codegate 2013 challenge walkthrough; keep the one reusable sentence (RijndaelManaged with Key == IV, XOR layer before the real crypto) |
| 399-419 | Packed Binaries | archive | 도구 기본 사용법 | upx -d, generic dump-after-unpack steps, pyinstxtractor; basic usage |
| 420-429 | LLVM IR | archive | 도구 기본 사용법 | llc .ll -> asm one-liner; basic usage |
| 430-474 | RISC-V Binary Analysis (EHAX 2026) | reduce | 풀이 기록 | EHAX 2026 section: keep pattern line, Capstone CS_MODE_RISCVC\|CS_MODE_RISCV64 snippet, anti-RE notes and qemu -L sysroot line; archive the textbook RISC-V mnemonic/calling-convention lists |
| 475-502 | Binary Ninja | archive | 도구 기본 사용법 | Generic Binary Ninja description and basic headless API loop |
| 503-524 | Decompiler Comparison with dogbolt.org | reduce | 도구 기본 사용법 | dogbolt.org description is general knowledge; keep only the upload API endpoint block |
| 525-551 | Useful Commands | archive | 도구 기본 사용법 | file/checksec/strings/readelf/nm/objdump default invocations |
| 552-574 | boolector SMT2 for Custom Hash Reversal (OTW Advent 2018) | reduce | 풀이 기록 | OTW Advent 2018 writeup; keep the boolector command line (non-default flags) and the reusable sentence (boolector QF_BV faster than Z3 for bit-level hash puzzles) |

**`ctf-reverse/tools-mcp.md`** (812줄 → 729줄, 43 KB → 39 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 28-60 | Golden Rule: Pseudocode First, Assembly Only When It Fails | reduce | 일반 개념 | Generic 'decompile before disassembly' advice any model reproduces; keep only the rule statement itself (behavioural rule other sections refer to as the golden rule) |
| 76-84 | (절 내부) **Setup:** | archive | 도구 기본 사용법 | IDA MCP install/setup commands (pip install, --install); tools are preinstalled |
| 208-215 | (절 내부) **Setup — no Maven, no Docker.** Grab the prebuilt artifacts from the r | archive | 도구 기본 사용법 | Ghidra MCP artifact download/install steps; tools are preinstalled |
| 476-483 | (절 내부) **Setup:** | archive | 도구 기본 사용법 | JADX MCP plugin install/setup steps; liveness and launch gotchas that matter are in the following paragraphs |
| 782-791 | (절 내부) **The validator wall, concretely.** In the same library `sesame()` bran | archive | 풀이 기록 | Narrative of one picoCTF library (sesame/basil/fenugreek); the reusable rule (validator -> decompile, producer -> harness) is already in the symptom table above |
| 795-812 | When to Use MCP vs CLI | archive | 일반 개념 | Generic MCP-vs-CLI decision table and prose a model reproduces; the one specific row (native method -> JNI harness) is covered by the JNI section |

**`ctf-reverse/unicorn-emulation.md`** (1314줄 → 437줄, 48 KB → 18 KB)

| 줄 | 절 | 처리 | 유형 | 이유 |
|----|----|------|------|------|
| 29-43 | When Unicorn Beats GDB / angr / Qiling | archive | 일반 개념 | Generic which-tool-when table (Unicorn vs GDB/angr/Qiling) |
| 44-82 | Setup Scaffold | reduce | 도구 기본 사용법 | Basic Uc map/write/reg/emu_start template; keep the unicorn==2.1.2 pin and the emu_start timeout(us)/count + stack-away-from-0 note |
| 87-107 | CODE and BLOCK | archive | 도구 기본 사용법 | Basic UC_HOOK_CODE / UC_HOOK_BLOCK registration |
| 108-124 | MEM_READ / MEM_WRITE | archive | 도구 기본 사용법 | Basic UC_HOOK_MEM_READ/WRITE registration |
| 125-139 | MEM_INVALID — unmapped / MMIO | archive | 도구 기본 사용법 | Basic UC_HOOK_MEM_INVALID handler |
| 140-182 | INTR and SYSCALL | reduce | 도구 기본 사용법 | Keep the INTR/INSN hook block (non-obvious positional hook_add signature for UC_X86_INS_SYSCALL); archive the basic instruction-counting details block (timeout/count rule is in Pitfalls) |
| 185-207 | Thumb | reduce | 도구 기본 사용법 | Basic Thumb scaffold; keep the CODE_ADDR\|1 + UC_MODE_THUMB pitfall line |
| 208-244 | ARM A32 and MIPS | reduce | 도구 기본 사용법 | Basic ARM/MIPS scaffolds; keep the endianness pitfall line |
| 292-335 | Firmware MMIO Emulation | reduce | 도구 기본 사용법 | Basic map-page-and-hook MMIO template (the robust peripheral models section stays); keep the statement and the 2.x mmio_map signature |
| 340-368 | context_save / context_restore / context_update | reduce | 도구 기본 사용법 | Basic context_save scaffold; keep the fact that context_save does not snapshot RAM and what context_update does |
| 369-421 | Copy-on-write snapshot brute-force | reduce | 도구 기본 사용법 | Generic byte-by-byte brute-force loop over context_restore; keep the cost rationale and the mem_protect dirty-page trick |
| 430-481 | BLOCK vs CODE hooks | archive | 도구 기본 사용법 | Basic BLOCK-vs-CODE coverage/counting code; the overhead numbers are kept in Performance > Python hook overhead |
| 482-492 | Timeout vs count | archive | 도구 기본 사용법 | timeout-vs-count table restating emu_start semantics; the gotcha is in the Pitfalls table |
| 514-550 | SMC detection (write to code page → invalidate) | reduce | 도구 기본 사용법 | Basic write-hook SMC detection; keep the TB-cache invalidation fact (ctl_remove_cache / ctl_flush_tb) |
| 551-587 | Multi-thread via sequential emulation + state copy | reduce | 도구 기본 사용법 | Round-robin thread interleave a model can write from the statement; keep the single-threaded statement and the atomic-instruction note |
| 592-631 | Hook filtering by access type | archive | 도구 기본 사용법 | Basic UC_MEM_* access-type dispatch in a MEM_INVALID hook |
| 732-806 | GDB Stub Integration | archive | 도구 기본 사용법 | Sketch of breakpoints via CODE hook and count=1 stepping (not a working RSP stub); reproducible from memory |
| 809-823 | Map granularity | archive | 도구 기본 사용법 | Page-alignment / coalesce-maps note; alignment gotcha is in the Pitfalls table |
| 824-841 | Hook filtering | reduce | 도구 기본 사용법 | Basic begin/end hook filtering; keep the reason it matters (filtering moves into C) |
| 853-876 | Batch mem_read vs per-byte | archive | 도구 기본 사용법 | Generic batch-read-instead-of-per-byte advice |
| 877-946 | Keystone + Unicorn Trace Inversion | reduce | 풀이 기록 | MeePwn 2017 trace inversion; keep the one line stating condition + technique |
| 947-988 | Shellcode Unpack | archive | 도구 기본 사용법 | Basic emulate-decode-loop-then-dump template |
| 989-1014 | Custom VM Emulation | archive | 도구 기본 사용법 | Basic CODE-hook dispatcher trace template |
| 1015-1053 | Qiling vs Unicorn Decision Tree | archive | 일반 개념 | Generic Qiling-vs-Unicorn decision table plus two basic templates |
| 1054-1069 | Emulator Comparison: Unicorn vs Qiling vs QEMU vs angr vs Triton | archive | 일반 개념 | Generic emulator comparison table (Unicorn/Qiling/QEMU/angr/Triton) |
| 1088-1130 | 1 — Shellcode Loader (x86-64 XOR decode) | archive | 도구 기본 사용법 | Synthetic example duplicating the basic shellcode-unpack template; not tied to a 2024 event |
| 1131-1177 | 2 — Firmware MMIO (ARM Thumb UART poll) | archive | 도구 기본 사용법 | Synthetic example duplicating the basic firmware MMIO poll template; not tied to a 2024 event |
| 1307-1314 | References | archive | 도구 기본 사용법 | API-name index and cross-links with no facts beyond the sections above |

### 3.4 파일 간 안내 문장

archive와 분할로 내용이 어긋난 'For X, see Y' 형태의 안내 문장 38줄을 지우고 같은 이름의 archive 파일 끝에 옮겼습니다. 파일 찾기는 SKILL.md index가 대신합니다. 대상 파일:

`ctf-pwn/advanced-exploits-3.md`(2), `ctf-pwn/advanced-exploits-4.md`(3), `ctf-pwn/heap-tcache-largebin.md`(1), `ctf-pwn/kernel-subsystems.md`(1), `ctf-pwn/field-notes.md`(1), `ctf-pwn/kernel.md`(2), `ctf-pwn/advanced-exploits.md`(4), `ctf-pwn/kernel-techniques.md`(2), `ctf-pwn/heap-techniques.md`(2), `ctf-pwn/heap-techniques-2.md`(2), `ctf-pwn/rop-and-shellcode.md`(1), `ctf-pwn/rop-advanced.md`(1), `ctf-reverse/patterns-ctf.md`(1), `ctf-reverse/patterns-ctf-2.md`(1), `ctf-reverse/patterns-ctf-3.md`(1), `ctf-reverse/languages-platforms.md`(2), `ctf-reverse/languages.md`(2), `ctf-reverse/field-notes.md`(1), `ctf-reverse/tools.md`(1), `ctf-reverse/anti-analysis.md`(1), `ctf-reverse/patterns-runtime.md`(1), `ctf-reverse/tools-dynamic.md`(1), `ctf-reverse/patterns.md`(2), `ctf-reverse/tools-advanced.md`(1), `ctf-reverse/tools-emulation.md`(1)

archive된 절을 가리키던 링크 5곳도 문장에서 지웠습니다: `ctf-malware/tools-mcp.md` 1곳과 `ctf-reverse/tools-mcp.md` 2곳(`tools-dynamic.md#frida-for-androidios`), `ctf-reverse/tools-mcp.md` 1곳(`tools.md#mcp-commands`), `ctf-reverse/field-notes.md` 1곳(`languages.md#python-bytecode-reversing-disdis-output`). 2단계에서 `ctf-web/tools-mcp.md`의 삭제된 Step 0 안내 문단 하나도 지웠습니다.

### 3.5 4단계에서 SKILL.md에서 빠진 내용

- 남긴 것: frontmatter(그대로), `When to Pivot`, eval이 인용하는 행동 규칙, 조건 → 파일 표.
- 뺀 것: 기법 한 줄 요약, 파일별 키워드 목록(Additional Resources), Quick Start 명령 블록. 전부 `archive/<skill>/SKILL.pre-index.md`에 있습니다.
- 표의 조건 문구는 원문의 요약과 키워드 목록에서 가져왔습니다. 문장을 표 형식에 맞게 줄였으므로 표 자체는 새로 쓴 글입니다.
- **ctf-misc**: SKILL.md에만 있고 reference 파일에 없던 16개 절(IEEE-754 float, USB mouse, hash 상수, length extension, 3D printer, Discord, SUID, privesc quick checks, docker group, keyboard shift, Pigpen, ASCII numeric, backdoor 탐지, Unicode stego, cipher 식별 등)을 원문 그대로 새 파일 `ctf-misc/field-notes.md`로 옮겼습니다.
- **ctf-web**: workflow 절(First-Pass Workflow, Login Brute-Force 규칙, First Questions, High-Value Recon Checks, Common Chain Shapes, Webhook Callbacks, Common Flag Locations)은 원문 그대로 남겼습니다. PayloadsAllTheThings lazy-clone 안내와 Quick Start는 뺐습니다.
- **ctf-forensics**: Bitcoin Tracing 두 줄은 reference 파일에 없어서 SKILL.md에 남겼습니다.
- **ctf-pwn, ctf-reverse**: SKILL.md에만 있던 일반 개념 절(pwn의 Source Code Red Flags, Race Condition one-liner, Common Vulnerabilities, Stack Buffer Overflow 목록; reverse의 Memory Dumping Strategy, Decoy Flag Detection, GDB PIE Debugging, Comparison Direction, Common Encryption Patterns, Quick Tool Reference)은 5단계 기준의 '일반 개념'과 '도구 기본 사용법'으로 보고 snapshot에만 남겼습니다.
- 나머지 skill에서 SKILL.md 요약에만 있던 표현(예: ctf-crypto의 공식 형태 한 줄 34개, ctf-forensics의 명령 예시 16개)은 reference 파일에 같은 기법이 다른 표현으로 있다고 보고 옮기지 않았습니다. 기법 단위로 하나하나 대조하지는 않았으므로, 빠진 사실이 있으면 snapshot에서 되살릴 수 있습니다.

## 4. 파일 분할과 절 이동 (5단계)

판정 후에도 400줄을 넘던 7개 파일을 주제별로 나눴습니다. `##` 절을 통째로 원문 그대로 옮겼고, 옮긴 제목을 가리키던 링크 11개는 새 파일로 고쳤습니다. 현재 ctf-pwn과 ctf-reverse에서 가장 긴 파일은 323줄입니다.

| 원래 파일 | 옮긴 곳 | 옮긴 절 |
|-----------|---------|---------|
| `ctf-pwn/heap-techniques.md` | `ctf-pwn/heap-fsop.md` | House of Apple 2 — FSOP for glibc 2.34+ (0xFun 2026) |
| `ctf-pwn/heap-techniques.md` | `ctf-pwn/heap-tcache-largebin.md` | Largebin Attack — Dedicated Technique (TravelGraph / Setjmp 2024); tcache 2.39 Changes — Key, Count, and calloc; House of Tangerine — tcache Count + Unsorted Bin Variant |
| `ctf-pwn/kernel.md` | `ctf-pwn/kernel-subsystems.md` | Kernel Heap Overflow via kmalloc Size Mismatch (PlaidCTF 2013); eBPF Verifier Bypass Exploitation (UIUCTF 2021, D^3CTF 2022); User-Kernel-Hypervisor Chain via I/O Port Hypercalls (HITCON 2018); ACPI DSDT Shellcode Injection for Privilege Escalation (hxp 2018); ARM fcntl64 set_fs() CVE-2015-8966 Pipe Exfil (Insomnihack 2019); io_uring PBUF_RING Use-After-Free — CVE-2024-0582 (KernelCTF 2024) |
| `ctf-pwn/advanced-exploits.md` | `ctf-pwn/vm-and-interpreter-bugs.md` | VM Signed Comparison Bug (0xFun 2026); BF JIT Unbalanced Bracket to RWX Shellcode (VuwCTF 2025); Type Confusion in Interpreter (VuwCTF 2025); Off-by-One Index to Size Corruption (VuwCTF 2025); VM GC-Triggered UAF — Slab Reuse (EHAX 2026) |
| `ctf-pwn/advanced-exploits-2.md` | `ctf-pwn/vm-and-interpreter-bugs.md` | Bytecode Validator Bypass via Self-Modification (srdnlenCTF 2026); GC Null-Reference Cascading Corruption (DiceCTF 2026) |
| `ctf-pwn/advanced-exploits-2.md` | `ctf-pwn/tls-dtor-and-ptr-mangle.md` | Signed/Unsigned Char Underflow to Heap Overflow + TLS Destructor Hijack (Midnightflag 2026); atexit PTR_MANGLE Secret Recovery via Arbitrary Read (0x00CTF 2017) |
| `ctf-reverse/unicorn-emulation.md` | `ctf-reverse/unicorn-mmio-firmware.md` | Firmware MMIO Emulation; MMIO Robust: GPIO / Timer / Interrupt Controller; Worked Examples (2024) |
| `ctf-reverse/patterns-ctf.md` | `ctf-reverse/patterns-ctf-kernel-elf.md` | Kernel Module Maze Solving (DiceCTF 2026); Backdoored Shared Library Detection via String Diffing (Hack.lu CTF 2012); Custom binfmt Kernel Module with RC4 Flat Binaries (BSidesSF 2026); Hash-Resolved Imports / No-Import Ransomware (BSidesSF 2026); ELF Section Header Corruption for Anti-Analysis (BSidesSF 2026) |
| `ctf-reverse/tools-mcp.md` | `ctf-reverse/tools-mcp-ghidra.md` | Ghidra MCP (Free Decompiler, Autonomous RE) |
| `ctf-reverse/tools-mcp.md` | `ctf-reverse/tools-mcp-jadx.md` | JADX MCP (Android APK / DEX) |

House of Apple 2를 `heap-fsop.md`로 옮긴 것은 지시서 예시(`glibc 2.34 이상, hook 사용 불가 → heap-fsop.md`)에 맞춘 것입니다.

## 5. 판단이 어려워 남긴 항목

### 5.1 절 판정에서 남긴 것 (ctf-pwn, ctf-reverse)

| 파일 | 줄 (pre-diet) | 절 | 이유 |
|------|---------------|----|------|
| `ctf-pwn/advanced-exploits-2.md` | 219-261 | XOR Cipher Keystream Brute-Force Write Primitive | Midnightflag 2026 (recent, leans keep), but the djb2 keystream code and write_byte helpers are specific to this one challenge's cipher. |
| `ctf-pwn/advanced-exploits-2.md` | 423-475 | Full Exploitation Chain | Midnight 2026 (recent, leans keep); full exploit script with challenge-specific offsets (0x1edcc0, pixel indices) has little reuse beyond the environ->stack->ROP pipeline already stated in the Key insight. |
| `ctf-pwn/advanced-exploits.md` | 330-397 | VM GC-Triggered UAF — Slab Reuse (EHAX 2026) | EHAX 2026 (recent, leans keep), but the 40-line script is tied to this VM's opcode bytes and has little reuse; the pattern, chain and key lessons are the reusable part. |
| `ctf-pwn/heap-fsop.md` | 98-128 | glibc 2.24+ _IO_FILE Vtable Validation Bypass (HITCON 2017) | HITCON 2017 writeup-bound, but the body is the glibc 2.24+ vtable-check bypass with exact offsets (0xd8/0xe8/-0x18) and the _flags=' sh' requirement; kept whole as version-dependent fact |
| `ctf-pwn/heap-techniques.md` | 214-237 | (절 내부) Applications may use custom allocators (nginx pools, Apache apr | nginx pool cleanup-handler notes: approach is generic but the flat() payload offsets (0x800/0x1010/+0x50) may be a real layout; no challenge named, kept |
| `ctf-pwn/kernel-bypass.md` | 162-241 | CET Shadow Stack (SHSTK) and IBT — Signal-Frame Bypass (Wolv / IERAE 2 | Kept whole under the 2024 recency rule, but several identifiers look inconsistent with the upstream Linux shadow-stack ABI (uc_mcontext.__ssp, ARCH_CET_ALLOC_SHSTK, SSP at 0x1e8, kernel-ROP symbols in a userland sigreturn flow); accuracy should be reviewed by  |
| `ctf-pwn/kernel.md` | 515-562 | eBPF Verifier Bypass Exploitation (UIUCTF 2021, D^3CTF 2022) | eBPF verifier-bypass (UIUCTF 2021 / D^3CTF 2022) is writeup-bound and pre-2024, but the body is mostly condition-specific facts (RSH-by-64 verifier/runtime desync, ALU sanitizer bypass, bpf_skb_load_bytes len<=512 variant); kept whole |
| `ctf-pwn/overflow-basics.md` | 356-442 | Parser Stack Overflow via Unchecked memcpy Length (MetaCTF Flash 2026) | MetaCTF Flash 2026 section kept whole for recency; its PCAP-builder script is generic, only the callee-saved register restoration checklist is distinctive |
| `ctf-pwn/rop-advanced.md` | 183-198 | Stack Shellcode with Input Reversal | Scarecode input-reversal strategy: challenge-bound but short, no single reusable sentence, names a specific gadget (sub rsp,0x10; jmp rsp); left whole |
| `ctf-pwn/static-signals.md` | 5-19 | (절 내부) \| Observed evidence \| Security-relevant meaning \| | Evidence->meaning table is general mitigation knowledge, but it reads as behavioural rules for exploitability claims (absence of an artifact is not proof) rather than technique; file has no sections, so the only alternative is archiving the whole file. |
| `ctf-reverse/anti-analysis.md` | 619-639 | Quick Reference: Check to Bypass | Check-to-bypass quick-reference table: a model can write it, but it is the compact residue of the archived sections (19 lines); left in place |
| `ctf-reverse/field-notes.md` | 97-109 | WASM | wasm2c/wasm2wat usage is basic, but the block is tiny and carries the wasm-rt-impl.c link step plus a 2026 game-patching note; kept whole |
| `ctf-reverse/field-notes.md` | 175-177 | x86-64 Gotchas | pointer-only line to patterns.md#x86-64-gotchas with no content of its own; kept because the target holds pitfalls |
| `ctf-reverse/languages-compiled.md` | 563-581 | Standard Library Patterns | libstdc++ std::string/vector/map layouts: a model can write these, but they are struct-layout facts (rule 2) and implementation-specific (libstdc++ vs libc++); 19 lines, left whole |
| `ctf-reverse/languages.md` | 126-139 | Unity IL2CPP Games | Unity IL2CPP: mostly generic Il2CppDumper advice, but the SHA256(companyName+"\n"+productName) key derivation and encrypted global-metadata.dat hint are specific and context-free; 14 lines, left whole |
| `ctf-reverse/languages-platforms.md` | 182-215 | Frida Firebase Cloud Functions Bypass (BSidesSF 2026) | BSidesSF 2026 Frida/Firebase: script is fairly generic Frida Java.use, but it is 2026 material with concrete Firebase class/callable names; left whole per recency rule |
| `ctf-reverse/mba-simplification.md` | 14-22 | Install | Install commands, but they carry the miasm commit pin 1dc5fa9 and the not-on-PyPI / Python 3.12 imp breakage pitfall |
| `ctf-reverse/mba-simplification.md` | 55-81 | Equivalence Check (Mandatory) | Random differential equivalence check is a general idea, but the code depends on miasm TranslatorZ3 / Expr.get_r() specifics |
| `ctf-reverse/patterns-ctf-2.md` | 246-288 | Decision Tree Function Obfuscation (HTB WonderSMS) | HTB WonderSMS writeup of unknown year; kept whole because of the Ghidra headless (analyzeHeadless -postScript) extraction script |
| `ctf-reverse/patterns-ctf-3.md` | 195-213 | MFC Dialog Event Handler Location (WhiteHat 2015) | WhiteHat 2015 tag but content is MFC message IDs (0x111/0x110), AFX_MSGMAP and a conditional breakpoint; kept whole as tool/format facts |
| `ctf-reverse/patterns-ctf.md` | 596-636 | ELF Section Header Corruption for Anti-Analysis (BSidesSF 2026) | BSidesSF 2026: program-vs-section-header concept is textbook, kept whole for recency and the e_shoff patch offset / readelf -l hint |
| `ctf-reverse/platforms-hardware.md` | 199-229 | MIPS64 Cavium OCTEON Coprocessor 2 Crypto (SEC-T CTF 2017) | CTF-bound (SEC-T 2017) but almost entirely OCTEON CP2 register numbers and selector range; kept whole as version/hardware facts |
| `ctf-reverse/platforms.md` | 193-206 | dyld / Dynamic Linking | small dyld section; kept because of the version-specific shared-cache path (Cryptexes) and hardened-runtime/SIP caveat |
| `ctf-reverse/platforms.md` | 304-325 | RTOS Analysis | RTOS fingerprints (FreeRTOS task-name strings, STM32 0x08000000 vector table) are identification facts mixed with generic text; kept whole |
| `ctf-reverse/tools-advanced-2.md` | 233-260 | LIEF (Library for Instrumenting Executable Formats) | LIEF patching snippet: enum names (Section.TYPE/FLAGS) and patch_pltgot are version-dependent API details; left in place |
| `ctf-reverse/tools-dynamic.md` | 425-449 | Dealing with Path Explosion | angr path-explosion block: DFS technique and ZERO_FILL_UNCONSTRAINED_* options are the non-default knobs that matter; the generic SHA256 SimProcedure shares the same code fence, so the section stays whole |
| `ctf-reverse/tools-emulation.md` | 136-162 | (절 내부) **Pattern:** Brute-force input character-by-character against a | Intel Pin inscount0 section (Hackover 2015): technique is well known, but the loop carries the exact Pin invocation (-injection child, inscount0.so path, inscount.out) and the movfuscator applicability note; left in place |
| `ctf-reverse/tools.md` | 136-155 | Emulator for Decryption | Ghidra EmulatorHelper Java snippet: generic recipe, but exact API calls (writeRegister/setBreakpoint/run/readMemory) are easy to get wrong; left in place |
| `ctf-reverse/tools-mcp.md` | 216-241 | (절 내부) **Launch the headless server natively** (the repo only document | Setup-like (native headless launch classpath + MCP client JSON), but the launch line is undocumented upstream, the agent may have to start the server itself, and --no-lazy below depends on it |
| `ctf-reverse/unicorn-emulation.md` | 422-427 | Fork emulation alternative (multiprocess) | Fork-after-snapshot note is short and its claim about rebuilding Uc from a saved context could not be verified from memory |
| `ctf-reverse/unicorn-emulation.md` | 1178-1306 | 3 — Elite Firmware: Timer Interrupt + UART + Nested Custom VM (2024 HI | Synthetic '2024 HITCON-style' scaffold, but it is the only integrated example (MMIO side effects written back via mem_write + timer tick + snapshot of device state + brute-force) left after the basic templates were archived; 2024 label leans keep |

### 5.2 그 밖에 남긴 것과 알아 둘 점

- **`ctf-misc/ctfd-navigation.md`** (15 KB): CTFd API로 문제 목록, 파일 다운로드, flag 제출을 하는 내용입니다. 풀이 에이전트가 문제 사이트에 접근하지 않는다는 전제와 맞지 않지만 2단계 삭제 목록에 없어서 남겼습니다. 빼려면 `git mv ctf-misc/ctfd-navigation.md archive/ctf-misc/` 후 `ctf-misc/SKILL.md` 표의 마지막 행을 지우면 됩니다.
- **`solve-challenge/difficulty-routing.md`**: 6단계 이후 사용자 요청으로 파일 전체를 `archive/solve-challenge/`로 옮겼고, `solve-challenge/SKILL.md`의 안내 문단(`Before selecting or escalating a model, read difficulty-routing.md ...`)과 `evals/README.md`의 관련 문단을 지웠습니다. 지시서 2단계에서 남기라고 했던 signal, tier별 시간·행동 예산, stop-loss 규칙도 같은 파일에 있어서 함께 빠졌습니다. archive에 있는 사본은 2단계에서 고친 상태입니다: 모델 이름 열과 Codex execution 절이 없고, `Sol`/`Luna`를 tier 이름 `Extreme`/`Very hard`로 바꾼 문장 두 개가 있습니다. 기존 문장의 단어를 바꾼 곳은 이 둘뿐이며 이제 live skill에는 없습니다. 원본은 `git show main:solve-challenge/difficulty-routing.md`로 볼 수 있습니다.
- **`solve-challenge/SKILL.md`**: Step 1의 'Fetch links'와 'Connect' 항목, Step 번호(이제 1~4)는 그대로 뒀습니다.
- **`ctf-pwn/field-notes.md`, `ctf-reverse/field-notes.md`**: 다른 reference 파일의 절을 한 줄로 요약하고 링크하는 파일입니다. reduce 후에는 본문 절도 한두 줄이라 내용이 겹칩니다. 교과서 수준 항목만 archive하고 파일은 남겼습니다. 파일 전체를 archive하는 것도 가능합니다.
- **`ctf-pwn/kernel-bypass.md`의 CET Shadow Stack 절 (2024)**: 최근 자료라 남겼지만, 판정 중 `uc_mcontext.__ssp`, `ARCH_CET_ALLOC_SHSTK`, SSP offset 0x1e8 같은 식별자가 upstream Linux ABI와 다를 수 있다는 의심이 나왔습니다. 내용은 고치지 않았습니다. 직접 확인이 필요합니다.
- **오래됐을 수 있는 서술**: reduce 후 남은 문장 중 `.fini_array`가 Full RELRO에서도 동작한다는 문장, 최신 glibc에서는 출력되지 않는 `argv[0]` stack-smash leak 설명 등은 고치지 않고 그대로 뒀습니다.
- **ctf-web의 Login Brute-Force 규칙과 webhook.site 절**: 행동 규칙과 SKILL.md에만 있는 사용법이라 남겼습니다. webhook.site는 외부 서비스로 요청을 보냅니다. 대회 규칙이나 환경에 맞는지는 판단하지 않았습니다.
- **frontmatter**: 지시대로 건드리지 않았습니다. 그래서 `compatibility`에 'internet access for tool installation' 문구가, `allowed-tools`에 WebFetch와 WebSearch가 남아 있습니다.
- **`README.md`**: 6단계에서는 skill 표의 Files 수만 맞췄습니다. 이후 사용자 요청으로 fork의 현재 상태에 맞게 전체를 다시 썼습니다 (설치 경로를 fork로 변경, skill 표 갱신, upstream 링크와 MIT license 유지, upstream 작성자의 Sponsors 절은 후원 링크 한 줄로 축소).
- **문서**: `CONTRIBUTING.md`(index 형식과 크기 제한 안내로 변경, CI 절 삭제)와 `scripts/install_ctf_tools.sh`의 주석은 이후 사용자 요청으로 고쳤습니다. `.opencode/agents/*`는 손대지 않아 writeup 생성 단계를 포함한 예전 흐름을 설명합니다. `CITATION.cff`, `SECURITY.md`, `.github/`의 issue/PR template과 `FUNDING.yml`은 upstream 그대로입니다.
- **`ctf-pwn/scripts/`**: pwntools template 5개는 그대로 있고 test도 통과합니다. SKILL.md에서 가리키지 않는 것은 diet 전과 같습니다. index에 한 줄 추가하면 에이전트가 찾을 수 있습니다.
- **ctf-misc의 vm2 안내**: `When to Pivot`에 있는 `ctf-web/js-sandbox` 경로는 원문에도 없는 파일입니다. 그대로 뒀습니다.

## 6. 수정하거나 제거한 test와 eval case

| 파일 | 변경 | 이유 |
|------|------|------|
| `evals/cases/routing.yaml` | `similar-search: find related writeups` case 제거 | 삭제한 skill을 가리키는 case |
| `evals/cases/routing.yaml` | `writeup` case를 `expected: ctf-writeup`에서 `not-skill-used: ctf-writeup`로 변경 | `disable-model-invocation: true`라서 모델이 스스로 load할 수 없습니다. 기존 기대값은 실행하면 항상 실패합니다 |
| `tests/test_eval_coverage.py` | routing coverage 검사에서 `disable-model-invocation: true` skill 제외, 그런 skill을 `expected`로 쓰면 실패하는 test 1개 추가 | 위 변경으로 ctf-writeup에 `expected` case가 없어지기 때문입니다. test를 지우지 않았고 검사 범위를 모델이 호출 가능한 skill로 좁혔습니다 |
| `evals/cases/rules.yaml` | Rule A~H 주석의 SKILL.md 줄 번호 갱신(Rule D는 추가 요청 후 한 번 더), Rule C 인용문 변경 | 규칙 문장이 index의 새 위치로 옮겨졌습니다. Rule C의 `Stack Buffer Overflow` 목록은 `First Checks: Check protections: checksec --file=binary` 한 줄로 남았습니다. case의 task와 assert는 그대로입니다 |
| `evals/README.md` | 규칙 표의 줄 번호, routing coverage 설명 한 문장, `difficulty-routing.md`를 언급하던 문단 삭제 | 위와 같음. 마지막은 파일이 archive로 가서 가리킬 대상이 없어졌기 때문입니다 |

eval과 관련해 실행으로 확인하지 못한 것:

- 바뀐 writeup routing case와 Rule C(checksec 순서)는 유료 eval을 돌려야 실제 통과 여부를 알 수 있습니다. Rule C는 근거 문장이 5줄 목록에서 1줄로 줄어 약해졌을 수 있습니다.
- solve suite의 `crypto-broadcast`, `misc-layers`, `reverse-vm` fixture는 그대로이고 기대값도 바꾸지 않았습니다.

## 7. 수행하지 못한 단계와 막힌 지점

- 수행하지 못한 단계는 없습니다. 6개 단계를 모두 마쳤습니다.
- 0절에 적은 대로 유료 eval, markdownlint, lychee는 실행하지 않았고, 선택 의존성이 필요한 19개 test는 skip됐습니다.
- `evals/node_modules/`는 `npm ci`로 생겼고 gitignore 대상입니다.

## 8. 되돌리는 방법

- 절 하나를 되살리려면 `archive/<skill>/<파일>`에서 `<!-- diet: ... pre-diet lines a-b ... -->` 주석 아래 블록을 원래 파일에 붙이면 됩니다. reduce된 절은 archive에 절 전체가 있으므로 live 파일의 해당 절을 통째로 바꾸면 됩니다.
- 파일 전체를 diet 전으로 되돌리려면 `git checkout main -- <path>`를 쓰면 됩니다.
- 분할된 파일은 4절의 표를 보고 절을 원래 파일로 옮기면 됩니다.
