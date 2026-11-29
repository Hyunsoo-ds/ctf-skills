---
name: ctf-pwn
description: Provides binary exploitation techniques for CTF challenges. Use when you already have a vulnerable native target or service and need to turn memory corruption or low-level primitives into code execution or privilege escalation, such as buffer overflows, format strings, heap bugs, ROP, ret2libc, shellcode, kernel exploitation, seccomp bypass, sandbox escape, or Windows/Linux exploit chains. Do not use it when the main blocker is understanding what the binary does; use reverse engineering first. Do not use it for pure web bugs, disk or packet forensics, or standalone crypto/math challenges.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash and Python 3.
allowed-tools: Bash Read Write Edit Glob Grep Task
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Binary Exploitation (Pwn)

Index for binary exploitation (pwn) CTF challenges. Match what you observe (protections, versions, primitives) to a row and read that file; the techniques and code live in the supporting files.

## When to Pivot

- If you do not yet understand what the binary does, switch to `/ctf-reverse` before trying to exploit it.
- If the service is really a restricted shell, encoding puzzle, or sandbox language challenge, switch to `/ctf-misc`.
- If the exploit path depends on a web endpoint, session bug, or upload primitive more than memory corruption, switch to `/ctf-web`.
- If the vulnerability requires breaking a cryptographic primitive before exploitation, switch to `/ctf-crypto`.

## First Checks

- Check protections: `checksec --file=binary`

## Protection Implications for Exploit Strategy

| Protection | Status | Implication |
|-----------|--------|-------------|
| PIE | Disabled | All addresses (GOT, PLT, functions) are fixed - direct overwrites work |
| RELRO | Partial | GOT is writable - GOT overwrite attacks possible |
| RELRO | Full | GOT is read-only - need alternative targets (hooks, vtables, return addr) |
| NX | Enabled | Can't execute shellcode on stack/heap - use ROP or ret2win |
| Canary | Present | Stack smash detected - need leak or avoid stack overflow (use heap) |

**Quick decision tree:**
- Partial RELRO + No PIE -> GOT overwrite (easiest, use fixed addresses)
- Full RELRO -> target `__free_hook`, `__malloc_hook` (glibc < 2.34), or return addresses
- Stack canary present -> prefer heap-based attacks or leak canary first

## Observed Condition → File to Read

| Observed condition | Read |
|--------------------|------|
| Libc version, seccomp policy, RELRO/PIE/canary/NX evidence to turn into an exploitability assessment | [static-signals.md](static-signals.md) |
| Primitive known, need a control-flow or write target by glibc version and mitigation | [attack-playbook.md](attack-playbook.md) |
| Menu struct with data buffer + pointer; canary to leak (null-byte overwrite, trailing byte, stride/rate OOB read) or to preserve (scanf format-error skip, partial overflow) | [overflow-basics.md](overflow-basics.md) |
| Parser `memcpy` before length validation; client-supplied length field; index checked without stride, or signed index; one-byte return address or PIE same-page overwrite | [overflow-basics.md](overflow-basics.md) |
| ROP: stage-2 return target after a leak; `system()`/`execve()` crash (CET/IBT); `rdx` not controllable (ret2csu, canary XOR epilogue); no `mov` write gadgets; bad characters; no `pop rax; ret` (`stub_execveat`); libc version unknown (DynELF) | [rop-and-shellcode.md](rop-and-shellcode.md) |
| Shellcode constraints: small buffer, unique-byte limit, alphanumeric only, pre-initialized registers | [rop-and-shellcode.md](rop-and-shellcode.md) |
| Seccomp filter: exact syscall-number match (x32 ABI), no arch check (RETF to 32-bit), `write()` blocked (time-based blind) | [rop-advanced.md](rop-advanced.md) |
| Overflow too small for a chain (double pivot to BSS via `leave; ret`); payload must be valid UTF-8 (SROP) or primes; static binary with no gadgets (ret2vdso, vsyscall, `_fini_array`); no libc leak (ret2dl_resolve 64-bit, JIT-ROP) | [rop-advanced.md](rop-advanced.md) |
| `printf(user_input)` with Full RELRO or no GOT target: `__free_hook` (glibc < 2.34), `.rela.plt` / `.dynsym`, `.fini_array` loop, saved EBP, `printf_function_table` | [format-string.md](format-string.md) |
| Format string under constraints: `%` filtered, `__printf_chk`, one printf call, non-positional `%n`, ROT13-transformed input, small buffer with null bytes, Objective-C `%@`, `scanf` format on the stack | [format-string.md](format-string.md) |
| glibc 2.34+ (no hooks) through 2.43, heap primitive, need FSOP: House of Apple 2; one contiguous write onto stdout (glibc 2.42) | [heap-fsop.md](heap-fsop.md) |
| `_IO_FILE` target on older glibc: stdout/stdin vtable, `_IO_buf_base` / `_IO_buf_end`, glibc 2.24+ vtable validation, `mp_` structure; `realloc(ptr, 0)`; `uint8_t` reference counter | [heap-fsop.md](heap-fsop.md) |
| Largebin attack; tcache on glibc 2.39 (key, count, calloc); glibc 2.42 / 2.43 (Ubuntu 26.04: no fastbins, tcache depth 16, `num_slots`, 76 bins); House of Tangerine | [heap-tcache-largebin.md](heap-tcache-largebin.md) |
| Off-by-one null byte (House of Einherjar); musl libc heap; custom allocator (nginx pool, talloc); House of Orange/Spirit/Lore/Force constraints; tcache stashing unlink (glibc 2.29+); unsafe unlink | [heap-techniques.md](heap-techniques.md) |
| Heap variants: `strcpy` null-byte overflow with tcache, tcache double-free to stdout, tcache-to-fastbin with ~2 allocations, calloc'd chunk leak (IS_MMAPED), LSB-only pointer overwrite, hidden menu option, custom allocator unlink | [heap-techniques-2.md](heap-techniques-2.md) |
| Heap overflow reaching exit handlers: TLS destructor (`__call_tls_dtors`), tcache pointer decryption, atexit / PTR_MANGLE secret | [tls-dtor-and-ptr-mangle.md](tls-dtor-and-ptr-mangle.md) |
| Custom VM, bytecode interpreter, JIT, or GC as the target (signed comparison, type confusion, unbalanced bracket, validator bypass, GC UAF / null reference) | [vm-and-interpreter-bugs.md](vm-and-interpreter-bugs.md) |
| Seccomp comparing buffer addresses; pwntools `asm()` forward labels; JIT with operand-byte shellcode; BF tape; ret2dlresolve (Partial RELRO); 9-byte shellcode slot; Windows stack leak (`RtlCaptureContext`); doubles as shellcode; 32-bit PIE base `0x56555000` | [advanced.md](advanced.md) |
| ASAN-instrumented binary; base85-encoded format string; MD5 preimage gadgets; FSOP + seccomp (openat/mmap/write); seccomp BPF using the X register; m68k or DOS COM shellcode; custom printf specifier; Go slice aliasing; canary-aware partial overflow; CSV-driven global overflow | [advanced-exploits.md](advanced-exploits.md) |
| io_uring UAF (userland); int32 -> int16 truncation; leakless libc via stdout FILE overwrite; custom shadow stack; signed int overflow to negative OOB heap write; XSS-to-binary bridge | [advanced-exploits-2.md](advanced-exploits-2.md) |
| Stack variable overlap; 8-bit loop counter; arithmetic-mean OOB read; `__environ` stack leak; JIT uint16 jump truncation; DNS compression pointer; ELF signing bypass via program headers; missing O_CLOEXEC; read-only primitive; 4-byte shellcode; CRC oracle; UTF-8 case conversion | [advanced-exploits-3.md](advanced-exploits-3.md) |
| Windows target (SEH overwrite, pushad VirtualAlloc ROP, CFG, SeDebugPrivilege); multi-pass tcache poisoning (GF(2)); single-bit-flip primitive; `strdup`/`free` ordering UAF; mmap/munmap size mismatch; `strcspn` null injection; ARM64 `x0` setup gadget; dispatch table OOB; unique-byte shellcode limit | [advanced-exploits-4.md](advanced-exploits-4.md) |
| Emulator memory OOB (Chip-8); float sort moving the canary; `abs(INT_MIN)` negative index | [advanced-exploits-5.md](advanced-exploits-5.md) |
| Custom VM bytecode, FUSE/CUSE device, `/proc/self/mem` write-anywhere, `process_vm_readv`, named pipe size check, emulator print opcode reaching Python `eval`, Unicorn syscall blacklist | [sandbox-escape.md](sandbox-escape.md) |
| Kernel challenge (bzImage + initramfs + module): QEMU flags and recon, heap spray structures by kmalloc cache (tty_struct, poll_list, user_key_payload, seq_operations), ret2usr / kernel ROP constraints, modprobe_path, core_pattern | [kernel.md](kernel.md) |
| Kernel UAF or race: tty_struct kROP, userfaultfd, SLUB freelist hardening, cross-cache, PTE overlap, `MADV_DONTNEED` race window, `addr_limit` left at KERNEL_DS, custom binfmt loader; kernel 6.18+ (SLUB sheaves, no per-CPU partial lists from 7.0); refcount-only UAF to page UAF via invalid `kfree`; slab page slack | [kernel-techniques.md](kernel-techniques.md) |
| Kernel mitigations: KASLR/FGKASLR, KPTI (trampoline, signal handler), SMEP/SMAP (CR4 pinning), CET shadow stack/IBT; GDB module debugging; virtio-9p workflow; symbols without CONFIG_KALLSYMS_ALL | [kernel-bypass.md](kernel-bypass.md) |
| Kernel subsystem or driver bug: eBPF verifier, io_uring PBUF_RING (CVE-2024-0582), kmalloc size mismatch, ACPI DSDT, I/O port hypercalls, ARM `set_fs` (CVE-2015-8966) | [kernel-subsystems.md](kernel-subsystems.md) |
| A WinDbg MCP or IDA/Ghidra MCP server is connected (crash dumps, live breakpoints, `!dh -f` mitigation check, kernel debugging) | [tools-mcp.md](tools-mcp.md) |

Runnable pwntools templates (payload generators): `scripts/ret2libc_two_stage.py`, `scripts/srop_execve.py`, `scripts/seccomp_orw_generator.py`, `scripts/fmtstr_payload_suite.py`, `scripts/shellcraft_asm.py`.
