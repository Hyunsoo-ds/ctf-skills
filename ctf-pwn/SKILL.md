---
name: ctf-pwn
description: Provides binary exploitation techniques for CTF challenges. Use when you already have a vulnerable native target or service and need to turn memory corruption or low-level primitives into code execution or privilege escalation, such as buffer overflows, format strings, heap bugs, ROP, ret2libc, shellcode, kernel exploitation, seccomp bypass, sandbox escape, or Windows/Linux exploit chains. Do not use it when the main blocker is understanding what the binary does; use reverse engineering first. Do not use it for pure web bugs, disk or packet forensics, or standalone crypto/math challenges.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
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
| Linux userland target, primitive known, need to pick a leak and a write target by mitigation | [attack-playbook.md](attack-playbook.md) |
| Stack or global buffer overflow; canary present on a forking server; canary reachable by a string leak; struct with data buffer + pointer; signed index or length; stride-based OOB read; parser `memcpy` before length validation | [overflow-basics.md](overflow-basics.md) |
| NX enabled, ROP needed: `rdx` not controllable, bad characters in the payload, no standard `mov` write gadgets, overflow too small for a full chain, no `pop rax; ret`, libc version unknown | [rop-and-shellcode.md](rop-and-shellcode.md) |
| Shellcode with size, unique-byte, or alphanumeric constraints | [rop-and-shellcode.md](rop-and-shellcode.md) |
| Seccomp filter restricts syscalls (x32 ABI, RETF to 32-bit); `write()` blocked; only `syscall` gadgets (SROP); payload must be valid UTF-8 or prime numbers | [rop-advanced.md](rop-advanced.md) |
| Tiny overflow needing a pivot to BSS via `leave; ret`; writable `.fini_array`; PIE with vDSO or vsyscall gadgets; no libc leak (ret2dl_resolve 64-bit); statically-linked libc | [rop-advanced.md](rop-advanced.md) |
| `printf(user_input)`: leak canary/PIE, GOT overwrite, no binary provided (blind), filtered specifiers, `__printf_chk`, a single printf call, input transformed (ROT13) before printf, format string on the stack or in a small buffer | [format-string.md](format-string.md) |
| Format string with Full RELRO: `__free_hook` (glibc < 2.34), `.rela.plt` / `.dynsym`, `.fini_array`, `printf_function_table`, saved EBP | [format-string.md](format-string.md) |
| glibc 2.34+ (no hooks), heap primitive, need FSOP (House of Apple 2); off-by-one null byte (House of Einherjar); largebin attack; tcache on glibc 2.39; House of Tangerine | [heap-techniques.md](heap-techniques.md) |
| Older glibc heap: House of Orange/Spirit/Lore/Force, unlink, tcache stashing unlink; musl libc heap; custom allocators (nginx, talloc) | [heap-techniques.md](heap-techniques.md) |
| Heap bug variants: uninitialized chunk residue, `strcpy` null-byte overflow, hidden menu option, tcache double-free, tcache-to-fastbin, index OOB, calloc'd chunk needing a leak, LSB-only pointer overwrite, custom allocator unlink | [heap-techniques-2.md](heap-techniques-2.md) |
| `_IO_FILE` target: stdout/stdin vtable or `_IO_buf_base`/`_IO_buf_end`, glibc 2.24+ vtable validation, `mp_` structure; `realloc(ptr, 0)`; single-byte reference counter | [heap-fsop.md](heap-fsop.md) |
| Seccomp beyond plain ORW; UAF; JIT compiler; esoteric-language interpreter; ret2dlresolve; Windows stack leak (`RtlCaptureContext`); double-as-shellcode; timing leak; 32-bit PIE base | [advanced.md](advanced.md) |
| Custom VM (signed comparison, GC), BF JIT, type confusion, off-by-one index, DNS overflow, ASAN shadow memory, encoded format string, custom canary, CSV injection, path traversal sanitizer, FSOP + seccomp | [advanced-exploits.md](advanced-exploits.md) |
| Bytecode validator, io_uring, int32->int16 truncation, GC null reference, leakless libc via stdout FILE, signed char underflow, XOR keystream write, tcache pointer decryption (safe-linking), TLS destructor (`__call_tls_dtors`), custom shadow stack, XSS-to-binary bridge | [advanced-exploits-2.md](advanced-exploits-2.md) |
| Stack variable overlap, 8-bit loop counter, arbitrary read/write to shell, `__environ` stack leak, JIT jump truncation, DNS compression pointer, ELF signing bypass, signed/unsigned coordinates, fd inheritance (missing O_CLOEXEC), read-only primitive, 4-byte shellcode, CRC oracle, UTF-8 case conversion | [advanced-exploits-3.md](advanced-exploits-3.md) |
| Windows target (SEH, VirtualAlloc ROP, IAT, CFG, SeDebugPrivilege); ARM/Thumb; Forth interpreter; multi-pass tcache poisoning; single-bit-flip primitive; Game of Life shellcode; `strdup`/`free` ordering UAF; neural network output as index; unique-byte shellcode limit | [advanced-exploits-4.md](advanced-exploits-4.md) |
| Emulator memory OOB (Chip-8); double-precision float sort moving the canary; `abs(INT_MIN)` negative index | [advanced-exploits-5.md](advanced-exploits-5.md) |
| Custom VM bytecode, FUSE/CUSE device, busybox or restricted shell, `process_vm_readv`, `/proc/self/mem`, named pipe, emulator print opcode reaching Python `eval` | [sandbox-escape.md](sandbox-escape.md) |
| Kernel challenge (bzImage + initramfs, vulnerable module): setup, heap spray structures (tty_struct, poll_list, user_key_payload, seq_operations), stack overflow, ret2usr / kernel ROP, modprobe_path, core_pattern, eBPF verifier, io_uring | [kernel.md](kernel.md) |
| Kernel UAF/race needing tty_struct kROP, userfaultfd, SLUB freelist hardening, cross-cache, PTE overlap, `MADV_DONTNEED` race window, `addr_limit` left at KERNEL_DS | [kernel-techniques.md](kernel-techniques.md) |
| Kernel mitigations in the way: KASLR/FGKASLR, KPTI, SMEP/SMAP, CET shadow stack/IBT; module debugging in GDB; initramfs / virtio-9p workflow; exploit delivery | [kernel-bypass.md](kernel-bypass.md) |
| Confirmed exploitation-heavy and need the one-line notes across heap, seccomp, sandbox, kernel, and Windows | [field-notes.md](field-notes.md) |
| A WinDbg MCP or IDA/Ghidra MCP server is connected (crash dumps, live breakpoints, `!dh -f` mitigation check, kernel debugging) | [tools-mcp.md](tools-mcp.md) |
