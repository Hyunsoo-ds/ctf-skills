# Linux Userland Attack Playbook

Use this as the workflow view for a Linux/glibc target. It answers *what to look for* and *which primitive to pursue*; use the linked technique notes for full payloads, version-specific bypasses, and CTF writeups.

## Control-Flow and Write Targets

Choose the target after checking binary protections, libc version, and the strength of the write primitive:

| Write target | Typical condition |
| --- | --- |
| return address | controllable stack write or overflow |
| binary GOT | Partial RELRO |
| libc GOT | version-dependent; verify against the target libc |
| malloc/free/realloc hooks | glibc < 2.34 |
| FILE vtable | older glibc; modern targets usually require a validated-vtable bypass |
| FILE wide vtable | viable on modern glibc |
| binary function pointer / `fini_array` | binary-specific writable target |
| `l_addr` plus a function pointer | binary-specific base/pointer combination |

Version-specific modern-libc chains: [nobodyisnobody/docs](https://github.com/nobodyisnobody/docs/tree/main/code.execution.on.last.libc) and [n132/Libc-GOT-Hijacking](https://github.com/n132/Libc-GOT-Hijacking).

## Route To A Technique

| Situation | Canonical deep dive |
| --- | --- |
| Input reaches `printf`/`sprintf`/`syslog` as a format | [format-string.md](format-string.md) |
| Corruption reaches `_IO_FILE`, especially on Full RELRO | [heap-fsop.md](heap-fsop.md) |
| Bug is tcache/fastbin/unsorted/largebin or allocator metadata | [heap-techniques.md](heap-techniques.md) |
| Need stack pivot, ret2libc, syscall ROP, or shellcode | [rop-and-shellcode.md](rop-and-shellcode.md) |
| Need SROP, modern ROP, vDSO, or seccomp evasion | [rop-advanced.md](rop-advanced.md) |
| Need exact stack/canary behavior or partial overflows | [overflow-basics.md](overflow-basics.md) |
