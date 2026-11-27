# Linux Userland Attack Playbook (archived sections)

<!-- Moved out of ctf-pwn/attack-playbook.md by the diet (step 5). Each block below is the pre-diet text of
     one section or line range; reduced sections are archived whole, including the
     lines that stayed in the live file. See DIET_REPORT.md. -->

<!-- diet: archive | concept | pre-diet lines 5-21 | Generic input/privilege-boundary recon checklist a model writes unaided. -->
## Recon

Enumerate input and privilege boundaries before choosing an exploit path:

- Arguments and environment: `argv`, `getopt()`, `getenv()`, `LD_PRELOAD`, `PATH`.
- Files: attacker-selected `fopen()`/`read()` paths and configuration files such as `/etc/program.conf` or `~/.config/...`.
- Standard input: `read()` and `fgets()` loops.
- Network sockets: `accept()`, `recv()`, and `recvfrom()`.
- IPC: D-Bus, Unix-domain sockets, and shared memory.
- Privilege boundary: SUID/SGID state and whether the process changes UID/EUID.
- Event paths: signal handlers (`SIGUSR*`, `SIGALRM`, ...) and any signal-unsafe code.
- Pseudo-filesystem interfaces: values read from `/proc` or `/sys`.

Record which entry point reaches dangerous allocations, copies, format sinks, dereferences, or privileged operations. A bug that is hard to reach is usually worse than a stronger primitive that is unreachable.

Static signals from ELF metadata, libc build, and protection tooling can rank candidate primitives, but they do not prove exploitability by themselves. When the request asks for exploitability or security impact, read [static-signals.md](static-signals.md) before choosing a route.

<!-- diet: archive | concept | pre-diet lines 22-44 | Generic table of leak sources per secret (libc/heap/stack/canary) and ways to leak; no version-specific content. -->
## Leak Selection

Identify the smallest leak that defeats the mitigations actually enabled by the target:

| Secret | Useful sources |
| --- | --- |
| libc | unsorted/small/large-bin `fd`/`bk`, stack return paths, writable function pointers, heap/stack residue, FILE structures |
| heap | tcache/fastbin/largebin metadata, stack residue, TLS |
| stack | uninitialized stack, saved frames, libc `__environ` |
| canary | uninitialized/overread stack, TLS |
| binary | stack residue and function/data pointers with binary offsets |
| memory map | file-read primitive against `/proc/self/maps` |

Common ways to obtain a leak:

- Read an uninitialized heap or stack allocation.
- Use a format-string bug.
- Turn FILE corruption into an arbitrary read.
- Turn an overflow or arbitrary allocation into an overread.
- Combine a write primitive with an object that later prints or copies from it.

For libc identification, use the database linked from [format-string.md](format-string.md#format-string-basics). For full format-string mechanics, see [format-string.md](format-string.md).

## Control-Flow and Write Targets

<!-- diet: archive | concept | pre-diet lines 60-66 | Generic payload-selection bullets (ROP/SROP/one_gadget/system); the version-conditioned write-target table above and the external links below stay. -->
Payload selection:

- **ROP** when gadget addresses and stack control are available.
- **SROP** when a sigreturn trigger can replace many gadget requirements.
- **One gadget** when its register/stack constraints can be met.
- **`system("/bin/sh")`** when `/bin/sh` can be placed in `rdi` and stack alignment is preserved.

<!-- diet: archive | concept | pre-diet lines 80-89 | Generic payload checklist (pivot, alignment, shellcode, partial overwrite, seccomp, TLS). -->
## Payload Checklist

- **Stack pivot:** use controlled `rbp` plus `leave`, or `mov rsp, <reg>`; pivot to input, BSS, heap, or residual stack only after proving read/write/execute expectations.
- **ROP:** preserve 16-byte stack alignment; use `ret` as padding, `setcontext` for broad register control, and existing vtable/function pointers when useful.
- **Shellcode:** prefer existing RWX when present; otherwise `mprotect`/`mmap` through ROP. For filters, consider null-free, alphanumeric, staged, self-modifying, and carefully encoded ModR/M forms.
- **Partial overwrite:** overwrite only trailing bytes when the nearby code/data differs by known low bits; account for brute-force probability.
- **Seccomp:** enumerate allowed syscalls, look for equivalent calls, and use ORW when execution is blocked. See [advanced.md](advanced.md#seccomp-advanced-techniques).
- **TLS:** corruption can expose the canary, tcache state, stack guard, or destructor pointers; see the allocator notes in [heap-techniques.md](heap-techniques.md#heap-exploitation).
- **Environment variables:** check whether they alter libc/application behavior, disable or shape caching behavior, fill payloads, or make layout predictable.
- **Blind brute force:** use distinguishable crash/hang/output timing when no direct oracle exists; budget attempts before choosing another primitive.
