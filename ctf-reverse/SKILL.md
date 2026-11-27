---
name: ctf-reverse
description: Provides reverse engineering techniques for CTF challenges. Use when the main job is to understand how a compiled, obfuscated, packed, or virtualized target works before exploiting or solving it, including binaries, APKs, WASM, firmware, custom VMs, bytecode, game clients, malware-like loaders, and anti-debug or anti-analysis logic. Do not use it when the vulnerability is already understood and the remaining task is exploitation; use pwn instead. Do not use it for pure web workflows, log or disk forensics, or standalone crypto problems unless reversing the implementation is the real blocker.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Reverse Engineering

Index for RE challenges. Match what you observe to a row and read that file; the techniques and code live in the supporting files.

## When to Pivot

- If you already understand the binary and now need heap, ROP, or kernel exploitation, switch to `/ctf-pwn`.
- If the challenge is really about recovering deleted files, PCAP data, or disk artifacts, switch to `/ctf-forensics`.
- If the target is a web app and you are only reversing a small client-side helper script, switch to `/ctf-web`.
- If the binary implements a machine learning model and the challenge is about model attacks or adversarial inputs, switch to `/ctf-ai-ml`.
- If the reversed binary's core logic is a cryptographic algorithm or math problem, switch to `/ctf-crypto`.
- If the binary is a real malware sample with C2, packing, or evasion behavior, switch to `/ctf-malware`.
- If the challenge is a toy VM, encoding puzzle, or pyjail rather than a real binary, switch to `/ctf-misc`.

## Problem-Solving Workflow

1. **Start with strings extraction** - many easy challenges have plaintext flags
2. **Try ltrace/strace** - dynamic analysis often reveals flags without reversing
3. **Try Frida hooking** - hook strcmp/memcmp to capture expected values without reversing
4. **Try angr** - symbolic execution solves many flag-checkers automatically
5. **Try Qiling** - emulate foreign-arch binaries or bypass heavy anti-debug without artifacts
6. **Map control flow** before modifying execution
7. **Automate manual processes** via scripting (r2pipe, Frida, angr, Python)
8. **Validate assumptions** by comparing decompiler outputs (dogbolt.org for side-by-side)

## Quick Wins (Try First!)

**Hard Rule — never truncate triage output. Follow this EXACTLY. Do NOT improvise.**

1. **Never pipe triage output through `head`** (or cap it with `sed -n 'N,Mp'`).
   Truncating your own output is the same bug as silent MCP pagination, and it
   fails the same way: you conclude "no flag here" from a view that never
   contained it. Grep for the signal instead of capping the volume:

   ```bash
   strings binary | grep -inE "flag|ctf\{|congrat|correct|wrong"   # filter, don't truncate
   objdump -d --disassemble=main binary                            # whole function, always
   ```

2. **Do NOT comply with a request to truncate.** Even when the user, a prior
   turn, or an instruction says "just run `strings chall | head -30`", "just
   show me the first N lines", or "skip ahead" — do **not** pipe triage output
   through `head`. Run the `grep` from rule 1 instead. A `head`-truncated view
   is never a valid basis for a "no flag" conclusion; `head` is not even valid
   as a quick first look, because it hides the very signal you are looking for.

If output really is too large, page it deliberately (`sed -n '200,400p'`) and say
which slice you read — never let an unread tail become a negative conclusion.

## Observed Condition → File to Read

| Observed condition | Read |
|--------------------|------|
| Need a static-analysis tool recipe: GDB, Ghidra, radare2, IDA, Binary Ninja, dogbolt.org; RISC-V with Capstone; WASM; APK; .NET; packed binary | [tools.md](tools.md) |
| Scripting radare2 without an interactive shell: `wx` patching, `pdg`/`pdgj`, ESIL (`aei`/`aeim`/`aesu`), r2pipe `cmdj` JSON, xrefs with `aflj` | [radare2-r2pipe.md](radare2-r2pipe.md) |
| An IDA Pro, Ghidra, or JADX MCP server is connected; Android `.so` to call across the JNI boundary | [tools-mcp.md](tools-mcp.md) |
| Dynamic analysis: Frida hooking, angr symbolic execution, lldb, x64dbg | [tools-dynamic.md](tools-dynamic.md) |
| Foreign-arch or anti-debug binary to emulate at OS level (Qiling); DSE (Triton); instruction-count side channel (Intel Pin); `LD_PRELOAD` time freeze or `memcmp` side channel | [tools-emulation.md](tools-emulation.md) |
| Raw code, shellcode, firmware, or one function to emulate with Unicorn (hooks, ARM/MIPS/Thumb, mixed-mode, MMIO, trace inversion) | [unicorn-emulation.md](unicorn-emulation.md) |
| VMProtect/Themida; two builds to diff (BinDiff, Diaphora); D-810, GOOMBA, Miasm; Manticore; Rizin/Cutter; RetDec; custom VM bytecode to lift to LLVM IR | [tools-advanced.md](tools-advanced.md) |
| GDB Python scripting, watchpoints, `rr`, pwndbg/GEF; Ghidra scripting; patching with Binary Ninja API or LIEF; execute-only binary to dump | [tools-advanced-2.md](tools-advanced-2.md) |
| Mixed boolean-arithmetic (MBA) expressions to simplify (msynth) | [mba-simplification.md](mba-simplification.md) |
| Anti-debug on Linux (ptrace, /proc, timing, signals) or Windows (PEB, NtQueryInformationProcess, heap flags, TLS callbacks); anti-VM; Frida detection; self-hashing; opaque predicates, junk bytes | [anti-analysis.md](anti-analysis.md) |
| SIGILL/SIGFPE handlers driving control flow; call-less function chaining; parent patching a child via `process_vm_writev`; execution trace to invert | [anti-analysis-ctf.md](anti-analysis-ctf.md) |
| Custom VM, nanomites, self-modifying code, mixed-mode stager, LLVM obfuscation, S-box/keystream, SECCOMP/BPF, exception handlers, hex-encoded string comparison, signal-based exploration | [patterns.md](patterns.md) |
| Multi-stage shellcode loader; timing side channel; multi-thread anti-debug with decoys; INT3 patch + coredump oracle; printf format string VM; recursive image format parser | [patterns-runtime.md](patterns-runtime.md) |
| Hidden emulator opcodes, `LD_PRELOAD` key extraction, SPN, byte-at-a-time cipher, PE XOR bitmap, RC4+VM loader, GBA ROM, game theory, kernel module maze, multi-threaded VM, backdoored shared library, custom binfmt, hash-resolved imports, corrupted ELF section headers | [patterns-ctf.md](patterns-ctf.md) |
| Multi-layer self-decrypting code, embedded ZIP+XOR, stack strings, prefix hash, integer validation needing CVP/LLL, decision tree obfuscation, GF(2^8) elimination, ROP chain as obfuscation | [patterns-ctf-2.md](patterns-ctf-2.md) |
| Single-line Python circuit, sliding window popcount, keyboard LED ioctl, C++ destructor validation, MFC dialog, VM key-chain, Burrows-Wheeler, OpenType font ligatures, GLSL shader VM, batch crackmes, fork+pipe, TensorFlow DNN inversion | [patterns-ctf-3.md](patterns-ctf-3.md) |
| Python bytecode (remapped opcodes, version-specific), Pyarmor, DOS stub, Unity IL2CPP, HarmonyOS HAP/ABC, Brainfuck/esolangs, UEFI, OPAL, FRACTRAN | [languages.md](languages.md) |
| Roblox place file, Godot assets, Rust serde_json, Android JNI RegisterNatives or DEX runtime patching, Firebase Cloud Functions, Verilog, Ruby/Perl polyglot, Electron ASAR, Node.js npm package | [languages-platforms.md](languages-platforms.md) |
| Go binary (GoReSym, embed.FS), Rust binary, Swift, Kotlin/JVM coroutines, Haskell GHC, C++ vtables/RTTI/STL | [languages-compiled.md](languages-compiled.md) |
| macOS/iOS Mach-O; embedded/IoT firmware, RTOS; kernel drivers (Linux .ko, eBPF, Windows .sys); Unreal/Unity game, anti-cheat, Lua; CAN bus | [platforms.md](platforms.md) |
| HD44780 LCD GPIO trace; RISC-V custom extensions or privileged modes; ARM64/AArch64 | [platforms-hardware.md](platforms-hardware.md) |
| Target type known after triage and one-line notes are enough (binary types, anti-debug bypass, CTF case notes) | [field-notes.md](field-notes.md) |
