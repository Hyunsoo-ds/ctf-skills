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
| radare2 r2pipe pitfalls; Ghidra `EmulatorHelper`; Unicorn mixed-mode switch; Python `.pyc` header by version; APK / .NET specifics; RISC-V with Capstone; decompiler outputs disagree (dogbolt.org); boolector SMT2 | [tools.md](tools.md) |
| Scripting radare2 without an interactive shell: `wx` patching, `pdg`/`pdgj` (r2ghidra), ESIL (`aei`/`aeim`/`aesu`), r2pipe `cmdj` JSON traps, xrefs with `aflj` | [radare2-r2pipe.md](radare2-r2pipe.md) |
| An IDA Pro MCP server is connected (pseudocode-first rule, tool parameters, pagination traps) | [tools-mcp.md](tools-mcp.md) |
| A Ghidra MCP server is connected (headless server, no GUI) | [tools-mcp-ghidra.md](tools-mcp-ghidra.md) |
| A JADX MCP server is connected (Android APK/DEX); Android `.so` to call across the JNI boundary by `dlopen` on the host | [tools-mcp-jadx.md](tools-mcp-jadx.md) |
| Frida with radare2 (r2frida), slow recursive function to memoize; angr path explosion; register side channel in GDB; `libSegFault.so` register dump; dynamic XOR key at `strcmp` | [tools-dynamic.md](tools-dynamic.md) |
| Qiling hooks for an anti-debug or foreign-arch binary; instruction-count side channel (Intel Pin); opcode-only trace; `LD_PRELOAD` `time()` freeze | [tools-emulation.md](tools-emulation.md) |
| Unicorn: scaffold and hook pitfalls, ARM/MIPS/Thumb, 64 to 32 `retf` mixed mode, snapshot brute-force oracle, timeout tuning, self-modifying code, `UC_ERR` table | [unicorn-emulation.md](unicorn-emulation.md) |
| Unicorn for firmware: MMIO peripherals (GPIO, timer, interrupt controller), timer interrupt injection, integrated firmware example | [unicorn-mmio-firmware.md](unicorn-mmio-firmware.md) |
| Miasm, Triton, Manticore, or RetDec (`--select-ranges`) snippets; custom VM bytecode to lift to LLVM IR | [tools-advanced.md](tools-advanced.md) |
| Patching with LIEF; GDB constraint extraction to an ILP solver; zero-flag monitoring per input position; execute-only binary to dump via `LD_PRELOAD`; PEDA bit-by-bit scraper | [tools-advanced-2.md](tools-advanced-2.md) |
| Mixed boolean-arithmetic (MBA) expressions to simplify (msynth, Miasm) | [mba-simplification.md](mba-simplification.md) |
| Windows anti-debug (PEB, `NtQueryInformationProcess` classes, heap flags, `ThreadHideFromDebugger`); direct-syscall anti-debug on Linux; anti-VM (CPUID, MAC, artifacts); Frida / Pin detection; check-to-bypass table | [anti-analysis.md](anti-analysis.md) |
| SIGILL or SIGFPE handlers driving control flow; execution trace to invert; ConfuserEx-protected .NET | [anti-analysis-ctf.md](anti-analysis-ctf.md) |
| Custom VM; x86-64 / x86 mixed-mode stager; xorshift / golden-ratio constants; x86-64 sign-extension and loop-boundary gotchas; signal-based exploration | [patterns.md](patterns.md) |
| Multi-thread anti-debug with decoys and signal-handler MBA; INT3 patch + coredump oracle; signal handler chain; printf format string VM; recursive image format parser | [patterns-runtime.md](patterns-runtime.md) |
| Hidden emulator opcodes, Spectre-RSB SPN, image XOR mask, convergence bitmap, PE XOR bitmap, RC4 gate + VM loader, GBA ROM VM hash, Sprague-Grundy game, multi-threaded VM, VM trace diffing | [patterns-ctf.md](patterns-ctf.md) |
| Kernel module (ioctl maze, custom binfmt), hash-resolved imports / no import table, corrupted ELF section headers, backdoored shared library | [patterns-ctf-kernel-elf.md](patterns-ctf-kernel-elf.md) |
| Multi-layer self-decrypting binary, embedded ZIP + XOR, stack strings from `.rodata`, prefix hash, integer validation needing CVP/LLL, decision tree obfuscation, GF(2^8) elimination, ROP chain as obfuscation | [patterns-ctf-2.md](patterns-ctf-2.md) |
| Single-line Python circuit, sliding window popcount, keyboard LED ioctl, C++ destructor validation, MFC dialog handlers, VM key-chain, Burrows-Wheeler, font ligatures, GLSL shader VM, instruction counter as state, batch crackmes, ESP32/Xtensa, BPF filter, TensorFlow DNN | [patterns-ctf-3.md](patterns-ctf-3.md) |
| Python bytecode with remapped opcodes or version-specific opcodes; Python 3.13 / 3.14 `.pyc` that `pycdc` cannot decompile; Pyarmor 8/9; Unity IL2CPP; HarmonyOS HAP/ABC; Brainfuck/esolangs; coverage side channel; OPAL; FRACTRAN; GNU Make | [languages.md](languages.md) |
| Roblox place file, Godot assets, Rust serde_json, Android (JNI RegisterNatives, DEX runtime patching, certificate pinning, smali patching), Firebase Cloud Functions, Verilog, Ruby/Perl polyglot, Electron ASAR, npm package, AS/400 SAVF, Intel SGX enclave, Glulx | [languages-platforms.md](languages-platforms.md) |
| Go binary (`embed.FS`, GoReSym), Rust `Vec` layout, D language, C++ standard library layouts, Nuitka-compiled Python | [languages-compiled.md](languages-compiled.md) |
| macOS/iOS (Swift runtime layout, code signing, dyld shared cache); RTOS firmware fingerprints; Unreal Engine `FString`; RISC-V under QEMU with GLIBC version patching; Moxie ISA; Unity APK patching, Il2CppDumper | [platforms.md](platforms.md) |
| HD44780 LCD GPIO trace; AArch64 LDP-gadget ROP; MIPS64 OCTEON coprocessor 2; EFM32 MMIO; Game Boy ROM; KVM guest via ioctl; Coreboot ROM | [platforms-hardware.md](platforms-hardware.md) |
| Target type known after triage and one-line notes are enough (binary types, VM analysis, CTF case notes) | [field-notes.md](field-notes.md) |
