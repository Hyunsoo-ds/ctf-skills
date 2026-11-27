# CTF Reverse - Dynamic Analysis Tools

## Table of Contents
- [Frida (Dynamic Instrumentation)](#frida-dynamic-instrumentation)
  - [r2frida (Radare2 + Frida Integration)](#r2frida-radare2--frida-integration)
  - [Frida Memoization for Recursive Function Speedup (hxp CTF 2017)](#frida-memoization-for-recursive-function-speedup-hxp-ctf-2017)
- [angr (Symbolic Execution)](#angr-symbolic-execution)
  - [Dealing with Path Explosion](#dealing-with-path-explosion)
- [GDB Register Side-Channel on putchar() (picoCTF 2018)](#gdb-register-side-channel-on-putchar-picoctf-2018)
- [radare2 Visual Panels for Custom VM Tracing (OTW Advent 2018)](#radare2-visual-panels-for-custom-vm-tracing-otw-advent-2018)
- [libSegFault.so Register Dump at Crash (OTW Advent 2018)](#libsegfaultso-register-dump-at-crash-otw-advent-2018)
- [r2pipe Binary Walking + DP Constraint Solver (OTW Advent 2018)](#r2pipe-binary-walking--dp-constraint-solver-otw-advent-2018)
- [GDB Commands at strcmp to Recover Dynamic XOR Key (TAMUctf 2019)](#gdb-commands-at-strcmp-to-recover-dynamic-xor-key-tamuctf-2019)

---

## Frida (Dynamic Instrumentation)

Frida injects JavaScript into running processes for real-time hooking, tracing, and modification. Essential for anti-debug bypass, runtime inspection, and mobile RE.

### r2frida (Radare2 + Frida Integration)

r2frida drives a live process through Frida but exposes it as an r2 IO plugin, so disassembly, seeks, and native hooks all work inside r2. Dynamic live-process instrumentation — compare r2ghidra (static decompiler) and ESIL (static single-function emulation).

Core r2 does not register `frida://` on its own: `r2 -L` lists 40+ IO plugins with no frida entry, and `r2 -q frida://0` fails with `ERROR: Cannot open`. Install the version-matched plugin build (observed on r2 6.2.2 with the nowsecure/r2frida 6.2.2 `.deb`, `io_frida.so` 184 MB):

```bash
# r2pm has no binstall dispatch on this build — extract the .deb manually
# (same ar x + tar xzf route as the r2ghidra .deb)
ar x r2frida_6.2.2_amd64.deb && tar xzf data.tar.gz
mkdir -p ~/.local/share/radare2/plugins
cp usr/local/share/radare2/plugins/io_frida.so ~/.local/share/radare2/plugins/
r2 -L | grep frida   # rw_  frida    io plugin for Frida ... frida://
```

For a CTF target, spawn the binary through the plugin (host arch) and disassemble live memory. Attaching to unrelated pids fails when `ptrace_scope=1`; `frida://0` attaches to r2 itself, so do not use it as the example:

```bash
r2 -q -c 's sym.compute; pd 5' 'frida:///abs/path/to/binary'
```

Native return-value hooks use the `:di*` family (`dif-1` and `dif0` verified below; `difi` needs an explicit argument, `dbc` sets a breakpoint/continue hook, `:dm` lists maps). Hook `compute` so its caller prints `-1` instead of the real result:

```bash
r2 -q -c 's sym.compute; :dif-1 $$; :dc; :dc' 'frida:///abs/path/to/binary'
# Target: $$ was called, intercepting return value.
# -1
```

Use `:dm` for memory maps — plain `dm` errors with `dm requires the debugger or use om instead`. The `:.` command loads a `.ts`/`.js`/`.c` file into the agent; it is not a full Frida REPL (verified: `Ptr` is undefined so use `NativePointer`, and `Module.findBaseAddress` throws `TypeError: not a function`) — keep JS work in real Frida scripts and use r2frida for disassembly plus `:di*` hooks.

### Frida Memoization for Recursive Function Speedup (hxp CTF 2017)

**Key insight:** Frida's `Interceptor` can both read and modify register state, allowing you to skip function execution entirely by setting `rax` (return value) and `rip` (to the `ret` instruction). This works on any recursive function where the same arguments produce the same result. Exponential-time recursive computations (Fibonacci, Ackermann, tree traversals) become linear with memoization.

## angr (Symbolic Execution)

angr automatically explores program paths to find inputs satisfying constraints. Solves many flag-checking binaries in minutes that take hours manually.

### Dealing with Path Explosion

```python
# Use DFS instead of BFS (default) for flag checkers
simgr.use_technique(angr.exploration_techniques.DFS())

# Limit symbolic memory operations
state.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY)
state.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS)

# Hook expensive functions (crypto, hashing) to avoid explosion
import hashlib
class SHA256Hook(angr.SimProcedure):
    def run(self, data, length, output):
        # Concretize input and compute hash
        concrete_data = self.state.solver.eval(
            self.state.memory.load(data, self.state.solver.eval(length)),
            cast_to=bytes
        )
        h = hashlib.sha256(concrete_data).digest()
        self.state.memory.store(output, h)

proj.hook_symbol('SHA256', SHA256Hook())
```

## GDB Register Side-Channel on putchar() (picoCTF 2018)

**Key insight:** Any time a program artificially slows output with `usleep`, `nanosleep`, or busy-loop delays, the character to be printed is already in a register before the sleep runs. Breakpoint on the output function (`putchar`, `fputc`, `write` with `fd=1`), print the first-argument register (`$rdi` on x86-64, `$r0` on ARM, `$a0` on RISC-V/MIPS), and let GDB scripting batch-extract the data. Works even on anti-debug binaries when hardware breakpoints are available.

## radare2 Visual Panels for Custom VM Tracing (OTW Advent 2018)

**Pattern:** Custom-VM binaries look opaque until you can see the program counter, next opcode, stack, and heap simultaneously. radare2's panel mode (`V!`) lets you pin all four views on one screen and step through host-level instructions while watching the VM state move.

Set conditional breakpoints on host-level branches that correspond to VM opcode dispatch, and step with `ds`. Combine with `e io.cache=true` for non-destructive patching of VM opcodes during analysis.

## libSegFault.so Register Dump at Crash (OTW Advent 2018)

**Pattern:** You need the exact register state at shellcode entry but gdb is unavailable or hooked. Preload `libSegFault.so` (shipped with glibc) and crash the program: it prints a full register dump, backtrace, and memory map to stderr.

```bash
LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libSegFault.so ./target
# or 32-bit:
LD_PRELOAD=/lib32/libSegFault.so ./target

# Force the crash:
# segfault_handler dumps: RIP, RSP, RAX..R15, stack backtrace
```

## r2pipe Binary Walking + DP Constraint Solver (OTW Advent 2018)

**Pattern:** 12 MB binary with 300k+ basic blocks performs chained hash checks on `argv[1]`. Walk every block via `r2pipe`, classify each instruction as hash/cmp/jmp/print, build a constraint graph, then solve with dynamic programming + backtracking over input positions.

## GDB Commands at strcmp to Recover Dynamic XOR Key (TAMUctf 2019)

**Key insight:** When `strcmp` is the last gate, the obfuscator is irrelevant — its output still has to equal a fixed string at a known call site. GDB's `commands` block turns the breakpoint into an automatic oracle: one run with `AAAA...` leaks the keystream, and a second pass with any target string gives the valid input. Works for any keyed transform that is effectively a permutation of the input under a fixed key.
