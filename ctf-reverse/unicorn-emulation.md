# Unicorn CPU Emulation

Raw binary and bare-metal emulation with Unicorn Engine. Sometimes easier to rev with just Unicorn + binary + assembly than a full GDB/angr session.

## Table of Contents

- [Setup Scaffold](#setup-scaffold)
- [Hook Cookbook](#hook-cookbook)
- [ARM / MIPS / Thumb](#arm--mips--thumb)
- [Mixed-Mode 64 to 32 via retf](#mixed-mode-64-to-32-via-retf)
- [Snapshot & Fork: Efficient Brute-Force Oracle](#snapshot--fork-efficient-brute-force-oracle)
- [Coverage, Counting & Timeout Tuning](#coverage-counting--timeout-tuning)
- [Threading & Self-Modifying Code](#threading--self-modifying-code)
- [Performance](#performance)
- [Keystone + Unicorn Trace Inversion](#keystone--unicorn-trace-inversion)
- [Pitfalls](#pitfalls)

---

## Setup Scaffold

```bash
pip install unicorn==2.1.2 capstone keystone-engine
# unicorn 2.1.2 is already pinned in scripts/install_ctf_tools.sh
```

`emu_start(begin, until, timeout, count)` — `timeout` is microseconds, `count` is insn limit. Reaching `until`, `emu_stop()` in a hook, or an unmapped fetch ends emulation. Map stack away from `0x0` so null derefs fault instead of silently succeeding.

## Hook Cookbook

Hooks use `hook(mu, address, size, user_data)` except `INTR`/`INSN`.

### INTR and SYSCALL

```python
from unicorn import *
from unicorn.x86_const import *

def hook_intr(mu, intno, user_data):
    print(f"INT 0x{intno:x} at 0x{mu.reg_read(UC_X86_REG_RIP):x}")

mu.hook_add(UC_HOOK_INTR, hook_intr)

def hook_syscall(mu, user_data):
    rax = mu.reg_read(UC_X86_REG_RAX)
    print(f"syscall rax={rax} at 0x{mu.reg_read(UC_X86_REG_RIP):x}")
    mu.reg_write(UC_X86_REG_RAX, 0)

mu.hook_add(UC_HOOK_INSN, hook_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
```

## ARM / MIPS / Thumb

### Thumb

Thumb requires `CODE_ADDR | 1` and `UC_MODE_THUMB`; without the LSB set, Thumb encodings fault as `UC_ERR_INSN_INVALID`.

### ARM A32 and MIPS

Endianness must match the binary or the first instruction is `UC_ERR_INSN_INVALID`. UnicornJS pixel pattern — RGBA bytes in raster order form the ARM stream — feeds the same Thumb scaffold; see [patterns-ctf-3.md](patterns-ctf-3.md#arm-code-in-image-pixels-via-unicornjs-hacklu-2017).

## Mixed-Mode 64 to 32 via retf

Packers use `retf`/`retfq` to switch modes. Unicorn cannot switch mid-run — stop, create a new `Uc` in the target mode, copy state, resume. `retf` pops EIP(4)+CS(2)=6B; `retfq` pops RIP(8)+CS(8)=16B. See [field-notes.md](field-notes.md#unicorn-emulation-complex-state) and [tools.md](tools.md#mixed-mode-64-to-32-switch).

```python
from unicorn import *
from unicorn.x86_const import *

mu64 = Uc(UC_ARCH_X86, UC_MODE_64)
mu64.mem_map(0x400000, 0x20000)
mu64.mem_map(0x7fff0000, 0x10000)
mu64.mem_write(0x400000, code64)
mu64.reg_write(UC_X86_REG_RSP, 0x7fff0000 + 0xff00)
RET_ADDR = 0x401020
mu64.emu_start(0x400000, RET_ADDR)

mu32 = Uc(UC_ARCH_X86, UC_MODE_32)
mu32.mem_map(0x400000, 0x20000)
mu32.mem_map(0x7fff0000, 0x10000)
for addr, sz in [(0x400000, 0x20000)]:
    mu32.mem_write(addr, mu64.mem_read(addr, sz))

reg_map = {
    UC_X86_REG_EAX: UC_X86_REG_RAX, UC_X86_REG_EBX: UC_X86_REG_RBX,
    UC_X86_REG_ECX: UC_X86_REG_RCX, UC_X86_REG_EDX: UC_X86_REG_RDX,
    UC_X86_REG_ESI: UC_X86_REG_RSI, UC_X86_REG_EDI: UC_X86_REG_RDI,
    UC_X86_REG_EBP: UC_X86_REG_RBP, UC_X86_REG_ESP: UC_X86_REG_RSP,
}
for r32, r64 in reg_map.items():
    mu32.reg_write(r32, mu64.reg_read(r64) & 0xffffffff)
mu32.reg_write(UC_X86_REG_EFLAGS, mu64.reg_read(UC_X86_REG_RFLAGS) & 0xffffffff)
for xr in [UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
           UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
           UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
           UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15]:
    mu32.reg_write(xr, mu64.reg_read(xr))

eip = int.from_bytes(mu32.mem_read(mu32.reg_read(UC_X86_REG_ESP), 4), "little")
mu32.reg_write(UC_X86_REG_EIP, eip)
mu32.reg_write(UC_X86_REG_ESP, mu32.reg_read(UC_X86_REG_ESP) + 6)
mu32.emu_start(eip, eip + len(code32))
```

Forgetting `EFLAGS`, not truncating to 32 bits, or skipping XMM for SSE blobs are the common pitfalls.

---

## Snapshot & Fork: Efficient Brute-Force Oracle

Recreating the `Uc` from scratch per candidate is 10-100x slower than snapshot/restore. Use `context_save()`/`context_restore()` plus explicit memory snapshots for byte-by-byte oracles (N1CTF 2018 trace inversion, flag checkers that compare prefix).

### context_save / context_restore / context_update

`context_save()` returns an opaque `UcContext` — registers, flags, segment bases, MSRs. It does **not** snapshot RAM; you must `mem_read`/`mem_write` any region the target mutates (input buffer, heap, code pages for SMC). `context_update(ctx)` writes current regs into an existing context without allocating a new one — use it to checkpoint incrementally.

### Copy-on-write snapshot brute-force

**Why fork-style restore beats fresh `Uc`:** `Uc()` allocates TCG cache, maps, and hooks; `context_restore` is a memcpy. For 32*95 brute-force iterations the snapshot loop is 20-50x faster. For AFL++ unicorn mode the same pattern is copy-on-write: `mem_read` the dirty range only, or `mem_protect` with `UC_PROT_READ` to trap writes and record dirty pages.

### Fork emulation alternative (multiprocess)

When the corpus is large or you want true isolation, `fork()` after snapshot and let the OS COW the pages. Unicorn state is not fork-safe across threads but is across `fork()` if you `context_save` before forking and each child creates its own `Uc` from the saved blob.

---

## Coverage, Counting & Timeout Tuning

### UC_ERR handling table

| `e.errno` | Constant | Cause | Fix |
|---|---|---|---|
| 6 | `UC_ERR_READ_UNMAPPED` | Load from unmapped | `mem_map` region or `MEM_INVALID` hook |
| 7 | `UC_ERR_WRITE_UNMAPPED` | Store to unmapped | `mem_map` or MMIO hook returning `True` |
| 8 | `UC_ERR_FETCH_UNMAPPED` | Branch/jump to unmapped | Map target or hook `MEM_INVALID` (FETCH) |
| 10 | `UC_ERR_INSN_INVALID` | Bad opcode / wrong mode | Check `UC_MODE_THUMB` + `ADDR|1`, endianness |
| 12 | `UC_ERR_WRITE_PROT` | Write to `UC_PROT_READ` page | `mem_protect` to `UC_PROT_ALL` or handle via `MEM_WRITE_PROT` |
| 13 | `UC_ERR_READ_PROT` | Read from no-read page | `mem_protect` or `MEM_READ_PROT` hook |
| 14 | `UC_ERR_FETCH_PROT` | Exec from non-exec page | `mem_protect` with `UC_PROT_EXEC` |
| 15 | `UC_ERR_ARG` | Misaligned `mem_map`/`mem_protect` | Align addr/size to `0x1000` |
| 11 | `UC_ERR_MAP` | Overlapping `mem_map` | `mem_unmap` first or pick new base |
| 0 | `UC_ERR_OK` | Clean stop at `until` or `emu_stop` | Not an error — check `RIP` reached `until` |

Inspect via `e.errno` and `mu.reg_read(UC_X86_REG_RIP)`/`UC_ARM_REG_PC`. Log both.

---

## Threading & Self-Modifying Code

### SMC detection (write to code page → invalidate)

Unicorn caches translated blocks (TB). After SMC, call `mu.ctl_remove_cache(start, end)` or `mu.ctl_flush_tb()` to force retranslation. Without this the emulator executes the old bytes. QEMU `qemu_tb_flush` equivalent.

### Multi-thread via sequential emulation + state copy

Unicorn is single-threaded; there is no `emu_start` concurrency. Model threads by interleaving.

For lock-sensitive code, hook the atomic (`lock cmpxchg`, `ldrex/strex`) and emulate the reservation in `user_data`.

## Performance

### Hook filtering

Adding `begin`/`end` moves filtering into C (TCG) instead of Python. Without it every instruction traps into Python.

### Python hook overhead

| Hook | Cost per hit (approx) | Notes |
|---|---|---|
| `UC_HOOK_CODE` | 5-15 us | Python callback + reg reads |
| `UC_HOOK_BLOCK` | 5-15 us | Same cost, fewer hits |
| `UC_HOOK_MEM_READ/WRITE` | 10-20 us | Plus `mem_read`/`mem_write` inside |
| No hook (native TCG) | ~0.02 us/insn | 2-3 orders faster |

A 1M-instruction trace with `CODE` hook: 5-15 seconds. Same with `BLOCK` (50K blocks): 0.3-0.8 seconds. Same with no hook: 0.02 seconds.

## Keystone + Unicorn Trace Inversion

Binary applies `add/sub/xor/rol/ror` transforms with no memory effects (MeePwn 2017). Invert by reversing the trace and swapping inverse ops, re-assemble with Keystone, emulate with Unicorn. See [anti-analysis-ctf.md](anti-analysis-ctf.md#instruction-trace-inversion-with-keystone-and-unicorn-meepwn-ctf-2017).

## Pitfalls

| Pitfall | Symptom | Fix |
|---|---|---|
| `timeout` vs `count` | Both non-zero stops on whichever first | Use one, set other to `0` |
| Stack at `0x0` | Null deref silently succeeds | Map stack at `0x7fff0000` |
| Thumb LSB | `UC_ERR_INSN_INVALID` | `CODE_ADDR \| 1` + `UC_MODE_THUMB` |
| `UC_ERR_FETCH_UNMAPPED` | Branch to unmapped region | Hook `MEM_INVALID` or map region |
| Hook re-entrance | `reg_write`/`mem_write` re-triggers hook | Guard flag or `MEM_READ_AFTER` |
| MIPS endianness | First insn invalid | Match `LITTLE`/`BIG_ENDIAN` to binary |
| Mixed-mode EFLAGS/XMM | Stale flags, zeroed SSE | Copy `RFLAGS & 0xffffffff`, copy `XMM0-15` |
| `mem_map` alignment | `UC_ERR_ARG` | Use multiples of `0x1000` |
| `WRITE_UNMAPPED` on MMIO | Peripheral write faults | `mem_map` MMIO page, then hook |
