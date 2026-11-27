# CTF Pwn - MCP Server Integration (archived sections)

<!-- Moved out of ctf-pwn/tools-mcp.md by the diet (step 5). Each block below is the pre-diet text of
     one section or line range; reduced sections are archived whole, including the
     lines that stayed in the live file. See DIET_REPORT.md. -->

## WinDbg MCP (Windows Crash Dumps, Live & Kernel Debugging)

<!-- diet: archive | tool | pre-diet lines 21-28 | Install/registration commands for mcp-windbg; tools are preinstalled in the solver environment. -->
**Setup:**

```bash
# Needs the Windows SDK "Debugging Tools for Windows" (provides cdb.exe + kd.exe),
# usually C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\
uv tool install mcp-server-windbg     # or: pip install mcp-server-windbg
claude mcp add mcp-windbg -- mcp-windbg
```

### Kernel-mode loop (HEVD-style driver challenges)

<!-- diet: archive | tool | pre-diet lines 190-198 | Closing prose that restates the section (scan memory, watchpoints, patch, fix symbols first); all specifics remain in the loops above. -->
**Key insight:** the MCP's value is not "WinDbg without the GUI" — it is that
breakpoints, memory patches, and memory scans become *agent-drivable*. The
fastest Windows CTF paths are usually not a clean exploit at all: scan committed
regions for `flag{`, set a hardware read-watchpoint on the flag buffer, or
`eb`/`r rip=` your way past the check. Reach for those before writing a ROP
chain — but fix symbols first, because a mis-symbolized `!analyze -v` will
confidently point you at the wrong function. For
interactive local work x64dbg remains the GUI alternative (see
[../ctf-reverse/tools-dynamic.md](../ctf-reverse/tools-dynamic.md#x64dbg-windows-debugger)).

<!-- diet: reduce | tool | pre-diet lines 202-235 | Kept the pointer to the reverse MCP reference and the exact pwn-specific tool calls; archived the generic 'where MCP helps' prose and closing insight. -->
## IDA / Ghidra MCP for Exploit Development

Use the decompiler MCP servers from
[../ctf-reverse/tools-mcp.md](../ctf-reverse/tools-mcp.md) to find and understand
the vulnerability before writing the exploit — **pseudocode first, assembly only
when it fails** (same golden rule).

**Pwn-specific queries:**

```text
list_strings filter="flag"          # free win: the flag or its file path, in one call
decompile_function <handler>        # spot the unchecked memcpy/gets/scanf("%s")
get_function_xrefs name=read_input  # every path that reaches the vulnerable buffer (by name)
get_xrefs_to address=<buf_addr>     # ...or by hex address for a data buffer
decompile_function <win/backdoor>   # confirm a ret2win target + required args
list_methods offset=0 limit=100     # locate system/execve wrappers — page past 100!
disassemble_function address=<gadget_addr>  # ONLY when hunting exact bytes for gadgets
```

**Where MCP helps most in pwn:**

- Locating the bug: read the handler as pseudo-C to see the missing bounds check
  instead of eyeballing assembly.
- Finding ret2win / magic-value functions and their exact argument requirements.
- Recovering struct layouts (`set_function_prototype`, `declare_c_type` in IDA)
  so heap-overflow offsets are exact.
- Confirming the comparison direction for canary/flag checks before committing to
  an exploit strategy (see [SKILL.md](SKILL.md#protection-implications-for-exploit-strategy)).

**Key insight:** In pwn you eventually need exact bytes (gadgets, offsets), so you
*will* drop to assembly — but only after the decompiler has told you *which*
function and *which* check to attack. Start every pwn target by decompiling the
input handler; move to `disassemble_function` / ROPgadget once you know the target
and need instruction-level precision.
