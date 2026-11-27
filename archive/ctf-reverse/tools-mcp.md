# CTF Reverse - MCP Server Integration (archived sections)

<!-- Moved out of ctf-reverse/tools-mcp.md by the diet (step 5). Each block below is the pre-diet text of
     one section or line range; reduced sections are archived whole, including the
     lines that stayed in the live file. See DIET_REPORT.md. -->

<!-- diet: reduce | concept | pre-diet lines 28-60 | Generic 'decompile before disassembly' advice any model reproduces; keep only the rule statement itself (behavioural rule other sections refer to as the golden rule) -->
## Golden Rule: Pseudocode First, Assembly Only When It Fails

**Always call the decompiler before touching disassembly.** IDA (Hex-Rays) and
Ghidra both expose a `decompile`/`decompile_function` tool that returns readable
pseudo-C. Read that first — it collapses hundreds of instructions into a few lines
of logic you can reason over in one pass, and it is dramatically cheaper in agent
tokens than stepping through assembly.

```text
# Preferred order for any function of interest
1. decompile <func>        # read the logic as pseudo-C   ← default
2. xrefs_to <target>       # follow data/call relationships
3. rename / set_comment    # persist understanding in the database
4. disassemble <func>      # ONLY if decompiler output is wrong/missing
```

Drop to assembly (`disassemble_function` / `disasm`) **only** when the decompiler
bails out or lies:

- Heavy obfuscation, opaque predicates, or control-flow flattening
- Hand-written assembly / shellcode with no clean C representation
- Missing or corrupt function boundaries (define the function first, then retry)
- Instruction-level details the decompiler hides (exact SIMD ops, alignment,
  timing gadgets, syscall numbers)

**Key insight:** The decompiler is the map; the disassembly is the terrain. Start
with the map. A single `decompile` call often reveals the whole flag-checking
algorithm (XOR loop, comparison target, custom hash), letting you skip 90% of the
manual assembly reading. Only zoom into instructions when the map is blank or
wrong.

---

## IDA Pro MCP (Agent-Driven Decompilation)

<!-- diet: archive | tool | pre-diet lines 76-84 | IDA MCP install/setup commands (pip install, --install); tools are preinstalled -->
**Setup:**

```bash
pip install ida-pro-mcp
ida-pro-mcp --install          # GUI mode: open target in IDA, client connects to :13337
# Headless (no GUI) is the idalib-mcp server; it manages IDA sessions itself. Verify:
#   claude mcp list            # the idalib server should read "Connected"
```

## Ghidra MCP (Free Decompiler, Autonomous RE)

<!-- diet: archive | tool | pre-diet lines 208-215 | Ghidra MCP artifact download/install steps; tools are preinstalled -->
**Setup — no Maven, no Docker.** Grab the prebuilt artifacts from the repo's
[Releases page](https://github.com/bethington/ghidra-mcp/releases) (the author
bumps versions often — always take the latest; no `mvn`/Docker build needed): the
`GhidraMCP-<ver>.zip` extension (ships the headless classes) and the
`ghidra_mcp_bridge-<ver>-py3-none-any.whl` bridge. `uv tool install` the wheel
(→ `~/.local/bin/bridge-mcp-ghidra`) and `unzip` the extension to get
`GhidraMCP/lib/GhidraMCP-<ver>.jar`.

## JADX MCP (Android APK / DEX)

<!-- diet: archive | tool | pre-diet lines 476-483 | JADX MCP plugin install/setup steps; liveness and launch gotchas that matter are in the following paragraphs -->
**Setup:**

```bash
# 1. Drop the jadx-ai-mcp plugin jar into JADX-GUI (Plugins > install), open the APK
# 2. Run the companion server (uses uv / fastmcp) and point your MCP client at it:
uvx jadx-mcp-server        # or follow the repo README for manual launch
```

### Crossing the JNI Boundary: Run the `.so`, Don't Reverse It

#### When the harness fails — and it will

<!-- diet: archive | writeup | pre-diet lines 782-791 | Narrative of one picoCTF library (sesame/basil/fenugreek); the reusable rule (validator -> decompile, producer -> harness) is already in the symptom table above -->
**The validator wall, concretely.** In the same library `sesame()` branches on a
helper `basil(input)`, and the false branch is a dead end. Disassembling `basil`
shows a table of six static words (`weatherwax, ogg, garlick, nitt, aching,
dismass`), an index computation, and a `"%s.%s.%s..."` `sprintf` — i.e. the
password is a *computed dot-joined phrase*. No amount of harness re-running
recovers that; you have to read the code. Meanwhile `fenugreek()` on the same
library is a pure producer and falls in one call. **Same `.so`, two functions,
two different correct strategies** — so classify the function before you pick a
tool, and do not let a harness that worked once talk you out of decompiling the
next one.

<!-- diet: archive | concept | pre-diet lines 795-812 | Generic MCP-vs-CLI decision table and prose a model reproduces; the one specific row (native method -> JNI harness) is covered by the JNI section -->
## When to Use MCP vs CLI

| Situation | Use |
|-----------|-----|
| Large binary, need to read many functions as pseudo-C | MCP (IDA/Ghidra) |
| Following xrefs, renaming, building understanding iteratively | MCP |
| Quick plaintext flag / string triage | CLI (`strings`, `rabin2 -z`) — faster |
| One-off disassembly of a single function | CLI (`objdump -d`) is fine |
| Android: understand class structure and Java logic | MCP (JADX) |
| Android: flag produced by a `native` method in `lib/*.so` | CLI JNI harness ([above](#crossing-the-jni-boundary-run-the-so-dont-reverse-it)) — run it, don't decompile |
| Symbolic solve of a flag-checker | angr (see [tools-dynamic.md](tools-dynamic.md#angr-symbolic-execution)) |
| Runtime value extraction from obfuscated code | Frida (see [tools-dynamic.md](tools-dynamic.md)) |

**Key insight:** MCP shines for iterative, understanding-heavy analysis where the
agent needs to read decompiler output and follow relationships. For one-shot
recon (`file`, `strings`, `checksec`) the CLI quick-wins in
[SKILL.md](SKILL.md#quick-wins-try-first) are still faster — reach for MCP once you
are past triage and actually reversing logic.
