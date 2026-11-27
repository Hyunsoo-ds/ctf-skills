# CTF Reverse - MCP Server Integration

Model Context Protocol (MCP) servers let the agent drive a disassembler/decompiler
directly instead of copy-pasting from a GUI. For reverse engineering the three
that matter are **IDA Pro MCP**, **Ghidra MCP**, and **JADX MCP** (Android). This
file is the authoritative MCP reference — `ctf-pwn` and `ctf-malware` cross-link
here for the shared tooling and only document their own use-cases.

## Table of Contents
- [Golden Rule: Pseudocode First, Assembly Only When It Fails](#golden-rule-pseudocode-first-assembly-only-when-it-fails)
- [IDA Pro MCP (Agent-Driven Decompilation)](#ida-pro-mcp-agent-driven-decompilation)

For WinDbg MCP (Windows crash dumps, live user-mode debugging, kernel debugging)
see [../ctf-pwn/tools-mcp.md](../ctf-pwn/tools-mcp.md#windbg-mcp-windows-crash-dumps-live--kernel-debugging).

---

## Golden Rule: Pseudocode First, Assembly Only When It Fails

**Always call the decompiler before touching disassembly.** IDA (Hex-Rays) and
Ghidra both expose a `decompile`/`decompile_function` tool that returns readable
pseudo-C. Read that first — it collapses hundreds of instructions into a few lines
of logic you can reason over in one pass, and it is dramatically cheaper in agent
tokens than stepping through assembly.

## IDA Pro MCP (Agent-Driven Decompilation)

Repository: `https://github.com/mrexodia/ida-pro-mcp` (MIT). Author is the
maintainer of x64dbg — the de-facto standard IDA MCP server. It runs in **two
modes**, and the tool names differ between them:

- **GUI plugin** — `ida-pro-mcp --install` adds a plugin that serves an HTTP MCP
  endpoint (default `http://127.0.0.1:13337/mcp`) while the target is open in the
  IDA GUI. Classic short names: `list_functions`, `decompile_function`,
  `get_xrefs_to`, `rename_function`, `set_comment`.
- **idalib headless** — a standalone `idalib-mcp` server drives IDA with no GUI
  and exposes a **richer, session-based** toolset (`survey_binary`,
  `analyze_function`, `trace_data_flow`, a query DSL, `make_signature`, `patch`).
  This is the higher-leverage mode for autonomous solving; prefer it when set up.

**Session model (idalib headless):** every call takes a `database` session id
returned by `idb_open` — open the binary first, then thread that id through.

```text
idb_open input_path=/path/to/chall   # opens + auto-analyzes + warms Hex-Rays
# -> {"success":true,"session":{"session_id":"f0bbe3af",...}}
#    the id you need is session.session_id, NOT a top-level "session" string
idb_list                             # enumerate open sessions (server_health probes one)
# pass database="f0bbe3af" to EVERY subsequent tool call
idb_save database=f0bbe3af           # persist annotations back to the .i64
```

Two `idb_open` options worth knowing:

- **`idle_ttl_sec` (default 600)** — the headless worker self-exits after 10
  minutes idle, taking the session with it. On a long challenge raise it, or
  expect `database=<id>` to start failing after a thinking break. The worker also
  holds `.id0/.id1/.nam` locks next to the binary until it exits.
- **`mode`** — `prefer_headless` (default), `force_headless`, `prefer_gui`
  (adopt a running IDA GUI if present), `force_gui`. Use `prefer_gui` when you
  want your annotations to show up in the GUI you already have open.

**Core tools (idalib names; GUI-plugin equivalent in parentheses):**

- Triage: `survey_binary` (one-call whole-binary overview), `list_funcs`
  (`list_functions`), `list_strings`, `list_imports`, `list_globals`, `list_segments`
- Query DSL: `func_query`, `insn_query`, `xref_query`, `type_query`,
  `imports_query` — filter by name regex / size / type-info with pagination
- Analysis: `decompile` (`decompile_function`), `analyze_function` (pseudocode +
  strings + constants + callers + callees + xrefs + blocks in one call), `disasm`
  (`disassemble_function`), `basic_blocks`, `callgraph`, `callees`
- Xrefs & data flow: `xrefs_to` (`get_xrefs_to`), `xrefs_to_field`,
  `trace_data_flow` (auto multi-hop, `direction=forward|backward`, `max_depth`)
- Search: `find` (one call, many targets; `type` = `string` | `immediate` |
  `data_ref` | `code_ref`), `search_text` (rendered listing, `regex=true`,
  `code_only`, `start`/`end` scoping, `limit` default 30), `find_bytes`,
  `find_regex`, `get_string`, `get_bytes`
- Annotation: `rename` (`rename_function`), `set_comments` (`set_comment`),
  `append_comments`, `add_bookmark`, `set_type`, `declare_type`,
  `set_function_prototype`, `infer_types`
- Signatures & patching: `make_signature` (shortest unique byte sig, survives
  recompile — great for library-function ID), `patch` / `patch_asm` (defeat
  anti-debug, force a branch), `make_data`, `define_func`

**`xrefs_to` does not take string content.** It resolves **addresses or
symbol/function names** only — passing the text of a string returns
`{"error":"Not found: '<text>'"}`. Always resolve the string to an address with
`find` first. This two-step is the single most common way to waste calls here:

```text
find type=string targets=["Correct!","Wrong"] database=<sid>   # -> match addresses
xrefs_to addrs=["0x140009640"] database=<sid>                  # -> the checker
```

**Fastest path to a flag-checker (idalib):**

```text
idb_open input_path=./chall                  # -> session.session_id, use as database=
survey_binary database=<sid>                 # ONE call: entry, top strings, top funcs by xref, imports
find type=string targets=["Correct","flag{"] database=<sid>    # string -> address
xrefs_to addrs=[<string_addr>] database=<sid>                  # address -> the checker
analyze_function addr=<check_fn> database=<sid>  # pseudo-C + constants + callers, one call
trace_data_flow addr=<input_buf> direction=forward database=<sid>  # input -> the compare
rename addr=<check_fn> name=verify database=<sid>
set_comments database=<sid> ...              # breadcrumbs; then idb_save
```

`survey_binary` buckets imports as `crypto` / `network` / `file_io` / `process` /
`registry` / `other` — a non-empty `crypto` bucket tells you the algorithm family
before you read a line of pseudocode. When the string hunt comes up empty,
`find type=immediate` is the constant hunter (TEA delta `0x9E3779B9`, MD5/SHA
init words, custom XOR keys); it matches on IDA's recorded immediate operands, so
a miss means "not an immediate operand", not "not in the binary".

**Token discipline** — these defaults matter on big targets:
`survey_binary detail_level="minimal"` for >10k functions,
`analyze_function include_asm=false` (already the default — leave it off),
`decompile include_addresses=false` to drop the per-line `/*0xNNNN*/` markers.
`find` paginates via a returned `cursor` (`limit` default 1000, max 10000).

**Key insight:** `survey_binary` collapses the entire triage phase (metadata,
segments, entry points, strings and functions ranked by xref count, imports by
category, call-graph summary) into a **single** call — start every headless IDA
session with it instead of separate `list_*` calls. Then `analyze_function`
returns pseudocode plus every satellite fact (callers, callees, constants, xrefs,
basic-block count and cyclomatic complexity) at once, and `trace_data_flow`
chases the input buffer to the comparison automatically. Those three replace a
dozen GUI round-trips and are the real speed-up the idalib toolset gives you over
the classic GUI-plugin names — just remember the `find` → `xrefs_to` hop, because
strings are the usual entry point and `xrefs_to` cannot start from one.
