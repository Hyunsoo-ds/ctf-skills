# CTF Reverse - Ghidra MCP

## Ghidra MCP (Free Decompiler, Autonomous RE)

Repository: `https://github.com/bethington/ghidra-mcp` (Apache-2.0). Use it
when you do not have an IDA license. Its defining feature is a **standalone
headless server**: Ghidra MCP does *not* require the GUI here, so the agent can
stand the whole stack up from a shell.

It ships two independent front-ends over one Ghidra core:

| Mode | Needs GUI? | How it runs |
|---|---|---|
| **Headless server** (`GhidraMCPHeadlessServer`) | no | plain `java -cp ...`, HTTP on **:8089** |
| GUI plugin | yes | CodeBrowser extension, **also :8089**, and you must click *Tools > GhidraMCP > Start MCP Server* |

Both are fronted by the same `bridge-mcp-ghidra` Python bridge, an
MCP↔HTTP multiplexer that exposes **222 MCP tools**. Prefer headless: it needs
no display, starts in seconds, and takes the target on the command line.

**Both modes default to the same port**, so they collide with each other, not
with anything else — `DEFAULT_PORT = 8089` in *both* `GhidraMCPHeadlessServer`
and `GhidraMCPPlugin`. The GUI plugin walks `8089, 8090, …` when the port is
taken, so if you leave a headless server running the GUI silently lands on a
different port and `GHIDRA_MCP_URL` points at the wrong one. Run one at a time.
(Older LaurieWired-era notes say `:8080` — that number does not apply here.)

**Version floor is a hard gate.** `tools/setup/versioning.py` compares
**major.minor exactly** (`is_ghidra_version_compatible`), and the pom pins
`12.1.2` — so a Ghidra **12.1.x** install is required and 11.x silently is not
"close enough". Check with `cat $GHIDRA_HOME/Ghidra/application.properties`.

**Launch the headless server natively** (the repo only documents Docker; this is
the same classpath its `docker/entrypoint.sh` builds):

```bash
GHIDRA_HOME=~/ghidra_12.1.x_PUBLIC        # major.minor must match the release's pin
CP=/path/to/GhidraMCP.jar                 # the unzipped GhidraMCP-<ver>.jar
for d in Framework Features Processors; do
  for j in "$GHIDRA_HOME"/Ghidra/$d/*/lib/*.jar; do CP="$CP:$j"; done
done
java -Xmx4G -Dghidra.home="$GHIDRA_HOME" -Dapplication.name=GhidraMCP \
     -cp "$CP" com.xebyte.headless.GhidraMCPHeadlessServer \
     --port 8089 --bind 127.0.0.1 --file /path/to/target.bin &

curl -s http://127.0.0.1:8089/check_connection   # "Connection OK - GhidraMCP Headless Server ..."
```

Then point the MCP client at the bridge (`GHIDRA_MCP_URL` is how it finds the
HTTP server, whichever mode is up):

```jsonc
"ghidra-mcp": {
  "command": "/home/<you>/.local/bin/bridge-mcp-ghidra",
  "args": ["--transport", "stdio", "--no-lazy"],
  "env": { "GHIDRA_MCP_URL": "http://127.0.0.1:8089/" }
}
```

Use `--no-lazy`: measured, `--lazy` exposes only **96** tools (the default
`listing,function,program` groups) against **222** with `--no-lazy`. The missing
126 need a `tools/list_changed` round-trip the client may never make, and the
symptom is a tool that "does not exist" rather than an error.

**Analysis is not automatic.** A freshly `--file`-loaded program reports
`Function Count: 0` until you `POST /run_analysis` (~3-12s for a small binary).
Decompiling before that returns nothing useful.

### Headless server traps (all hit on a real run)

- **`/load_program` needs a JSON body — the README's form-encoded example is
  wrong.** `-d "file=/path"` returns `{"error":"file path required"}`; only
  `-H 'Content-Type: application/json' -d '{"file":"/path"}'` works.
- **`/load_program` adds a program but does not make it the default target.**
  It returns `{"success":true,"program":"hello"}`, yet `/get_metadata` and
  `/run_analysis` keep answering for the binary the server started with. The fix
  is not restarting: **every tool takes an optional `program=<name>`** selector,
  and that is what disambiguates them.

  ```bash
  curl -s -X POST -H 'Content-Type: application/json' \
       -d '{"file":"/bin/true"}' :8089/load_program      # -> {"program":"true"}
  curl -s ":8089/get_metadata"                           # -> Program Name: hello   (the original)
  curl -s ":8089/get_metadata?program=true"              # -> Program Name: true    (selected)
  ```

  Pass a bogus name to enumerate what is loaded — the error lists them:
  `{"error":"Program not found: __nope__ Available programs: true, hello"}`.
  **Once a second program is loaded, pass `program=` on every call** or you will
  silently analyze the wrong binary.
- **`list_functions` takes no `limit`/`offset`** — its schema is
  `list_functions(program)`, so passing them is silently ignored (`limit=10` and
  `limit=500` return identical output). It is **not** truncated, though: it
  returns every real function, verified at 2417/2417 on a statically-linked
  binary. When you need paging, `list_functions_enhanced(offset, limit, program)`
  and `search_functions(name_pattern, offset, limit, program)` both have it.
- **`Function Count` in `/get_metadata` is larger than `list_functions` — that
  gap is EXTERNAL imports, not missing functions.** Do not go hunting for
  "hidden" functions over it:

  ```text
  hello  (dynamic ELF): Function Count 32, list_functions 23  -> 9 = the 9 EXTERNAL imports
  chall  (static ELF):  Function Count 2417, list_functions 2417 -> no externals, no gap
  ```

  Cross-check with `list_imports` (entries read `EXTERNAL:0000000N`) before
  concluding anything is being hidden from you.
- **`program=` only works as a query parameter — in a JSON body it is silently
  ignored.** This one analyzes the *wrong binary without telling you*:

  ```bash
  curl -X POST -H 'Content-Type: application/json' -d '{"program":"chall"}' \
       :8089/run_analysis          # -> {"success":true,...,"program":"hello"}   ← WRONG TARGET
  curl -X POST ":8089/run_analysis?program=chall"
                                   # -> {"success":true,"total_functions":2417,"program":"chall"}
  ```

  Note the inversion against `/load_program`, which *requires* a JSON body for
  `file`. The API is inconsistent, so **always read the `"program"` field in the
  response** to confirm which binary you actually touched.
- **The MCP tool schema and the raw HTTP endpoint do not always agree — trust the
  MCP side.** `disassemble_bytes` advertises `start_address` (required) via MCP,
  yet the HTTP endpoint rejects `?start_address=...` with
  `start_address parameter required`. Through the MCP client the *same* arguments
  work and return structured JSON:

  ```text
  disassemble_bytes program="hello" start_address="0x001011a9" length=48
  # -> {"success":true,"bytes_disassembled":48,"instructions":[
  #      {"address":"001011a9","mnemonic":"ENDBR64",...}, ...],"truncated":false}
  ```

  So curl is fine for triage, but when an endpoint argues about a parameter that
  the schema clearly declares, go through MCP before assuming the tool is broken.
- **`search_functions` matches substrings, and the decoy sorts first.**
  `name_pattern="main"` returns `__libc_start_main @ 00105000` *before*
  `main @ 001011a9`. Take the first hit and you decompile a PLT stub —
  `void __libc_start_main(void) { halt_baddata(); }` — which looks like a broken
  decompiler rather than your own mistake. **Anchor on the exact name** when you
  know it.
- **MinGW/PE prefixes symbols with `_`** — the mirror image of the above: grepping
  for `\bmain\b` *misses* `_main at 00401460`. So match loosely to find
  candidates, then pick the exact symbol deliberately.

### The decompiler has a size wall — check function size before calling it

`decompile_function` returns
`{"error":"Decompilation did not complete. Reason: Exception while decompiling
<addr>: process: timeout"}` on large functions. Ghidra decompiles a **whole
function at once** (SSA construction, data-flow, type propagation, control-flow
structuring), and cost grows super-linearly with size — a single CTF binary here
had a `main` whose body was `00401110 - 004092db`, i.e. **33 KB ≈ 8,300 AArch64
instructions**, and it blew past the default timeout.

Check the size *before* you spend the call:

```text
get_function_by_address address=0x00401110
# -> Body: 00401110 - 004092db      ← 0x81CB bytes; do not expect a fast decompile
```

Statically-linked, stripped, and heavily-inlined binaries produce these routinely.
Do **not** assume it is a Ghidra boundary error and try to "split" the function
before checking — verify first, because it is often a genuinely huge function
(here it ended with a real `ret`, with the next prologue immediately after).

Three ways out, cheapest first:

1. **Read only the window you need.** The interesting code is usually right
   around a string xref. `get_xrefs_to` gives the exact address; disassemble a
   few hundred bytes around it instead of decompiling 33 KB.
2. **Raise `timeout`** (`decompile_function(address, program, timeout)`) and run
   it in the background — this *does* work: `timeout=1200` on that 33 KB function
   completed and returned **~1 MB of C**. Budget 10-20 minutes and do not block
   the session on it. Expect a wall of `undefined1 auVar[16]` SIMD temporaries
   from fully-unrolled inlined crypto, which is often less readable than the
   assembly for the few hundred bytes you actually care about.
3. **CLI fallback for one window** — `radare2` (`r2 -q -c "s <addr>; pd 50" bin`)
   is instant. Note plain `objdump` on a distro host often fails on cross-arch
   targets (`can't disassemble for architecture UNKNOWN!` on AArch64); `r2`
   handles them without extra binutils packages.

### The big one: default analysis silently drops call arguments

On a 32-bit PE the out-of-the-box analyzer set decompiles to argument-less
calls — every string constant, *including a flag*, disappears:

```c
___main();  puts();  printf();  scanf();  printf();   // ← useless
```

Two analyzers are off by default (`GET /list_analyzers` to confirm):
`Stack.Create Param Variables` and
`WindowsPE x86 Propagate External Parameters`. Turn them on and re-analyze:

```bash
for a in "WindowsPE x86 Propagate External Parameters" "Stack.Create Param Variables"; do
  curl -s -X POST --data-urlencode "name=$a" --data-urlencode "enabled=true" \
       http://127.0.0.1:8089/configure_analyzer
done
curl -s -X POST http://127.0.0.1:8089/run_analysis
```

```c
puts("Hello, World!");                    // ← same function, after the fix
printf("Input: ");
scanf(&DAT_0040507a,local_14);
printf("You entered: %d\n",local_14[0]);
```

**Do this before concluding a binary has no interesting strings.** An
argument-less decompile is not evidence of an empty program — it is a
misconfigured analyzer, and it will hide the flag from you.

**If the headless server is unavailable**, fall back to `analyzeHeadless` with a post-script
for bulk decompilation (import + full analysis of a small PE took ~13s), or to
`objdump -d` / `radare2` for a single function — both beat waiting on a GUI.

**No Burp conflict here.** [ctf-web](../ctf-web/tools-mcp-burp.md) puts the Burp proxy
on 8080; this server uses 8089, so a web and a reversing challenge can run in the
same session. Change the GUI plugin's port under *CodeBrowser > Edit > Tool
Options > GhidraMCP HTTP Server* and set `GHIDRA_MCP_URL` to match if you ever do
need to move it.

**Core tools** (222 exposed with `--no-lazy`; these are the ones that carry a
challenge):

- Recon: `list_functions`, `list_methods`, `list_classes`, `list_imports`, `list_exports`, `list_segments`, `list_strings`, `list_data_items`, `list_namespaces`, `get_metadata`, `get_current_program_info`
- Search: `search_functions` (**`name_pattern`**, `offset`, `limit`), `search_functions_enhanced`, `search_byte_patterns`, `find_similar_functions`
- Analysis: `decompile_function`, `batch_decompile`, `force_decompile`, `disassemble_function`, `get_function_by_address`
- Xrefs: `get_xrefs_to`, `get_xrefs_from`, `get_function_xrefs`
- Annotation: `rename_function`, `rename_function_by_address`, `rename_variable`, `rename_data`, `set_decompiler_comment`, `set_disassembly_comment`, `set_function_prototype`, `set_local_variable_type`
- Lifecycle: `load_program`, `run_analysis`, `configure_analyzer`, `list_analyzers`

**Everything targets an address, not a name.** `decompile_function` is
`decompile_function(address, program, timeout)` with **`address` required** —
there is no name form, and `?name=main` / `?function=main` all return
`{"error":"Address or function name is required"}`. Resolve name → address first:

```text
search_functions name_pattern="main" limit=20      # NOT query=/name= — the param is name_pattern
# -> main at 001011a9
decompile_function address="0x001011a9"
```

Read the schema rather than guessing parameter names — this server rejects the
obvious ones (`query`, `name`, `term`, `q` all fail on `search_functions`).

**Four tool names from older GhidraMCP builds no longer exist**, and calling them
just wastes turns: `decompile_function_by_address` (folded into
`decompile_function`), `search_functions_by_name` (now `search_functions`), and
`get_current_function` / `get_current_address` (there is no GUI cursor in
headless — use `get_current_program_info`).

**Pagination is per-tool, not universal.** `list_strings(offset, limit, filter,
program)` pages and filters; `list_functions(program)` does neither (see the
traps above). Check the schema before assuming a list is complete, and prefer
`list_strings filter=` over dumping everything.

**Fastest path to a flag-checker:**

```text
run_analysis                        # MUST run first — a fresh load has 0 functions
list_strings filter="flag"          # ← START HERE: filter is server-side, one call
list_strings filter="Correct"       # success/failure messages are the usual anchor
get_xrefs_to address=<string_addr>  # who reads that string -> the validator
decompile_function address=<caller_addr>      # pseudo-C first (golden rule)
search_functions name_pattern="check" limit=50  # if strings gave nothing; note: name_pattern
decompile_function address=<candidate>
rename_function FUN_00101xxx validate_flag
set_decompiler_comment <addr> "input[i] ^ 0x2a compared here"
```

**Key insight:** the `filter` argument on `list_strings` is the single
highest-leverage call in the Ghidra toolset and the one most often missed — it
does the `strings | grep` step server-side, and the resulting address feeds
straight into `get_xrefs_to` to land on the flag checker in two calls. Reach for
the string→xref→decompile chain before enumerating functions. Beyond that,
Ghidra MCP gives the same agent-driven workflow as IDA MCP for free, and Ghidra's
decompiler occasionally reads a construct more clearly than Hex-Rays (and vice
versa) — if one MCP server produces confusing pseudocode, cross-check with the
other, mirroring the dogbolt.org approach in
[tools.md](tools.md#decompiler-comparison-with-dogboltorg).
