# ctf-skills (diet fork)

[Agent Skills](https://agentskills.io) for solving CTF challenges — binary pwn, reverse engineering, crypto, web, forensics, OSINT, malware, AI/ML and misc.

This is a personal, trimmed-down fork of [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills) by [Lukasz Jagiello](https://lukasz.jagiello.org). All technique content comes from the original project; this fork only removes, moves and re-indexes it so that a solver agent reads less per challenge.

## What is different from upstream

The skills here are meant for solver agents (Claude Code, Codex) that are started once per challenge by a separate tool. That tool collects and assigns challenges, picks the model, and handles the platform; the solver never touches the challenge site and never submits flags. Tools are preinstalled.

- **`SKILL.md` is an index.** Each category skill keeps its frontmatter, its `When to Pivot` rules, a few behavioural rules, and one table of *observed condition → file to read*. Technique one-liners, per-file keyword lists and quick-start command blocks are gone. Every body is 150 lines or less.
- **ctf-pwn, ctf-reverse, ctf-crypto, ctf-web, ctf-forensics and ctf-misc were classified section by section.** Textbook concepts and basic tool usage were moved out. Challenge writeups were reduced to their heading plus the one reusable sentence and any version-, offset- or struct-specific facts. Material from 2024 onwards and version-dependent facts stayed whole. No reference file in these six skills is longer than 400 lines.
- **Out-of-scope pieces were removed**: the writeup-search skill (`ctf-similar-search`), CTFd/Playwright platform driving and writeup generation as steps of `solve-challenge`, and the per-skill `Prerequisites` sections were deleted; the model/effort routing reference, the CTFd API notes and the 43 pwnable.tw writeups were moved to `archive/`. `WebFetch` and `WebSearch` are pre-approved only in `ctf-osint`.
- **Technique text was not rewritten.** In the reference files, kept lines are byte-identical to upstream; only the `SKILL.md` index tables are new wording. Everything that was taken out by judgement is in [`archive/`](archive/), under the same file name, so it can be put back.
- **No CI.** The GitHub Actions workflows were removed; run the tests locally (see below).
- **Additions after the diet are held to the same test.** New material goes in only if a current model answers the underlying facts wrongly without it, and each added section names its source. So far, pwn: glibc 2.42 / 2.43 allocator changes, House of Apple 2 on 2.42 / 2.43, three kernel notes (SLUB sheaves in 6.18+, invalid `kfree` to page UAF, slab page slack). Web: php2shell (CVE-2026-109618/109619) and two Next.js / React CVEs from 2026. Crypto: Stern's attack on truncated multiplicative LCGs, MIDHNP, SageMath `random_element()` version difference. Reverse: Python 3.13 / 3.14 decompiler status. AI/ML: CVE-2026-24747. Forensics: Windows 11 24H2 `RDMP` crash dumps, macOS 26 `App.MenuItem`. OSINT: 2026 service status changes. Misc: a format-template oracle.

Total skill markdown went from about 3.6 MB to 1.5 MB (ctf-pwn 1,107 KB → 264 KB, ctf-reverse 510 KB → 234 KB, ctf-crypto 584 KB → 241 KB, ctf-web 557 KB → 302 KB, ctf-forensics 341 KB → 179 KB, ctf-misc 261 KB → 121 KB). ctf-ai-ml, ctf-osint and ctf-malware only had their `SKILL.md` re-indexed; their reference files are unchanged. [`DIET_REPORT.md`](DIET_REPORT.md) (pwn, reverse) and [`DIET_REPORT_2.md`](DIET_REPORT_2.md) (crypto, web, forensics, misc), both in Korean, list every moved section with the reason.

## Installation

Install from this fork, not from upstream:

```bash
npx skills add Hyunsoo-ds/ctf-skills
```

Or copy the skill directories by hand. A skill is any top-level directory that contains a `SKILL.md`; `archive/`, `evals/`, `tests/` and `scripts/` are not skills and should not be copied.

```bash
git clone https://github.com/Hyunsoo-ds/ctf-skills.git
cd ctf-skills

# Claude Code, per user
DEST=~/.claude/skills
# Codex, per user: DEST=~/.codex/skills    per project: DEST=<project>/.agents/skills

mkdir -p "$DEST"
for d in */; do
  [ -f "${d}SKILL.md" ] && cp -r "${d%/}" "$DEST/"
done
```

## Tool setup

The skills assume the CTF tooling is already installed. To prepare a machine, use the installer that came with upstream; the full package lists (with pinned versions) live in [scripts/install_ctf_tools.sh](scripts/install_ctf_tools.sh).

```bash
bash scripts/install_ctf_tools.sh all              # everything
bash scripts/install_ctf_tools.sh --dry-run all    # preview, skips what is already present
bash scripts/install_ctf_tools.sh --verify         # report what is installed
bash scripts/install_ctf_tools.sh --only pwn,reverse all   # only some skill categories
```

Single backends can be run on their own: `python`, `apt`, `brew`, `gems`, `go`, `pat`, `manual`. Use `--force` to reinstall. Logs go to `~/.ctf-tools/`.

The `pat` mode shallow-clones [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) into `~/.ctf-tools/PayloadsAllTheThings` and links it at `ctf-web/payloads/PayloadsAllTheThings` (gitignored). `ctf-web/pat-reference.md` is the index into it.

## Skills

| Skill | Reference files | Size | Covers |
|-------|----------------:|-----:|--------|
| **ctf-pwn** | 24 | 264 KB | Stack and heap exploitation, FSOP (House of Apple 2, older `_IO_FILE` targets), tcache/largebin on recent glibc, ROP and shellcode under constraints, seccomp bypass, format strings, VM/interpreter/JIT bugs, sandbox escape, Linux kernel (heap spray structures, mitigation bypass, eBPF, io_uring), Windows, WinDbg/IDA/Ghidra MCP. Five runnable pwntools templates in `ctf-pwn/scripts/`. |
| **ctf-reverse** | 26 | 234 KB | Tool pitfalls (radare2/r2pipe, Unicorn, Frida, angr, Qiling), IDA/Ghidra/JADX MCP, anti-analysis, custom VMs, CTF reversing patterns, language- and platform-specific targets (Python bytecode, Go, Rust, Android, firmware, game engines), MBA simplification. |
| **ctf-crypto** | 21 | 241 KB | RSA, ECC, DH, lattices and LWE, block and stream cipher attacks, hashes and MACs, PRNGs, ZKP, post-quantum, classic and exotic schemes. |
| **ctf-web** | 27 | 302 KB | SQLi, SSTI, SSRF, XXE, deserialization, upload-to-RCE, XSS and CSP bypass, auth/JWT/OAuth/SAML, prototype pollution, Web3, CVE playbooks, Playwright and Burp MCP, a `requests` fuzzing toolkit, PayloadsAllTheThings index. |
| **ctf-forensics** | 14 | 179 KB | Disk and memory images, filesystems and recovery, Windows and Linux artifacts, PCAP analysis, USB/HID captures, steganography (image, audio, video), hardware signals, 3D printing. |
| **ctf-misc** | 14 | 121 KB | Python and bash jails, encodings and QR codes, audio, RF/SDR, DNS tricks, game and VM puzzles, Linux privilege escalation, notes for one-off puzzle types. |
| **ctf-ai-ml** | 3 | 68 KB | Model weight attacks, adversarial examples, LLM prompt injection and jailbreaks. |
| **ctf-osint** | 4 | 61 KB | Social media, geolocation and imagery, web and DNS recon, Playwright MCP. |
| **ctf-malware** | 4 | 42 KB | Obfuscated scripts, C2 protocols and traffic decryption, PE and .NET, MCP-assisted unpacking. |
| **solve-challenge** | 0 | 7 KB | Dispatcher: recon, categorise, invoke the category skill, pivot when stuck, validate flag candidates. |
| **ctf-writeup** | 0 | 5 KB | Submission-style writeup template. User-invoked only (`disable-model-invocation: true`). |

Each category `SKILL.md` ends with the table that decides what to read next, for example in `ctf-pwn`:

```text
glibc 2.34+ (no hooks), heap primitive, need FSOP: House of Apple 2   -> heap-fsop.md
Seccomp filter: exact syscall-number match (x32 ABI), no arch check   -> rop-advanced.md
Kernel subsystem or driver bug: eBPF verifier, io_uring PBUF_RING     -> kernel-subsystems.md
```

## Usage

Category skills load from context when the category is clear. When it is not, start with the dispatcher:

```text
/solve-challenge <challenge description or files>
```

## Repository layout

| Path | What it is |
|------|------------|
| `ctf-*/`, `solve-challenge/` | The skills. `SKILL.md` is the index, the other `*.md` files are references. |
| `archive/<skill>/` | Text taken out of the skills: removed sections per file, the pre-index `SKILL.md` of every category skill (`SKILL.pre-index.md`), the pwnable.tw writeups, and the difficulty-routing reference. Not read by agents, tests or evals. |
| `DIET_REPORT.md`, `DIET_REPORT_2.md` | What was moved, why, what was kept as a hard call, and what was not verified. |
| `scripts/` | Tool installer, skill security auditor, crypto example checker. |
| `tests/` | Structure checks: frontmatter, links and anchors, every reference file listed in its `SKILL.md`, eval coverage, snippet tests. |
| `evals/` | promptfoo suites (routing, rule-following, solve). Running them calls a model and costs money. |

## Development

```bash
pip install pytest
python -m pytest tests/ -v          # free, run after every change to a skill

cd evals && npm ci && npm run validate   # free: schema-check the eval configs
```

`npm run eval:*` in `evals/` runs agents against a model and is billed; see [evals/README.md](evals/README.md). See [CONTRIBUTING.md](CONTRIBUTING.md) for the file conventions.

To restore a section, copy its block from `archive/<skill>/<file>` (each block starts with a `<!-- diet: ... -->` comment naming the original line range) back into the live file, then run the tests. To take something from upstream, compare against [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills); this fork diverged from upstream at commit `20d182d`.

## Credits

Created by [Lukasz Jagiello](https://lukasz.jagiello.org) as [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills). Write-up: [lukasz.jagiello.org/projects/ctf-skills](https://lukasz.jagiello.org/projects/ctf-skills). If these skills save you time, consider [sponsoring the original author](https://github.com/sponsors/ljagiello).

## License

MIT, same as upstream. See [LICENSE](LICENSE).
