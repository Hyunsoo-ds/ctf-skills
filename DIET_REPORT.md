# DIET_REPORT

Work log for the `diet` branch. This file is filled in step by step; the
final sections are written in step 6.

## Step 1 — Baseline (before)

Measured on 2026-11-27 at `main` = `20d182d`, before any change.

Test baseline, run as `python -m pytest tests/ -v` (Python 3.12.3, pytest 9.2.0
in a throwaway venv outside the repo, because the system `python3` has no
pytest and there is no `python` binary on this machine):

```text
99 passed, 19 skipped, 1892 subtests passed
```

The 19 skips are optional-dependency skips that already exist on `main`
(sympy/gmpy2/fpylll/galois for 16 crypto snippets, pwntools, r2 + cc, aiohttp).

Size = bytes of all `*.md` files under the skill directory. Body lines =
`SKILL.md` lines after the closing `---` of the frontmatter.

| Skill | `.md` bytes | KB | `.md` files | SKILL.md lines | SKILL.md body lines |
|-------|------------:|---:|------------:|---------------:|--------------------:|
| ctf-pwn | 1,133,790 | 1,107 | 66 | 228 | 218 |
| ctf-reverse | 522,082 | 510 | 23 | 197 | 187 |
| ctf-crypto | 597,629 | 584 | 20 | 333 | 323 |
| ctf-web | 570,227 | 557 | 24 | 245 | 235 |
| ctf-forensics | 349,444 | 341 | 15 | 380 | 370 |
| ctf-misc | 267,728 | 261 | 14 | 514 | 504 |
| ctf-ai-ml | 71,944 | 70 | 4 | 118 | 108 |
| ctf-osint | 66,482 | 65 | 5 | 199 | 189 |
| ctf-malware | 46,780 | 46 | 5 | 183 | 173 |
| solve-challenge | 18,841 | 18 | 2 | 230 | 219 |
| ctf-similar-search | 6,456 | 6 | 1 | 175 | 164 |
| ctf-writeup | 4,823 | 5 | 1 | 140 | 129 |
| **Total** | **3,656,226** | **3,571** | **180** | | |
