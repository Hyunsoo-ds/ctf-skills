# Contributing to ctf-skills

This is a personal, trimmed fork of [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills); contributions of new techniques belong upstream. This guide records the conventions this fork follows, so that additions keep the skills small: how to set up the environment, add techniques, and create new skill categories.

## Development Setup

### Prerequisites

- Python 3.12+
- Node.js (for markdownlint)
- [pre-commit](https://pre-commit.com/)

### Install pre-commit hooks

```bash
pip install pre-commit
pre-commit install
```

This installs hooks that run automatically on every commit:

- **trailing-whitespace** and **end-of-file-fixer** — basic formatting
- **check-yaml** — validates YAML files
- **check-added-large-files** — prevents accidental binary commits
- **ruff** — Python linter and formatter (for files in `scripts/`)
- **shellcheck** — static analysis for shell scripts
- **markdownlint-cli2** — Markdown linter (all `.md` files)

### Install test dependencies

```bash
pip install pytest
```

## Adding Techniques to an Existing Skill

This is the most common contribution. Each skill category (e.g., `ctf-web`, `ctf-crypto`) has a `SKILL.md` and one or more supporting technique files.

### 1. Choose the right file

Look at the existing technique files in the skill directory. For example, `ctf-web/` has files like `sql-injection.md`, `server-side.md`, `client-side.md`, etc. Add your technique to the file that best matches its topic. If no file fits, you can create a new one.

### 2. Follow the technique format

Technique files use this structure:

````markdown
## Technique Name (Optional CTF/Year Attribution)

Brief description of when and why to use this technique.

```language
# Working payload or code example
# Use realistic but safe placeholder targets (example.com, attacker.com)
```

**Key insight:** One or two sentences explaining the core idea.
````

Conventions:

- Start each technique with an h2 (`##`) heading
- Include working code examples in fenced code blocks with a language tag
- Use placeholder hostnames (`example.com`, `attacker.com`) — never real infrastructure
- Attribute the source CTF/competition in the heading when known
- Keep explanations concise — this is a quick reference, not a tutorial

### 3. Update the SKILL.md

In this fork `SKILL.md` is an index, not a summary. Do not add a one-liner per technique.

- If the technique fits an existing row of the **Observed Condition → File to Read** table, leave `SKILL.md` alone or extend that row's condition with what the solver would actually observe (protection, version, primitive)
- If you created a new technique file, add a row for it; `tests/test_cross_references.py` fails when a reference file is not named in its `SKILL.md`
- Keep the `SKILL.md` body at 150 lines or less and each reference file at 400 lines or less; split by topic when a file grows past that
- Before adding, apply the same test the diet used: if a current model can write the section correctly without the file, it does not belong here. Keep version boundaries, offsets, struct fields, constrained gadgets, non-default flags and known pitfalls

### 4. Update the README table

Update the skill's row in `README.md` if you added or removed a reference file (file count and size).

### PayloadsAllTheThings — external bulk payloads (ctf-web)

Bulk web payloads live externally in [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — on-demand clone, gitignored at `ctf-web/payloads/` and `~/.ctf-tools/PayloadsAllTheThings` (installed via `bash scripts/install_ctf_tools.sh pat`, included in `all`). Don't copy bulk wordlists into technique files. Instead, add a reference to `ctf-web/pat-reference.md` and include at most 2–3 exemplar payloads inline with attribution. The installer and `ctf-web` skill handle lazy cloning when the payloads dir is missing.

## Creating a New Skill Category

A new skill category is a directory at the repo root containing at minimum a `SKILL.md` file.

The `SKILL.md` must have YAML frontmatter with these required fields:

```yaml
---
name: ctf-newcategory
description: >-
  Provides [category] techniques for CTF challenges. Use when [trigger conditions].
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
---
```

Frontmatter rules enforced by tests:

| Field | Requirement |
|-------|-------------|
| `name` | Must exactly match the directory name |
| `description` | Must be longer than 20 characters; must start with a third-person verb (e.g., "Provides...", "Solves...") |
| `license` | Must be `MIT` |
| `compatibility` | Required, free-form string |
| `allowed-tools` | Space-separated list; valid values: `Bash`, `Read`, `Write`, `Edit`, `Glob`, `Grep`, `Task`, `WebFetch`, `WebSearch`, `Skill` |
| `metadata.user-invocable` | Must be `"true"` or `"false"` |
| `metadata.argument-hint` | Required if `user-invocable` is `"true"` |

## Running Tests Locally

Run tests with Python 3.12 or newer. There is no CI in this fork, so the local run is the only check.

```bash
# Run all tests
python -m pytest tests/ -v

# Run just the frontmatter validation
python -m pytest tests/test_skill_frontmatter.py -v

# Crypto snippet vectors (pure-Python, Sage fallbacks collapsed)
python -m pytest tests/test_crypto_snippets.py -v

# Verify all ctf-crypto python code blocks compile / syntax-check
python scripts/verify_crypto_examples.py

# Run the security auditor on a specific skill
python3 scripts/skill_security_auditor.py ctf-web --strict --json
```

Local scratch (one-off experiments, ad-hoc scripts) should not be committed. Keep the tree clean of `.venv/`/`venv/` and stray debug files.

### Running pre-commit checks manually

```bash
pre-commit run --all-files
```

## Code Quality Standards

- **Markdown** — Linted by markdownlint-cli2 (relaxed rules in `.markdownlint-cli2.yaml` for CTF content)
- **Python/Shell** — `scripts/` checked by ruff and shellcheck
- **Security** — Run `python3 scripts/skill_security_auditor.py <skill> --strict` on a skill you changed. Use `<!-- audit-ok -->` to suppress intentional attack documentation.
- **Links** — `tests/test_cross_references.py` checks local links and anchors. External URLs are not checked automatically.

## Before Committing

### Checks to run

1. Run `pre-commit run --all-files` and fix any issues
2. Run `python -m pytest tests/ -v` and ensure all tests pass
3. If you added a new skill, verify `name` in frontmatter matches the directory name

### What to look for

- Working code examples with placeholder hostnames (no real credentials or live infrastructure)
- Correct categorization in the right skill and file
- Frontmatter validity and security audit passing
- SKILL.md and README updated to reflect changes
- Source CTF/competition attributed in technique headings when known

## Responsible Use

This repository documents offensive security techniques for **authorized CTF competitions, security research, and education only**. All contributors must adhere to the responsible use policy in [SECURITY.md](SECURITY.md). Never include real credentials, PII, or links to live malicious infrastructure.
