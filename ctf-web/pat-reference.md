# PayloadsAllTheThings Reference Index

> **Upstream:** [swisskyrepo/PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — MIT License, Copyright (c) 2019 Swissky.
> Exemplar payloads below are copied with attribution under MIT. Bulk payloads require a clone (see Installation).

**Pinned version:** `3ac2790` (master @ 2026-08-27) — update with `bash scripts/install_ctf_tools.sh pat --verify` or `git -C ~/.ctf-tools/PayloadsAllTheThings rev-parse --short HEAD`.
If the hash above is stale, the install script always fetches current `master`.

## Category map — local technique → PAT path

| Local technique file | PAT directory | PAT entry point |
|---|---|---|
| `sql-injection.md` — union, error, blind, time-based, auth bypass, filter bypass | `SQL Injection/` | `SQL Injection/README.md`, `SQL Injection/Intruder/` |
| `sql-injection.md` — MySQL / MSSQL / Postgres / SQLite / Oracle specifics | `SQL Injection/` | `SQL Injection/MySQL*.md`, `SQL Injection/PostgreSQL*.md` |
| `client-side.md` — XSS payloads, filter bypass, DOM XSS | `XSS Injection/` | `XSS Injection/README.md`, `XSS Injection/Intruder/xss-payload-list.txt` |
| `client-side-advanced.md` — CSP bypass, polyglot, mutation XSS | `XSS Injection/` | `XSS Injection/README.md` (CSP, WAF bypass sections) |
| `server-side.md` — SSTI (Jinja2, Twig, Smarty, Mako) | `Server Side Template Injection/` | `Server Side Template Injection/README.md` |
| `server-side*.md` — SSRF, Host header, DNS rebinding, cloud metadata | `Server Side Request Forgery/` | `Server Side Request Forgery/README.md` |
| `server-side.md` / `server-side-advanced.md` — LFI / RFI / `php://filter` | `File Inclusion/` | `File Inclusion/README.md` |
| `server-side-advanced.md` — Directory / path traversal, Nginx alias | `Directory Traversal/` | `Directory Traversal/README.md` |
| `server-side-exec.md` / `server-side-exec-2.md` — Command injection | `Command Injection/` | `Command Injection/README.md` |
| `server-side-advanced.md` / `server-side-exec*.md` — File upload, polyglot, extension bypass | `Upload Insecure Files/` | `Upload Insecure Files/README.md` |
| `server-side-2.md` — XXE (basic, OOB, DOCX) | `XXE Injection/` | `XXE Injection/README.md` |
| `server-side-2.md` — NoSQL injection, GraphQL, LDAP, XPATH | `NoSQL Injection/`, `LDAP Injection/`, `XPATH Injection/` | `NoSQL Injection/README.md`, `LDAP Injection/README.md`, `XPATH Injection/README.md` |
| `server-side-deser.md` — Java / PHP / Python deserialization | `Insecure Deserialization/` | `Insecure Deserialization/README.md` |
| `auth-and-access.md` / `auth-jwt.md` / `auth-infra.md` — JWT, OAuth, CORS, open redirect | `JSON Web Token/`, `Open Redirect/`, `CORS Misconfiguration/` | `JSON Web Token/README.md`, `Open Redirect/README.md` |
| `node-and-prototype.md` — Prototype pollution | `Prototype Pollution/` | `Prototype Pollution/README.md` |
| `field-notes.md` — quick-ref for all of the above | (all of the above) | `README.md` table of contents → per-folder README |

Grep tip: `grep -R "PayloadsAllTheThings" ctf-web/ --include="*.md"` and `Glob ctf-web/payloads/PayloadsAllTheThings/**/*.md` / `Grep <pattern> ctf-web/payloads/PayloadsAllTheThings`.

## Search recipes (bulk PAT)

PAT also ships `Intruder/` subfolders per category (Burp Intruder wordlists):

```bash
ls "ctf-web/payloads/PayloadsAllTheThings/XSS Injection/Intruder"
ls "ctf-web/payloads/PayloadsAllTheThings/SQL Injection/Intruder"
ls "ctf-web/payloads/PayloadsAllTheThings/Command Injection/Intruder"
ls "ctf-web/payloads/PayloadsAllTheThings/Directory Traversal/Intruder"
```

## Notes

- PAT directory names contain spaces (e.g., `XSS Injection`). Always quote paths in shell.
- PAT default branch is `master`. Shallow clone (`--depth 1`) is fast; full history is unnecessary.
- `PayloadsAllTheThings/.github/` and `Methodology and Resources/` are meta-docs, not payloads — skip when grepping.
- For CVEs that have dedicated PAT folders (e.g., `CVE Exploits/`), cross-check `ctf-web/cves.md` first.

## Usage from agent (lazy on-demand clone)

Minimal on-demand clone (required snippet):

```bash
PAT_DIR="ctf-web/payloads/PayloadsAllTheThings"
[ -d "$PAT_DIR/.git" ] || git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git "$PAT_DIR"
```
