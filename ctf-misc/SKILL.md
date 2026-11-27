---
name: ctf-misc
description: Provides miscellaneous CTF challenge techniques for problems that do not cleanly fit the main categories. Use for encoding puzzles, pyjails, bash jails, RF/SDR, DNS oddities, unicode tricks, esoteric languages, QR or audio puzzles, constraint solving, game theory, unusual sandbox escapes, and hybrid logic puzzles. Prefer a more specific skill first when the challenge is mainly web, pwn, reverse, forensics, malware, OSINT, or crypto. Treat this as the fallback skill for genuine cross-category or edge-case challenges, not the default starting point.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch Skill
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Miscellaneous

Index for miscellaneous CTF challenges. Match what you observe to a row and read that file; the techniques and code live in the supporting files.

## When to Pivot

- If the puzzle is actually centered on cryptography or number theory, switch to `/ctf-crypto`.
- If the challenge is a real binary exploit instead of a jail, toy VM, or encoding problem, switch to `/ctf-pwn` or `/ctf-reverse`.
- If the input is mostly files, images, audio, or packet captures that need recovery work first, switch to `/ctf-forensics`.
- For ML/AI techniques (model attacks, adversarial examples, LLM jailbreaking), see `/ctf-ai-ml`.
- If the NodeJS sandbox uses **vm2** (`npm ls vm2`), check for **CVE-2023-37466** via `Promise[@@species]` with `nesting:true` — the exception handler escapes the context; see `ctf-web/js-sandbox` for the full exploit chain. In misc challenges with bundled JS, always run `npm ls vm2` to detect vulnerable vm2 before trying other escapes.

## Observed Condition → File to Read

| Observed condition | Read |
|--------------------|------|
| Python jail / sandbox: restricted builtins, blocked characters, audit hooks, length limits | [pyjails.md](pyjails.md) |
| Python jail exposing an oracle (`L()` = length, `Q(i,x)` = compare, `S(guess)` = submit) | [pyjails.md](pyjails.md) |
| Jail with no calls, no quotes; `+` blocked; only 2 characters (`1` and `+`) allowed; input must be a quine | [pyjails.md](pyjails.md) |
| Input used only as a `str.format` template on the flag, no output visible | [pyjails.md](pyjails.md#format-template-only-jail-with-no-output-address-and-width-oracles-jailctf-2026) |
| Config values rendered through an f-string | [pyjails.md](pyjails.md#python-f-string-config-injection-via-stored-eval-inshack-2018) |
| Bash jail / restricted shell (rbash, restricted character set, echo-only, closed stdout) | [bashjails.md](bashjails.md) |
| Restricted shell without cat/less/head | [bashjails.md](bashjails.md#histfile-trick-for-restricted-shell-file-reads-bctf-2016) |
| Unknown encoding by charset (Base64 `A-Za-z0-9+/=`, Base32 `A-Z2-7=`, hex); QR code to repair or reassemble; esolang; multi-layer or multi-stage URL encoding | [encodings.md](encodings.md) |
| Text "turned to Japanese" (UTF-16 endianness mismatch); BCD | [encodings.md](encodings.md) |
| Verilog/HDL; Gray code; RTF custom tags; SMS PDU; UTF-9; pixels as binary | [encodings-advanced.md](encodings-advanced.md) |
| Hexagonal 2D barcode with bullseye center (MaxiCode) | [encodings-advanced.md](encodings-advanced.md#maxicode-2d-barcode-decoding-csaw-ctf-2016) |
| Text made of `KEK`, `TOP`, `!` | [encodings-advanced.md](encodings-advanced.md#topkek-binary-encoding-hack-the-vote-2016) |
| 4 QR codes encoding 16x16 hex Sudoku quadrants | [encodings-advanced.md](encodings-advanced.md#hexadecimal-sudoku--qr-assembly-bsidessf-2026) |
| Phone keypad tones (DTMF) that decode to digits | [encodings-advanced.md](encodings-advanced.md#dtmf-audio-with-multi-tap-phone-keypad-decoding-h4ckc0n-2017) |
| Music where note pairs may encode nibbles | [encodings-advanced.md](encodings-advanced.md#music-note-interval-steganography-defcamp-2017) |
| WAV with Morse beeps on one channel; spectrogram; SSTV | [audio.md](audio.md#morse-code-in-audio-channel) |
| IQ samples (cf32, cs16, cu8); QAM-16; constellation shows circles or spirals | [rf-sdr.md](rf-sdr.md) |
| DNS server as the target: ECS subnet-dependent answers, DNSSEC NSEC, AXFR blocked, rebinding, tunneling | [dns.md](dns.md) |
| WASM game to patch; Roblox place file; PyInstaller bundle; marshal code; Python env var RCE; K8s service account; floating-point precision; custom assembly language | [games-and-vms.md](games-and-vms.md) |
| Validation as a network of boolean gates (AND/OR/XOR/NOT) over input bits; YARA rules or type systems as constraints | [games-and-vms.md](games-and-vms.md#z3-sat-solving-for-boolean-logic-gate-networks-bsidessf-2026) |
| Lua sandbox filtering `load()`/`os.execute()` | [games-and-vms.md](games-and-vms.md#lua-sandbox-escape-via-function-name-injection-csaw-ctf-2016) |
| Guessing game with session cookies; Flask session cookie holding game state; WebSocket game; win condition checked by server time only | [games-and-vms-2.md](games-and-vms-2.md) |
| Need all k^n n-length strings in one input (De Bruijn); Brainfuck checker; WASM linear memory holding game state | [games-and-vms-2.md](games-and-vms-2.md) |
| Binary packed via memfd_create; multi-phase crypto game with HMAC commitment-reveal and GF(256) Nim; Python marshal code injection; Benford's Law check; nonogram; 100 prisoners | [games-and-vms-3.md](games-and-vms-3.md) |
| C jail allowing only emoji and punctuation | [games-and-vms-3.md](games-and-vms-3.md#c-code-jail-escape-via-emoji-identifiers-and-gadget-embedding-midnight-flag-2026) |
| Emulator whose `/load` replaces the ROM but preserves CPU state | [games-and-vms-3.md](games-and-vms-3.md#emulator-rom-switching-state-preservation-bsidessf-2026) |
| Exposed BuildKit gRPC daemon | [games-and-vms-3.md](games-and-vms-3.md#buildkit-daemon-exploitation-for-build-secrets-bsidessf-2026) |
| Inside a container: privileged, docker.sock, CAP_SYS_ADMIN | [games-and-vms-3.md](games-and-vms-3.md#docker-container-escape-techniques) |
| Custom ML-like language with a secrecy/taint system | [games-and-vms-3.md](games-and-vms-3.md#taint-analysis-bypass-in-custom-language-via-type-coercion-plaidctf-2018) |
| Shredded document strips to reassemble | [games-and-vms-3.md](games-and-vms-3.md#shredded-document-pixel-edge-reassembly-under-time-pressure-nuit-du-hack-ctf-2018) |
| Oracle returns edit distance between guess and secret | [games-and-vms-3.md](games-and-vms-3.md#levenshtein-distance-oracle-attack-sunshinectf-2016) |
| SECCOMP filter comparing a 64-bit fd argument | [games-and-vms-3.md](games-and-vms-3.md#seccomp-bypass-via-high-bit-file-descriptor-trick-33c3-ctf-2016) |
| `rvim` jail (`:version` shows `+python3`/`+lua`/`+ruby`) | [games-and-vms-3.md](games-and-vms-3.md#rvim-jail-escape-via-custom-vimrc-with-python3-execution-bkp-2017) |
| XSLT as a VM; JavaScript MAX_SAFE_INTEGER; comparison-only DSL; script-engine timeout errors; integer sequence to identify (OEIS); dynamic CAPTCHA; Brainfuck→Piet polyglot; bytebeat | [games-and-vms-4.md](games-and-vms-4.md) |
| Shell as low-privilege user: `sudo -l` shows a wildcard rule | [linux-privesc.md](linux-privesc.md#sudo-wildcard-parameter-injection-via-fnmatch-dump-htb) |
| Root monit script using `pgrep -lfa`; Apache `-d` override | [linux-privesc.md](linux-privesc.md#monit-confcheck-process-command-line-injection-zero-htb) |
| PostgreSQL access (`COPY ... TO PROGRAM`, `pg_read_file`, `pg_basebackup` archives) | [linux-privesc.md](linux-privesc.md#postgresql-copy-to-program-rce-slonik-htb) |
| Root cronjob copying directories | [linux-privesc.md](linux-privesc.md#backup-cronjob-suid-abuse-slonik-htb) |
| PaperCut Print Deploy; NFS share; SSH Unix socket tunneling; Squid proxy; Zabbix; WinSSHTerm | [linux-privesc.md](linux-privesc.md#papercut-print-deploy-privilege-escalation-bamboo-htb) |
| SUID binaries; user in the `docker` group; GECOS field, ACLs | [field-notes.md](field-notes.md) |
| Text longer in bytes than it looks; codepoints in `0xE0100-0xE01EF`, `0xFE00-0xFE0F`, or `0xE0000-0xE007F`; `%F3%A0%80` / `%F3%A0%81` in a URL | [field-notes.md](field-notes.md) |
| List of float32 numbers hiding bytes; CSV numeric values (48-126); characters shifted on a QWERTY layout; angular/geometric symbols (Pigpen); cipher to identify | [field-notes.md](field-notes.md) |
| MAC = `SHA-256(SECRET \|\| msg)`; hash constants `0x67452301`, `0x6a09e667`, `0xC6A4A7935BD1E995` | [field-notes.md](field-notes.md) |
| USB HID mouse traffic over an on-screen keyboard; video of a 3D printer; source code with a hidden command prefix; flags in Discord metadata | [field-notes.md](field-notes.md) |
| CTFd platform API (challenge listing, file download) | [ctfd-navigation.md](ctfd-navigation.md) |
