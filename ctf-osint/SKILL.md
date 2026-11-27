---
name: ctf-osint
description: Provides open source intelligence techniques for CTF challenges. Use when gathering information from public sources, social media, geolocation, DNS records, username enumeration, reverse image search, Google dorking, Wayback Machine, Tor relays, FEC filings, or identifying unknown data like hashes and coordinates.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for OSINT lookups.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF OSINT

Index for OSINT CTF challenges. Match what you observe to a row and read that file; the techniques live in the supporting files.

## When to Pivot

- If you already have the files or packets locally and now need extraction or carving, switch to `/ctf-forensics`.
- If the task becomes active exploitation of a live HTTP service, switch to `/ctf-web`.
- If you uncover malware samples, beacons, or suspicious binaries during attribution, switch to `/ctf-malware`.

## Rules

- Never trust port numbers alone -- always fingerprint the service.
- Wayback CDX, syndication API, memory.lol for historical data (Nitter is dead — do not use).
- Always check TXT, CNAME, MX for CTF domains.

## Observed Condition → File to Read

| Observed condition | Read |
|--------------------|------|
| Twitter/X account: numeric User ID, renamed handle, Snowflake tweet ID, deleted or historical tweets | [social-media.md](social-media.md) |
| Tumblr blog (`x-tumblr-user` header, post JSON, avatars) | [social-media.md](social-media.md) |
| Username to enumerate across sites (namechk, whatsmyname, Osint Industries); platform false positives; postal codes in usernames | [social-media.md](social-media.md) |
| BlueSky posts or accounts (public API, no auth needed) | [social-media.md](social-media.md#unicode-homoglyph-steganography-on-bluesky-metactf-2026) |
| Social media text with visually-identical Unicode characters from different blocks (Cyrillic, Greek, Math) | [social-media.md](social-media.md#unicode-homoglyph-steganography-on-bluesky-metactf-2026) |
| Discord IDs or servers; Strava fitness routes; chain across several platforms | [social-media.md](social-media.md) |
| Username on gaming platforms (Steam, Xbox, PSN, MMOs) | [social-media.md](social-media.md#gaming-platform-osint--mmo-character-lookup-csaw-ctf-2016) |
| Photo to identify: reverse image search (Google Lens, TinEye, Yandex, Baidu for China), cropped region search | [geolocation-and-media.md](geolocation-and-media.md) |
| Mirrored or reflected text in the image (water, glass) | [geolocation-and-media.md](geolocation-and-media.md) |
| Photo to geolocate: railroad signs, infrastructure maps, road signs, architecture, named businesses | [geolocation-and-media.md](geolocation-and-media.md) |
| Image is a crop of a Street View photo; What3Words; Google Maps crowd-sourced photos; Overpass Turbo spatial queries | [geolocation-and-media.md](geolocation-and-media.md) |
| Grid string like "4V FH 246 677" (MGRS) | [geolocation-and-media.md](geolocation-and-media.md) |
| Code of the form `XXXX+XXX` using chars `23456789CFGHJMPQRVWX` (Google Plus Code) | [geolocation-and-media.md](geolocation-and-media.md) |
| EXIF/metadata, hardware identification, newspaper archives, IP address to locate | [geolocation-and-media.md](geolocation-and-media.md) |
| Several images of music-related landmarks | [geolocation-and-media.md](geolocation-and-media.md) |
| Google dorking; Google Image results need filtering (TBS filters) | [web-and-dns.md](web-and-dns.md) |
| Google Docs/Sheets link | [web-and-dns.md](web-and-dns.md) |
| Domain to investigate: DNS TXT, zone transfers, Wayback Machine, WHOIS (reverse, historical, IP/ASN) | [web-and-dns.md](web-and-dns.md) |
| A lookup service fails or returns nothing in 2026 (X API, Wayback snapshots of news sites, GeoSpy) | [web-and-dns.md](web-and-dns.md#service-status-changes-2026) |
| 40 hex chars (SHA-1, Tor fingerprint); Tor relay | [web-and-dns.md](web-and-dns.md) |
| GitHub repository (issue comments, PR reviews, commit messages, wiki edits) | [web-and-dns.md](web-and-dns.md) |
| Telegram bot reference | [web-and-dns.md](web-and-dns.md) |
| FEC committee or political donation trail | [web-and-dns.md](web-and-dns.md) |
| Standard service port (22/SSH, 80/HTTP) that may run a fake service | [web-and-dns.md](web-and-dns.md#fake-service-banner-detection-via-fingerprinting-metactf-flash-2026) |
| SSH host key fingerprint to look up on Shodan | [web-and-dns.md](web-and-dns.md#shodan-ssh-fingerprint-lookup-ekoparty-ctf-2016) |
| Page is JS-rendered, needs screenshots, or an interactive reverse-image / map / Street View flow (Playwright MCP) | [tools-mcp.md](tools-mcp.md) |
