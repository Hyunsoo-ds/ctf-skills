# CTF Forensics - Disk and Memory Analysis

## Table of Contents
- [Memory Forensics (Volatility 3)](#memory-forensics-volatility-3)
- [VMware Snapshot Forensics](#vmware-snapshot-forensics)
- [GIMP Raw Memory Dump Visual Inspection (INShAck 2018)](#gimp-raw-memory-dump-visual-inspection-inshack-2018)
- [Windows KAPE Triage Analysis (UTCTF 2026)](#windows-kape-triage-analysis-utctf-2026)
- [PowerShell Ransomware Analysis](#powershell-ransomware-analysis)
- [Android Forensics](#android-forensics)
- [Container Forensics (Docker)](#container-forensics-docker)
- [Cloud Storage Forensics (AWS S3 / GCP / Azure)](#cloud-storage-forensics-aws-s3--gcp--azure)
- [BSON (Binary JSON) Format Reconstruction (IceCTF 2016)](#bson-binary-json-format-reconstruction-icectf-2016)
- [TrueCrypt / VeraCrypt Volume Mounting (GreHack CTF 2016)](#truecrypt--veracrypt-volume-mounting-grehack-ctf-2016)
- [Volatility mftparser Offset-Based Deleted File Recovery (BSides Delhi 2018)](#volatility-mftparser-offset-based-deleted-file-recovery-bsides-delhi-2018)
- [Brotli Blob Detection via ASCII-Art Signature (ASIS Finals 2018)](#brotli-blob-detection-via-ascii-art-signature-asis-finals-2018)
- [corkami/pocs MD5 PDF Collision Generation (35C3 2018)](#corkamipocs-md5-pdf-collision-generation-35c3-2018)
- [Windows 11 24H2 Crash Dump with RDMP Layout: Convert Before Volatility 3 (Securinets Quals 2026)](#windows-11-24h2-crash-dump-with-rdmp-layout-convert-before-volatility-3-securinets-quals-2026)
- [macOS 26 (Tahoe) Biome Stream `App.MenuItem`: Menu Selections With Timestamps](#macos-26-tahoe-biome-stream-appmenuitem-menu-selections-with-timestamps)

---

## Memory Forensics (Volatility 3)

- `windows.mftscan` - MFT FILE objects in memory (timestamps, filenames). Note: `mftparser` was Volatility 2 only; Vol3 uses `mftscan`

## VMware Snapshot Forensics

**Converting VMware snapshots to memory dumps:**
```bash
# .vmss (suspended state) + .vmem (memory) → memory.dmp
vmss2core -W path/to/snapshot.vmss path/to/snapshot.vmem
# Output: memory.dmp (analyzable with Volatility/MemprocFS)
```

**Malware hunting in snapshots (Armorless):**
1. Check Amcache for executed binaries near encryption timestamp
2. Look for deceptive names (Unicode lookalikes: `ṙ` instead of `r`)
3. Dump suspicious executables from memory
4. If PyInstaller-packed: `pyinstxtractor` → decompile `.pyc`
5. If PyArmor-protected: use PyArmor-Unpacker

**Ransomware key recovery via MFT:**
- Even if original files deleted, MFT preserves modification timestamps
- Seed-based encryption: recover mtime → derive key
```bash
vol -f memory.dmp windows.mftscan | grep flag
# mtime as Unix epoch → seed for PRNG → derive encryption key
```

---

## GIMP Raw Memory Dump Visual Inspection (INShAck 2018)

**Key insight:** Raw memory dumps contain framebuffer data that was displayed on screen. GIMP can render arbitrary binary data as pixels. When the image width matches the original display stride, screenshots of the user's desktop become visible without any forensics tools, profiles, or decryption.

## Windows KAPE Triage Analysis (UTCTF 2026)

**Key insight:** KAPE triage ZIPs contain pre-collected forensic artifacts — no need for full disk imaging. Start with PowerShell history (fastest wins) → Amcache (execution timeline) → MFT (resident data for small files) → registry hives (persistence, credentials).

## PowerShell Ransomware Analysis

**Pattern (Email From Krampus):** PowerShell memory dump + network capture.

**Analysis workflow:**
1. Extract script blocks from minidump:
```bash
python power_dump.py powershell.DMP
# Or: strings powershell.DMP | grep -A5 "function\|Invoke-"
```

2. Identify encryption (typically AES-CBC with SHA-256 key derivation)

3. Extract encrypted attachment from PCAP:
```bash
# Filter SMTP traffic in Wireshark
# Export attachment, base64 decode
```

4. Find encryption key in memory dump:
```bash
# Key often generated with Get-Random, regex search:
strings powershell.DMP | grep -E '^[A-Za-z0-9]{24}$' | sort | head
```

5. Find archive password similarly, decrypt layers

---

## Android Forensics

**Key insight:** Android stores app data in `/data/data/<package>/` with SQLite databases and XML shared preferences. `adb backup` captures the full app state. For CTFs, check `shared_prefs/` for hardcoded secrets and `databases/` for flags.

## Container Forensics (Docker)

**Key insight:** Docker images are layered — a file deleted in a later layer still exists in the earlier layer's tar. Use `docker history --no-trunc` to see full Dockerfile commands including secrets passed via `ARG` or `ENV`. The `dive` tool visualizes layer diffs interactively.

## Cloud Storage Forensics (AWS S3 / GCP / Azure)

**Key insight:** Cloud storage versioning preserves deleted objects. Even if a flag file is deleted from the bucket, previous versions may still be accessible via `list-object-versions`. Always check for versioning-enabled buckets.

## BSON (Binary JSON) Format Reconstruction (IceCTF 2016)

**Key insight:** BSON starts with a 4-byte little-endian size field. If the file appears corrupted, check if the first bytes are missing or incorrect. Parse with `bson.decode_all()` (from pymongo), sort chunks by index, and concatenate base64-decoded data to reconstruct embedded files.

## TrueCrypt / VeraCrypt Volume Mounting (GreHack CTF 2016)

Encrypted volumes in CTF challenges may use TrueCrypt or VeraCrypt. Identify by logo/branding clues, then mount with a recovered keyfile or password.

```bash
# Identify TrueCrypt volumes:
# - No file signature/magic bytes (by design)
# - Exact size is multiple of 512 bytes
# - High entropy throughout the file
# - Context clues: TrueCrypt logo in related images

# Mount with password:
truecrypt -t -p "password123" volume.tc /mnt/tc
veracrypt -t -p "password123" volume.tc /mnt/vc

# Mount with keyfile (no password):
truecrypt -t -p "" -k keyfile.png volume.tc /mnt/tc
veracrypt -t -p "" -k keyfile.png volume.tc /mnt/vc

# Mount hidden volume (different password):
truecrypt -t -p "hidden_password" volume.tc /mnt/tc

# Common keyfile locations in CTFs:
# - Images extracted from other challenge steps
# - GPG-encrypted files with keys found in git repos
# - Files embedded in other forensic artifacts

# If TrueCrypt is not available (discontinued):
# Use VeraCrypt (backwards-compatible with TrueCrypt volumes)
# Add --truecrypt flag for old TC volumes:
veracrypt -t --truecrypt -p "password" volume.tc /mnt/vc
```

**Key insight:** TrueCrypt volumes have no magic bytes or identifiable header -- they look like random data. Identify them from context clues (related images showing TrueCrypt logo, file sizes that are exact multiples of 512, or challenge descriptions mentioning encryption). VeraCrypt with `--truecrypt` flag handles legacy TC volumes.

---

## Volatility mftparser Offset-Based Deleted File Recovery (BSides Delhi 2018)

```bash
# 1. Locate the MFT record offset (Volatility 2 example; Vol3 uses windows.mftscan)
vol.py -f Challenge.raw --profile=Win7SP1x86 mftparser \
    | grep -A2 "target_filename"

# 2. Dump every attribute of the matching MFT entry, including $DATA
vol.py -f Challenge.raw --profile=Win7SP1x86 mftparser \
    --offset=0x7ca3c00 --dump-dir=./out/

ls ./out/
# file.data.$DATA contains the recovered content
```

**Key insight:** NTFS marks files "deleted" by flipping one bit in the MFT record header (`0x16` byte: `0x01 == in use`). Until the record is reallocated, the entire `$DATA` attribute is still intact and only lazily freed. Use `mftparser --offset=<record>` for resident files (under ~700 bytes — stored inline in the MFT) and `dd`/`icat` with the cluster runs for larger files. Always also grep for the filename in `windows.mftscan` output before giving up: memory-resident MFT fragments are still findable after on-disk deletion.

## Brotli Blob Detection via ASCII-Art Signature (ASIS Finals 2018)

**Key insight:** Any compressor without a magic byte is identifiable by trial decompression. For Brotli, `zstd`, `snappy`, `lzma-alone`, spin through each library in order until one succeeds without raising.

## corkami/pocs MD5 PDF Collision Generation (35C3 2018)

**Key insight:** PDF collision is a one-command pipeline with the right toolchain. The harder variant is chosen-prefix MD5 (different visible content) which requires `hashclash` and 10-20 CPU-hours. Check `pocs/collisions/` for every file format with prebuilt scaffolds.

## Windows 11 24H2 Crash Dump with RDMP Layout: Convert Before Volatility 3 (Securinets Quals 2026)

**Recognition:** `PAGEDU64` at offset 0 as usual, but `RDMP` at offset `0x2004` and `DumpType` `0xA` at header offset `0xF98`. `vol -f ctf.dmp windows.info` fails or crashes: this "bitmap" layout stores only used pages back to back, with a run table that stock Volatility 3 does not map.

RDMP header at `0x2000`: `+0x10` QWORD metadata size, `+0x18` QWORD file offset of the first data page, `+0x20` DWORD number of runs, `+0x30` array of `(BasePage, PageCount)` QWORD pairs. Rebuild a flat image by writing each run at `BasePage * 4096`:

```python
# rdmp2raw.py — usage: python rdmp2raw.py ctf.dmp mem.raw
import struct, sys
src, dst = sys.argv[1], sys.argv[2]
f = open(src, "rb"); f.seek(0x2000); h = f.read(0x100)
msz, fpo = struct.unpack_from("<2Q", h, 0x10)       # metadata size, offset of the first page
n = struct.unpack_from("<I", h, 0x20)[0]            # number of runs
runs = [struct.unpack_from("<2Q", h, 0x30 + 16 * i) for i in range(n)]
out = open(dst, "wb"); off = fpo
for base, cnt in runs:
    f.seek(off); out.seek(base * 4096)               # put each run at its physical address
    left = cnt * 4096
    while left:
        chunk = f.read(min(left, 64 << 20)); out.write(chunk); left -= len(chunk)
    off += cnt * 4096
out.truncate((runs[-1][0] + runs[-1][1]) * 4096)
```

After conversion `windows.info`, `pslist`, `modules`, `driverirp` and `filescan` work (`NTBuildLab 26100` = Windows 11 24H2).

**Key insight:** The same dump planted ten plaintext flag-format strings as decoys, including inside a tampered Defender signature database. Do not report a flag-shaped string from `strings`; tie the flag to the artifact the scenario is about (here a loaded third-party driver).

**Sources:** https://pulgaa.com/writeups/securinets-quals-2026-dumppwn, https://ctfbase.com/writeup/20261017_securinets2026_dumpwn

## macOS 26 (Tahoe) Biome Stream `App.MenuItem`: Menu Selections With Timestamps

New in macOS 26: `~/Library/Biome/streams/restricted/App.MenuItem/local` records the exact text of each menu item the user selected, with a timestamp. Records are SEGB-encapsulated protobuf; common commercial tools did not parse this stream as of June 2026. Export the files and run `ccl_segb_cli.py` from `ccl-segb`. The stream holds menu text only, so a file name appears only when the menu item itself contains it (for example a "Recent" entry).

**Source:** https://unit42.paloaltonetworks.com/new-macos-artifact-discovered/
