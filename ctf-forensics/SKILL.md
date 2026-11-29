---
name: ctf-forensics
description: Provides digital forensics and signal analysis techniques for CTF challenges. Use when analyzing disk images, memory dumps, event logs, network captures, cryptocurrency transactions, steganography, PDF analysis, Windows registry, Volatility, PCAP, Docker images, coredumps, side-channel power traces, DTMF audio spectrograms, packet timing analysis, CD audio disc images, or recovering deleted files and credentials.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash and Python 3.
allowed-tools: Bash Read Write Edit Glob Grep Task
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Forensics & Blockchain

Index for forensics CTF challenges. Match what you observe to a row and read that file; the techniques and code live in the supporting files.

## When to Pivot

- If you recover an encrypted blob and the hard part becomes RSA, AES, or lattice work, switch to `/ctf-crypto`.
- If the evidence really points to malware staging, beacon config extraction, or packed samples, switch to `/ctf-malware`.
- If the artifact is a web app backup or API dump and the remaining problem is application logic, switch to `/ctf-web`.
- If the forensic evidence is really an encoding puzzle, steganography trick, or esoteric format rather than true forensics, switch to `/ctf-misc`.
- If you need to trace infrastructure, attribute actors, or investigate public records from forensic findings, switch to `/ctf-osint`.
- If the recovered artifact is a compiled binary or firmware that needs disassembly and analysis, switch to `/ctf-reverse`.

## Rules

- **VBA macro cell data to binary:** Excel cells with numeric values; VBA `CByte((val-78)/3)` transforms to ELF bytes. Reimplement in Python, never run the macro. See [linux-forensics.md](linux-forensics.md#vba-macro-forensics---excel-cell-data-to-elf-binary-sharif-ctf-2016).
- **SSTV + LSB:** SSTV signal may be red herring; check 2-bit LSB of audio samples with `stegolsb`
- **DeepSound audio stego with password cracking:** Extract hash with `deepsound2john.py`, crack with John, retrieve hidden files from WAV; always check both spectrogram and DeepSound. See [stego-advanced.md](stego-advanced.md#deepsound-audio-steganography-with-password-cracking-inshack-2018).

## Bitcoin Tracing

- Use mempool.space API: `https://mempool.space/api/tx/<TXID>`
- **Peel chain:** ALWAYS follow LARGER output; round amounts indicate peels

## Observed Condition → File to Read

| Observed condition | Read |
|--------------------|------|
| Windows artifacts: registry hives, SAM, `.evtx` event IDs, recycle bin, MFT, PowerShell history, Defender MPLog, Impacket `wmiexec.py` traces, WinZip AES archives, `cipher.exe` wipe folder (EFSTMPWP), clipboard in a memory dump | [windows.md](windows.md) |
| Event logs were cleared (USN Journal, SAM timestamps, Prefetch, user profile creation) | [windows.md](windows.md) |
| NTFS image, files with named streams (`fls -r image.dd \| grep ":"`) | [windows.md](windows.md#ntfs-alternate-data-streams) |
| WMI event subscriptions (FilterToConsumerBindings with CommandLineEventConsumer) | [windows.md](windows.md#anti-forensics-detection-checklist) |
| Memory dump (Volatility 3 pitfalls, `mftparser` offsets); VMware snapshots; Brotli blob; MD5 PDF collision | [disk-and-memory.md](disk-and-memory.md) |
| Volatility fails on a `.dmp` (view as raw RGB data) | [disk-and-memory.md](disk-and-memory.md#gimp-raw-memory-dump-visual-inspection-inshack-2018) |
| Windows crash dump with `PAGEDU64` at 0 and `RDMP` at offset `0x2004` (Windows 11 24H2); Volatility 3 cannot read it | [disk-and-memory.md](disk-and-memory.md#windows-11-24h2-crash-dump-with-rdmp-layout-convert-before-volatility-3-securinets-quals-2026) |
| Pre-collected Windows artifact ZIP (KAPE) | [disk-and-memory.md](disk-and-memory.md#windows-kape-triage-analysis-utctf-2026) |
| macOS 26 user data: which menu items were selected (`~/Library/Biome/streams/restricted/App.MenuItem`) | [disk-and-memory.md](disk-and-memory.md#macos-26-tahoe-biome-stream-appmenuitem-menu-selections-with-timestamps) |
| Android device data (`shared_prefs/`, SQLite in `/data/data/<package>/`) | [disk-and-memory.md](disk-and-memory.md#android-forensics) |
| `docker save` export, layered tars | [disk-and-memory.md](disk-and-memory.md#container-forensics-docker) |
| S3/GCP/Azure bucket with versioning | [disk-and-memory.md](disk-and-memory.md#cloud-storage-forensics-aws-s3--gcp--azure) |
| Raw BSON bytes; TrueCrypt/VeraCrypt volume with known password; PowerShell ransomware in a minidump | [disk-and-memory.md](disk-and-memory.md) |
| ZFS; GPT GUIDs; sparse VMDK; malware in a memory dump; minidump holding an ISO 9660 image; Linux ransomware + memory dump when Volatility is unreliable | [disk-advanced.md](disk-advanced.md) |
| Two disks of a 3-disk RAID 5 | [disk-advanced.md](disk-advanced.md#raid-5-disk-recovery-via-xor-crypto-cat) |
| APFS image with snapshots | [disk-advanced.md](disk-advanced.md#apfs-snapshot-historical-file-recovery-srdnlenctf-2026) |
| WordPerfect `.wcm` macro | [disk-advanced.md](disk-advanced.md#wordperfect-macro-xor-extraction-srdnlenctf-2026) |
| HFS+ image where `binwalk`/`foremost` find nothing | [disk-advanced.md](disk-advanced.md#hfs-resource-fork-hidden-binary-recovery-confidence-ctf-2017) |
| SQLite database with an insert/remove diff table | [disk-advanced.md](disk-advanced.md#sqlite-edit-history-reconstruction-from-diff-table-google-ctf-2017) |
| Kyoto Cabinet hash database with zeroed keys | [disk-advanced.md](disk-advanced.md#kyoto-cabinet-hash-database-forensics-via-incremental-key-insertion-asis-ctf-2018) |
| LUKS volume with a memory dump; XFS image; nested filesystems; tar with duplicate entries; FemtoZip; carving defeated by null byte interleaving; XZ stream header; ZipCrypto with known plaintext (bkcrack); SQLite serial types; nested zips with regex passwords; DNSSEC key in git history | [disk-recovery.md](disk-recovery.md) |
| BTRFS image with snapshots or subvolumes | [disk-recovery.md](disk-recovery.md#btrfs-subvolumesnapshot-recovery-bsidessf-2026) |
| FAT16 image: unallocated clusters, or deleted entries (first byte `0xE5`) | [disk-recovery.md](disk-recovery.md#fat16-deleted-file-recovery-via-sleuth-kit-metactf-flash-2026) |
| Ext2 image with a deleted file (orphaned inode) | [disk-recovery.md](disk-recovery.md#ext2-orphaned-inode-recovery-via-fsck-bsidessf-2026) |
| ZIP that will not open (corrupted header fields) | [disk-recovery.md](disk-recovery.md#corrupted-zip-repair-via-header-field-manipulation-plaidctf-2017) |
| PCAP with TLS and an SSLKEYLOGFILE or RSA key, SMB3, 5G/NR, BCD in UDP, USB HID chords, SAP Dialog, ICMP payload lengths, DNS answers used as an oracle | [network.md](network.md) |
| TLS capture plus a coredump of the endpoint | [network.md](network.md#tls-master-key-extraction-from-coredump-plaidctf-2014) |
| WPA/WEP WiFi capture | [network.md](network.md#wpawep-wifi-decryption-from-pcap-defcamp-ctf-2016) |
| PCAP that Wireshark refuses to load | [network.md](network.md#corrupted-pcap-repair-with-pcapfix-csaw-ctf-2016) |
| Multipart POST uploads or exfiltrated files over HTTP in a PCAP | [network.md](network.md#http-file-upload-exfiltration-in-pcap-metactf-2026) |
| Same-sized HTTP-transferred files with MD5-hash names | [network.md](network.md#split-archive-reassembly-from-http-transfers-asis-ctf-finals-2013) |
| Identical packets with two distinct interval values | [network-advanced.md](network-advanced.md) |
| NTLMSSP_AUTH in a PCAP (NTLMv2) | [network-advanced.md](network-advanced.md) |
| Nonsensical TCP flag combos on a consistent dest port | [network-advanced.md](network-advanced.md) |
| DNS queries with hex/base32 subdomain labels (dnscat2) | [network-advanced.md](network-advanced.md#dnscat2-traffic-reassembly-from-dns-pcap-bsidessf-2017) |
| Extra bytes (`0x30`/`0x31`) after the DNS question structure; DNS last-byte stego | [network-advanced.md](network-advanced.md) |
| TCP stream disguised as TLS, mDNS TXT record present | [network-advanced.md](network-advanced.md) |
| Brotli decompression bomb with repeating blocks | [network-advanced.md](network-advanced.md) |
| ICMP payloads with rotated bytes or ping delays; RDP with a PKCS12 key; RADIUS shared secret; RC4 stream in a shellcode PCAP; packets to reorder by checksum | [network-advanced.md](network-advanced.md) |
| Guest auth + LSARPC `LsaLookupSids` with incrementing RIDs | [network-advanced.md](network-advanced.md#smb-rid-recycling-via-lsarpc-midnight-2026) |
| NTP requests carrying machine RIDs (MS-SNTP, `hashcat -m 31300`) | [network-advanced.md](network-advanced.md#timeroasting--ms-sntp-hash-extraction-midnight-2026) |
| PDF with content stream objects not in `/Kids` | [network-advanced.md](network-advanced.md#unreferenced-pdf-objects-with-hidden-pages-sharifctf-7-2016) |
| USB capture with 8-byte HID keyboard reports, or arrow key navigation | [peripheral-capture.md](peripheral-capture.md#usb-hid-keyboard-capture-decoding-ekoparty-ctf-2016) |
| USB HID mouse or pen movement reports | [peripheral-capture.md](peripheral-capture.md#usb-hid-mousepen-drawing-recovery-ehax-2026) |
| Host-to-device HID SET_REPORT packets toggling the Caps Lock LED | [peripheral-capture.md](peripheral-capture.md#usb-keyboard-led-morse-code-exfiltration-bitsctf-2017) |
| Bluetooth RFCOMM packets; GBA USB `URB_INTERRUPT` framebuffer | [peripheral-capture.md](peripheral-capture.md) |
| Docker image config JSON (build history); Ethereum transaction tracing | [linux-forensics.md](linux-forensics.md) |
| Browser profile: Chrome/Edge `Login Data`, Firefox `places.sqlite`, history, cookies | [linux-forensics.md](linux-forensics.md) |
| TFTP netascii transfer; TLS with a weak RSA cert; USB audio (isochronous data) | [linux-forensics.md](linux-forensics.md) |
| Exposed `.git` directory; squashed or rebased history (`git fsck --unreachable --no-reflogs`) | [linux-forensics.md](linux-forensics.md) |
| Git blob with single-byte corruption | [linux-forensics.md](linux-forensics.md#corrupted-git-blob-repair-via-byte-brute-force-csaw-ctf-2015) |
| KeePass v4 / Argon2 database (`keepass2john` lacks support) | [linux-forensics.md](linux-forensics.md) |
| Running Python process whose source is gone (`pyrasite-shell`) | [linux-forensics.md](linux-forensics.md) |
| Image with a 1px black/white border; PDF with invisible text, URI annotations, vector rectangle QR codes | [steganography.md](steganography.md) |
| SVG with animation `keyTimes`/`values`; GIF frame differences; spreadsheet; GZSteg + spammimic; nested PNG with iterating XOR keys; progressive PNG layers | [steganography.md](steganography.md) |
| PNG with chunks out of order, data after IEND, or APNG frames | [steganography.md](steganography.md#apng-animated-png-frame-extraction-icectf-2016) |
| PNG whose IHDR height may be wrong (CRC mismatch) | [steganography.md](steganography.md#png-heightcrc-manipulation-for-hidden-content-h4ckit-ctf-2016) |
| Terminal output with `ESC_G` (Kitty graphics) or ANSI color codes and braille characters | [steganography.md](steganography.md#kitty-terminal-graphics-protocol-decoding-bsidessf-2026) |
| Autostereogram (Magic Eye) image | [steganography.md](steganography.md#autostereogram--magic-eye-solving-bsidessf-2026) |
| Two files byte-interleaved, then scanlines interleaved | [steganography.md](steganography.md#two-layer-byteline-interleaving-bsidessf-2026) |
| QR code visible only in a curved reflection in video | [steganography.md](steganography.md#qr-code-reconstruction-from-curved-glass-reflection-in-video-plaidctf-2018) |
| MP4/MKV with multiple video streams (`ffprobe`) | [steganography.md](steganography.md) |
| JPEG with unused quantization tables (ID 2, 3); JPEG thumbnail or slack space; near-black pixel LSB; nearest-neighbor interpolation; GIF PLTE chunks; steghide passphrase in metadata; nested-resize QR | [stego-image.md](stego-image.md) |
| BMP or image with data in bitplanes 0-2 per RGB channel | [stego-image.md](stego-image.md#bmp-bitplane-qr-code-extraction--steghide-bypass-ctf-2025) |
| Image cut into shuffled pieces; QR code tiles | [stego-image.md](stego-image.md#image-jigsaw-puzzle-reassembly-via-edge-matching-bypass-ctf-2025) |
| JPEG suspected of F5 (ratio of ±1 to ±2 AC coefficients) | [stego-image.md](stego-image.md#f5-jpeg-dct-coefficient-ratio-detection-apoorvctf-2026) |
| PNG with unused PLTE entries | [stego-image.md](stego-image.md#png-unused-palette-entry-steganography-apoorvctf-2026) |
| Pixel shuffle with a known seed | [stego-image.md](stego-image.md#seed-based-pixel-permutation--multi-bitplane-qr-l3m0nctf-2025) |
| Pixels where R=data byte and G/B=next pixel coordinates; R+G+B parity | [stego-image.md](stego-image.md#pixel-coordinate-chain-steganography-h4ckit-ctf-2016) |
| AVI whose consecutive frames differ slightly | [stego-image.md](stego-image.md#avi-frame-differential-pixel-steganography-h4ckit-ctf-2016) |
| Audio: DTMF or non-standard dual-tone frequencies, musical notes in FFT, metadata with octal numbers, DotCode barcode, waveform as bits, MIDI pitch pairs; byte-reversed `.docx`; nested tar with whitespace | [stego-advanced.md](stego-advanced.md) |
| Two nearly-identical audio tracks in MKV/video; different bit positions per RGB channel; data in 2D FFT magnitude spectrum | [stego-advanced.md](stego-advanced.md) |
| Video with flashing images at various positions | [stego-advanced-2.md](stego-advanced-2.md#video-frame-accumulation-for-hidden-image-asis-ctf-finals-2013) |
| JPEG XL file | [stego-advanced-2.md](stego-advanced-2.md#jpeg-xl-toc-permutation-steganography-bsidessf-2026) |
| Scrambled square image (Arnold's Cat Map) | [stego-advanced-2.md](stego-advanced-2.md#arnolds-cat-map-image-descrambling-nuit-du-hack-2017) |
| SSTV recording that standard decoders fail on (high sample rate) | [stego-advanced-2.md](stego-advanced-2.md#high-resolution-sstv-custom-fm-demodulation-plaidctf-2017) |
| MJPEG frames with bytes after FFD9 | [stego-advanced-2.md](stego-advanced-2.md#mjpeg-extra-bytes-after-ffd9-steganography-polictf-2017) |
| Video frames to average; EXIF zlib data with a non-default LSB pattern; PDF cross-reference table; ANSI escape codes in a capture; ECB-encrypted pixels; multi-color QR code | [stego-advanced-2.md](stego-advanced-2.md) |
| Captured VGA, HDMI TMDS, or DisplayPort signal; Voyager Golden Record audio; Saleae Logic 2 capture; Flipper Zero `.sub` file; CD audio disc image; Tektronix logic-analyzer CSV | [signals-and-hardware.md](signals-and-hardware.md) |
| Power traces (positions × guesses × traces × samples); keystroke audio | [signals-and-hardware.md](signals-and-hardware.md) |
| Video showing a caps-lock LED | [signals-and-hardware.md](signals-and-hardware.md#caps-lock-led-morse-code-extraction-from-video-stem-ctf-2018) |
| IBM-29 punch card image | [signals-and-hardware.md](signals-and-hardware.md#ibm-29-punched-card-ocr-ekoparty-ctf-2016) |
| 24-byte `struct input_event` binary dump | [signals-and-hardware.md](signals-and-hardware.md#linux-input_event-keylogger-dump-parsing-pwn2win-2016) |
| Square wave in a WAV (UART serial data) | [signals-and-hardware.md](signals-and-hardware.md#serial-uart-data-decoding-from-wav-audio-easyctf-2017) |
| MIDI Note On/Off in a USB PCAP (Launchpad grid) | [signals-and-hardware.md](signals-and-hardware.md#usb-midi-launchpad-traffic-reconstruction-sthack-2017) |
| G-code; file magic `GCDE` (PrusaSlicer binary G-code); QOIF; heatshrink | [3d-printing.md](3d-printing.md) |
