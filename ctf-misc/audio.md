# CTF Misc - Audio Steganography and Signal Analysis

Audio steganography and signal analysis techniques for CTF challenges. Covers Morse code extraction from audio channels, spectrogram analysis, SSTV decoding, and related methods.

## Table of Contents

- [Morse Code in Audio Channel](#morse-code-in-audio-channel)

---

## Morse Code in Audio Channel

**Pattern:** A WAV file where Morse code (telegraph beeps) is encoded as amplitude-modulated tones on **one specific audio channel** (left, right, or mono), while other channels may contain cover audio (music, noise) or silence. The flag is recovered by:

### Key Insight

- **Stereo WAV interleaving:** Samples are stored as `L0,R0,L1,R1,...` — left channel = even indices (0::2), right channel = odd indices (1::2). Mono WAV has no interleaving.
- **Auto-detect the Morse channel:** Compute the RMS envelope for each channel independently. The Morse channel has a high **peak-to-mean ratio** (loud beeps alternating with near-silent gaps produce a bursty envelope), while music/noise channels have a continuous envelope with a lower ratio (typically ~1.5–3× vs ~8–20× for Morse). Pick the channel with the highest `max(env) / mean(env)`.
- **RMS envelope detection:** Square the signal, convolve with a rectangular window (~50ms), take the square root. This smooths out the carrier frequency oscillations and reveals the beep/silence pattern.
- **Timing classification:** Dots are short (~100–150ms), dashes are long (~250–350ms). Intra-character gaps are very short (~20–70ms), inter-character gaps are much longer (~10–50× intra-character gap). The bimodal gap distribution makes classification robust.
- **Fallback:** If the auto-detected channel produces garbled output, manually try each channel by setting `best_channel_idx = 0` or `1`.
