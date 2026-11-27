# CTF Reverse - MBA Simplification with msynth (archived sections)

<!-- Moved out of ctf-reverse/mba-simplification.md by the diet (step 5). Each block below is the pre-diet text of
     one section or line range; reduced sections are archived whole, including the
     lines that stayed in the live file. See DIET_REPORT.md. -->

## MBA Simplification with msynth

<!-- diet: archive | concept | pre-diet lines 5-13 | General MBA explanation and the textbook (x^y)+2*(x&y)==x+y identity -->
Mixed Boolean-Arithmetic (MBA) obfuscation rewrites simple operations (e.g. `x + y`) as tangled combinations of bitwise and arithmetic ops. Typical MBA shape in decompiler output:

```c
// MBA-obfuscated addition — spot the (x ^ y) + 2 * (x & y) pattern
out = (x ^ y) + 2 * (x & y);   // == x + y
```

**Key insight:** `(x ^ y) + 2*(x & y) == x + y` — the XOR carries the sum bits without carry, the AND-shifted term restores the carry. Detection heuristic: decompiler output mixing `^`, `&`, `|` with `+`, `*` and small constants (especially `* 2`) on the same variables is MBA until proven otherwise.

<!-- diet: archive | concept | pre-diet lines 86-90 | Link list of well-known MBA tools/papers -->
### Ecosystem Map

- msynth — <https://github.com/mrphrazer/msynth>
- GAMBA: "Automated MBA Deobfuscation" (<https://arxiv.org/abs/2209.06335>) and follow-up (<https://arxiv.org/abs/2305.06763>)
- SiMBA (simplifier inside msynth's default pipeline) and mba-blast/Arybo — consult only if citable for the target at hand
