# CTF Reverse - Radare2 Scripting and r2pipe Automation (archived sections)

<!-- Moved out of ctf-reverse/radare2-r2pipe.md by the diet (step 5). Each block below is the pre-diet text of
     one section or line range; reduced sections are archived whole, including the
     lines that stayed in the live file. See DIET_REPORT.md. -->

## Decompiling in place with r2ghidra

<!-- diet: archive | concept | pre-diet lines 80-111 | Verbatim pdg output for the toy check/main functions is illustration only; ABI-matching install facts and the pdgj 'code' key stay -->
prints the pseudocode. `pdg @ sym.check`, verbatim:

```c
bool sym.check(int64_t arg1)

{
    int64_t var_18h;
    uint32_t var_8h;
    int32_t var_4h;

    var_8h = 0;
    for (var_4h = 0; *(arg1 + var_4h) != '\0'; var_4h = var_4h + 1) {
        var_8h = var_8h + (*(arg1 + var_4h) ^ 0x5a);
    }
    return var_8h == 0x4d2;
}
```

`pdg @ main` on the same binary:

```c
void main(int argc,char **argv)

{
    char **var_10h;
    int32_t var_4h;

    sym.check(argv[1]);
    return;
}
```

## Emulating a single function with ESIL

<!-- diet: archive | concept | pre-diet lines 124-151 | C source of the toy decrypt target is illustration only; the ESIL recipe, addresses and verified caveats stay -->
```c
#include <stddef.h>
#include <stdint.h>

/* ciphertext: each byte is the plaintext char below ^ 0x5a */
static const uint8_t enc[40] = {
    0x1f, 0x09, 0x13, 0x16, 0x7a, 0x3f, 0x37, 0x2f, 0x36, 0x3b, 0x2e, 0x33,
    0x35, 0x34, 0x7a, 0x28, 0x3f, 0x39, 0x35, 0x2c, 0x3f, 0x28, 0x3f, 0x3e,
    0x7a, 0x2e, 0x32, 0x3f, 0x7a, 0x2a, 0x36, 0x3b, 0x33, 0x34, 0x2e, 0x3f,
    0x22, 0x2e, 0x7b, 0x7b,
};

uint8_t plain[40];

/* dst = src ^ 0x5a, n bytes   (SysV x86-64: rdi, rsi, rdx) */
void decrypt(uint8_t *dst, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; i++)
        dst[i] = src[i] ^ 0x5a;
}

int main(void)
{
    decrypt(plain, enc, sizeof enc);
    return 0;
}
```
