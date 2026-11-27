# CTF Reverse - JADX MCP (Android APK / DEX)

## JADX MCP (Android APK / DEX)

Repository: `https://github.com/zinja-coder/jadx-ai-mcp` (Apache-2.0, tested
v6.4.0+). Ships as a JADX-GUI plugin (`jadx-ai-mcp`) plus a companion
`jadx-mcp-server`; install both.

**Two processes, and both must be up.** `jadx-mcp-server` is only a proxy — it
forwards to the plugin's HTTP endpoint inside JADX-GUI at **`127.0.0.1:8650`**.
If JADX-GUI is closed (or the plugin is not active) every tool returns
`Cannot connect to JADX plugin at http://127.0.0.1:8650. Ensure JADX-GUI is
running and the AI MCP plugin is active.` — a running `jadx_mcp_server` process
proves nothing. Check with one cheap `get_cache_stats` call before starting work.

**Unblock it yourself — do not ask the user to click through the GUI.** The
plugin is a persistent install (`jadx plugins --list` shows `jadx-ai-mcp`), so
the only missing piece is usually a GUI process with the APK loaded. Launch it
headless-style from the shell and wait for the port, then re-probe:

```bash
jadx plugins --list                                   # confirm jadx-ai-mcp is installed
nohup jadx-gui /path/to/app.apk >/tmp/jadx.log 2>&1 & # opens the APK directly
until curl -s --max-time 2 http://127.0.0.1:8650 >/dev/null; do sleep 2; done
echo "plugin endpoint up"                             # ~2-10s; then call get_cache_stats
```

`jadx-gui <file>` takes the target as an argument, so the APK is analyzed on
startup with no clicking. A GUI window does appear (needs `$DISPLAY`), but you
never have to touch it. Passing the APK on the command line is also what makes
`get_android_manifest` and friends return data instead of an empty project.

**Core tools (verified against jadx-ai-mcp v6.4.0 — the earlier short names like
`get_manifest`/`get_method_code`/`get_main_activity` do NOT exist):**

- Recon: `get_all_classes`, `get_package_tree`, `search_classes_by_keyword`,
  `search_method_by_name`, `get_main_activity_class`, `get_android_manifest`,
  `get_manifest_component`
- Source: `get_class_source`, `get_method_by_name`, `get_methods_of_class`,
  `get_fields_of_class`, `get_main_application_classes_names`,
  `get_main_application_classes_code` (dumps ALL app classes — see the R-class
  warning below before calling it)
- Smali/resources/strings: `get_smali_of_class`, `get_strings`,
  `get_all_resource_file_names`, `get_resource_file`
- Xrefs: `get_xrefs_to_method`, `get_xrefs_to_field`, `get_xrefs_to_class`
- Refactor: `rename_class`, `rename_method`, `rename_field`, `rename_variable`,
  `rename_package`
- Live JADX-GUI context: `fetch_current_class`, `get_selected_text`
- Cache: `get_cache_stats` (also a cheap liveness probe), `clear_cache` (use after
  renames if stale decompiled source comes back)
- Dynamic debugger (JADX debug session): `debug_get_threads`,
  `debug_get_stack_frames`, `debug_get_variables`

**Three traps that will cost you a challenge:**

- **`get_main_application_classes_code` is not cheap triage — start with
  `get_main_application_classes_names`.** The "main application classes" set
  includes the auto-generated `R` and `R.styleable` classes, which are thousands
  of resource-ID constants. On a *3-class* CTF app this call returned **161 KB**
  and overflowed the tool-result limit outright. The names call is a few hundred
  bytes and shows you the real targets immediately:

  ```text
  get_main_application_classes_names
  # -> BuildConfig, FlagstaffHill, MainActivity, R, R.anim, R.attr, R.bool, ...
  #    Ignore R.* and BuildConfig. Two classes carry all the logic.
  get_class_source class_name="com.x.MainActivity"    # then fetch those by name
  ```

  Rule: **filter out `R`/`R.*`/`BuildConfig`, then `get_class_source` each
  remaining class.** Only reach for the bulk dump if the app has many real
  classes *and* you page it with `count`/`offset`.

- **`get_strings` reads `strings.xml` resources — not string constants in code.**
  A flag or key hardcoded in a Java method will *never* show up there. To find
  those, search the code scope (below).

  The inverse is just as important: **when decompiled Java reads
  `ctx.getString(R.string.foo)`, `get_strings` is exactly the right tool and a
  code search will find nothing.** Comparison values are routinely parked in
  `strings.xml` to keep them out of the DEX:

  ```java
  String password = ctx.getString(R.string.password);
  return input.equals(password) ? nativeCheck(input) : "NOPE";
  ```

  ```text
  get_strings count=400     # -> <string name="password">opossum</string>
  ```

  Note `get_strings` paginates by *file*, not by string, and each item is a whole
  `strings.xml`. Decoy entries (a pile of plausible-looking animal names around
  the real `password`) are a common trick — match the resource **name** the Java
  code asked for, not a string that merely looks flag-ish.

- **`get_smali_of_class` is the deepest JADX MCP goes — it cannot see native
  code.** When the decompiled Java shows `public static native String foo(...)`
  plus `System.loadLibrary("bar")`, the flag logic lives in
  `lib/*/libbar.so` and **no JADX tool will ever show it**. Stop searching the
  DEX and switch to the native workflow below.

- **`get_method_by_name` requires `class_name` AND `method_name`** (plus an
  optional `method_signature` to disambiguate overloads). You cannot call it with
  a bare method name — use `search_method_by_name` first to learn the owning
  class, then pass both.

`search_classes_by_keyword` is the workhorse and is far more capable than a
plain keyword match — `search_in` accepts `class`, `method`, `field`, `code`,
`comment`, comma-combined, and `package` narrows the scope:

```text
search_classes_by_keyword search_term="flag{" search_in="code"
search_classes_by_keyword search_term="decrypt" search_in="method,code" package="com.ctf.app"
```

Pagination applies here (`count`, default 20) and to `get_all_classes`,
`get_strings`, `get_main_application_classes_code` (`count`/`offset`) — raise
`count` or page, or you will silently analyze only the first slice of the app.

**Android flag-hunting loop:**

```text
get_cache_stats                                       # liveness probe (see setup)
get_android_manifest                                  # entry activity, exported components, package name
get_main_application_classes_names                    # cheap: the real classes (ignore R.*, BuildConfig)
get_class_source <MainActivity>                       # entry logic + System.loadLibrary calls
get_class_source <Validator>                          # the class the button handler calls
search_classes_by_keyword search_term="flag{" search_in="code"   # direct hit when the flag is in the DEX
search_method_by_name check                           # -> tells you the owning class
get_method_by_name class_name=<Cls> method_name=check # read decompiled Java (both args!)
get_xrefs_to_method <check>                           # every caller / trigger path
get_strings count=400                                 # strings.xml — where R.string.* values live
get_smali_of_class <Crypto>                           # smali only if Java decompile breaks
# if you hit `native` methods -> leave JADX, go to "Crossing the JNI boundary"
```

**Key insight:** the APK's Java layer is usually just a *router* — it names the
check and tells you where the real comparison value lives. Read the two or three
non-`R` classes end to end (they are tiny), and the decompiled source will point
you at exactly one of three places: a constant in the DEX (`search_classes_by_
keyword ... search_in="code"`), a resource (`get_strings`), or a native library
(`native` + `System.loadLibrary` → next section). Guessing which one before
reading the class wastes calls. Then the usual pseudocode-first rule applies:
`get_class_source` / `get_method_by_name` (decompiled Java) before
`get_smali_of_class` (bytecode). JADX MCP pairs well with Frida for the dynamic
half — find the method statically, then hook it to dump runtime values, or use the built-in
`debug_get_variables` when a JADX debug session is attached.

### Crossing the JNI Boundary: Run the `.so`, Don't Reverse It

`public static native String fenugreek(String s)` + `System.loadLibrary("hellojni")`
means the answer is in `lib/<abi>/libhellojni.so`. The reflex is to load that
`.so` into Ghidra/IDA MCP and decompile — but for a flag-*producing* function
that is the slow path. **An Android JNI `.so` is an ordinary ELF shared object;
you can `dlopen` it on the host and call the export directly**, with no
emulator, no device, and no Android at all. Minutes instead of an hour of
decompiling a custom string-scramble.

Map the Java method to its symbol with the JNI name mangling
`Java_<package with . -> _>_<Class>_<method>`, then confirm it is really exported
(if it is missing, the app uses `RegisterNatives` — see
[languages-platforms.md](languages-platforms.md#android-jni-registernatives-obfuscation-htb-wondersms)):

```bash
unzip -q app.apk 'lib/*'                    # x86_64 first: it runs natively on a normal host
objdump -T lib/x86_64/libfoo.so | grep Java_
objdump -p lib/x86_64/libfoo.so | grep NEEDED     # bionic libs you must stub
```

The harness fakes just enough of `JNIEnv` — CTF JNI functions rarely touch more
than the string calls. Build it against a real JDK's `jni.h`:

```c
/* jni_harness.c — gcc -o harness jni_harness.c -ldl \
     -I$JAVA_HOME/include -I$JAVA_HOME/include/linux
   ./harness ./libfoo.so Java_com_x_Y_method "input"                         */
#include <jni.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A jstring is an opaque pointer, so just use raw char*. Hand back a heap copy:
   native code often free()s this pointer instead of calling Release, which
   aborts on non-malloc'd memory. */
static const char *h_GetStringUTFChars(JNIEnv *e, jstring s, jboolean *copy) {
    if (copy) *copy = JNI_TRUE;
    return s ? strdup((const char *)s) : NULL;
}
static void    h_ReleaseStringUTFChars(JNIEnv *e, jstring s, const char *c) {}
static jstring h_NewStringUTF(JNIEnv *e, const char *b) { return (jstring)(b ? strdup(b) : NULL); }
static jsize   h_GetStringUTFLength(JNIEnv *e, jstring s) { return s ? (jsize)strlen((const char *)s) : 0; }
static jclass  h_FindClass(JNIEnv *e, const char *n) { return (jclass)0xdeadbeef; }
static jint    h_GetVersion(JNIEnv *e) { return JNI_VERSION_1_6; }

typedef jstring (*fn_t)(JNIEnv *, jclass, jstring);

int main(int argc, char **argv) {
    struct JNINativeInterface_ nif;              /* designated init: no slot counting */
    memset(&nif, 0, sizeof(nif));
    nif.GetVersion = h_GetVersion;               nif.FindClass = h_FindClass;
    nif.GetStringUTFChars = h_GetStringUTFChars; nif.NewStringUTF = h_NewStringUTF;
    nif.ReleaseStringUTFChars = h_ReleaseStringUTFChars;
    nif.GetStringUTFLength = h_GetStringUTFLength;
    nif.GetStringLength = h_GetStringUTFLength;

    struct JNIEnv_ env; env.functions = &nif;
    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    fn_t fn = (fn_t)dlsym(lib, argv[2]);
    if (!fn) { fprintf(stderr, "dlsym: %s\n", dlerror()); return 1; }
    jstring out = fn((JNIEnv *)&env, (jclass)0, (jstring)argv[3]);
    printf("%s\n", out ? (const char *)out : "(null)");
    return 0;
}
```

**Compile as C, not C++.** In C, `JNIEnv` is `struct JNIEnv_` holding a pointer
to a plain-struct function table you can fill in by *field name*; the C++ header
makes it a class with inline methods and the trick stops compiling.

**The two errors you will hit, in order:**

1. `dlopen: libandroid.so: cannot open shared object file` — bionic libs the
   host lacks. Generate empty stubs for every `NEEDED` entry except libc:
   ```bash
   printf 'int __android_log_write(int p,const char*t,const char*m){return 0;}\n' > stub.c
   for l in liblog libandroid libm libdl; do gcc -shared -fPIC -o stubs/$l.so stub.c; done
   ```
2. `undefined symbol: __cxa_finalize, version LIBC` — the real trap. Bionic
   exports its libc symbols under a **version node literally named `LIBC`**, so a
   naive stub `libc.so` does not satisfy the `Version References` entry
   (`objdump -p lib.so` shows `required from libc.so: LIBC`). Build a stub that
   forwards to glibc *and* declares that version node:
   ```bash
   printf 'LIBC { global: *; };\n' > libc.ver
   gcc -shared -fPIC -o stubs/libc.so bionic_libc.c -Wl,--version-script=libc.ver -ldl
   ```
   In `bionic_libc.c` implement the handful of `objdump -T ... | grep UND`
   symbols: no-op `__cxa_finalize`/`__cxa_atexit`, `abort()`ing
   `__stack_chk_fail`, hand-written `strlen`/`strcmp`/`strdup`, `sprintf` via
   `vsprintf`, and `calloc`/`free` forwarded with
   `dlsym(RTLD_NEXT, "calloc")` so heap pointers stay glibc-owned.

```bash
LD_LIBRARY_PATH=$PWD/stubs ./harness ./lib/x86_64/libfoo.so \
    Java_com_hellocmu_picoctf_FlagstaffHill_fenugreek "opossum"
# picoCTF{pining.for.the.fjords}
```

**Then verify it is a real transform, not a baked-in constant** — rerun with a
wrong input. If the output changes (or the function bails), the flag is genuinely
derived from your input and the password you recovered is correct. A library
exporting several spice-named functions usually serves several challenges in a
series; sweep them all in one loop. An abort inside a *wrong-input* path is a
harness artifact (the failure branch frees a static string), not a wrong answer —
ignore it if the correct input prints cleanly.

#### When the harness fails — and it will

**The harness is a five-minute bet, not a replacement for reversing.** It only
wins in one shape: *you already hold the correct input and want the output.*
Timebox it. The moment a symptom below shows up, stop patching the harness and
switch — the fallback is usually cheaper than making the harness work.

The right fallback is not always "decompile". There are three tiers, in
increasing cost and increasing fidelity:

1. **Host harness** — no Android context at all. Fastest, most fragile.
2. **Frida on a device/emulator** — a *real* `JNIEnv`, real app state, real
   package identity. Fixes every "needs Android context" failure below, and you
   still never reverse the algorithm.
3. **Static decompile** (Ghidra/IDA MCP) or angr — the only option when you must
   *recover an input* rather than observe an output.

| Symptom | Cause | Go to |
|---|---|---|
| `dlsym: undefined symbol: Java_...` | `RegisterNatives`, not standard mangling | Decompile `JNI_OnLoad` for the method table ([details](languages-platforms.md#android-jni-registernatives-obfuscation-htb-wondersms)) |
| APK ships only `lib/armeabi-v7a` + `lib/arm64-v8a` | no host-executable ABI | `qemu-arm64 -L <arm sysroot>`, or decompile |
| SIGSEGV on `call *%rcx` right after `mov 0x<N>(%rdx),%rdx` | native used a `JNIEnv` slot you left NULL | implement slot `N/8` (see below) |
| that slot is `GetObjectClass`/`GetFieldID`/`Call*Method` | it calls **back into Java** — unfakeable on the host | Frida (tier 2) |
| reads `/proc/self/maps`, system properties, package name, APK signature | needs real app identity | Frida (tier 2) |
| output is a fixed string regardless of input | logic gated behind `JNI_OnLoad` state that `dlopen` never ran | Frida, or call `JNI_OnLoad` manually with a fake `JavaVM` |
| returns `"try again"` / aborts for **every** input you try | function is a **validator**; you do not have the input | Decompile (tier 3) — the harness can never tell you |

**Decode a segfault into a slot number.** JNI dispatch compiles to a fixed
pattern: dereference `JNIEnv*` to get the function table, then index it. In this
challenge's library:

```asm
mov  (%rdx),%rdx          ; rdx = *env  -> function table
mov  0x548(%rdx),%rdx     ; 0x548 / 8 = 169  -> GetStringUTFChars
call *%rcx
```

So **`offset / 8` is the JNI slot index** — look it up in the
`JNINativeInterface_` layout in `jni.h` and add exactly that field to the
harness. The string cluster you will hit most: `167` `NewStringUTF`,
`168` `GetStringUTFLength`, `169` `GetStringUTFChars`, `170`
`ReleaseStringUTFChars`. Grepping the target function for
`mov 0x...(%rdx)` up front tells you which slots to implement *before* the first
crash.
