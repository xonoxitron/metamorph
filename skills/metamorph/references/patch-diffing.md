# Patch diffing — from fix to root cause to variant

The patch is the confession. Vendors fix the reported instance and rarely the class; the
delta between what they fixed and what they should have fixed is where zero-days come from.

---

## 1. Source diffing

### Get both sides

```bash
# Upstream tags
git clone --filter=blob:none https://github.com/vendor/product
git tag --list 'v4.*' | sort -V | tail -20
git diff -U20 v4.2.0..v4.2.1 -- src/

# If you only have a patch file or advisory link
curl -sL <patch-url> -o fix.patch
git apply --stat fix.patch
```

### Find the security-relevant hunk

Filter by signal words and shapes:

```bash
git diff v4.2.0..v4.2.1 | rg -n -C4 'memcpy|memmove|strcpy|strcat|sprintf|snprintf|alloca|malloc|calloc|realloc|free|len|size|count|offset|idx|index|bounds|limit|overflow|underflow|wrap|truncat|assert|null|NULL|lock|mutex|atomic|refcount|retain|release'
```

Then classify each hunk:

| Shape | Likely meaning |
|---|---|
| new `if (len > MAX)` / `<` added | missing bounds check |
| cast change `int`→`size_t` or vice versa | truncation/sign bug |
| `memcpy` → `memcpy_s`/bounded | unchecked copy |
| added `NULL` check before deref | null deref |
| lock acquisition moved/added | race |
| refcount increment/decrement added | UAF |
| tag/type check added | type confusion |
| validation moved earlier | TOCTOU / state bug |
| new authz predicate | access-control bug |
| encoding/escaping added | injection |

### Identify the fix commit

```bash
git log --oneline v4.2.0..v4.2.1 -- src/parser.c
git log -S 'declared_len' --oneline -- src/parser.c     # commits touching the string
git log -G 'len\s*>\s*MAX' --oneline -- src/           # commits touching the pattern
git blame -L 100,130 v4.2.0 -- src/parser.c
git range-diff v4.2.0..v4.2.1 v4.2.1..v4.2.2
```

The commit message is evidence. Read it; record the hash. If the vendor backported across
branches, diff the branches against each other — the backport is often incomplete.

### Tags vs. distro packages

Upstream tag `4.2.1` and Debian `4.2.1-2` are different code. Always diff both:
`apt-get source <pkg>`, then compare the distro patch queue (`debian/patches/`) against
upstream. A distro backport that drops one hunk is a very common incomplete fix.

---

## 2. Binary diffing (no source)

### Prepare

```bash
file bin; readelf -h bin; readelf -n bin        # build-id, arch, PIE
nm -C bin | head                                # symbols if not stripped
strings -n 8 bin | head -100
```

Strip symbols happen; build-ids and version strings usually survive.

### Toolchain

| Tool | Use |
|---|---|
| **Ghidra Version Tracking** | free, cross-version function matching, good for firmware |
| **Diaphora** (IDA plugin) | best-in-class function diffing, open source |
| **BinDiff** (IDA/Binary Ninja) | fast, good call-graph heuristics |
| **radiff2** (`radiff2 -C a b`) | quick function-level diff, scriptable |
| **diffoscope** | full-artifact structural diff (archives, firmware images) |
| **cwe_checker** | bug-class heuristics on binaries |
| **retdec / Binary Ninja HLIL** | decompile both sides for readable diff |

### Workflow

1. Match functions by symbols, then by string refs, then by call graph / constants.
2. Find the functions whose basic blocks differ and which sit near the input parser.
3. Decompile both versions; diff the decompiled output (`diff -u` on normalized text).
4. The changed check is usually a conditional branch or a `cmp`/`jcc` pair. Look for:
   - a new comparison against a constant (the bound);
   - a widened/narrowed register operation (`movzx` vs `movsx`, 32- vs 64-bit);
   - a new `call` to an assert/abort/error path;
   - reordered validation before a copy.
5. Confirm with a debugger: set a breakpoint at the branch, feed the trigger, watch which
   way it goes on each build.

### Firmware / embedded specifics

- Extract with `binwalk -e`, `unsquashfs`, `jefferson` (JFFS2), `ubireader`.
- Identify the architecture and endianness before anything else.
- Look for the same parser compiled into multiple images (bootloader + app + recovery) —
  vendors patch one and forget the others.

---

## 3. Root cause, stated so it can be falsified

Template:

> `<component> <version>` trusts `<attacker-controlled field>` without enforcing
> `<invariant>`. At `<file>:<line>` (or `<function>+0x<offset>`), `<operation>` uses it as
> `<length|index|type tag|state>`, producing `<primitive>` when `<condition>`.

Examples:

- "acme-gw 4.2.1 trusts the 16-bit `frame.len` without checking it against
  `sizeof(frame.data)`. At `parser.c:112`, `memcpy` copies `len` bytes into a 256-byte stack
  buffer, producing a stack overflow when `len > 256`."
- "libfoo 2.9 decodes a base64 field into a buffer sized from the *encoded* length but
  writes the *decoded* length at `decode.c:88`, producing a 4:3 heap overflow when the
  input is padded."

If you cannot write the sentence, you do not have the root cause — you have a crash.

---

## 4. Incomplete-fix hunting

Assume the fix is a patch over a wound, not a cure. Check:

1. **Sibling call sites.** The same unsafe function called from other files/entry points.
2. **Sibling parsers.** Other formats handled by the same library (JSON vs. XML vs. YAML).
3. **Other widths.** If the fix clamps a 32-bit length, is there a 64-bit path elsewhere?
4. **Other directions.** Upper bound fixed, lower bound still open (negative index).
5. **State coverage.** The fix blocks state A→C; can A→B→C still reach the sink?
6. **Downstream forks.** Distro patches, vendor forks, bundled copies in other products
   (OpenSSL-in-X, zlib-in-Y). Search the exact code shape.
7. **The test they added.** If the regression test only covers the reported input, the class
   is probably still open.

### Variant sweep commands

```bash
# same unsafe pattern across the tree
rg -n 'memcpy\s*\([^,]+,[^,]+,\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)' --type c

# semgrep: unbounded copy into fixed buffer
semgrep --lang c -e 'char $B[$N]; ... memcpy($B, $S, $L);' .

# codeql: taint from network read to memcpy size
codeql database create db --language=cpp
codeql database analyze db cpp/tainted-size --format=sarif-latest -o out.sarif

# coccinelle: find all callers of the fixed helper
spatch --sp-file rename.cocci --dir src/
```

Binary-only variant sweep: search the fixed binary for the new check's byte pattern, then
scan other firmware images for its absence. The check that exists in v2 and not in v1 of a
sibling product is a finding.

---

## 5. What goes in `root-cause.md`

- The falsifiable sentence.
- The diff: commit hash / tag range, the exact hunks, annotated with why each matters.
- The sink trace: input → transformations → memory op (file:line or function+offset).
- The invariant that broke and where it was assumed.
- Incomplete-fix analysis: what the patch does **not** cover, with evidence.
- Variant candidates: file:line list, each with a one-line reason to believe or reject.
- Confidence and what would change it.

Never paste a raw 2000-line diff without annotation. The annotated 15 lines are the product.
