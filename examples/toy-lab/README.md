# `morphd` Toy Lab

Synthetic, deliberately vulnerable C frame parser (`morphd.c`), its patched counterpart (`morphd-fixed.c`), and a complete worked METAMORPH dossier ([dossier/](dossier/)).

> **Synthetic demonstration only.** `morphd` is not a real product; it exists so you can run the full METAMORPH workflow (crash reproduction, control-flow hijack, fix verification, regression driver, and all 16 dossier gates) locally without touching external targets.

## Quick Targets

Run from `examples/toy-lab/` (or pass `-C examples/toy-lab` from the repository root):

| Target | What it does |
|---|---|
| `make asan` | Builds `morphd-asan` with AddressSanitizer + UBSan (`-fsanitize=address,undefined`). |
| `make fixed` | Builds `morphd-fixed-asan` enforcing `out->len <= MAX_FRAME` (`256`). |
| `make test` | Builds `morphd-asan` + `trigger.bin` (`len=480`) and confirms ASan `stack-buffer-overflow` in `frame_parse`. |
| `make regression` | Runs `regression.sh`: verifies vulnerable build trips ASan while fixed build accepts `len=0, 1, 2, 256` and rejects truncated frames (`n < 2`, `n - 2 < len`) and oversized frames (`len=257, 480, 65535`) with exit code `2`. |
| `make pwn` | Builds weakened `morphd-nopt` (`-fno-stack-protector -no-pie -O0`) and runs `exploit.py` to reach `win()` via `ret2win` (`x86_64`/`amd64` only). |
| `make clean` | Removes all compiled binaries, generated frames (`trigger.bin`, `exploit.bin`), and debug artifacts. |

You can override the compiler or Python interpreter at invocation time:

```sh
make CC=clang PYTHON=/usr/bin/python3 regression
```

The dossier regression driver ([dossier/90-regression/run.sh](dossier/90-regression/run.sh)) wraps `make regression`:

```sh
sh examples/toy-lab/dossier/90-regression/run.sh
make -C examples/toy-lab clean
```

## Platform and Architecture Notes

- **Linux `x86_64` / `amd64`**: All targets (`asan`, `fixed`, `test`, `regression`, `pwn`, `clean`) are supported. `make pwn` requires `nm` and `objdump` on `PATH` and relies on fixed addresses (`-no-pie`) and an `x86_64` `c3 ret` alignment gadget.
- **Apple Silicon (`arm64` on macOS) and Linux `aarch64`**: `make asan`, `make fixed`, `make test`, and `make regression` work out of the box. `make pwn` exits early before compiling `morphd-nopt` because `exploit.py` targets the `x86_64` stack layout/ABI and non-PIE binary model (macOS `arm64` binaries are always PIE and use PAC/arm64 calling conventions).

## Validating the Worked Dossier

From the repository root:

```sh
python3 skills/metamorph/scripts/metamorph.py validate examples/toy-lab/dossier --strict
python3 skills/metamorph/scripts/metamorph.py verify examples/toy-lab/dossier --no-write
```

Key dossier files follow the v3+ canonical layout:

- Manifest and scope: [dossier/dossier.json](dossier/dossier.json), [dossier/00-scope.md](dossier/00-scope.md)
- Disclosure artifacts: [dossier/cve-request.json](dossier/cve-request.json), [dossier/disclosure/advisory.md](dossier/disclosure/advisory.md), [dossier/disclosure/timeline.md](dossier/disclosure/timeline.md)
- Regression and detection: [dossier/90-regression/run.sh](dossier/90-regression/run.sh), [dossier/detection/sigma.yml](dossier/detection/sigma.yml), [dossier/detection/yara.yar](dossier/detection/yara.yar)
