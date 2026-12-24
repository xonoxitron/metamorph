UNAME_S    := $(shell uname -s)
UNAME_M    := $(shell uname -m)
PREFIX_MAP := -ffile-prefix-map=$(CURDIR)=.

CC      ?= cc
PYTHON  ?= python3
CFLAGS  ?= -O2 -Wall -Wextra
ASAN    := -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1 $(PREFIX_MAP)

ifeq ($(UNAME_S),Darwin)
NOPT    := -fno-stack-protector -g -O0 $(PREFIX_MAP)
STDBUF  :=
else
NOPT    := -fno-stack-protector -no-pie -g -O0 $(PREFIX_MAP)
STDBUF  := $(shell command -v stdbuf >/dev/null 2>&1 && echo "stdbuf -o0")
endif

.PHONY: all asan nopt fixed trigger clean test pwn regression

all: morphd

morphd: morphd.c
	$(CC) $(CFLAGS) $(PREFIX_MAP) -o $@ $<

asan: morphd-asan

morphd-asan: morphd.c
	$(CC) $(ASAN) -o $@ $<

# Deliberately weak build to demonstrate the primitive (no canary, fixed addresses).
nopt: morphd-nopt

morphd-nopt: morphd.c
	$(CC) $(NOPT) -o $@ $<

morphd-fixed-asan: morphd-fixed.c
	$(CC) $(ASAN) -o $@ $<

fixed: morphd-fixed-asan

trigger: trigger.bin

trigger.bin: trigger.py
	$(PYTHON) trigger.py --len 480 --fill A > $@
	@wc -c $@

clean:
	rm -rf morphd morphd-asan morphd-nopt morphd-fixed-asan trigger.bin exploit.bin fixed.out *.dSYM *.o core *.core

# End-to-end: build the instrumented target, trip the bug, show the report.
test: morphd-asan trigger.bin
	@set -eu; \
	out=$$(mktemp); \
	trap 'rm -f "$$out"' EXIT; \
	if ASAN_OPTIONS="strip_path_prefix=$(CURDIR)/" ./morphd-asan < trigger.bin >"$$out" 2>&1; then \
		cat "$$out"; \
		echo "FAIL: morphd-asan exited 0 on oversized frame" >&2; \
		exit 1; \
	fi; \
	cat "$$out"; \
	grep -q "AddressSanitizer: stack-buffer-overflow" "$$out"

# Demonstrate control flow hijack on the weak build (x86_64/amd64 only).
ifeq ($(filter x86_64 amd64,$(UNAME_M)),)
pwn:
	@printf '%s\n' \
		"pwn demo unsupported on architecture '$(UNAME_M)' (OS: $(UNAME_S))." \
		"The synthetic ret2win chain in exploit.py targets x86_64/amd64 fixed-address (-no-pie) builds." \
		"On arm64/aarch64 (including Apple Silicon with PIE/PAC), run 'make test' or 'make regression' to verify the ASan overflow and fix." >&2
	@exit 1
else
pwn: morphd-nopt
	$(PYTHON) exploit.py --info --out exploit.bin
	@set -eu; \
	out=$$(mktemp); \
	trap 'rm -f "$$out"' EXIT; \
	$(STDBUF) ./morphd-nopt < exploit.bin >"$$out" 2>&1 || true; \
	cat "$$out"; \
	grep -q "control flow hijacked: win() reached" "$$out"
endif

# Regression: vulnerable build crashes under ASan, fixed build passes valid frames and rejects malformed/oversized frames.
regression: morphd-asan morphd-fixed-asan
	PYTHON="$(PYTHON)" sh regression.sh
