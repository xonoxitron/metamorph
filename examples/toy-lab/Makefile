UNAME_S    := $(shell uname -s)
PREFIX_MAP := -ffile-prefix-map=$(CURDIR)=.

CC      ?= cc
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
	python3 trigger.py --len 480 --fill A > $@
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

# Demonstrate control flow hijack on the weak build.
pwn: morphd-nopt
	python3 exploit.py --info --out exploit.bin
	@set -eu; \
	out=$$(mktemp); \
	trap 'rm -f "$$out"' EXIT; \
	$(STDBUF) ./morphd-nopt < exploit.bin >"$$out" 2>&1 || true; \
	cat "$$out"; \
	grep -q "control flow hijacked: win() reached" "$$out"

# Regression: vulnerable build crashes under ASan, fixed build passes valid frames and rejects oversized frames.
regression: morphd-asan morphd-fixed-asan
	sh regression.sh
