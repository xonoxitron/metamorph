CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra
ASAN    := -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1
NOPT    := -fno-stack-protector -no-pie -g -O0

.PHONY: all asan nopt fixed trigger clean test pwn regression

all: morphd

morphd: morphd.c
	$(CC) $(CFLAGS) -o $@ $<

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

trigger.bin:
	python3 trigger.py --len 480 --fill A > $@
	@wc -c $@

clean:
	rm -f morphd morphd-asan morphd-nopt morphd-fixed-asan trigger.bin exploit.bin fixed.out

# End-to-end: build the instrumented target, trip the bug, show the report.
test: morphd-asan trigger.bin
	./morphd-asan < trigger.bin || true

# Demonstrate control flow hijack on the weak build.
pwn: morphd-nopt
	python3 exploit.py --info --out exploit.bin
	stdbuf -o0 ./morphd-nopt < exploit.bin || true

# Regression: vulnerable build crashes, fixed build rejects the frame.
regression: morphd-asan morphd-fixed-asan trigger.bin
	sh regression.sh
