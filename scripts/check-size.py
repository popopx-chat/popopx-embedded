#!/usr/bin/env python3
"""Compare a firmware ELF against size-budgets.json.

Flash is text + data (the .data initialiser image), RAM is data + bss, as
reported by the target toolchain's `size -B`. Exits non-zero when a budget
is exceeded so regressions fail the CI job that produced the image.
"""
import argparse
import json
import os
import re
import subprocess
import sys

_LINE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+\d+\s+[0-9a-fA-F]+\s+\S+")


def measure(size_tool, elf):
    out = subprocess.run([size_tool, "-B", elf], capture_output=True,
                         text=True)
    if out.returncode != 0:
        print("check-size: %s failed on %s\n%s"
              % (size_tool, elf, out.stderr.strip()))
        return None
    text = data = bss = None
    for line in out.stdout.splitlines():
        m = _LINE.match(line)
        if m:
            text, data, bss = (int(m.group(1)), int(m.group(2)),
                               int(m.group(3)))
    if text is None:
        print("check-size: could not parse the output of %s" % size_tool)
        return None
    return text + data, data + bss


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--board", required=True, help="key in size-budgets.json")
    ap.add_argument("--elf", required=True)
    ap.add_argument("--size-tool", required=True,
                    help="e.g. arm-none-eabi-size")
    ap.add_argument("--budgets", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "size-budgets.json"))
    args = ap.parse_args(argv)

    sizes = measure(args.size_tool, args.elf)
    if sizes is None:
        return 2
    flash, ram = sizes

    with open(args.budgets) as f:
        boards = json.load(f)["boards"]
    budget = boards.get(args.board)
    if budget is None:
        print("check-size: no budget for board %r" % args.board)
        return 2

    print("%-16s flash %7d / %7d B   ram %6d / %6d B"
          % (args.board, flash, budget["flash"], ram, budget["ram"]))
    over = []
    if flash > budget["flash"]:
        over.append("flash %d > %d B (+%d)"
                    % (flash, budget["flash"], flash - budget["flash"]))
    if ram > budget["ram"]:
        over.append("ram %d > %d B (+%d)"
                    % (ram, budget["ram"], ram - budget["ram"]))
    if over:
        print("check-size: OVER BUDGET for %s: %s"
              % (args.board, ", ".join(over)))
        return 1
    print("check-size: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
