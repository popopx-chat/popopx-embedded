#!/usr/bin/env python3
"""Compare a firmware ELF against size-budgets.json.

Flash is text + data (the .data initialiser image), RAM is data + bss, as
reported by the target toolchain's `size -B`. ESP-IDF images use the IDF
size report instead (`--idf-report`): flash is "Total image size" and RAM
is the used DIRAM bytes, because a raw `size -B` sums flash-mapped
sections into `data` and overstates RAM by an order of magnitude. Exits
non-zero when a budget is exceeded so regressions fail the CI job that
produced the image.
"""
import argparse
import json
import os
import re
import subprocess
import sys

_LINE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+\d+\s+[0-9a-fA-F]+\s+\S+")
_IDF_TOTAL = re.compile(r"Total image size:\s*(\d+) bytes")
_IDF_DIRAM = re.compile(r"^\s*│\s*DIRAM\s*│\s*(\d+)", re.MULTILINE)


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


def measure_idf(report):
    try:
        with open(report, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as exc:
        print("check-size: cannot read %s: %s" % (report, exc))
        return None
    total = _IDF_TOTAL.search(text)
    diram = _IDF_DIRAM.search(text)
    if not total or not diram:
        print("check-size: no 'Total image size'/'DIRAM' row in %s" % report)
        return None
    return int(total.group(1)), int(diram.group(1))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--board", required=True, help="key in size-budgets.json")
    ap.add_argument("--elf")
    ap.add_argument("--size-tool",
                    help="e.g. arm-none-eabi-size")
    ap.add_argument("--idf-report",
                    help="idf.py size output; reads Total image size/DIRAM")
    ap.add_argument("--budgets", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "size-budgets.json"))
    args = ap.parse_args(argv)

    if args.idf_report:
        sizes = measure_idf(args.idf_report)
    elif args.elf and args.size_tool:
        sizes = measure(args.size_tool, args.elf)
    else:
        ap.error("provide --idf-report, or both --elf and --size-tool")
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
