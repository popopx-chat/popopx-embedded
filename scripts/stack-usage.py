#!/usr/bin/env python3
"""Summarise GCC -fstack-usage (.su) files: largest stack frames per build.

Each .su line is `file:line:col:function<TAB>bytes<TAB>qualifier` where the
qualifier may carry `static`, `dynamic` and `bounded`/`unbounded`. Frames
marked dynamic or unbounded have no compile-time size ceiling and deserve
the most scrutiny on MCU targets. This is a report, not a gate: it always
exits 0 (a CI step that also builds may still fail upstream of it).
"""
import argparse
import os
import sys


def parse_line(line):
    parts = line.rstrip("\n").split("\t")
    if len(parts) != 3:
        return None
    loc, size, qual = parts
    try:
        nbytes = int(size)
    except ValueError:
        return None
    if ":" not in loc:
        return None
    return loc, nbytes, qual


def collect(rows, path):
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for name in sorted(files):
                if name.endswith(".su"):
                    collect(rows, os.path.join(root, name))
        return
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                row = parse_line(line)
                if row:
                    rows.append(row)
    except OSError as exc:
        print("stack-usage: cannot read %s: %s" % (path, exc))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("paths", nargs="+",
                    help="build directory (searched for *.su) or .su files")
    ap.add_argument("--top", type=int, default=15,
                    help="number of frames to print (default 15)")
    args = ap.parse_args(argv)

    rows = []
    for path in args.paths:
        collect(rows, path)
    if not rows:
        print("stack-usage: no .su records found (was the build made with "
              "-fstack-usage?)")
        return 0

    rows.sort(key=lambda r: r[1], reverse=True)
    dynamic = sum(1 for _loc, _n, qual in rows
                  if "dynamic" in qual or "unbounded" in qual)
    print("stack-usage: %d frames, %d dynamic/unbounded, top %d by size"
          % (len(rows), dynamic, min(args.top, len(rows))))
    for loc, nbytes, qual in rows[:args.top]:
        flags = [f for f in ("dynamic", "unbounded") if f in qual]
        mark = ("  " + "/".join(flags).upper()) if flags else ""
        print("  %7d B  %s%s" % (nbytes, loc, mark))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
