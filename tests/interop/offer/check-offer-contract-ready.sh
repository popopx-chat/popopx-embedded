#!/bin/sh
# Readiness gate for the Mobile Profile v0.3 Offer contract package.
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
#
# Exits 0 and prints the three readiness lines only when: all six package
# files exist, the audit records a PASS, the audit metadata matches the
# live manifest and HEAD, and the full vector corpus verifies against the
# built core.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
fail=0

missing() {
    echo "check-offer-contract-ready: missing $1"
    fail=1
}

[ -f "$root/docs/en/offer-contract-v0.3.md" ] || missing docs/en/offer-contract-v0.3.md
[ -f "$root/docs/zh-Hans/offer-contract-v0.3.md" ] || missing docs/zh-Hans/offer-contract-v0.3.md
[ -f "$root/tests/interop/offer/manifest.json" ] || missing tests/interop/offer/manifest.json
[ -f "$root/tests/interop/offer/offer-vectors.json" ] || missing tests/interop/offer/offer-vectors.json
[ -f "$root/tests/interop/offer/README.md" ] || missing tests/interop/offer/README.md
[ -f "$root/docs/reports/EMBEDDED_OFFER_CONTRACT_AUDIT.md" ] || missing docs/reports/EMBEDDED_OFFER_CONTRACT_AUDIT.md

audit="$root/docs/reports/EMBEDDED_OFFER_CONTRACT_AUDIT.md"
if [ -f "$audit" ]; then
    grep -q '^EMBEDDED_OFFER_CONTRACT_AUDIT = PASS$' "$audit" || {
        echo "check-offer-contract-ready: audit does not record PASS"
        fail=1
    }
    grep -q '^EMBEDDED_OFFER_VECTOR_CORPUS = PASS$' "$audit" || {
        echo "check-offer-contract-ready: audit does not record a passing corpus"
        fail=1
    }
fi

if [ "$fail" = 0 ]; then
    python3 - "$root" <<'EOF' || fail=1
import json
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
manifest = json.loads(
    (root / "tests/interop/offer/manifest.json").read_text(encoding="utf-8"))
audit = (root / "docs/reports/EMBEDDED_OFFER_CONTRACT_AUDIT.md").read_text(
    encoding="utf-8")
head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                      check=True, capture_output=True,
                      text=True).stdout.strip()
expected = {
    "EMBEDDED_OFFER_AUDIT_COMMIT": manifest["embedded_commit"],
    "EMBEDDED_OFFER_VECTOR_COUNT": str(manifest["vector_count"]),
    "EMBEDDED_OFFER_GENERATOR_VERSION": manifest["generator"]["version"],
    "EMBEDDED_OFFER_VECTOR_MANIFEST_SHA256":
        __import__("hashlib").sha256(
            (root / "tests/interop/offer/manifest.json").read_bytes()
        ).hexdigest(),
}
problems = 0
for key, value in expected.items():
    needle = "%s = %s" % (key, value)
    if needle + "\n" not in audit:
        print("check-offer-contract-ready: audit metadata mismatch, "
              "expected %r" % needle, file=sys.stderr)
        problems += 1
producers = ["core", "include", "pal", "CMakeLists.txt"]
commit = manifest["embedded_commit"]
if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}",
                                                   commit):
    print("check-offer-contract-ready: manifest commit %r is not a full "
          "commit id" % (commit,), file=sys.stderr)
    problems += 1
elif commit != head:
    ancestor = subprocess.run(
        ["git", "-C", str(root), "merge-base", "--is-ancestor",
         commit, head], check=False)
    if ancestor.returncode != 0:
        print("check-offer-contract-ready: manifest commit %s is not an "
              "ancestor of HEAD %s" % (commit, head), file=sys.stderr)
        problems += 1
    else:
        moved = subprocess.run(
            ["git", "-C", str(root), "diff", "--quiet", commit, head,
             "--"] + producers, check=False)
        if moved.returncode != 0:
            print("check-offer-contract-ready: producer paths changed "
                  "between pinned commit %s and HEAD %s"
                  % (commit, head), file=sys.stderr)
            problems += 1
dirty = subprocess.run(
    ["git", "-C", str(root), "diff", "--quiet", "HEAD", "--"] + producers,
    check=False)
if dirty.returncode != 0:
    print("check-offer-contract-ready: producer paths differ from HEAD in "
          "the working tree", file=sys.stderr)
    problems += 1
sys.exit(1 if problems else 0)
EOF
fi

if [ "$fail" = 0 ]; then
    sh "$here/verify-offer-vectors.sh" || fail=1
fi

if [ "$fail" = 0 ]; then
    echo "OFFER_CONTRACT_READY = PASS"
    echo "OFFER_VECTOR_CORPUS = PASS"
    echo "OFFER_CLIENT_IMPLEMENTATION_ALLOWED = YES"
else
    echo "OFFER_CONTRACT_READY = BLOCKED"
    echo "OFFER_VECTOR_CORPUS = BLOCKED"
    echo "OFFER_CLIENT_IMPLEMENTATION_ALLOWED = NO"
    exit 1
fi
