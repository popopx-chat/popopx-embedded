#!/usr/bin/env python3
"""Verify the Embedded Offer vector corpus against the production core.

Checks the manifest (schema, digest, commit, counts), then executes every
core-executable vector through offer_probe and compares the core return
code, the binding digests and the pinned-key rule. Exit status 0 only if
every vector and every metadata check passes.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

OFFER_DIR = Path(__file__).resolve().parent
ROOT = OFFER_DIR.parents[2]
PROFILE = "POPOPX_MOBILE_PROFILE_V0_3"
CONTRACT = "OFFER"

# Core return code -> permitted client taxonomy categories.
RC_CLASS = {
    0: {"OFFER_OK", "OFFER_IDENTITY_MISMATCH"},
    -1: {"OFFER_URI_INVALID"},
    -5: {"OFFER_INPUT_TOO_LONG"},
    -7: {"OFFER_EXPIRED"},
    -12: {"OFFER_PAYLOAD_INVALID", "OFFER_SIGNATURE_INVALID"},
}
DECLARED_CLASS = {"OFFER_VALUE_INVALID", "OFFER_GATT_READ_FAILED",
                  "OFFER_GATT_DISCONNECTED"}
STAGES = ("expected_parse", "expected_decode", "expected_signature",
          "expected_expiry", "expected_identity_binding")
STAGE_VALUES = ("OK", "REJECT", "N/A")
PRODUCER_PATHS = ("core", "include", "pal", "CMakeLists.txt")


def fail(failures, message):
    failures.append(message)


def load_json(path, failures):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(failures, "%s missing" % path.relative_to(ROOT))
    except json.JSONDecodeError as exc:
        fail(failures, "%s: invalid JSON (%s)" % (path.relative_to(ROOT), exc))
    return None


def run_probe(probe, layer, now_s, raw_hex, failures, vector_id):
    try:
        proc = subprocess.run(
            [str(probe), layer, str(now_s), raw_hex],
            check=False, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(failures, "%s: probe failed to run (%s)" % (vector_id, exc))
        return None
    if proc.returncode != 0:
        fail(failures, "%s: probe exited %d: %s"
             % (vector_id, proc.returncode, proc.stderr.strip()))
        return None
    result = {}
    for line in proc.stdout.splitlines():
        if line.startswith("rc="):
            try:
                result["rc"] = int(line[3:])
            except ValueError:
                fail(failures, "%s: non-numeric rc %r" % (vector_id, line))
                return None
            continue
        match = re.match(r"^([a-z_]+)=([0-9a-f]*)$", line)
        if not match:
            fail(failures, "%s: unparsable probe line %r"
                 % (vector_id, line))
            return None
        result[match.group(1)] = match.group(2)
    if "rc" not in result:
        fail(failures, "%s: probe printed no rc" % vector_id)
        return None
    return result


def verify(args):
    failures = []
    manifest = load_json(OFFER_DIR / "manifest.json", failures)
    vectors_doc = load_json(OFFER_DIR / "offer-vectors.json", failures)
    if manifest is None or vectors_doc is None:
        return failures, None

    # ---- top-level identity -------------------------------------------
    for doc, where in ((manifest, "manifest.json"),
                       (vectors_doc, "offer-vectors.json")):
        if doc.get("schema_version") != 1:
            fail(failures, "%s: schema_version != 1" % where)
        if doc.get("profile") != PROFILE:
            fail(failures, "%s: profile %r != %r"
                 % (where, doc.get("profile"), PROFILE))
        if doc.get("contract") != CONTRACT:
            fail(failures, "%s: contract %r != %r"
                 % (where, doc.get("contract"), CONTRACT))

    # ---- commit binding ------------------------------------------------
    try:
        head = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        fail(failures, "git rev-parse HEAD failed (%s)" % exc)
        head = None
    commit = manifest.get("embedded_commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}",
                                                       commit):
        fail(failures, "manifest embedded_commit %r is not a full commit id"
             % (commit,))
    elif head and commit != head:
        # A commit cannot contain its own SHA, so the pin names the commit
        # the vectors were generated and measured at. It must sit on HEAD's
        # history, and no producer may have moved since it.
        ancestor = subprocess.run(
            ["git", "-C", str(ROOT), "merge-base", "--is-ancestor",
             commit, head], check=False)
        if ancestor.returncode != 0:
            fail(failures, "manifest embedded_commit %r is not an ancestor "
                 "of HEAD %r" % (commit, head))
        else:
            moved = subprocess.run(
                ["git", "-C", str(ROOT), "diff", "--quiet", commit, head,
                 "--"] + list(PRODUCER_PATHS), check=False)
            if moved.returncode != 0:
                fail(failures, "producer paths changed between pinned "
                     "commit %r and HEAD %r" % (commit, head))
    if head:
        dirty = subprocess.run(
            ["git", "-C", str(ROOT), "diff", "--quiet", "HEAD", "--"]
            + list(PRODUCER_PATHS), check=False)
        if dirty.returncode != 0:
            fail(failures, "producer paths differ from HEAD in the "
                 "working tree")
    if vectors_doc.get("embedded_commit") != commit:
        fail(failures, "vectors embedded_commit differs from manifest")
    gen = manifest.get("generator") or {}
    if not isinstance(gen.get("name"), str) or not isinstance(
            gen.get("version"), str):
        fail(failures, "manifest generator block incomplete")

    # ---- vectors file digest ------------------------------------------
    raw = (OFFER_DIR / "offer-vectors.json").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    recorded = (manifest.get("digest") or {}).get("vectors_sha256")
    if recorded != digest:
        fail(failures, "manifest digest %r != live sha256 %r"
             % (recorded, digest))

    # ---- counts --------------------------------------------------------
    details = vectors_doc.get("vectors") or []
    index = manifest.get("vectors") or []
    counts = {
        "positive": sum(1 for v in details if v.get("category") == "positive"),
        "negative": sum(1 for v in details if v.get("category") == "negative"),
        "executable": sum(1 for v in details if v.get("executable_in_core")),
        "declared": sum(1 for v in details if not v.get("executable_in_core")),
    }
    if vectors_doc.get("vector_count") != len(details):
        fail(failures, "vectors vector_count %r != %d entries"
             % (vectors_doc.get("vector_count"), len(details)))
    if manifest.get("vector_count") != len(details):
        fail(failures, "manifest vector_count %r != %d entries"
             % (manifest.get("vector_count"), len(details)))
    if manifest.get("positive_count") != counts["positive"]:
        fail(failures, "manifest positive_count mismatch")
    if manifest.get("negative_count") != counts["negative"]:
        fail(failures, "manifest negative_count mismatch")
    if manifest.get("core_executable_count") != counts["executable"]:
        fail(failures, "manifest core_executable_count mismatch")
    if manifest.get("transport_declared_count") != counts["declared"]:
        fail(failures, "manifest transport_declared_count mismatch")

    # ---- per-vector verification --------------------------------------
    seen = set()
    trusted = (manifest.get("trusted_context") or {}).get(
        "device_public_key_hex")
    if not isinstance(trusted, str) or len(trusted) != 64:
        fail(failures, "manifest trusted_context.device_public_key_hex invalid")
        trusted = None

    if [v.get("id") for v in index] != [v.get("id") for v in details]:
        fail(failures, "manifest vector index does not match vectors file")

    passed = 0
    for i, vector in enumerate(details):
        vid = vector.get("id", "<missing id>")
        if vid in seen:
            fail(failures, "%s: duplicate id" % vid)
        seen.add(vid)

        layer = vector.get("input_layer")
        if layer not in ("GATT_CHARACTERISTIC_BYTES", "URI_BYTES",
                         "SIGNED_OFFER_BYTES"):
            fail(failures, "%s: bad input_layer %r" % (vid, layer))
        for stage in STAGES:
            if vector.get(stage) not in STAGE_VALUES:
                fail(failures, "%s: %s=%r" % (vid, stage, vector.get(stage)))
        final = vector.get("expected_final_result")
        if final not in ("ACCEPT", "REJECT"):
            fail(failures, "%s: bad expected_final_result %r" % (vid, final))
        error = vector.get("expected_error")
        raw_hex = vector.get("raw_input_hex", "")
        if len(raw_hex) != 2 * vector.get("raw_input_len", -1):
            fail(failures, "%s: raw_input_len does not match hex" % vid)
        if hashlib.sha256(bytes.fromhex(raw_hex)).hexdigest() != vector.get(
                "raw_input_sha256"):
            fail(failures, "%s: raw_input_sha256 mismatch" % vid)
        for key in ("category", "input_layer", "executable_in_core", "now_s",
                    "expected_final_result", "expected_error"):
            if index[i].get(key) != vector.get(key):
                fail(failures, "%s: manifest index %s diverges" % (vid, key))

        if not vector.get("executable_in_core"):
            if vector.get("expected_core_rc") is not None:
                fail(failures, "%s: declared-only vector has a core rc" % vid)
            if error not in DECLARED_CLASS:
                fail(failures, "%s: declared-only vector has core error %r"
                     % (vid, error))
            continue
        if len(raw_hex) % 2 != 0:
            fail(failures, "%s: odd hex length" % vid)
            continue

        result = run_probe(args.probe, layer, vector.get("now_s", 0), raw_hex,
                           failures, vid)
        if result is None:
            continue
        rc = result["rc"]
        if rc != vector.get("expected_core_rc"):
            fail(failures, "%s: core rc %d != expected %r"
                 % (vid, rc, vector.get("expected_core_rc")))
            continue
        if error not in RC_CLASS.get(rc, set()):
            fail(failures, "%s: error %r not permitted for rc %d"
                 % (vid, error, rc))
        if final == "ACCEPT" and rc != 0:
            fail(failures, "%s: ACCEPT with rc %d" % (vid, rc))
        if final == "REJECT" and rc == 0 and error != "OFFER_IDENTITY_MISMATCH":
            fail(failures, "%s: REJECT with rc 0 but error %r" % (vid, error))
        if vector.get("expected_identity_binding") == "OK" and rc != 0:
            fail(failures, "%s: binding OK but rc %d" % (vid, rc))
        if rc == 0:
            expected = vector.get("expected_identity") or {}
            for probe_key, doc_key in (
                    ("pairing_id", "pairing_id_hex"),
                    ("nonce_hash", "offer_nonce_hash_hex"),
                    ("peer_pub", "peer_pub_hex")):
                if expected.get(doc_key) != result.get(probe_key):
                    fail(failures, "%s: %s hex mismatch (expected %r, core %r)"
                         % (vid, probe_key, expected.get(doc_key),
                            result.get(probe_key)))
            peer = result.get("peer_pub")
            if trusted and error == "OFFER_IDENTITY_MISMATCH":
                if peer == trusted:
                    fail(failures, "%s: mismatch vector carries the trusted key"
                         % vid)
            elif trusted and peer != trusted:
                fail(failures, "%s: accepted vector key is not the trusted key"
                     % vid)
        else:
            if vector.get("expected_identity") is not None:
                fail(failures, "%s: decoder rejection carries identity evidence"
                     % vid)
        passed += 1

    summary = {
        "total": len(details),
        "positive": counts["positive"],
        "negative": counts["negative"],
        "executable": counts["executable"],
        "declared": counts["declared"],
        "passed": passed,
        "commit": commit,
        "generator": "%s %s" % (gen.get("name"), gen.get("version")),
        "sha256": digest,
    }
    return failures, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", required=True,
                        help="path to the compiled offer_probe binary")
    parser.add_argument("--build-dir", default="",
                        help="informational: build tree the probe linked")
    args = parser.parse_args()

    failures, summary = verify(args)
    if summary is None:
        for message in failures:
            print("offer vectors: FAIL: %s" % message, file=sys.stderr)
        print("offer vectors: corpus FAILED")
        return 1
    print("offer vectors: %d total (%d positive, %d negative), "
          "%d core-executable, %d transport-declared"
          % (summary["total"], summary["positive"], summary["negative"],
             summary["executable"], summary["declared"]))
    if failures:
        for message in failures:
            print("offer vectors: FAIL: %s" % message, file=sys.stderr)
        print("offer vectors: %d passed, %d failed"
              % (summary["passed"], len(failures)))
        return 1
    print("offer vectors: %d passed, 0 failed" % summary["passed"])
    print("offer vectors: manifest OK (embedded_commit %s, generator %s, "
          "sha256 %s)" % (summary["commit"], summary["generator"],
                          summary["sha256"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
