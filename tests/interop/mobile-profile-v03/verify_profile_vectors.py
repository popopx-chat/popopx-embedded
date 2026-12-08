#!/usr/bin/env python3
"""Verify the Mobile Profile v0.3 vector corpus against the production core.

Checks the manifest (schema, digest, commit, counts, index equality), then
executes every vector through profile_probe and compares the observed
outcome - return codes per frame, mailbox payload digest, Auth status
bytes, notification sizes and stream digest - with the recorded
expectation. Exit status 0 only if every vector and every metadata check
passes. The four lanes cover everything the Offer corpus does not: the
credential URI, the 0005 Auth characteristic, the 0006 CRL characteristic
(legacy and v0.3 fragments) and the ATT-value 512-byte TX clamp.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

CORPUS_DIR = Path(__file__).resolve().parent
ROOT = CORPUS_DIR.parents[2]
PROFILE = "POPOPX_MOBILE_PROFILE_V0_3"
CONTRACT = "MOBILE_PROFILE_V0_3_LANES"
GEN_NAME = "embedded-mobile-profile-vector-generator"
LANE_COUNTS = {
    "credential_uri": 14,
    "auth_gatt": 5,
    "auth_status": 2,
    "crl_gatt": 13,
    "mtu_clamp": 8,
}
TOTAL_COUNT = sum(LANE_COUNTS.values())
CRED_PREFIX = "popopx://cred?v=1&c="
ERROR_BY_RC = {
    0: "NONE",
    -1: "LANE_INPUT_INVALID",
    -2: "LANE_STATE_VIOLATION",
    -3: "LANE_DIGEST_MISMATCH",
    -5: "LANE_INPUT_TOO_LONG",
    -10: "LANE_MAILBOX_FULL",
    -12: "LANE_CREDENTIAL_INVALID",
}
OK, ARG, STATE, AUTH, BUFFER, FULL, EMPTY, CREDENTIAL = 0, -1, -2, -3, -5, -10, -11, -12
AUTH_KIND, CRL_KIND = 1, 2


def fail(failures, message):
    failures.append(message)


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate key %r" % key)
        seen[key] = value
    return seen


def load_json(path, failures):
    try:
        text = path.read_text(encoding="utf-8")
        return json.loads(text, object_pairs_hook=_no_duplicates)
    except FileNotFoundError:
        fail(failures, "%s missing" % path.name)
    except (json.JSONDecodeError, ValueError) as exc:
        fail(failures, "%s: invalid JSON (%s)" % (path.name, exc))
    return None


def terminal_rc(vector):
    if vector["lane"] == "crl_gatt" and vector.get("expected_frame_rcs"):
        return vector["expected_frame_rcs"][-1]
    return vector["expected_core_rc"]


def parse_probe_stdout(stdout, failures, vector_id):
    result = {}
    for line in stdout.splitlines():
        match = re.match(r"^([a-z0-9_]+)=(.*)$", line)
        if not match:
            fail(failures, "%s: unparsable probe line %r"
                 % (vector_id, line))
            return None
        result[match.group(1)] = match.group(2)
    return result


def run_probe(probe, argv, failures, vector_id):
    try:
        proc = subprocess.run(
            [str(probe)] + argv, check=False, capture_output=True,
            text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(failures, "%s: probe failed to run (%s)" % (vector_id, exc))
        return None
    if proc.returncode != 0:
        fail(failures, "%s: probe exited %d: %s"
             % (vector_id, proc.returncode, proc.stderr.strip()))
        return None
    return parse_probe_stdout(proc.stdout, failures, vector_id)


def as_int(result, key, failures, vector_id):
    try:
        return int(result[key])
    except (KeyError, ValueError):
        fail(failures, "%s: probe did not report %s" % (vector_id, key))
        return None


def cmp_int(result, key, expected, failures, vector_id):
    value = as_int(result, key, failures, vector_id)
    if value is not None and value != expected:
        fail(failures, "%s: %s %d != expected %d"
             % (vector_id, key, value, expected))


def cmp_mailbox(result, expected, failures, vector_id):
    if expected is None:
        cmp_int(result, "pop_rc", EMPTY, failures, vector_id)
        return
    kind = AUTH_KIND if expected["kind"] == "AUTH" else CRL_KIND
    cmp_int(result, "pop_rc", OK, failures, vector_id)
    cmp_int(result, "pop_kind", kind, failures, vector_id)
    cmp_int(result, "pop_len", expected["len"], failures, vector_id)
    if result.get("pop_sha256") != expected["sha256"]:
        fail(failures, "%s: pop_sha256 %r != expected %r"
             % (vector_id, result.get("pop_sha256"), expected["sha256"]))


def verify_vector(probe, vector, failures):
    vid = vector["id"]
    lane = vector["lane"]
    rc = terminal_rc(vector)

    if vector.get("expected_core_rc_name") is None:
        fail(failures, "%s: missing expected_core_rc_name" % vid)
    if vector.get("expected_error") != ERROR_BY_RC.get(rc):
        fail(failures, "%s: expected_error %r does not match rc %d"
             % (vid, vector.get("expected_error"), rc))

    if lane == "credential_uri":
        if vector["category"] == "positive" and \
                not vector["raw_input_hex"].startswith(
                    CRED_PREFIX.encode().hex()):
            fail(failures, "%s: URI does not start with the cred prefix"
                 % vid)
        result = run_probe(probe, ["cred_uri", vector["raw_input_hex"]],
                           failures, vid)
        if result is None:
            return
        cmp_int(result, "rc", rc, failures, vid)
        if rc == OK:
            if result.get("cred_sha256") != vector.get(
                    "expected_cred_sha256"):
                fail(failures, "%s: cred_sha256 differs" % vid)
            cmp_int(result, "uri_len", vector["expected_uri_len"],
                    failures, vid)
        return

    if lane == "auth_gatt":
        argv = ["auth_write", vector["raw_input_hex"]]
        preloads = vector.get("preload_frames_hex") or []
        argv.extend(preloads)
        result = run_probe(probe, argv, failures, vid)
        if result is None:
            return
        cmp_int(result, "rc", rc, failures, vid)
        status = vector["expected_status"]
        cmp_int(result, "state", status["state"], failures, vid)
        cmp_int(result, "reason_byte", status["reason_byte"], failures, vid)
        cmp_mailbox(result, vector["expected_mailbox"], failures, vid)
        for index in range(len(preloads)):
            cmp_int(result, "preload%d_rc" % index, OK, failures, vid)
        if preloads:
            cmp_int(result, "mailbox_count", len(preloads) - 1, failures,
                    vid)
        return

    if lane == "auth_status":
        input_status = vector["input_status"]
        result = run_probe(
            probe,
            ["auth_status", str(input_status["state"]),
             str(input_status["reason"])],
            failures, vid)
        if result is None:
            return
        status = vector["expected_status"]
        cmp_int(result, "state", status["state"], failures, vid)
        cmp_int(result, "reason_byte", status["reason_byte"], failures, vid)
        return

    if lane == "crl_gatt":
        argv = ["crl_write"] + list(vector["frames_hex"])
        result = run_probe(probe, argv, failures, vid)
        if result is None:
            return
        rcs = vector["expected_frame_rcs"]
        if len(rcs) != vector["frame_count"]:
            fail(failures, "%s: frame_count %d != rcs %d"
                 % (vid, vector["frame_count"], len(rcs)))
        for index, want in enumerate(rcs):
            cmp_int(result, "f%d_rc" % index, want, failures, vid)
        cmp_mailbox(result, vector["expected_mailbox"], failures, vid)
        return

    if lane == "mtu_clamp":
        result = run_probe(
            probe,
            ["mtu_clamp", str(vector["chunk_max"]),
             vector["raw_input_hex"]],
            failures, vid)
        if result is None:
            return
        cmp_int(result, "rc", rc, failures, vid)
        sizes = vector.get("expected_notification_sizes")
        if sizes:
            cmp_int(result, "calls", len(sizes), failures, vid)
            got = result.get("sizes", "")
            want = ",".join(str(n) for n in sizes)
            if got != want:
                fail(failures, "%s: sizes %r != expected %r"
                     % (vid, got, want))
            if sum(sizes) != vector["raw_input_len"] + 2:
                fail(failures, "%s: sizes do not cover prefix+frame" % vid)
            cmp_int(result, "stream_len", vector["raw_input_len"] + 2,
                    failures, vid)
            if result.get("stream_sha256") != vector.get(
                    "expected_stream_sha256"):
                fail(failures, "%s: stream_sha256 differs" % vid)
        return

    fail(failures, "%s: unknown lane %r" % (vid, lane))


def verify(args):
    failures = []
    manifest = load_json(CORPUS_DIR / "manifest.json", failures)
    vectors_doc = load_json(CORPUS_DIR / "profile-vectors.json", failures)
    if manifest is None or vectors_doc is None:
        return failures

    for doc, where in ((manifest, "manifest.json"),
                       (vectors_doc, "profile-vectors.json")):
        if doc.get("schema_version") != 1:
            fail(failures, "%s: schema_version != 1" % where)
        if doc.get("profile") != PROFILE:
            fail(failures, "%s: profile %r != %r"
                 % (where, doc.get("profile"), PROFILE))
        if doc.get("contract") != CONTRACT:
            fail(failures, "%s: contract %r != %r"
                 % (where, doc.get("contract"), CONTRACT))
        gen = doc.get("generator") or {}
        if gen.get("name") != GEN_NAME:
            fail(failures, "%s: generator name %r != %r"
                 % (where, gen.get("name"), GEN_NAME))
        if not isinstance(gen.get("version"), str):
            fail(failures, "%s: generator version missing" % where)

    try:
        head = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        fail(failures, "git rev-parse HEAD failed (%s)" % exc)
        head = None
    commit = manifest.get("embedded_commit")
    if not isinstance(commit, str) or \
            not re.fullmatch(r"[0-9a-f]{40}", commit):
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
                 "--", "core", "include", "examples/interop"], check=False)
            if moved.returncode != 0:
                fail(failures, "producer paths changed between pinned "
                     "commit %r and HEAD %r" % (commit, head))
    if head:
        dirty = subprocess.run(
            ["git", "-C", str(ROOT), "diff", "--quiet", "HEAD", "--",
             "core", "include", "examples/interop"], check=False)
        if dirty.returncode != 0:
            fail(failures, "producer paths differ from HEAD in the "
                 "working tree")
    if vectors_doc.get("embedded_commit") != commit:
        fail(failures, "vectors embedded_commit differs from manifest")

    digest = manifest.get("digest") or {}
    if digest.get("algorithm") != "SHA-256":
        fail(failures, "manifest digest algorithm is not SHA-256")
    if digest.get("vectors_file") != "profile-vectors.json":
        fail(failures, "manifest digest names %r"
             % digest.get("vectors_file"))
    raw = (CORPUS_DIR / "profile-vectors.json").read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if digest.get("vectors_sha256") != actual_sha:
        fail(failures, "vectors sha256 %r != manifest %r"
             % (actual_sha, digest.get("vectors_sha256")))

    vectors = vectors_doc.get("vectors") or []
    if manifest.get("vector_count") != len(vectors) or \
            vectors_doc.get("vector_count") != len(vectors):
        fail(failures, "vector_count disagrees with the vector list")
    positives = sum(1 for v in vectors if v["category"] == "positive")
    negatives = sum(1 for v in vectors if v["category"] == "negative")
    if positives + negatives != len(vectors):
        fail(failures, "unknown category present")
    if manifest.get("positive_count") != positives:
        fail(failures, "positive_count %r != %d"
             % (manifest.get("positive_count"), positives))
    if manifest.get("negative_count") != negatives:
        fail(failures, "negative_count %r != %d"
             % (manifest.get("negative_count"), negatives))
    if len(vectors) != TOTAL_COUNT:
        fail(failures, "vector count %d != frozen catalogue %d"
             % (len(vectors), TOTAL_COUNT))
    lanes = {}
    for vector in vectors:
        lanes[vector["lane"]] = lanes.get(vector["lane"], 0) + 1
    if lanes != LANE_COUNTS:
        fail(failures, "lane counts %r != frozen %r"
             % (lanes, LANE_COUNTS))

    indexed = manifest.get("vectors") or []
    if len(indexed) != len(vectors):
        fail(failures, "manifest index length differs")
    for recorded, vector in zip(indexed, vectors):
        for key in ("id", "category", "lane"):
            if recorded.get(key) != vector.get(key):
                fail(failures, "%s: manifest index %s differs"
                     % (vector.get("id"), key))
        if recorded.get("executable_in_core") is not True or \
                vector.get("executable_in_core") is not True:
            fail(failures, "%s: executable_in_core not true"
                 % vector.get("id"))
        if recorded.get("expected_core_rc") != terminal_rc(vector):
            fail(failures, "%s: manifest expected_core_rc differs from the "
                 "vectors file" % vector.get("id"))
        if recorded.get("expected_error") != vector.get("expected_error"):
            fail(failures, "%s: manifest expected_error differs"
                 % vector.get("id"))

    ids = [v["id"] for v in vectors]
    if len(set(ids)) != len(ids):
        fail(failures, "duplicate vector ids")

    context = manifest.get("trusted_context") or {}
    for key in ("device_public_key_hex", "issuer_public_key_hex"):
        value = context.get(key)
        if not isinstance(value, str) or \
                not re.fullmatch(r"[0-9a-f]{64}", value):
            fail(failures, "trusted_context.%s is not a 32-byte hex key"
                 % key)

    probe = Path(args.probe)
    passed = 0
    before = len(failures)
    for vector in vectors:
        verify_vector(probe, vector, failures)
        if len(failures) == before:
            passed += 1
        else:
            before = len(failures)

    print("profile vectors: %d passed, %d failed"
          % (passed, len(vectors) - passed))
    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--probe", required=True,
                        help="path to the compiled profile_probe")
    parser.add_argument("--build-dir", default=None,
                        help="build tree the probe links (informational)")
    args = parser.parse_args()
    failures = verify(args)
    if failures:
        for message in failures:
            print("FAIL: %s" % message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
