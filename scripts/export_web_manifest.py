#!/usr/bin/env python3
"""PECS - website manifest export (generated/web-manifest.json).

Usage:
    python3 scripts/export_web_manifest.py            # print manifest
    python3 scripts/export_web_manifest.py --check    # verify committed files
    python3 scripts/export_web_manifest.py --write    # regenerate committed files

Merges the public facts the official site consumes from committed,
gate-checked sources only:
    generated/pecs_constants.json   - version and frozen PECS wire sizes
    scripts/size-budgets.json       - per-board flash/RAM budget tiers,
                                      measurement run and coverage floor
    generated/transport-matrix.json - transport tiers (reference /
                                      contract / custom), each with the
                                      code and doc evidence it rests on
    generated/release-manifest.json - release identity and bilingual notes
    scripts/hardware-matrix.json    - the four phone/board interop
                                      combinations, per-lane verification
                                      levels, board compile proofs and the
                                      (empty) hardware-run ledger
    docs/*/mobile-profile.md        - Mobile Profile version and UUIDs,
                                      asserted verbatim in both languages
    docs/*/interop-evidence.md      - the evidence page must quote the
                                      host-suite check counts from the
                                      hardware matrix, in both languages
    LICENSE                         - product license
Every evidence path is asserted to exist, the CI job/step names the
board rows rest on must still appear in .github/workflows/ci.yml, and the
coverage floor and version quoted by README.md and docs/*/release.md are
re-measured against the manifest, so moving a file or editing a quoted
number fails the export instead of shipping a stale claim. The hardware
matrix is exported verbatim to generated/hardware-matrix.json and
embedded under "hardware_matrix" in the web manifest; --check compares
both files. Recalibrate the structured source files together with each
release.

Pure Python, no third-party imports. Output is deterministic (sorted keys,
no timestamps), so --check is a byte comparison.

SPDX-License-Identifier: MIT
Copyright (c) 2026 POPOPX
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT = "generated/web-manifest.json"
HW_OUTPUT = "generated/hardware-matrix.json"

CONSTANTS = "generated/pecs_constants.json"
BUDGETS = "scripts/size-budgets.json"
TRANSPORT_MATRIX = "generated/transport-matrix.json"
RELEASE_MANIFEST = "generated/release-manifest.json"
HARDWARE_MATRIX = "scripts/hardware-matrix.json"
CI_WORKFLOW = ".github/workflows/ci.yml"
LICENSE = "LICENSE"

# Both structured source files carry this schema number.
SOURCE_SCHEMA_VERSION = 1

REPOSITORY = "https://github.com/popopx-chat/popopx-embedded"
LICENSE_URL = REPOSITORY + "/blob/main/LICENSE"

TRANSPORT_TIERS = ("reference", "contract", "custom")

# Hardware matrix vocabulary. The ledger must name exactly these
# combinations, lanes, levels and boards; the four combinations differ by
# the phone dialect only, because both device families run the same
# profile core.
HW_LEVELS = ("compile_verified", "host_simulated", "hardware_pending")
HW_LANES = ("offer", "session", "d2d", "credential", "crl_legacy",
            "crl_fragments", "receipts")
HW_COMBOS = {
    "esp32s3-android": ("esp32s3", "android"),
    "nrf52840-android": ("nrf52840", "android"),
    "esp32s3-ios": ("esp32s3", "ios"),
    "nrf52840-ios": ("nrf52840", "ios"),
}
HW_BOARDS = ("esp32s3", "stm32f407", "stm32h563", "nrf52840", "rp2040")
HW_VERIFICATION_TIERS = ("compile_and_host_simulated", "hardware_verified")
HW_RUN_REQUIRED = ("id", "board", "board_rev", "client_platform",
                   "client_build", "sdk_commit", "mtu", "session_flow",
                   "log_digest", "date", "summary")
HW_RUN_FIELDS = {
    "id": {"type": "integer"},
    "board": {"type": "string", "enum": list(HW_BOARDS)},
    "board_rev": {"type": "string"},
    "client_platform": {"type": "string", "enum": ["android", "ios"]},
    "client_build": {"type": "string"},
    "sdk_commit": {"type": "string", "pattern": r"[0-9a-f]{7,40}"},
    "mtu": {"type": "integer", "enum": [23, 247, 517]},
    "session_flow": {"type": "string"},
    "log_digest": {"type": "string", "pattern": r"[0-9a-f]{64}"},
    "date": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$"},
    "summary": {"type": "object", "bilingual": ["en", "zh"]},
}
TAG_RE = re.compile(r"v\d+\.\d+\.\d+")

# The evidence page must quote the host-suite check counts the hardware
# matrix records; every match is compared, so an edited number fails.
DOC_HW_CHECK_PATTERNS = [
    ("docs/en/interop-evidence.md", r"(\d+) checks, 0 failures"),
    ("docs/zh-Hans/interop-evidence.md", r"(\d+) 项检查、0 失败"),
]

# Mobile Profile facts. The UUIDs and the profile version must appear
# verbatim in both language versions of the profile spec; the sizes come
# from the frozen wire constants.
MOBILE_PROFILE_VERSION = "v0.3"
MOBILE_PROFILE_DOCS = ("docs/en/mobile-profile.md",
                       "docs/zh-Hans/mobile-profile.md")
MOBILE_CHARACTERISTICS = ("rx", "tx", "offer", "auth", "crl")
MOBILE_UUIDS = {
    "service": "5ec50001-706f-4f70-8a2b-706f706f7821",
    "rx": "5ec50002-706f-4f70-8a2b-706f706f7821",
    "tx": "5ec50003-706f-4f70-8a2b-706f706f7821",
    "offer": "5ec50004-706f-4f70-8a2b-706f706f7821",
    "auth": "5ec50005-706f-4f70-8a2b-706f706f7821",
    "crl": "5ec50006-706f-4f70-8a2b-706f706f7821",
}
# Host unit tests cover the shared bridge core (examples/interop/
# pecs_ble_profile.h); the firmware bridges themselves are proven only by
# the CI compile-proof steps, never by a host run.
MOBILE_VERIFICATION_LEVEL = "compile_and_simulated"

# Noise suite properties: the 8-byte session sequence and the 16-byte
# ChaChaPoly tag sit outside the largest plaintext (pecs_config.h comment
# on PECS_MAX_ENCRYPTED_PAYLOAD).
SESSION_SEQ_LEN = 8
AEAD_TAG_LEN = 16

# size-budgets.json board id -> public manifest board facts.
BOARDS = [
    ("esp32s3", "esp32s3", "ESP32-S3", "ESP-IDF"),
    ("stm32-f407", "stm32f407", "STM32F407", "CMSIS"),
    ("stm32-h563", "stm32h563", "STM32H563", "CMSIS"),
    ("zephyr-nrf52840", "nrf52840", "nRF52840", "Zephyr"),
    ("rp2040", "rp2040", "RP2040", "Pico SDK"),
]
TIERS = ("minimal", "recommended", "full")

# Version and coverage-floor statements that live in prose. Every match
# found is checked, not just the first, so one missed line fails the gate.
DOC_VERSION_PATTERNS = [
    ("README.md", r"^- Status: v(\d+\.\d+\.\d+)"),
    ("README.md", r"^- 状态：v(\d+\.\d+\.\d+)"),
    ("docs/en/release.md", r'PECS_VERSION_STRING "(\d+\.\d+\.\d+)"'),
    ("docs/en/release.md", r"project\(pecs VERSION (\d+\.\d+\.\d+)\)"),
    ("docs/en/release.md", r"The current release is `(\d+\.\d+\.\d+)`"),
    ("docs/zh-Hans/release.md", r'PECS_VERSION_STRING "(\d+\.\d+\.\d+)"'),
    ("docs/zh-Hans/release.md", r"project\(pecs VERSION (\d+\.\d+\.\d+)\)"),
    ("docs/zh-Hans/release.md", r"当前发布版本为\s*`(\d+\.\d+\.\d+)`"),
]

DOC_COVERAGE_PATTERNS = [
    ("README.md", r"coverage floor[^\n]*?(\d+)%"),
    ("README.md", r"覆盖率下限[^\n]*?(\d+)%"),
    ("docs/en/release.md", r"--fail-under-line (\d+)"),
    ("docs/zh-Hans/release.md", r"--fail-under-line (\d+)"),
]

COMMIT_RE = re.compile(r"[0-9a-f]{7,40}")


def read_text(rel):
    with open(os.path.join(ROOT, rel)) as f:
        return f.read()


def pick_int(doc, *path):
    cur = doc
    for key in path:
        cur = cur[key]
    if isinstance(cur, bool) or not isinstance(cur, int):
        raise TypeError("%s is not an integer" % ".".join(path))
    return cur


def pick_str(doc, *path):
    cur = doc
    for key in path:
        cur = cur[key]
    if not isinstance(cur, str):
        raise TypeError("%s is not a string" % ".".join(path))
    return cur


def load_source(rel, failures):
    try:
        return json.loads(read_text(rel))
    except FileNotFoundError:
        failures.append("%s missing" % rel)
    except ValueError as exc:
        failures.append("%s: %s" % (rel, exc))
    return None


def bilingual(value, where, failures):
    if (isinstance(value, dict) and sorted(value) == ["en", "zh"]
            and all(isinstance(v, str) and v for v in value.values())):
        return True
    failures.append("%s: expected non-empty {\"en\", \"zh\"} strings" % where)
    return False


def check_doc_values(failures, rel, pattern, expected, what):
    try:
        text = read_text(rel)
    except FileNotFoundError:
        failures.append("%s missing" % rel)
        return
    found = re.findall(pattern, text, re.MULTILINE)
    if not found:
        failures.append("%s: no %s statement matched" % (rel, what))
        return
    for value in found:
        if value != expected:
            failures.append("%s: %s %r != manifest %r"
                            % (rel, what, value, expected))


def validate_transport(tier, entry, seen, failures):
    if not isinstance(entry, dict):
        failures.append("transport-matrix %s: entry is not an object" % tier)
        return None
    try:
        tid = pick_str(entry, "id")
    except (KeyError, TypeError) as exc:
        failures.append("transport-matrix %s: %s" % (tier, exc))
        return None
    if tid in seen:
        failures.append("transport-matrix: duplicate id %s" % tid)
    seen.add(tid)
    ok = bilingual(entry.get("label"),
                   "transport-matrix %s.%s.label" % (tier, tid), failures)
    ok = bilingual(entry.get("note"),
                   "transport-matrix %s.%s.note" % (tier, tid),
                   failures) and ok
    evidence = entry.get("evidence")
    if (not isinstance(evidence, list) or not evidence
            or not all(isinstance(p, str) and p for p in evidence)):
        failures.append("transport-matrix %s.%s: evidence must be a "
                        "non-empty path list" % (tier, tid))
        ok = False
        evidence = []
    for rel in evidence:
        if not os.path.exists(os.path.join(ROOT, rel)):
            failures.append("transport %s evidence missing: %s" % (tid, rel))
            ok = False
    if not ok:
        return None
    return {"id": tid, "label": entry["label"], "note": entry["note"],
            "status": tier, "evidence": evidence}


def _check_path_list(where, paths, failures):
    if (not isinstance(paths, list) or not paths
            or not all(isinstance(p, str) and p for p in paths)):
        failures.append("%s: evidence must be a non-empty path list" % where)
        return False
    ok = True
    for rel in paths:
        if not os.path.exists(os.path.join(ROOT, rel)):
            failures.append("%s: evidence missing: %s" % (where, rel))
            ok = False
    return ok


def _validate_hardware_run(where, run, failures):
    if not isinstance(run, dict):
        failures.append("%s: entry is not an object" % where)
        return
    missing = sorted(set(HW_RUN_REQUIRED) - set(run))
    extra = sorted(set(run) - set(HW_RUN_REQUIRED))
    if missing:
        failures.append("%s: missing fields %s" % (where, missing))
    if extra:
        failures.append("%s: unknown fields %s" % (where, extra))
    rid = run.get("id")
    if isinstance(rid, bool) or not isinstance(rid, int) or rid <= 0:
        failures.append("%s: id must be a positive integer" % where)
    if run.get("board") not in HW_BOARDS:
        failures.append("%s: board %r not in %s"
                        % (where, run.get("board"), list(HW_BOARDS)))
    for key in ("board_rev", "client_build", "session_flow"):
        value = run.get(key)
        if not isinstance(value, str) or not value:
            failures.append("%s: %s must be a non-empty string"
                            % (where, key))
    if run.get("client_platform") not in ("android", "ios"):
        failures.append("%s: client_platform %r not in ['android', 'ios']"
                        % (where, run.get("client_platform")))
    mtu = run.get("mtu")
    if isinstance(mtu, bool) or mtu not in (23, 247, 517):
        failures.append("%s: mtu %r not in [23, 247, 517]" % (where, mtu))
    for key in ("sdk_commit", "log_digest", "date"):
        value = run.get(key)
        pattern = HW_RUN_FIELDS[key]["pattern"]
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            failures.append("%s: %s %r does not match %s"
                            % (where, key, value, pattern))
    bilingual(run.get("summary"), where + ".summary", failures)


def _validate_hw_run_template(template, failures):
    if not isinstance(template, dict):
        failures.append("hardware-matrix: hardware_run_template must be an "
                        "object")
        return
    bilingual(template.get("description"),
              "hardware-matrix hardware_run_template.description", failures)
    required = template.get("required_fields")
    if (not isinstance(required, list)
            or sorted(map(str, required)) != sorted(HW_RUN_REQUIRED)):
        failures.append("hardware-matrix: hardware_run_template."
                        "required_fields must be exactly %s"
                        % list(HW_RUN_REQUIRED))
    fields = template.get("fields")
    if (not isinstance(fields, dict)
            or sorted(fields) != sorted(HW_RUN_REQUIRED)):
        failures.append("hardware-matrix: hardware_run_template.fields must "
                        "be keyed exactly %s" % list(HW_RUN_REQUIRED))
        return
    for key in HW_RUN_REQUIRED:
        spec = fields[key]
        where = "hardware-matrix hardware_run_template.fields.%s" % key
        if not isinstance(spec, dict):
            failures.append("%s: not an object" % where)
            continue
        want = HW_RUN_FIELDS[key]
        if spec.get("type") != want["type"]:
            failures.append("%s: type %r != %r"
                            % (where, spec.get("type"), want["type"]))
        bilingual(spec.get("note"), where + ".note", failures)
        for option in ("enum", "pattern", "bilingual"):
            if option in want:
                if spec.get(option) != want[option]:
                    failures.append("%s: %s %r != %r"
                                    % (where, option, spec.get(option),
                                       want[option]))
            elif option in spec:
                failures.append("%s: unexpected %s" % (where, option))


def validate_hardware_matrix(failures):
    """Validate scripts/hardware-matrix.json; return its exported text."""
    doc = load_source(HARDWARE_MATRIX, failures)
    if not doc:
        return None, ""

    try:
        schema = pick_int(doc, "schema_version")
        if schema != SOURCE_SCHEMA_VERSION:
            failures.append("%s: schema_version %d != %d"
                            % (HARDWARE_MATRIX, schema, SOURCE_SCHEMA_VERSION))
    except (KeyError, TypeError) as exc:
        failures.append("%s: %s" % (HARDWARE_MATRIX, exc))

    tag = doc.get("sdk_tag")
    if not isinstance(tag, str) or not TAG_RE.fullmatch(tag):
        failures.append("hardware-matrix: sdk_tag %r must look like vX.Y.Z"
                        % (tag,))
    tier = doc.get("verification_tier")
    if tier not in HW_VERIFICATION_TIERS:
        failures.append("hardware-matrix: verification_tier %r not in %s"
                        % (tier, list(HW_VERIFICATION_TIERS)))
    _validate_hw_run_template(doc.get("hardware_run_template"), failures)

    levels = doc.get("verification_levels")
    if (not isinstance(levels, dict)
            or sorted(levels) != sorted(HW_LEVELS)):
        failures.append("hardware-matrix: verification_levels must be "
                        "keyed exactly %s" % (list(HW_LEVELS),))
    else:
        for level in HW_LEVELS:
            bilingual(levels[level],
                      "hardware-matrix levels.%s" % level, failures)

    combos = doc.get("combinations")
    if not isinstance(combos, list):
        failures.append("hardware-matrix: combinations must be a list")
    else:
        ids = [c.get("id") for c in combos if isinstance(c, dict)]
        if sorted(str(i) for i in ids) != sorted(HW_COMBOS):
            failures.append("hardware-matrix: combinations %s != expected %s"
                            % (sorted(str(i) for i in ids),
                               sorted(HW_COMBOS)))
        for combo in combos:
            if not isinstance(combo, dict):
                failures.append("hardware-matrix: combination is not an "
                                "object")
                continue
            cid = str(combo.get("id"))
            where = "hardware-matrix combo %s" % cid
            expected = HW_COMBOS.get(cid)
            if expected is None:
                continue
            if (combo.get("device"), combo.get("phone")) != expected:
                failures.append("%s: device/phone %r != %r"
                                % (where,
                                   (combo.get("device"),
                                    combo.get("phone")), expected))
            bilingual(combo.get("label"), where + ".label", failures)
            lanes = combo.get("lanes")
            if (not isinstance(lanes, dict)
                    or sorted(lanes) != sorted(HW_LANES)):
                failures.append("%s: lanes must be keyed exactly %s"
                                % (where, list(HW_LANES)))
            else:
                for name in HW_LANES:
                    lane = lanes[name]
                    lwhere = "%s.lanes.%s" % (where, name)
                    if not isinstance(lane, dict):
                        failures.append("%s: not an object" % lwhere)
                        continue
                    if lane.get("level") not in HW_LEVELS:
                        failures.append("%s: level %r not in %s"
                                        % (lwhere, lane.get("level"),
                                           list(HW_LEVELS)))
                    bilingual(lane.get("note"), lwhere + ".note", failures)
            _check_path_list(where, combo.get("evidence"), failures)

    try:
        workflow = read_text(CI_WORKFLOW)
    except FileNotFoundError:
        failures.append("%s missing" % CI_WORKFLOW)
        workflow = ""

    boards = doc.get("boards")
    if not isinstance(boards, list):
        failures.append("hardware-matrix: boards must be a list")
    else:
        ids = [b.get("id") for b in boards if isinstance(b, dict)]
        if sorted(str(i) for i in ids) != sorted(HW_BOARDS):
            failures.append("hardware-matrix: boards %s != expected %s"
                            % (sorted(str(i) for i in ids),
                               sorted(HW_BOARDS)))
        for board in boards:
            if not isinstance(board, dict):
                failures.append("hardware-matrix: board is not an object")
                continue
            where = "hardware-matrix board %s" % board.get("id")
            label = board.get("label")
            if not isinstance(label, str) or not label:
                failures.append("%s: label must be a non-empty string"
                                % where)
            for key in ("level", "on_device"):
                if board.get(key) not in HW_LEVELS:
                    failures.append("%s: %s %r not in %s"
                                    % (where, key, board.get(key),
                                       list(HW_LEVELS)))
            for key in ("ci_job", "ci_step"):
                value = board.get(key)
                if not isinstance(value, str) or not value:
                    failures.append("%s: %s must be a non-empty string"
                                    % (where, key))
                elif workflow and value not in workflow:
                    failures.append("%s: %s %r does not appear in %s"
                                    % (where, key, value, CI_WORKFLOW))
            _check_path_list(where, board.get("evidence"), failures)
            runbook = board.get("runbook")
            if not isinstance(runbook, str) or not runbook:
                failures.append("%s: runbook must be a non-empty path"
                                % where)
            elif not os.path.exists(os.path.join(ROOT, runbook)):
                failures.append("%s: runbook missing: %s" % (where, runbook))

    ev = doc.get("evidence")
    host_tests = []
    if not isinstance(ev, dict):
        failures.append("hardware-matrix: evidence must be an object")
    else:
        tests = ev.get("host_tests")
        if not isinstance(tests, list) or not tests:
            failures.append("hardware-matrix: evidence.host_tests must be a "
                            "non-empty list")
        else:
            for item in tests:
                if not isinstance(item, dict):
                    failures.append("hardware-matrix: host_tests entry is "
                                    "not an object")
                    continue
                suite = item.get("suite")
                if not isinstance(suite, str) or not suite:
                    failures.append("hardware-matrix: host_tests suite "
                                    "must be a non-empty string")
                    continue
                checks = item.get("checks")
                failures_n = item.get("failures")
                where = item.get("where")
                if (isinstance(checks, bool) or not isinstance(checks, int)
                        or checks <= 0):
                    failures.append("hardware-matrix: %s checks must be a "
                                    "positive integer" % suite)
                if (isinstance(failures_n, bool)
                        or not isinstance(failures_n, int)
                        or failures_n != 0):
                    failures.append("hardware-matrix: %s failures must be 0 "
                                    "(only green suites are quotable)"
                                    % suite)
                if not isinstance(where, str) or not where:
                    failures.append("hardware-matrix: %s where must be a "
                                    "non-empty string" % suite)
                host_tests.append(str(checks))

        runs = ev.get("ci_runs")
        if not isinstance(runs, list):
            failures.append("hardware-matrix: evidence.ci_runs must be a "
                            "list")
        else:
            for run in runs:
                if not isinstance(run, dict):
                    failures.append("hardware-matrix: ci_runs entry is not "
                                    "an object")
                    continue
                rid = run.get("id")
                if isinstance(rid, bool) or not isinstance(rid, int) or rid <= 0:
                    failures.append("hardware-matrix: ci_runs id must be a "
                                    "positive integer")
                commit = run.get("commit")
                if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
                    failures.append("hardware-matrix: ci_runs commit %r is "
                                    "not 7-40 lowercase hex" % (commit,))
                bilingual(run.get("proves"),
                          "hardware-matrix ci_runs %s.proves" % rid,
                          failures)

        hw_runs = ev.get("hardware_runs")
        if not isinstance(hw_runs, list):
            failures.append("hardware-matrix: evidence.hardware_runs must "
                            "be a list")
        else:
            for run in hw_runs:
                _validate_hardware_run("hardware-matrix hardware_runs",
                                       run, failures)
            if tier == "hardware_verified" and not hw_runs:
                failures.append("hardware-matrix: verification_tier "
                                "'hardware_verified' requires a recorded "
                                "hardware_runs entry")
            if hw_runs and tier == "compile_and_host_simulated":
                failures.append("hardware-matrix: hardware_runs is non-empty "
                                "but verification_tier is still "
                                "compile_and_host_simulated")

    # The evidence page may only quote check counts the ledger records.
    expected = sorted(host_tests)
    for rel, pattern in DOC_HW_CHECK_PATTERNS:
        try:
            text = read_text(rel)
        except FileNotFoundError:
            failures.append("%s missing" % rel)
            continue
        found = sorted(set(re.findall(pattern, text)))
        if not found:
            failures.append("%s: no host-suite check counts matched" % rel)
        elif found != expected:
            failures.append("%s: quoted check counts %s != hardware-matrix %s"
                            % (rel, found, expected))

    return doc, json.dumps(doc, indent=2, sort_keys=True) + "\n"


def build_manifest():
    """Return (json text, failures)."""
    failures = []

    const = json.loads(read_text(CONSTANTS))
    budgets = json.loads(read_text(BUDGETS))

    version = None
    try:
        version = pick_str(const, "sdk_version")
    except (KeyError, TypeError) as exc:
        failures.append("pecs_constants.json: %s" % exc)

    wire = {}
    try:
        header_len = pick_int(const, "frame", "header_len")
        max_frame = pick_int(const, "limits", "max_frame_size")
        cred_header = pick_int(const, "credential", "header_len")
        cred_max = pick_int(const, "credential", "max_size")
        cred_max_label = pick_int(const, "credential", "max_label")
        slot_max = pick_int(const, "crl", "slot_max_size")
        crl_struct = (slot_max
                      - pick_int(const, "crl", "slot_header_len")
                      - pick_int(const, "crl", "slot_crc_len"))
        sig_len = cred_max - cred_header - cred_max_label
        max_payload = max_frame - header_len
        wire = {
            "wire_version": pick_int(const, "wire_version"),
            "frame_header_len": header_len,
            "max_frame_size": max_frame,
            "max_payload": max_payload,
            "plaintext_max_bytes": max_payload - SESSION_SEQ_LEN - AEAD_TAG_LEN,
            "session_seq_len": SESSION_SEQ_LEN,
            "aead_tag_len": AEAD_TAG_LEN,
            "bind_len": pick_int(const, "bind", "packet_len"),
            "credential_header_len": cred_header,
            "credential_max_size": cred_max,
            "credential_max_label": cred_max_label,
            "sig_len": sig_len,
            "credential_min_size": cred_header + sig_len,
            "crl": {
                "header_len": pick_int(const, "crl", "header_len"),
                "entry_len": pick_int(const, "crl", "entry_len"),
                "max_entries": pick_int(const, "crl", "max_entries"),
                "slot_max_size": slot_max,
                "struct_bytes": crl_struct,
            },
            "pairing": {
                "offer_len": pick_int(const, "pair", "offer_len"),
                "replay_slots": pick_int(const, "pair", "replay_slots"),
            },
            "replay_window": pick_int(const, "limits", "replay_window"),
            "max_ttl": pick_int(const, "limits", "max_ttl"),
            "max_routes": pick_int(const, "limits", "max_routes"),
            "max_links": pick_int(const, "limits", "max_links"),
            "max_peers": pick_int(const, "limits", "max_peers"),
            "topic_max_len": pick_int(const, "topic", "max_len"),
            "rx_queue_bytes": pick_int(const, "limits", "rx_queue_bytes"),
            "bcast_dedup_slots": pick_int(
                const, "router", "bcast_dedup_slots"),
            "advertise": {
                "interval_ms": pick_int(
                    const, "router", "advertise_interval_ms"),
                "lifetime_ms": pick_int(
                    const, "router", "advertise_lifetime_ms"),
                "rate_max": pick_int(const, "router", "advert_rate_max"),
                "rate_window_ms": pick_int(
                    const, "router", "advert_rate_window_ms"),
            },
            "ota_max_publishers": pick_int(const, "ota", "max_publishers"),
            "rekey_tombstone_frames": pick_int(
                const, "session", "rekey_tombstone_frames"),
            # Default router RX ring policy (PECS_QUEUE_OVERFLOW_POLICY).
            "queue_overflow_policy": "DROP_NEWEST",
            "handshake": {
                "m1": pick_int(const, "handshake", "m1"),
                "m2": pick_int(const, "handshake", "m2"),
                "m3": pick_int(const, "handshake", "m3"),
            },
            "suite": pick_str(const, "suite"),
        }
        if sig_len <= 0:
            failures.append("derived sig_len %d is not positive" % sig_len)
        if crl_struct <= 0:
            failures.append("derived crl struct_bytes %d is not positive"
                            % crl_struct)
    except (KeyError, TypeError) as exc:
        failures.append("pecs_constants.json: %s" % exc)

    floor = None
    ci = {}
    try:
        floor = pick_int(budgets, "coverage_floor")
        ci = {
            "budget_run": pick_int(budgets, "measurement_run"),
            "coverage_floor_pct": floor,
        }
    except (KeyError, TypeError) as exc:
        failures.append("size-budgets.json: %s" % exc)

    transport_doc = load_source(TRANSPORT_MATRIX, failures) or {}
    release_doc = load_source(RELEASE_MANIFEST, failures) or {}
    hardware_doc, hardware_text = validate_hardware_matrix(failures)
    if (hardware_doc and version is not None
            and hardware_doc.get("sdk_tag") != "v" + version):
        failures.append("hardware-matrix: sdk_tag %r != v%s"
                        % (hardware_doc.get("sdk_tag"), version))

    for rel, doc in ((TRANSPORT_MATRIX, transport_doc),
                     (RELEASE_MANIFEST, release_doc),
                     (HARDWARE_MATRIX, hardware_doc or {})):
        if not doc:
            continue
        try:
            schema = pick_int(doc, "schema_version")
            if schema != SOURCE_SCHEMA_VERSION:
                failures.append("%s: schema_version %d != %d"
                                % (rel, schema, SOURCE_SCHEMA_VERSION))
        except (KeyError, TypeError) as exc:
            failures.append("%s: %s" % (rel, exc))

    sdk_commit = None
    commits = {}
    for rel, doc in ((TRANSPORT_MATRIX, transport_doc),
                     (RELEASE_MANIFEST, release_doc),
                     (HARDWARE_MATRIX, hardware_doc or {})):
        if not doc:
            continue
        try:
            commits[rel] = pick_str(doc, "sdk_commit")
        except (KeyError, TypeError) as exc:
            failures.append("%s: %s" % (rel, exc))
    if len(set(commits.values())) > 1:
        failures.append("sdk_commit differs: %s"
                        % ", ".join("%s=%s" % item
                                    for item in sorted(commits.items())))
    elif commits:
        sdk_commit = next(iter(commits.values()))
        ci["measured_sdk_commit"] = sdk_commit
        if not COMMIT_RE.fullmatch(sdk_commit):
            failures.append("sdk_commit %r is not a 7-40 char lowercase "
                            "hex id" % sdk_commit)

    transports = []
    status_labels = {}
    status_vocabulary = {}
    if transport_doc:
        matrix = transport_doc.get("transports")
        if (not isinstance(matrix, dict)
                or sorted(matrix) != sorted(TRANSPORT_TIERS)):
            failures.append("transport-matrix: transports must be keyed "
                            "exactly %s" % (list(TRANSPORT_TIERS),))
        else:
            seen = set()
            total = 0
            for tier in TRANSPORT_TIERS:
                entries = matrix[tier]
                if not isinstance(entries, list):
                    failures.append("transport-matrix: %s must be a list"
                                    % tier)
                    continue
                total += len(entries)
                for entry in entries:
                    transport = validate_transport(
                        tier, entry, seen, failures)
                    if transport is not None:
                        transports.append(transport)
            if total == 0:
                failures.append("transport-matrix: no transports defined")
        raw_labels = transport_doc.get("status_labels")
        if (not isinstance(raw_labels, dict)
                or sorted(raw_labels) != sorted(TRANSPORT_TIERS)):
            failures.append("transport-matrix: status_labels must cover "
                            "exactly %s" % (list(TRANSPORT_TIERS),))
        else:
            for tier in TRANSPORT_TIERS:
                if bilingual(raw_labels[tier],
                             "transport-matrix status_labels.%s" % tier,
                             failures):
                    status_labels[tier] = raw_labels[tier]
        raw_vocabulary = transport_doc.get("status_vocabulary")
        if (not isinstance(raw_vocabulary, dict)
                or sorted(raw_vocabulary) != sorted(TRANSPORT_TIERS)
                or not all(isinstance(v, str) and v
                           for v in raw_vocabulary.values())):
            failures.append("transport-matrix: status_vocabulary must be "
                            "%s strings" % (list(TRANSPORT_TIERS),))
        else:
            status_vocabulary = raw_vocabulary

    # Mobile Profile v0.3: roles and UUIDs are spec facts, so both language
    # versions of the profile document must state them verbatim; sizes are
    # derived from the frozen wire constants. A transport tier going empty
    # is fine (the contract tier emptied when BLE GATT shipped references),
    # but the matrix as a whole must still describe at least one transport.
    mobile_profile = {
        "profile_version": MOBILE_PROFILE_VERSION,
        "phone_role": "initiator",
        "device_role": "responder",
        "service_uuid": MOBILE_UUIDS["service"],
        "characteristics": {name: MOBILE_UUIDS[name]
                            for name in MOBILE_CHARACTERISTICS},
        "max_frame_bytes": wire.get("max_frame_size"),
        "credential_max_bytes": wire.get("credential_max_size"),
        "crl_chunking_supported": True,
        "verification_level": MOBILE_VERIFICATION_LEVEL,
    }
    for rel in MOBILE_PROFILE_DOCS:
        try:
            profile_text = read_text(rel)
        except FileNotFoundError:
            failures.append("%s missing" % rel)
            continue
        if MOBILE_PROFILE_VERSION not in profile_text:
            failures.append("%s: no profile version %s"
                            % (rel, MOBILE_PROFILE_VERSION))
        for name, uuid in MOBILE_UUIDS.items():
            if uuid not in profile_text:
                failures.append("%s: %s UUID %s missing"
                                % (rel, name, uuid))

    rel_from = None
    rel_to = None
    rel_kind = None
    wire_unchanged = True
    notes_en = []
    notes_zh = []
    if release_doc:
        try:
            rel_from = pick_str(release_doc, "from")
            rel_to = pick_str(release_doc, "to")
            rel_kind = pick_str(release_doc, "kind")
        except (KeyError, TypeError) as exc:
            failures.append("%s: %s" % (RELEASE_MANIFEST, exc))
        notes = release_doc.get("release_notes")
        if not isinstance(notes, dict) or sorted(notes) != ["en", "zh"]:
            failures.append("%s: release_notes must be {en, zh}"
                            % RELEASE_MANIFEST)
        else:
            validated = {}
            for lang in ("en", "zh"):
                values = notes[lang]
                if (not isinstance(values, list) or not values
                        or not all(isinstance(b, str) and b
                                   for b in values)):
                    failures.append("%s: release_notes.%s must be a "
                                    "non-empty string list"
                                    % (RELEASE_MANIFEST, lang))
                else:
                    validated[lang] = values
            notes_en = validated.get("en", [])
            notes_zh = validated.get("zh", [])
        wire_unchanged = release_doc.get("wire_format_unchanged")
        if not isinstance(wire_unchanged, bool):
            failures.append("%s: wire_format_unchanged must be a boolean"
                            % RELEASE_MANIFEST)
            wire_unchanged = True
        if version is not None and rel_to != version:
            failures.append("%s: release to %r != pecs_constants "
                            "sdk_version %r"
                            % (RELEASE_MANIFEST, rel_to, version))
        if rel_from is not None and rel_from == rel_to:
            failures.append("%s: release from/to are both %s"
                            % (RELEASE_MANIFEST, rel_to))
    if len(notes_en) != len(notes_zh):
        failures.append("release notes en/zh lengths differ (%d vs %d)"
                        % (len(notes_en), len(notes_zh)))

    if version is not None:
        for rel, pattern in DOC_VERSION_PATTERNS:
            check_doc_values(failures, rel, pattern, version, "version")
    if floor is not None:
        for rel, pattern in DOC_COVERAGE_PATTERNS:
            check_doc_values(failures, rel, pattern, str(floor),
                             "coverage floor")

    release = {
        "from": rel_from,
        "to": rel_to,
        "kind": rel_kind,
        "wire_format_unchanged": wire_unchanged,
        "commit": sdk_commit,
        "highlights_en": notes_en,
        "highlights_zh": notes_zh,
    }

    first_line = read_text(LICENSE).splitlines()[0].strip()
    if first_line != "MIT License":
        failures.append("LICENSE first line %r != 'MIT License'" % first_line)

    board_docs = budgets.get("boards", {})
    have = set(board_docs)
    expected = {src for src, _, _, _ in BOARDS}
    if have != expected:
        failures.append("size-budgets boards %s != expected %s"
                        % (sorted(have), sorted(expected)))
    boards = {}
    for src, public, label, toolchain in BOARDS:
        entry = board_docs.get(src, {})
        board = {"label": label, "toolchain": toolchain}
        for kind in ("flash", "ram"):
            board[kind] = {}
            for tier in TIERS:
                try:
                    value = entry[tier][kind]
                except (KeyError, TypeError):
                    failures.append("size-budgets.json: %s.%s.%s missing"
                                    % (src, tier, kind))
                    continue
                if isinstance(value, bool) or not isinstance(value, int):
                    failures.append("size-budgets.json: %s.%s.%s not an integer"
                                    % (src, tier, kind))
                    continue
                board[kind][tier] = value
        boards[public] = board

    doc = {
        "schema": "popopx-web-manifest/1",
        "product": {
            "name": "PECS",
            "version": version,
            "previous_version": rel_from,
            "license": {"name": "MIT License", "spdx": "MIT",
                        "file": LICENSE},
            "repository": REPOSITORY,
            "license_url": LICENSE_URL,
        },
        "ci": ci,
        "release": release,
        "wire": wire,
        "mobile_profile": mobile_profile,
        "hardware_matrix": hardware_doc,
        "boards": boards,
        "transports": transports,
        "transport_status_labels": status_labels,
        "transport_status_vocabulary": status_vocabulary,
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n",
            hardware_text, failures)


def main(argv):
    try:
        want, hw_want, failures = build_manifest()
    except (FileNotFoundError, ValueError) as exc:
        print("SELF-CHECK FAILED: %s" % exc)
        return 2
    if failures:
        print("SELF-CHECK FAILED: %s" % "; ".join(failures))
        return 2

    if "--write" in argv:
        for rel, text in ((OUTPUT, want), (HW_OUTPUT, hw_want)):
            path = os.path.join(ROOT, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
            print("%s: written" % rel)
    elif "--check" in argv:
        rc = 0
        for rel, text in ((OUTPUT, want), (HW_OUTPUT, hw_want)):
            try:
                with open(os.path.join(ROOT, rel)) as f:
                    have = f.read()
            except FileNotFoundError:
                have = ""
            if have == text:
                print("%s: OK" % rel)
            else:
                print("%s: STALE (run with --write)" % rel)
                rc = 1
        return rc
    else:
        sys.stdout.write(want)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
