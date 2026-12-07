#!/usr/bin/env python3
"""PECS - website manifest export (generated/web-manifest.json).

Usage:
    python3 scripts/export_web_manifest.py            # print manifest
    python3 scripts/export_web_manifest.py --check    # verify committed file
    python3 scripts/export_web_manifest.py --write    # regenerate committed file

Merges the public facts the official site consumes from committed,
gate-checked sources only:
    generated/pecs_constants.json   - version and frozen PECS wire sizes
    scripts/size-budgets.json       - per-board flash/RAM budget tiers,
                                      measurement run and coverage floor
    generated/transport-matrix.json - transport tiers (reference /
                                      contract / custom), each with the
                                      code and doc evidence it rests on
    generated/release-manifest.json - release identity and bilingual notes
    docs/*/mobile-profile.md        - Mobile Profile version and UUIDs,
                                      asserted verbatim in both languages
    LICENSE                         - product license
Every transport evidence path is asserted to exist, and the coverage floor
and version quoted by README.md and docs/*/release.md are re-measured
against the manifest, so moving a file or editing a quoted number fails
the export instead of shipping a stale claim. Recalibrate the two
structured source files together with each release.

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

CONSTANTS = "generated/pecs_constants.json"
BUDGETS = "scripts/size-budgets.json"
TRANSPORT_MATRIX = "generated/transport-matrix.json"
RELEASE_MANIFEST = "generated/release-manifest.json"
LICENSE = "LICENSE"

# Both structured source files carry this schema number.
SOURCE_SCHEMA_VERSION = 1

REPOSITORY = "https://github.com/popopx-chat/popopx-embedded"
LICENSE_URL = REPOSITORY + "/blob/main/LICENSE"

TRANSPORT_TIERS = ("reference", "contract", "custom")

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

    for rel, doc in ((TRANSPORT_MATRIX, transport_doc),
                     (RELEASE_MANIFEST, release_doc)):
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
                     (RELEASE_MANIFEST, release_doc)):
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
        "boards": boards,
        "transports": transports,
        "transport_status_labels": status_labels,
        "transport_status_vocabulary": status_vocabulary,
    }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n", failures


def main(argv):
    try:
        want, failures = build_manifest()
    except (FileNotFoundError, ValueError) as exc:
        print("SELF-CHECK FAILED: %s" % exc)
        return 2
    if failures:
        print("SELF-CHECK FAILED: %s" % "; ".join(failures))
        return 2

    if "--write" in argv:
        path = os.path.join(ROOT, OUTPUT)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(want)
        print("%s: written" % OUTPUT)
    elif "--check" in argv:
        try:
            with open(os.path.join(ROOT, OUTPUT)) as f:
                have = f.read()
        except FileNotFoundError:
            have = ""
        if have == want:
            print("%s: OK" % OUTPUT)
        else:
            print("%s: STALE (run with --write)" % OUTPUT)
            return 1
    else:
        sys.stdout.write(want)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
