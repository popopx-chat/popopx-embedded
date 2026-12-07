#!/usr/bin/env python3
"""PECS - website manifest export (generated/web-manifest.json).

Usage:
    python3 scripts/export_web_manifest.py            # print manifest
    python3 scripts/export_web_manifest.py --check    # verify committed file
    python3 scripts/export_web_manifest.py --write    # regenerate committed file

Derives the public facts the official site consumes from committed,
gate-checked sources only:
    generated/pecs_constants.json  - version and frozen PECS wire sizes
    scripts/size-budgets.json      - per-board flash/RAM budget tiers
    LICENSE                        - product license
The transport matrix below is the one literal table; every evidence path
is asserted to exist so moving a file fails the export instead of shipping
a stale claim.

Pure Python, no third-party imports. Output is deterministic (sorted keys,
no timestamps), so --check is a byte comparison.

SPDX-License-Identifier: MIT
Copyright (c) 2026 POPOPX
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT = "generated/web-manifest.json"

CONSTANTS = "generated/pecs_constants.json"
BUDGETS = "scripts/size-budgets.json"
LICENSE = "LICENSE"

# scripts/size-budgets.json board id -> public manifest board id.
BOARDS = [
    ("esp32s3", "esp32s3"),
    ("stm32-f407", "stm32f407"),
    ("stm32-h563", "stm32h563"),
    ("zephyr-nrf52840", "nrf52840"),
    ("rp2040", "rp2040"),
]
TIERS = ("minimal", "recommended", "full")

TRANSPORT_STATUS_VOCABULARY = {
    "reference": "ships a working reference implementation under examples/",
    "contract": "dedicated adapter contract documented in-tree; no shipped "
                "implementation",
    "custom": "no dedicated contract or code; the integrator writes the "
              "adapter against the generic one-function send() seam",
}

TRANSPORTS = [
    {"id": "uart", "label": "UART", "status": "reference",
     "evidence": ["examples/esp32/main/link_uart.c",
                  "examples/rp2040/src/main.c",
                  "examples/zephyr_nrf52/src/main.c",
                  "docs/en/mobile-profile.md"]},
    {"id": "ble-gatt", "label": "BLE GATT", "status": "contract",
     "evidence": ["include/popopx/transport.h",
                  "docs/en/mobile-profile.md"]},
    {"id": "esp-now", "label": "ESP-NOW", "status": "custom",
     "evidence": ["docs/en/index.md", "docs/en/d2d.md"]},
    {"id": "lora", "label": "LoRa", "status": "custom",
     "evidence": ["docs/en/index.md"]},
    {"id": "lwip", "label": "lwIP / IP", "status": "custom",
     "evidence": ["docs/en/d2d.md"]},
    {"id": "can", "label": "CAN", "status": "custom",
     "evidence": ["include/popopx/transport.h"]},
    {"id": "i2c", "label": "I2C", "status": "custom",
     "evidence": ["include/popopx/transport.h"]},
    {"id": "spi", "label": "SPI", "status": "custom",
     "evidence": ["examples/rp2040/README.md",
                  "include/popopx/transport.h"]},
]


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
        wire = {
            "wire_version": pick_int(const, "wire_version"),
            "frame_header_len": pick_int(const, "frame", "header_len"),
            "max_frame_size": pick_int(const, "limits", "max_frame_size"),
            "credential_header_len": pick_int(
                const, "credential", "header_len"),
            "credential_max_size": pick_int(const, "credential", "max_size"),
            "replay_window": pick_int(const, "limits", "replay_window"),
            "max_ttl": pick_int(const, "limits", "max_ttl"),
            "max_routes": pick_int(const, "limits", "max_routes"),
            "max_links": pick_int(const, "limits", "max_links"),
            "max_peers": pick_int(const, "limits", "max_peers"),
            "topic_max_len": pick_int(const, "topic", "max_len"),
            "handshake": {
                "m1": pick_int(const, "handshake", "m1"),
                "m2": pick_int(const, "handshake", "m2"),
                "m3": pick_int(const, "handshake", "m3"),
            },
            "suite": pick_str(const, "suite"),
        }
        wire["max_payload"] = wire["max_frame_size"] - wire["frame_header_len"]
    except (KeyError, TypeError) as exc:
        failures.append("pecs_constants.json: %s" % exc)

    first_line = read_text(LICENSE).splitlines()[0].strip()
    if first_line != "MIT License":
        failures.append("LICENSE first line %r != 'MIT License'" % first_line)

    board_docs = budgets.get("boards", {})
    have = set(board_docs)
    expected = {src for src, _ in BOARDS}
    if have != expected:
        failures.append("size-budgets boards %s != expected %s"
                        % (sorted(have), sorted(expected)))
    boards = {}
    for src, public in BOARDS:
        entry = board_docs.get(src, {})
        board = {}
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

    for transport in TRANSPORTS:
        for rel in transport["evidence"]:
            if not os.path.exists(os.path.join(ROOT, rel)):
                failures.append("transport %s evidence missing: %s"
                                % (transport["id"], rel))

    doc = {
        "schema": "popopx-web-manifest/1",
        "product": {
            "name": "PECS",
            "version": version,
            "license": {"name": "MIT License", "spdx": "MIT",
                        "file": LICENSE},
        },
        "wire": wire,
        "boards": boards,
        "transports": TRANSPORTS,
        "transport_status_vocabulary": TRANSPORT_STATUS_VOCABULARY,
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
