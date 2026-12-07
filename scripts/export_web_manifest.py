#!/usr/bin/env python3
"""PECS - website manifest export (generated/web-manifest.json).

Usage:
    python3 scripts/export_web_manifest.py            # print manifest
    python3 scripts/export_web_manifest.py --check    # verify committed file
    python3 scripts/export_web_manifest.py --write    # regenerate committed file

Derives the public facts the official site consumes from committed,
gate-checked sources only:
    generated/pecs_constants.json  - version and frozen PECS wire sizes
    scripts/size-budgets.json      - per-board flash/RAM budget tiers,
                                     measurement run and coverage floor
    LICENSE                        - product license
The transport matrix, release highlights and board labels below are the
literal tables; every evidence path is asserted to exist so moving a file
fails the export instead of shipping a stale claim. Recalibrate the release
constants (commit, previous version, highlights) together with each release.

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

# Release-time constants; bump together with PECS_VERSION_STRING.
PREVIOUS_VERSION = "1.2.0"
RELEASE_COMMIT = "28366e4"
RELEASE_KIND = "security-closure"
REPOSITORY = "https://github.com/popopx-chat/popopx-embedded"
LICENSE_URL = REPOSITORY + "/blob/main/LICENSE"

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

TRANSPORT_STATUS_VOCABULARY = {
    "reference": "ships a working reference implementation under examples/",
    "contract": "dedicated adapter contract documented in-tree; no shipped "
                "implementation",
    "custom": "no dedicated contract or code; the integrator writes the "
              "adapter against the generic one-function send() seam",
}

TRANSPORT_STATUS_LABELS = {
    "reference": {"en": "Reference implementation",
                  "zh": "参考实现"},
    "contract": {"en": "Adapter contract · integration required",
                 "zh": "适配器契约 · 需自行集成"},
    "custom": {"en": "Custom adapter · bring your own link",
               "zh": "自定义适配器 · 自备链路"},
}

TRANSPORTS = [
    {"id": "uart",
     "label": {"en": "UART", "zh": "UART"},
     "status": "reference",
     "note": {
         "en": "Whole-frame link used by the ESP32-S3, nRF52840 and RP2040 "
               "examples: u16 LE length prefix, one complete D2D frame per "
               "packet.",
         "zh": "ESP32-S3、nRF52840 与 RP2040 示例使用的整帧链路：u16 小端"
               "长度前缀，每个包恰好一个完整 D2D 帧。"},
     "evidence": ["examples/esp32/main/link_uart.c",
                  "examples/rp2040/src/main.c",
                  "examples/zephyr_nrf52/src/main.c",
                  "docs/en/mobile-profile.md"]},
    {"id": "ble-gatt",
     "label": {"en": "BLE GATT", "zh": "BLE GATT"},
     "status": "contract",
     "note": {
         "en": "Documented GATT contract: one RX/TX characteristic pair "
               "carrying whole frames. MTU fragmentation and the BLE stack "
               "are application work.",
         "zh": "已文档化的 GATT 契约：一对 RX/TX 特征承载整帧。MTU 分片与 "
               "BLE 协议栈由应用实现。"},
     "evidence": ["include/popopx/transport.h",
                  "docs/en/mobile-profile.md"]},
    {"id": "esp-now",
     "label": {"en": "ESP-NOW", "zh": "ESP-NOW"},
     "status": "custom",
     "note": {
         "en": "Named as an example link in the docs; radio pairing and the "
               "send() adapter are yours to write.",
         "zh": "文档将其列为示例链路；无线配对与 send() 适配器需自行实现。"},
     "evidence": ["docs/en/index.md", "docs/en/d2d.md"]},
    {"id": "lora",
     "label": {"en": "LoRa", "zh": "LoRa"},
     "status": "custom",
     "note": {
         "en": "Named as an example long-range link; framing, duty cycle and "
               "buffering are application work.",
         "zh": "文档将其列为远距离示例链路；分帧、占空比与缓冲由应用负责。"},
     "evidence": ["docs/en/index.md"]},
    {"id": "lwip",
     "label": {"en": "lwIP / IP", "zh": "lwIP / IP"},
     "status": "custom",
     "note": {
         "en": "The D2D chapter names lwIP as an example IP link; the "
               "UDP/TCP adapter, discovery and retries are application "
               "policies.",
         "zh": "D2D 章节将 lwIP 列为 IP 示例链路；UDP/TCP 适配器、发现与"
               "重试属于应用策略。"},
     "evidence": ["docs/en/d2d.md"]},
    {"id": "can",
     "label": {"en": "CAN", "zh": "CAN"},
     "status": "custom",
     "note": {
         "en": "Whole-frame mapping over CAN; segmentation, arbitration and "
               "timing are application work.",
         "zh": "在 CAN 上映射整帧；分段、仲裁与时序由应用实现。"},
     "evidence": ["include/popopx/transport.h"]},
    {"id": "i2c",
     "label": {"en": "I2C", "zh": "I2C"},
     "status": "custom",
     "note": {
         "en": "Whole-frame adapter over I2C; no contract or implementation "
               "ships in-tree.",
         "zh": "I2C 整帧适配器；仓库内无契约或实现。"},
     "evidence": ["include/popopx/transport.h"]},
    {"id": "spi",
     "label": {"en": "SPI", "zh": "SPI"},
     "status": "custom",
     "note": {
         "en": "Whole-frame adapter over an SPI radio; the RP2040 README "
               "names it as a companion option.",
         "zh": "SPI 射频整帧适配器；RP2040 README 将其列为配套选项。"},
     "evidence": ["examples/rp2040/README.md",
                  "include/popopx/transport.h"]},
]

# v1.2.0 -> v1.2.1 security-closure narrative, bilingual, one bullet per
# changelog item. Keep in step with docs/en/changelog.md at release time.
HIGHLIGHTS_EN = [
    "Pairing replay persistence: accepted offers are recorded in a 4-slot "
    "CRC-protected ring under PECS_STORE_KEY_PAIR_USED before a pairing is "
    "reported; a failed write fails the pairing and "
    "popopx_pair_used_reset() clears the ring.",
    "Identity-provider ABI 2: public_key, sign and an X25519 dh hook let a "
    "secure element run the Noise static step; the provider proof is "
    "self-verified and bound with POPOPX_ERR_BINDING.",
    "CRL two-slot atomicity: crl_a / crl_b plus the crl_commit marker; a "
    "strictly newer epoch is required, a torn slot or marker is "
    "POPOPX_ERR_CORRUPT, and a one-time migration imports the v1.1 crl / "
    "crl_epoch pair.",
    "Authorization chain gate: popopx_authorization_check_chain() "
    "re-verifies every delegation link against the anchor and consults the "
    "CRL per link at decision time; each refusal counts in authz_denied.",
    "Signed v2 route adverts: POPOPX-PECS-ADVERT-v2 with issuer pinning, 8 "
    "adverts per second per link, 90 s route aging and new router counters.",
    "Concurrency contract, three size tiers and fault-injection tests; "
    "every wire format is unchanged from v1.2.",
]

HIGHLIGHTS_ZH = [
    "配对重放持久化：已接受的 offer 在报告配对成功前写入 "
    "PECS_STORE_KEY_PAIR_USED 下的 4 槽 CRC 保护环；写入失败则配对失败，"
    "popopx_pair_used_reset() 可清空。",
    "身份提供者 ABI 2：public_key、sign 与 X25519 dh 钩子让安全元件直接"
    "执行 Noise 静态步骤；提供者证明自校验并以 POPOPX_ERR_BINDING 绑定。",
    "CRL 双槽原子性：crl_a / crl_b 加 crl_commit 标记；要求 epoch 严格"
    "更新，撕裂槽或标记返回 POPOPX_ERR_CORRUPT，并一次性迁移 v1.1 的 "
    "crl / crl_epoch。",
    "授权链门禁：popopx_authorization_check_chain() 在决策点对每级委托"
    "链接重新对照信任锚验证，并逐链检查 CRL；每次拒绝计入 authz_denied。",
    "签名 v2 路由通告：POPOPX-PECS-ADVERT-v2 支持签发者固定、每链路每秒 "
    "8 条限速、90 秒路由老化与新的路由器计数器。",
    "并发契约、三级尺寸预算与故障注入测试；所有线格式与 v1.2 完全一致。",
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

    ci = {}
    try:
        ci = {
            "budget_run": pick_int(budgets, "measurement_run"),
            "measured_sdk_commit": RELEASE_COMMIT,
            "coverage_floor_pct": pick_int(budgets, "coverage_floor"),
        }
    except (KeyError, TypeError) as exc:
        failures.append("size-budgets.json: %s" % exc)

    release = {
        "from": PREVIOUS_VERSION,
        "to": version,
        "kind": RELEASE_KIND,
        "wire_format_unchanged": True,
        "commit": RELEASE_COMMIT,
        "highlights_en": HIGHLIGHTS_EN,
        "highlights_zh": HIGHLIGHTS_ZH,
    }
    if version is not None and version == PREVIOUS_VERSION:
        failures.append("release from/to are both %s" % version)
    if len(HIGHLIGHTS_EN) != len(HIGHLIGHTS_ZH):
        failures.append("highlights_en and highlights_zh lengths differ")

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
            "previous_version": PREVIOUS_VERSION,
            "license": {"name": "MIT License", "spdx": "MIT",
                        "file": LICENSE},
            "repository": REPOSITORY,
            "license_url": LICENSE_URL,
        },
        "ci": ci,
        "release": release,
        "wire": wire,
        "boards": boards,
        "transports": TRANSPORTS,
        "transport_status_labels": TRANSPORT_STATUS_LABELS,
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
