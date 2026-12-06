#!/bin/sh
# End-to-end smoke test for the host CLI tools.
# Usage: cli_tools.sh <pecs_pair> <popopx-provision> <popopx-ota-sign>
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
set -eu

PAIR=$1
PROV=$2
SIGN=${3:-}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/pecs-cli.XXXXXX")
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

fail() {
    echo "cli_tools: $*" >&2
    exit 1
}

# --- pairing tool -------------------------------------------------------
"$PAIR" selftest >/dev/null

"$PAIR" gen >"$WORK/device.txt"
"$PAIR" gen >"$WORK/hub.txt"
DEV_PUB=$(sed -n 's/^public: //p' "$WORK/device.txt")
HUB_PUB=$(sed -n 's/^public: //p' "$WORK/hub.txt")
[ ${#DEV_PUB} -eq 64 ] || fail "pair gen did not print a 64-hex public key"
[ ${#HUB_PUB} -eq 64 ] || fail "pair gen did not print a 64-hex hub key"
DEV_SEED=$(sed -n 's/^seed: //p' "$WORK/device.txt")

# --- pairing URI (QR) roundtrip -----------------------------------------
"$PAIR" uri "$DEV_SEED" 4102444800 >"$WORK/offer.txt" 2>"$WORK/offer.err"
OFFER=$(cat "$WORK/offer.txt")
case "$OFFER" in
popopx://pair?v=1\&d=*) ;;
*) fail "pair uri: wrong prefix" ;;
esac
# 29-byte prefix + 162 base64url chars for the 121-byte offer.
[ ${#OFFER} -eq 182 ] || fail "pair uri is ${#OFFER} chars, want 182"
grep -q "^peer: $DEV_PUB$" "$WORK/offer.err" || fail "offer peer mismatch"

"$PAIR" show-uri "$OFFER" 2000 >"$WORK/show-uri.txt" 2>&1 ||
    fail "show-uri rejected a valid offer"
grep -q "^peer: $DEV_PUB$" "$WORK/show-uri.txt" ||
    fail "show-uri peer != device public key"

if "$PAIR" show-uri "$OFFER" 4102444801 >"$WORK/expired-uri.txt" 2>&1; then
    fail "expired offer URI was accepted"
fi
grep -q 'offer expired' "$WORK/expired-uri.txt" ||
    fail "expired offer failed for the wrong reason"

if "$PAIR" show-uri "${OFFER%?}!" >"$WORK/bad-uri.txt" 2>&1; then
    fail "tampered offer URI was accepted"
fi

# --- provisioning: authority, credential, bundle ------------------------
"$PROV" selftest

"$PROV" authority --out "$WORK/authority.seed" >"$WORK/authority.txt"
AUTH_PUB=$(sed -n 's/^authority-pub: //p' "$WORK/authority.txt")
[ ${#AUTH_PUB} -eq 64 ] || fail "authority did not print a 64-hex key"
# Seed file must be private.
MODE=$(ls -l "$WORK/authority.seed" | cut -c1-10)
[ "$MODE" = "-rw-------" ] || fail "authority seed mode is $MODE"

"$PROV" issue --authority "$WORK/authority.seed" --device-pub "$DEV_PUB" \
    --caps message,route --not-before 1000 --not-after 2000 \
    --serial 42 --label field-unit --out "$WORK/device.pxcred" \
    >"$WORK/issue.txt"
grep -q '^credential: ' "$WORK/issue.txt" || fail "issue produced no summary"

"$PROV" bundle --authority "$WORK/authority.seed" --device-pub "$DEV_PUB" \
    --hub-pub "$HUB_PUB" --cred "$WORK/device.pxcred" --ssid popopx-bench \
    --label home-hub --out "$WORK/device.pxprov" >"$WORK/bundle.txt"
grep -q '^sha256: [0-9a-f]\{64\}$' "$WORK/bundle.txt" ||
    fail "bundle summary missing sha256"

"$PROV" verify "$WORK/device.pxprov" --authority "$AUTH_PUB" --now 1500 \
    >"$WORK/verify.txt"
grep -q '^status: VALID$' "$WORK/verify.txt" || fail "verify did not pass"
grep -q '^ssid: popopx-bench$' "$WORK/verify.txt" || fail "ssid mismatch"

# Expired credential must be rejected by --now.
if "$PROV" verify "$WORK/device.pxprov" --authority "$AUTH_PUB" --now 2500 \
    >"$WORK/expired.txt" 2>&1; then
    fail "expired credential was accepted"
fi
grep -q 'credential-window: INVALID' "$WORK/expired.txt" ||
    fail "expired credential failed for the wrong reason"

# Wrong pinned authority must be rejected.
if "$PROV" verify "$WORK/device.pxprov" --authority "$HUB_PUB" \
    >"$WORK/wrong.txt" 2>&1; then
    fail "bundle verified under the wrong authority"
fi
grep -q '^status: INVALID' "$WORK/wrong.txt" ||
    fail "wrong-authority failure missing"

"$PROV" show "$WORK/device.pxprov" >"$WORK/show.txt"
# 97-byte credential + 10-byte label "field-unit" + 64-byte signature.
CRED_HEX=$(sed -n 's/^credential-hex: //p' "$WORK/show.txt")
[ ${#CRED_HEX} -eq 342 ] ||
    fail "show did not print the 171-byte credential (${#CRED_HEX} hex chars)"

# --- OTA signing tool ---------------------------------------------------
[ -n "$SIGN" ] || fail "usage: cli_tools.sh <pair> <provision> <ota-sign>"

printf 'thermostat firmware v7 image' >"$WORK/fw.bin"
IMG_SIZE=$(wc -c <"$WORK/fw.bin" | tr -d ' ')

"$SIGN" --seed "$WORK/authority.seed" --version 7 --image "$WORK/fw.bin" \
    --out "$WORK/fw.pxfw" >"$WORK/sign.txt"
grep -q "^image-bytes: $IMG_SIZE$" "$WORK/sign.txt" ||
    fail "sign did not report $IMG_SIZE bytes"
SIGN_PUB=$(sed -n 's/^publisher: //p' "$WORK/sign.txt")
[ "$SIGN_PUB" = "$AUTH_PUB" ] || fail "signer publisher != authority pub"
grep -q '^image-version: 7 flags: 0x00000000$' "$WORK/sign.txt" ||
    fail "sign version/flags mismatch"

SIZE=$(wc -c <"$WORK/fw.pxfw" | tr -d ' ')
[ "$SIZE" -eq $((148 + IMG_SIZE)) ] || fail "pxfw size $SIZE"
MAGIC=$(head -c 4 "$WORK/fw.pxfw")
[ "$MAGIC" = "PXFW" ] || fail "pxfw magic is '$MAGIC'"

# Ed25519 is deterministic: a second run must be byte-identical.
"$SIGN" --seed "$WORK/authority.seed" --version 7 --image "$WORK/fw.bin" \
    --out "$WORK/fw2.pxfw" --header "$WORK/fw.hdr" >/dev/null
cmp -s "$WORK/fw.pxfw" "$WORK/fw2.pxfw" || fail "signing is not deterministic"
HDR_SIZE=$(wc -c <"$WORK/fw.hdr" | tr -d ' ')
[ "$HDR_SIZE" -eq 148 ] || fail "header file is $HDR_SIZE bytes"

# Policy guards.
if "$SIGN" --seed "$WORK/authority.seed" --version 0 --image "$WORK/fw.bin" \
    --out "$WORK/bad.pxfw" >"$WORK/bad.txt" 2>&1; then
    fail "version 0 was accepted"
fi
head -c 16 "$WORK/authority.seed" >"$WORK/short.seed"
if "$SIGN" --seed "$WORK/short.seed" --version 7 --image "$WORK/fw.bin" \
    --out "$WORK/bad.pxfw" >"$WORK/short.txt" 2>&1; then
    fail "a 16-byte seed was accepted"
fi

echo "cli_tools: OK"
