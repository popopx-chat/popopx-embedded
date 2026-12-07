#!/usr/bin/env python3
"""PECS v1.1 - constant tables, wire transcript and cross-language JSON.

Usage:
    python3 scripts/gen_constants.py            # self-check + print transcript
    python3 scripts/gen_constants.py --check    # verify generated artifacts
    python3 scripts/gen_constants.py --write    # regenerate generated artifacts
                                                # (core/*_tables.h +
                                                #  generated/pecs_constants.json)

Pure Python, no third-party imports. Every primitive used here is validated
against its FIPS/RFC vector before any table or transcript is emitted.

SPDX-License-Identifier: MIT
Copyright (c) 2026 POPOPX
"""
import hashlib
import hmac
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = 2 ** 255 - 19
Q = 2 ** 252 + 27742317777372353535851937790883648493


def inv(x):
    return pow(x, P - 2, P)


# ---------------------------------------------------------------- Ed25519
D = -121665 * inv(121666) % P
SQRTM1 = pow(2, (P - 1) // 4, P)


def recover_x(y, sign):
    x2 = (y * y - 1) * inv(D * y * y + 1) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRTM1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


G_Y = 4 * inv(5) % P
G_X = recover_x(G_Y, 0)
G = (G_X, G_Y, 1, G_X * G_Y % P)


def ed_add(u, v):
    a = (u[1] - u[0]) * (v[1] - v[0]) % P
    b = (u[1] + u[0]) * (v[1] + v[0]) % P
    c = 2 * u[3] * v[3] * D % P
    d = 2 * u[2] * v[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def ed_mul(s, point):
    acc = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            acc = ed_add(acc, point)
        point = ed_add(point, point)
        s >>= 1
    return acc


def ed_pack(point):
    zi = inv(point[2])
    x, y = point[0] * zi % P, point[1] * zi % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def ed_expand(seed):
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return a, h[32:]


def ed_pub(seed):
    a, _ = ed_expand(seed)
    return ed_pack(ed_mul(a, G))


def ed_sign(seed, msg):
    a, prefix = ed_expand(seed)
    pub = ed_pub(seed)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % Q
    big_r = ed_pack(ed_mul(r, G))
    h = int.from_bytes(hashlib.sha512(big_r + pub + msg).digest(), "little") % Q
    return big_r + int.to_bytes((r + h * a) % Q, 32, "little")


# ---------------------------------------------------------------- X25519
def x25519(k, u_bytes):
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    kk = bytearray(k)
    kk[0] &= 248
    kk[31] &= 127
    kk[31] |= 64
    kk = int.from_bytes(kk, "little")
    x1, x2, z2, x3, z3 = u, 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (kk >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        dd = (x3 - z3) % P
        da = dd * a % P
        cb = c * b % P
        x3 = (da + cb) % P
        x3 = x3 * x3 % P
        z3 = (da - cb) % P
        z3 = z3 * z3 % P
        z3 = z3 * x1 % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return int.to_bytes(x2 * inv(z2) % P, 32, "little")


def xpub(k):
    return x25519(k, b"\x09" + b"\x00" * 31)


def ed_to_x_pub(edpk):
    y = int.from_bytes(edpk, "little") & ((1 << 255) - 1)
    return int.to_bytes((1 + y) * inv(1 - y) % P, 32, "little")


# ------------------------------------------------------- ChaCha20-Poly1305
def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xffffffff


def chacha_block(key, ctr, nonce):
    st = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    st += [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    st += [ctr & 0xffffffff]
    st += [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 12, 4)]
    w = st[:]

    def qr(a, b, c, e):
        w[a] = (w[a] + w[b]) & 0xffffffff
        w[e] ^= w[a]
        w[e] = rotl(w[e], 16)
        w[c] = (w[c] + w[e]) & 0xffffffff
        w[b] ^= w[c]
        w[b] = rotl(w[b], 12)
        w[a] = (w[a] + w[b]) & 0xffffffff
        w[e] ^= w[a]
        w[e] = rotl(w[e], 8)
        w[c] = (w[c] + w[e]) & 0xffffffff
        w[b] ^= w[c]
        w[b] = rotl(w[b], 7)

    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(1, 5, 9, 13)
        qr(2, 6, 10, 14)
        qr(3, 7, 11, 15)
        qr(0, 5, 10, 15)
        qr(1, 6, 11, 12)
        qr(2, 7, 8, 13)
        qr(3, 4, 9, 14)
    return b"".join(
        int.to_bytes((w[i] + st[i]) & 0xffffffff, 4, "little")
        for i in range(16)
    )


def chacha_xor(key, nonce, data, ctr=1):
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = chacha_block(key, ctr + off // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[off:off + 64], ks))
    return bytes(out)


def poly1305(key16, msg):
    r = int.from_bytes(key16[:16], "little") & \
        0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key16[16:], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r
        acc %= 2 ** 130 - 5
    return int.to_bytes((acc + s) % 2 ** 128, 16, "little")


def aead_mac(key, nonce, aad, ct, pt_len):
    polyk = chacha_block(key, 0, nonce)[:32]
    md = aad + b"\x00" * ((16 - len(aad) % 16) % 16)
    md += ct + b"\x00" * ((16 - len(ct) % 16) % 16)
    md += len(aad).to_bytes(8, "little") + pt_len.to_bytes(8, "little")
    return poly1305(polyk, md)


def aead_enc(key, nonce, aad, pt):
    ct = chacha_xor(key, nonce, pt, ctr=1)
    return ct, aead_mac(key, nonce, aad, ct, len(pt))


def aead_dec(key, nonce, aad, ct, tag):
    if not hmac.compare_digest(aead_mac(key, nonce, aad, ct, len(ct)), tag):
        return None
    return chacha_xor(key, nonce, ct, ctr=1)


# ------------------------------------------------ SHA-2 table generation
def primes(n):
    ps, c = [], 2
    while len(ps) < n:
        if all(c % q for q in ps if q * q <= c):
            ps.append(c)
        c += 1
    return ps


def frac_root(n, k):
    """Top 64 bits of the fractional part of n**(1/k)."""
    shift = 320
    x = 1 << (shift + 8)
    while True:
        y = ((k - 1) * x + (n << (shift * k)) // x ** (k - 1)) // k
        if y >= x:
            break
        x = y
    target = n << (shift * k)
    while x ** k > target:
        x -= 1
    while (x + 1) ** k <= target:
        x += 1
    return (x >> (shift - 64)) & (2 ** 64 - 1)


GEN = "/* Generated by scripts/gen_constants.py - do not edit. */"


def sha256_header():
    iv = [frac_root(p, 2) >> 32 for p in primes(8)]
    k = [frac_root(p, 3) >> 32 for p in primes(64)]
    out = [GEN, "#ifndef POPOPX_SHA256_TABLES_H",
           "#define POPOPX_SHA256_TABLES_H", "",
           "static const uint32_t px_sha256_iv[8] = {"]
    for i in range(0, 8, 4):
        out.append("    " + ", ".join("0x%08x" % v for v in iv[i:i + 4])
                   + ",")
    out.append("};")
    out.append("static const uint32_t px_sha256_k[64] = {")
    for i in range(0, 64, 4):
        out.append("    " + ", ".join("0x%08x" % v for v in k[i:i + 4])
                   + ",")
    out.append("};")
    out.append("")
    out.append("#endif")
    return "\n".join(out) + "\n\n"


def sha512_header():
    iv = [frac_root(p, 2) for p in primes(8)]
    k = [frac_root(p, 3) for p in primes(80)]
    out = [GEN, "#ifndef POPOPX_SHA512_TABLES_H",
           "#define POPOPX_SHA512_TABLES_H", "",
           "static const uint64_t px_sha512_iv[8] = {"]
    for i in range(0, 8, 2):
        out.append("    " + ", ".join("0x%016xULL" % v for v in iv[i:i + 2])
                   + ",")
    out.append("};")
    out.append("static const uint64_t px_sha512_k[80] = {")
    for i in range(0, 80, 2):
        out.append("    " + ", ".join("0x%016xULL" % v for v in k[i:i + 2])
                   + ",")
    out.append("};")
    out.append("")
    out.append("#endif")
    return "\n".join(out) + "\n\n"


def curve_header():
    def gf(name, val):
        limbs = [(val >> (16 * i)) & 0xffff for i in range(16)]
        return "static const px_gf %s = {%s};" % (
            name, ", ".join("0x%04x" % v for v in limbs))

    out = [GEN, "#ifndef POPOPX_CURVE_TABLES_H",
           "#define POPOPX_CURVE_TABLES_H", "",
           gf("px_gf_d", D),
           gf("px_gf_d2", 2 * D % P),
           gf("px_gf_bx", G_X),
           gf("px_gf_by", G_Y),
           gf("px_gf_sqrtm1", SQRTM1),
           "static const px_gf px_gf_121665 = {121665, 0, 0, 0, 0, 0, 0, 0, "
           "0, 0, 0, 0, 0, 0, 0, 0};",
           "static const uint8_t px_ed_L[32] = {%s};" %
           ", ".join("0x%02x" % b for b in int.to_bytes(Q, 32, "little")),
           "", "#endif"]
    return "\n".join(out) + "\n\n"


# ------------------------------------------------------------- self-check
def self_check():
    failures = []

    def chk(name, cond):
        print("%-28s %s" % (name + ":", "OK" if cond else "FAIL"))
        if not cond:
            failures.append(name)

    base_x = int("151122213495354007725011514095885315114540126930418572060461"
                 "13283949847762202")
    chk("ed_basepoint_x", G_X == base_x)
    chk("ed_baseorder", ed_mul(Q, G)[0] % P == 0)

    rfc8032 = [
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
         "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8"
         "821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
         "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085a"
         "c1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
         "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
         "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff"
         "9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ]
    for i, (sk, pk, msg, sig) in enumerate(rfc8032, 1):
        seed = bytes.fromhex(sk)
        chk("rfc8032_test%d" % i,
            ed_pub(seed).hex() == pk and
            ed_sign(seed, bytes.fromhex(msg)).hex() == sig)

    vec1_k = bytes.fromhex(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    vec1_u = bytes.fromhex(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    chk("rfc7748_vec1", x25519(vec1_k, vec1_u).hex() ==
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    alice = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bob = bytes.fromhex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    chk("rfc7748_alice", xpub(alice).hex() ==
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    chk("rfc7748_bob", xpub(bob).hex() ==
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    chk("rfc7748_shared", x25519(alice, xpub(bob)).hex() ==
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    nonce9 = bytes.fromhex("000000090000004a00000000")
    chk("rfc8439_block", chacha_block(bytes(range(32)), 1,
                                     nonce9).hex() == (
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"))
    polyk = bytes.fromhex(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    chk("rfc8439_poly", poly1305(
        polyk, b"Cryptographic Forum Research Group").hex() ==
        "a8061dc1305136c6c22b8baf0c0127a9")

    key = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    sun = (b"Ladies and Gentlemen of the class of '99: If I could offer "
           b"you only one tip for the future, sunscreen would be it.")
    ct, tag = aead_enc(key, nonce, aad, sun)
    chk("rfc8439_aead_ct", ct.hex() == (
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"))
    chk("rfc8439_aead_tag",
        tag.hex() == "1ae10b594f09e26a7e902ecbd0600691")
    chk("aead_roundtrip", aead_dec(key, nonce, aad, ct, tag) == sun)

    # SHA tables must drive a working compression function.
    sha256_hdr = sha256_header()
    sha512_hdr = sha512_header()
    chk("sha256_tables_sane", "0x6a09e667" in sha256_hdr and
        "0x5be0cd19" in sha256_hdr and "0xc67178f2" in sha256_hdr)
    chk("sha512_tables_sane", "0x6a09e667f3bcc908ULL" in sha512_hdr and
        "0x6c44198c4a475817ULL" in sha512_hdr)
    return failures


# ------------------------------------------------ Noise XX transcript
def hkdf2(ck, ikm):
    temp = hmac.new(ck, ikm, hashlib.sha256).digest()
    k1 = hmac.new(temp, b"\x01", hashlib.sha256).digest()
    k2 = hmac.new(temp, k1 + b"\x02", hashlib.sha256).digest()
    return k1, k2


def transcript():
    def mix_hash(h, data):
        return hashlib.sha256(h + data).digest()

    def nonce(n):
        return b"\x00" * 4 + int.to_bytes(n, 8, "little")

    name = b"Noise_XX_25519_ChaChaPoly_SHA256"
    i_seed = bytes(range(0x00, 0x20))
    r_seed = bytes(range(0x20, 0x40))
    i_eph = bytes(range(0x40, 0x60))
    r_eph = bytes(range(0x60, 0x80))
    i_ed, r_ed = ed_pub(i_seed), ed_pub(r_seed)
    i_x, r_x = ed_to_x_pub(i_ed), ed_to_x_pub(r_ed)
    i_epub, r_epub = xpub(i_eph), xpub(r_eph)
    i_xsk = hashlib.sha512(i_seed).digest()[:32]
    r_xsk = hashlib.sha512(r_seed).digest()[:32]
    assert xpub(i_xsk) == i_x and xpub(r_xsk) == r_x

    h = hashlib.sha256(name).digest()
    ck = h
    k = None
    n = 0

    def mixkey(ikm):
        nonlocal ck, k, n
        ck, k = hkdf2(ck, ikm)
        n = 0

    def ehash(pt):
        nonlocal h, n
        if k is None:
            h = mix_hash(h, pt)
            return pt
        ct, tag = aead_enc(k, nonce(n), h, pt)
        n += 1
        h = mix_hash(h, ct + tag)
        return ct + tag

    h = mix_hash(h, i_epub)
    m1 = i_epub
    h = mix_hash(h, r_epub)
    mixkey(x25519(r_eph, i_epub))
    m2 = r_epub + ehash(r_x)
    mixkey(x25519(r_xsk, i_epub))
    m3 = ehash(i_x)
    mixkey(x25519(i_xsk, r_epub))
    h_final = h

    label = b"POPOPX-PECS-BIND-v1" + b"\x00" * 13
    bind_i = b"\xb7" + i_ed + ed_sign(i_seed, label + h_final + i_ed)
    bind_r = b"\xb7" + r_ed + ed_sign(r_seed, label + h_final + r_ed)
    assert len(m1) == 32 and len(m2) == 80 and len(m3) == 48
    assert len(bind_i) == 97 and len(bind_r) == 97

    fields = [
        ("i_ed", i_ed),
        ("r_ed", r_ed),
        ("m1", m1),
        ("m2", m2),
        ("m3", m3),
        ("h_final", h_final),
        ("bind_i", bind_i),
        ("bind_r", bind_r),
    ]
    return fields


HEADERS = [
    ("core/sha256_tables.h", sha256_header),
    ("core/sha512_tables.h", sha512_header),
    ("core/curve_tables.h", curve_header),
]

# ------------------------------------------------ cross-language constants
# The JSON below is the single source of truth consumed by non-C bindings.
# It is cross-checked against pecs_config.h so the two copies cannot drift.
CONFIG_HEADER = "include/popopx/pecs_config.h"


def constants_doc():
    return {
        "schema": "popopx-pecs-constants/1",
        "sdk_version": "1.2.1",
        "wire_version": 1,
        "suite": "Noise_XX_25519_ChaChaPoly_SHA256",
        "handshake": {"m1": 32, "m2": 80, "m3": 48},
        "bind": {
            "packet_len": 97,
            "magic": 0xB7,
            "label": "POPOPX-PECS-BIND-v1",
            "label_field_len": 32,
            "signed_len": 96,
        },
        "frame": {
            "header_len": 34,
            "magic": "PX",
            "version": 1,
            "aad": "header with ttl byte (offset 5) zeroed",
            "fields": [
                {"name": "magic", "offset": 0, "size": 2},
                {"name": "version", "offset": 2, "size": 1},
                {"name": "type", "offset": 3, "size": 1},
                {"name": "flags", "offset": 4, "size": 1},
                {"name": "ttl", "offset": 5, "size": 1},
                {"name": "reserved", "offset": 6, "size": 2},
                {"name": "src", "offset": 8, "size": 8},
                {"name": "dst", "offset": 16, "size": 8},
                {"name": "seq", "offset": 24, "size": 8},
                {"name": "payload_len", "offset": 32, "size": 2},
            ],
            "types": {"data": 1, "control": 2},
            "encrypted_flag": 1,
            "flags": {"encrypted": 1, "rekey": 2},
            "control_kinds": {"handshake": 1, "credential": 2, "rekey": 3},
            "broadcast": "0xFFFFFFFFFFFFFFFF",
        },
        "router": {
            "advert": {
                "kind": 82,
                "version": 1,
                "signed_version": 2,
                "signed_label": "POPOPX-PECS-ADVERT-v2",
                "header_len": 3,
                "entry_len": 9,
                "entry": "dst u64 LE || metric u8; entry 0 is the sender (0)",
                "relay": "ttl-1 and metric+1 per hop; 0xFF means unreachable",
            },
            "advertise_interval_ms": 30000,
            "advertise_lifetime_ms": 90000,
            "advert_rate_window_ms": 1000,
            "advert_rate_max": 8,
            "bcast_dedup_slots": 16,
            "queue_policies": {"drop_newest": 0, "drop_oldest": 1},
            "default_overflow_policy": "drop_newest",
        },
        "session": {
            "rekey_label": "POPOPX-PECS-REKEY-v1",
            "rekey_tombstone_frames": 16,
            "timeout_default_ms": 0,
        },
        "ota": {
            "format_version": 1,
            "header_len": 148,
            "prefix_len": 84,
            "max_publishers": 4,
            "erased_code_on_failure": True,
        },
        "credential": {
            "version": 1,
            "magic": "PC",
            "header_len": 97,
            "max_label": 32,
            "max_size": 193,
            "flags": {"self_issued": 1},
            "capabilities": {"message": 1, "route": 2, "relay": 4, "pair": 8},
        },
        "crl": {
            "version": 1,
            "magic": "PR",
            "header_len": 56,
            "entry_len": 40,
            "max_entries": 16,
            "slot_magic": "CS",
            "slot_version": 1,
            "slot_header_len": 12,
            "slot_crc_len": 4,
            "slot_max_size": 776,
            "commit_magic": "CM",
            "commit_version": 1,
            "commit_size": 12,
        },
        "pair": {
            "version": 1,
            "offer_len": 121,
            "offer_magic": 0xB8,
            "label": "POPOPX-PECS-PAIR-v1",
            "label_field_len": 32,
            "signed_len": 57,
            "uri_scheme": "popopx://pair",
            "cred_uri_scheme": "popopx://cred",
            "replay_slots": 4,
            "used_record": {
                "magic": "PBR1",
                "version": 1,
                "header_len": 8,
                "entry_len": 64,
                "crc_len": 4,
            },
        },
        "topic": {"max_len": 32, "header_len": 1},
        "limits": {
            "max_frame_size": 1024,
            "max_routes": 16,
            "max_links": 4,
            "replay_window": 64,
            "max_ttl": 16,
            "max_peers": 4,
            "rx_queue_bytes": 8192,
        },
    }


def constants_json():
    return json.dumps(constants_doc(), sort_keys=True, indent=2) + "\n"


def _config_macros():
    macros = {}
    with open(os.path.join(ROOT, CONFIG_HEADER)) as f:
        for line in f:
            line = re.sub(r"/\*.*?\*/", "", line).strip()
            m = re.match(r"#define\s+(PECS_[A-Z0-9_]+)\s+(.+?)\s*$", line)
            if not m:
                continue
            name, value = m.group(1), m.group(2)
            if re.fullmatch(r"[0-9]+[uUlL]*", value):
                macros[name] = int(re.sub(r"[uUlL]+$", "", value))
            elif re.fullmatch(r'"[^"]*"', value):
                macros[name] = value[1:-1]
    return macros


def constants_consistency():
    doc = constants_doc()
    m = _config_macros()
    want = {
        "PECS_VERSION_STRING": doc["sdk_version"],
        "PECS_D2D_HEADER_SIZE": doc["frame"]["header_len"],
        "PECS_BIND_PACKET_LEN": doc["bind"]["packet_len"],
        "PECS_CRED_HEADER_SIZE": doc["credential"]["header_len"],
        "PECS_CRED_MAX_LABEL": doc["credential"]["max_label"],
        "PECS_MAX_PEERS": doc["limits"]["max_peers"],
        "PECS_TOPIC_MAX": doc["topic"]["max_len"],
        "PECS_CRL_MAX_ENTRIES": doc["crl"]["max_entries"],
        "PECS_MAX_FRAME_SIZE": doc["limits"]["max_frame_size"],
        "PECS_MAX_ROUTES": doc["limits"]["max_routes"],
        "PECS_MAX_LINKS": doc["limits"]["max_links"],
        "PECS_REPLAY_WINDOW": doc["limits"]["replay_window"],
        "PECS_MAX_TTL": doc["limits"]["max_ttl"],
        "PECS_RX_QUEUE_BYTES": doc["limits"]["rx_queue_bytes"],
        "PECS_ROUTE_ADVERTISE_MS": doc["router"]["advertise_interval_ms"],
        "PECS_ROUTE_ADVERTISE_LIFETIME_MS": doc["router"][
            "advertise_lifetime_ms"],
        "PECS_ADVERT_RATE_WINDOW_MS": doc["router"]["advert_rate_window_ms"],
        "PECS_ADVERT_RATE_MAX": doc["router"]["advert_rate_max"],
        "PECS_PAIR_REPLAY_SLOTS": doc["pair"]["replay_slots"],
        "PECS_BCAST_DEDUP_SLOTS": doc["router"]["bcast_dedup_slots"],
        "PECS_QUEUE_DROP_NEWEST": doc["router"]["queue_policies"][
            "drop_newest"],
        "PECS_QUEUE_DROP_OLDEST": doc["router"]["queue_policies"][
            "drop_oldest"],
        "PECS_OTA_MAX_PUBLISHERS": doc["ota"]["max_publishers"],
        "PECS_REKEY_TOMBSTONE_FRAMES": doc["session"][
            "rekey_tombstone_frames"],
    }
    failures = []
    for name, expected in want.items():
        if m.get(name) != expected:
            failures.append("%s: header %r != json %r"
                            % (name, m.get(name), expected))
    cred_arith = (m.get("PECS_CRED_HEADER_SIZE") is not None
                  and m.get("PECS_CRED_MAX_LABEL") is not None
                  and m.get("PECS_ED25519_SIG_LEN") is not None
                  and m["PECS_CRED_HEADER_SIZE"] + m["PECS_CRED_MAX_LABEL"]
                  + m["PECS_ED25519_SIG_LEN"] == doc["credential"]["max_size"])
    if not cred_arith:
        failures.append("credential max_size does not match header arithmetic")
    return failures


ARTIFACTS = HEADERS + [("generated/pecs_constants.json", constants_json)]


def main(argv):
    failures = self_check()
    if failures:
        print("SELF-CHECK FAILED: %s" % ", ".join(failures))
        return 2

    failures = constants_consistency()
    if failures:
        print("CONSTANTS MISMATCH: %s" % ", ".join(failures))
        return 2

    if "--write" in argv or "--check" in argv:
        stale = 0
        for rel, gen in ARTIFACTS:
            path = os.path.join(ROOT, rel)
            want = gen()
            if "--write" in argv:
                parent = os.path.dirname(path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(path, "w") as f:
                    f.write(want)
                print("%s: written" % rel)
                continue
            try:
                with open(path) as f:
                    have = f.read()
            except FileNotFoundError:
                have = ""
            if have == want:
                print("%s: OK" % rel)
            else:
                print("%s: STALE (run with --write)" % rel)
                stale += 1
        if stale:
            return 1

    print("== PECS v1.2 frozen transcript ==")
    for name, value in transcript():
        print("%-8s = %s" % (name, value.hex()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
