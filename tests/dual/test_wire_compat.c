/*
 * Wire-compatibility tests against the iOS-minted PopopxMeshKit vectors.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "mesh_fixtures.h"
#include "popopx/popopx_mesh_wire.h"

static uint64_t parse_u64(const char *s)
{
    return (uint64_t)strtoull(s, NULL, 10);
}

static void check_hex_bytes(const uint8_t *data, size_t len,
                            const char *expected_hex, const char *what)
{
    uint8_t expected[4096];
    size_t elen = dual_unhex(expected_hex, expected, sizeof(expected));
    g_dual_checks++;
    if (elen == (size_t)-1 || elen != len ||
        (len > 0 && memcmp(data, expected, len) != 0)) {
        char got[256];
        size_t show = len < 64 ? len : 64;
        dual_tohex(data, show, got);
        fprintf(stderr,
                "FAIL %s: hex mismatch len=%zu expected_len=%zu got=%s\n",
                what, len, elen == (size_t)-1 ? 0 : elen, got);
        g_dual_failures++;
    }
}

static void test_packets(void)
{
    static const char *groups[] = {
        "unsigned", "directed", "broadcastOnes", "signed",
        "announce", "emptyPayload", "zeroTimestamp", "unknownType",
    };
    size_t gi;
    for (gi = 0; gi < sizeof(groups) / sizeof(groups[0]); gi++) {
        char label[128];
        uint8_t unpadded[2048], padded[2048], req[2048];
        size_t ulen, plen, rlen;
        popopx_mesh_packet pkt;
        const char *hex;
        uint8_t id[POPOPX_MESH_PACKET_ID_BYTES];
        char id_hex[40];

        snprintf(label, sizeof(label), "packet.%s.unpadded", groups[gi]);
        hex = fx_find("packet", label);
        CHECK_TRUE(hex != NULL);
        if (!hex)
            continue;
        ulen = dual_unhex(hex, unpadded, sizeof(unpadded));
        snprintf(label, sizeof(label), "packet.%s.padded", groups[gi]);
        hex = fx_find("packet", label);
        plen = dual_unhex(hex, padded, sizeof(padded));
        CHECK_TRUE(ulen != (size_t)-1 && plen != (size_t)-1);

        snprintf(label, sizeof(label), "packet.%s.len", groups[gi]);
        CHECK_EQ_U64(ulen, parse_u64(fx_find("packet", label)));

        CHECK_EQ_INT(popopx_mesh_packet_decode(unpadded, ulen, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_mesh_packet_decode(padded, plen, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_mesh_packet_decode_exact(unpadded, ulen, &pkt),
                     POPOPX_MESH_OK);

        CHECK_EQ_INT(popopx_mesh_packet_encode(&pkt, 0, req, sizeof(req),
                                               &rlen),
                     POPOPX_MESH_OK);
        snprintf(label, sizeof(label), "packet.%s.unpadded", groups[gi]);
        check_hex_bytes(req, rlen, fx_find("packet", label), label);
        CHECK_EQ_INT(popopx_mesh_packet_encode(&pkt, 1, req, sizeof(req),
                                               &rlen),
                     POPOPX_MESH_OK);
        snprintf(label, sizeof(label), "packet.%s.padded", groups[gi]);
        check_hex_bytes(req, rlen, fx_find("packet", label), label);

        /* Decoding, then encoding, the padded wire bytes must round-trip. */
        CHECK_EQ_INT(popopx_mesh_packet_decode(padded, plen, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_mesh_packet_encode(&pkt, 1, req, sizeof(req),
                                               &rlen),
                     POPOPX_MESH_OK);
        check_hex_bytes(req, rlen, fx_find("packet", label), label);

        CHECK_EQ_INT(popopx_mesh_packet_id(&pkt, id), POPOPX_MESH_OK);
        dual_tohex(id, sizeof(id), id_hex);
        snprintf(label, sizeof(label), "packet.%s.packetID", groups[gi]);
        CHECK_TRUE(dual_hex_case_equal(id_hex, fx_find("packet", label)));
        snprintf(label, sizeof(label), "packet.%s.isBroadcast", groups[gi]);
        CHECK_EQ_INT(popopx_mesh_packet_is_broadcast(&pkt),
                     strcmp(fx_find("packet", label), "true") == 0);
    }

    /* Spot-check key fields of the vectors. */
    {
        uint8_t raw[1024];
        size_t len;
        popopx_mesh_packet pkt;
        len = dual_unhex(fx_find("packet", "packet.unsigned.unpadded"), raw,
                         sizeof(raw));
        CHECK_EQ_INT(popopx_mesh_packet_decode(raw, len, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(pkt.type, POPOPX_MESH_TYPE_MESSAGE);
        CHECK_EQ_INT(pkt.ttl, 7);
        CHECK_EQ_INT(pkt.timestamp, 1795614944000ULL);
        CHECK_EQ_INT(pkt.has_recipient, 0);
        CHECK_EQ_INT(pkt.payload_length, 19);
        CHECK_BYTES(pkt.payload, "popopx mesh payload", 19);

        len = dual_unhex(fx_find("packet", "packet.directed.unpadded"), raw,
                         sizeof(raw));
        CHECK_EQ_INT(popopx_mesh_packet_decode(raw, len, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(pkt.ttl, 5);
        CHECK_EQ_INT(pkt.has_recipient, 1);
        CHECK_TRUE(pkt.recipient_id[0] == 0xfe && pkt.recipient_id[7] == 0x10);
        CHECK_EQ_INT(popopx_mesh_packet_is_broadcast(&pkt), 0);

        len = dual_unhex(fx_find("packet", "packet.broadcastOnes.unpadded"),
                         raw, sizeof(raw));
        CHECK_EQ_INT(popopx_mesh_packet_decode(raw, len, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(pkt.has_recipient, 1);
        CHECK_EQ_INT(popopx_mesh_packet_is_broadcast(&pkt), 1);

        len = dual_unhex(fx_find("packet", "packet.signed.unpadded"), raw,
                         sizeof(raw));
        CHECK_EQ_INT(popopx_mesh_packet_decode(raw, len, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(pkt.type, POPOPX_MESH_TYPE_NOISE_ENCRYPTED);
        CHECK_EQ_INT(pkt.flags, 3);
        CHECK_EQ_INT(pkt.has_signature, 1);
        CHECK_EQ_INT(pkt.signature[0], 0);
        CHECK_EQ_INT(pkt.signature[63], 0x3f);

        len = dual_unhex(fx_find("packet", "packet.zeroTimestamp.unpadded"),
                         raw, sizeof(raw));
        CHECK_EQ_INT(popopx_mesh_packet_decode(raw, len, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(pkt.type, POPOPX_MESH_TYPE_PONG);
        CHECK_EQ_INT(pkt.ttl, 0xff);
        CHECK_EQ_INT(pkt.payload_length, 1);
        CHECK_EQ_INT(pkt.payload[0], 0);
    }

    /* Decode refusal rows. */
    {
        uint8_t buf[128];
        size_t len;
        popopx_mesh_packet pkt;
        uint8_t base[64];
        size_t base_len = dual_unhex(
            fx_find("packet", "packet.unsigned.unpadded"), base, sizeof(base));

        memcpy(buf, base, base_len);
        buf[0] = 2;
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, base_len, &pkt),
                     POPOPX_MESH_ERR_FORMAT);
        memset(buf, 0, 21);
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, 21, &pkt),
                     POPOPX_MESH_ERR_FORMAT);
        len = dual_unhex("0102010000000000000001000123456789abcdef", buf,
                         sizeof(buf));
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, len, &pkt),
                     POPOPX_MESH_ERR_FORMAT);
        len = dual_unhex("0102010000000000000002000123456789abcdef", buf,
                         sizeof(buf));
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, len, &pkt),
                     POPOPX_MESH_ERR_FORMAT);
        len = dual_unhex("0102010000000000000000050123456789abcdef00", buf,
                         sizeof(buf));
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, len, &pkt),
                     POPOPX_MESH_ERR_FORMAT);
        memcpy(buf, base, base_len);
        buf[base_len] = 0xde;
        buf[base_len + 1] = 0xad;
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, base_len + 2, &pkt),
                     POPOPX_MESH_OK);
        memcpy(buf, base, base_len);
        buf[2] = 0;
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, base_len, &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(pkt.ttl, 0);
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, 0, &pkt),
                     POPOPX_MESH_ERR_FORMAT);
        memcpy(buf, "garbage", 7);
        CHECK_EQ_INT(popopx_mesh_packet_decode(buf, 7, &pkt),
                     POPOPX_MESH_ERR_FORMAT);
    }

    /* Padded announce shapes round-trip. */
    {
        size_t si;
        int shape_count = 0;
        for (si = 0; si < fx_row_count; si++) {
            const char *label = fx_rows[si].label;
            size_t l = strlen(label);
            uint8_t raw[2048], out[2048];
            size_t len, out_len;
            popopx_mesh_packet pkt;
            if (strcmp(fx_rows[si].section, "announceShape") != 0)
                continue;
            if (l < 6 || strcmp(label + l - 6, ".bytes") != 0)
                continue;
            shape_count++;
            len = dual_unhex(fx_rows[si].value, raw, sizeof(raw));
            CHECK_TRUE(len != (size_t)-1);
            CHECK_EQ_INT(popopx_mesh_packet_decode(raw, len, &pkt),
                         POPOPX_MESH_OK);
            CHECK_EQ_INT(popopx_mesh_packet_encode(&pkt, 1, out, sizeof(out),
                                                   &out_len),
                         POPOPX_MESH_OK);
            check_hex_bytes(out, out_len, fx_rows[si].value, label);
        }
        CHECK_EQ_INT(shape_count, 5);
    }
}

static void test_padding(void)
{
    static const size_t inputs[] = {
        255, 256, 257, 511, 512, 513, 768, 769, 1023, 1024, 2047, 2048, 2049,
    };
    size_t i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
        char suffix[16];
        char label[64];
        uint8_t in[4096], out[4096];
        size_t out_len = 0;
        char tail[16];
        snprintf(suffix, sizeof(suffix), "%s", i == 0 ? "" : "#");
        if (i > 0)
            snprintf(suffix, sizeof(suffix), "#%zu", i + 1);
        memset(in, 0, sizeof(in));

        snprintf(label, sizeof(label), "pad.bucket%s", suffix);
        CHECK_EQ_U64(popopx_mesh_optimal_block_size(inputs[i]),
                     parse_u64(fx_find("pad", label)));
        snprintf(label, sizeof(label), "pad.out%s", suffix);
        size_t expected_out = (size_t)parse_u64(fx_find("pad", label));
        CHECK_EQ_INT(popopx_mesh_pad(in, inputs[i],
                                     popopx_mesh_optimal_block_size(inputs[i]),
                                     out, sizeof(out), &out_len),
                     POPOPX_MESH_OK);
        CHECK_EQ_U64(out_len, expected_out);
        snprintf(label, sizeof(label), "pad.tail%s", suffix);
        {
            size_t show = out_len < 6 ? out_len : 6;
            dual_tohex(out + out_len - show, show, tail);
            CHECK_TRUE(dual_hex_case_equal(tail, fx_find("pad", label)));
        }
        snprintf(label, sizeof(label), "pad.unpadLength%s", suffix);
        CHECK_EQ_U64(popopx_mesh_unpad_len(out, out_len),
                     parse_u64(fx_find("pad", label)));
        CHECK_EQ_U64(popopx_mesh_unpad_len(out, out_len), inputs[i]);
        CHECK_EQ_U64(popopx_mesh_unpad_len(out, popopx_mesh_unpad_len(out, out_len)),
                     inputs[i]);
    }

    {
        static const char *cases[] = {
            "unpad.empty", "unpad.lastByteZero", "unpad.claimLongerThanBuffer",
            "unpad.mixedTail", "unpad.cleanTail", "unpad.singleByteTail",
        };
        size_t ui;
        for (ui = 0; ui < sizeof(cases) / sizeof(cases[0]); ui++) {
            const char *row = fx_find("pad", cases[ui]);
            const char *arrow = strstr(row, " -> ");
            size_t in_len = (size_t)(arrow - row);
            const char *expect = arrow + 4;
            char in_hex[64];
            uint8_t in[64], exp[64];
            size_t blen, xlen, slen;
            memcpy(in_hex, row, in_len);
            in_hex[in_len] = '\0';
            blen = dual_unhex(in_hex, in, sizeof(in));
            xlen = dual_unhex(expect, exp, sizeof(exp));
            CHECK_TRUE(blen != (size_t)-1 && xlen != (size_t)-1);
            slen = popopx_mesh_unpad_len(in, blen);
            CHECK_EQ_U64(slen, xlen);
            CHECK_TRUE(slen == xlen &&
                       (slen == 0 || memcmp(in, exp, slen) == 0));
        }
    }
}

static void test_envelopes(void)
{
    static const char *suffixes[] = {
        "", "#2", "#3", "#4", "#5", "#6", "#7",
    };
    size_t g;
    for (g = 0; g < sizeof(suffixes) / sizeof(suffixes[0]); g++) {
        char label[128];
        uint8_t id_bytes[512], body_bytes[2048], expected[2048], out[2048];
        size_t id_len, body_len, elen, olen;
        popopx_mesh_envelope env, dec;
        const char *suf = suffixes[g];

        snprintf(label, sizeof(label), "envelope.in.idHex%s", suf);
        id_len = dual_unhex(fx_find("envelope", label), id_bytes,
                            sizeof(id_bytes));
        snprintf(label, sizeof(label), "envelope.in.bodyHex%s", suf);
        body_len = dual_unhex(fx_find("envelope", label), body_bytes,
                              sizeof(body_bytes));
        snprintf(label, sizeof(label), "envelope.hex%s", suf);
        elen = dual_unhex(fx_find("envelope", label), expected,
                          sizeof(expected));
        CHECK_TRUE(id_len != (size_t)-1 && id_len <= 256);
        CHECK_TRUE(body_len != (size_t)-1 && body_len <= 2048);
        CHECK_TRUE(elen != (size_t)-1);

        popopx_mesh_envelope_init(&env);
        memcpy(env.id, id_bytes, id_len);
        env.id_len = id_len;
        snprintf(label, sizeof(label), "envelope.in.kind%s", suf);
        env.kind = strcmp(fx_find("envelope", label), "control") == 0
                       ? POPOPX_MESH_ENVELOPE_CONTROL
                       : POPOPX_MESH_ENVELOPE_TEXT;
        if (body_len > 0)
            memcpy(env.body, body_bytes, body_len);
        env.body_len = body_len;
        snprintf(label, sizeof(label), "envelope.in.sentAt%s", suf);
        env.sent_at = parse_u64(fx_find("envelope", label));

        CHECK_EQ_INT(popopx_mesh_envelope_encode(&env, out, sizeof(out),
                                                 &olen),
                     POPOPX_MESH_OK);
        snprintf(label, sizeof(label), "envelope.hex%s", suf);
        check_hex_bytes(out, olen, fx_find("envelope", label), label);
        CHECK_EQ_U64(olen, elen);

        CHECK_EQ_INT(popopx_mesh_envelope_decode(expected, elen, &dec),
                     POPOPX_MESH_OK);
        CHECK_EQ_U64(dec.id_len, env.id_len);
        CHECK_TRUE(memcmp(dec.id, env.id, env.id_len) == 0);
        CHECK_EQ_U64(dec.body_len, env.body_len);
        CHECK_TRUE(memcmp(dec.body, env.body, env.body_len) == 0);
        CHECK_EQ_U64(dec.sent_at, env.sent_at);
        CHECK_EQ_INT(dec.kind, env.kind);
        CHECK_EQ_INT(dec.hop_ttl, 5);
    }

    {
        popopx_mesh_envelope dec;
        CHECK_TRUE(popopx_mesh_envelope_decode((const uint8_t *)"{}", 2,
                                               &dec) != POPOPX_MESH_OK);
        CHECK_TRUE(popopx_mesh_envelope_decode((const uint8_t *)"[1,2]", 5,
                                               &dec) != POPOPX_MESH_OK);
    }

    /* All 46 measured decode probe documents. */
    {
        size_t i;
        int probes = 0;
        for (i = 0; i < fx_row_count; i++) {
            const char *label = fx_rows[i].label;
            size_t l = strlen(label);
            char base[160], in_label[180];
            const char *verdict;
            uint8_t input[2048], out[2048];
            size_t in_len, out_len;
            popopx_mesh_envelope dec;
            int rc;
            if (strcmp(fx_rows[i].section, "envelopeDecode") != 0)
                continue;
            if (l < 3 || strcmp(label + l - 3, ".in") != 0)
                continue;
            probes++;
            snprintf(base, sizeof(base), "%.*s", (int)(l - 3), label);
            snprintf(in_label, sizeof(in_label), "%s.in", base);
            verdict = fx_find("envelopeDecode", base);
            CHECK_TRUE(verdict != NULL);
            in_len = dual_unhex(fx_find("envelopeDecode", in_label), input,
                                sizeof(input));
            CHECK_TRUE(in_len != (size_t)-1);
            rc = popopx_mesh_envelope_decode(input, in_len, &dec);
            if (strcmp(verdict, "nil") == 0) {
                if (rc == POPOPX_MESH_OK) {
                    fprintf(stderr, "FAIL decode %s unexpectedly accepted\n",
                            base);
                    g_dual_failures++;
                }
                g_dual_checks++;
            } else {
                uint8_t expected_text[2048];
                size_t exp_len;
                CHECK_EQ_INT(rc, POPOPX_MESH_OK);
                if (rc != POPOPX_MESH_OK) {
                    fprintf(stderr, "FAIL decode %s rejected\n", base);
                    continue;
                }
                CHECK_EQ_INT(popopx_mesh_envelope_encode(&dec, out,
                                                         sizeof(out), &out_len),
                             POPOPX_MESH_OK);
                CHECK_TRUE(verdict[0] == '%');
                exp_len = dual_unhex(verdict + 1, expected_text,
                                     sizeof(expected_text));
                CHECK_TRUE(exp_len != (size_t)-1);
                CHECK_EQ_U64(exp_len, 4 + out_len);
                if (exp_len == 4 + out_len) {
                    CHECK_TRUE(memcmp(expected_text, "ok->", 4) == 0);
                    CHECK_BYTES(expected_text + 4, out, out_len);
                }
            }
        }
        CHECK_EQ_INT(probes, 46);
    }

    /* Base64 RFC 4648 vectors and rejection cases. */
    {
        static const char *plain[] = {"", "f", "fo", "foo", "foob", "fooba",
                                      "foobar"};
        static const char *encoded[] = {"", "Zg==", "Zm8=", "Zm9v",
                                        "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
        size_t i;
        for (i = 0; i < 7; i++) {
            char b64[64];
            uint8_t dec[32];
            size_t blen = 0, dlen = 0;
            CHECK_EQ_INT(popopx_mesh_base64_encode(
                             (const uint8_t *)plain[i], strlen(plain[i]), b64,
                             sizeof(b64), &blen),
                         POPOPX_MESH_OK);
            b64[blen] = '\0';
            CHECK_TRUE(strcmp(b64, encoded[i]) == 0);
            CHECK_EQ_INT(popopx_mesh_base64_decode(encoded[i],
                                                   strlen(encoded[i]), dec,
                                                   sizeof(dec), &dlen),
                         POPOPX_MESH_OK);
            CHECK_EQ_U64(dlen, strlen(plain[i]));
            CHECK_TRUE(memcmp(dec, plain[i], dlen) == 0);
        }
        {
            uint8_t dec[16];
            size_t dlen = 0;
            const char *bad[] = {"A", "AA=", "!!!!", "Zm9v====", "Zm 9v"};
            size_t bi;
            for (bi = 0; bi < sizeof(bad) / sizeof(bad[0]); bi++)
                CHECK_TRUE(popopx_mesh_base64_decode(
                               bad[bi], strlen(bad[bi]), dec, sizeof(dec),
                               &dlen) != POPOPX_MESH_OK);
        }
    }
}

static void test_controls(void)
{
    size_t i;
    int count = 0;
    for (i = 0; i < fx_row_count; i++) {
        const char *row;
        const char *arrow;
        char head[128];
        size_t head_len;
        int length;
        const char *verdict;
        popopx_mesh_control_frame frame;
        if (strcmp(fx_rows[i].section, "control") != 0)
            continue;
        count++;
        row = fx_rows[i].value;
        arrow = strstr(row, " len=");
        head_len = (size_t)(arrow - row);
        memcpy(head, row, head_len);
        head[head_len] = '\0';
        length = atoi(arrow + 5);
        verdict = strstr(arrow, " -> ") + 4;
        if (strcmp(verdict, "nil") == 0) {
            uint8_t text[512];
            size_t j;
            for (j = 0; j < (size_t)length; j++) {
                text[j] = j < head_len ? (uint8_t)head[j]
                                       : (uint8_t)head[head_len - 1];
            }
            CHECK_TRUE(popopx_mesh_control_parse(text, (size_t)length,
                                                 &frame) !=
                       POPOPX_MESH_OK);
        } else {
            int expected_type;
            uint8_t bytes[512];
            size_t blen;
            CHECK_EQ_INT(sscanf(verdict, "type=%d bytes=", &expected_type), 1);
            blen = dual_unhex(strstr(verdict, "bytes=") + 6, bytes,
                              sizeof(bytes));
            CHECK_EQ_INT(popopx_mesh_control_parse(bytes, blen, &frame),
                         POPOPX_MESH_OK);
            CHECK_EQ_INT(frame.message_type, expected_type);
            CHECK_TRUE(frame.argument_len >= 1);
            CHECK_EQ_U64((size_t)frame.argument[0],
                         (size_t)bytes[blen - frame.argument_len]);
        }
    }
    CHECK_EQ_INT(count, 7);

    {
        const char *text = "PPXID1:ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        popopx_mesh_control_frame f;
        const char *lower =
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        CHECK_EQ_INT(popopx_mesh_control_parse((const uint8_t *)text,
                                               strlen(text), &f),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(f.kind, POPOPX_MESH_CONTROL_MESH_IDENTITY);
        CHECK_EQ_INT(f.message_type, POPOPX_MESH_TYPE_MESH_IDENTITY);
        CHECK_TRUE(strcmp(f.canonical, lower) == 0);
        CHECK_TRUE(strcmp(fx_find("config", "config.serviceUUID"),
                          "D3A6F5A1-2C4E-4B9A-8F7D-1E2C3B4A5960") == 0);
        CHECK_TRUE(strcmp(fx_find("config", "config.characteristicUUID"),
                          "B7C1D4E2-5A6F-4B3C-9D8E-0F1A2B3C4D5E") == 0);
    }
}

int main(void)
{
    test_packets();
    test_padding();
    test_envelopes();
    test_controls();
    DUAL_TEST_SUMMARY();
}
