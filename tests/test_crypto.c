/*
 * PECS v1.0 - primitive test vectors (FIPS 180-4, RFC 4231, RFC 7748,
 * RFC 8032, RFC 8439), plus failure paths.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

static void test_sha(void)
{
    uint8_t out[64];
    const uint8_t abc[3] = {'a', 'b', 'c'};

    popopx_sha256(out, abc, 3);
    CHECK_HEX("sha256(abc)", out, 32,
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    popopx_sha256(out, "", 0);
    CHECK_HEX("sha256('')", out, 32,
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    popopx_sha512(out, abc, 3);
    CHECK_HEX("sha512(abc)", out, 64,
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    popopx_sha512(out, "", 0);
    CHECK_HEX("sha512('')", out, 64,
              "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
              "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
}

static void test_hmac(void)
{
    uint8_t key[131];
    uint8_t out[32];
    const char d1[] = "Hi There";
    const char d2[] = "what do ya want for nothing?";
    const char d3[] = "Test Using Larger Than Block-Size Key - Hash Key First";

    memset(key, 0x0b, 20);
    popopx_hmac_sha256(out, key, 20, d1, sizeof(d1) - 1);
    CHECK_HEX("hmac rfc4231 #1", out, 32,
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    popopx_hmac_sha256(out, (const uint8_t *)"Jefe", 4, d2, sizeof(d2) - 1);
    CHECK_HEX("hmac rfc4231 #2", out, 32,
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    memset(key, 0xaa, sizeof(key));
    popopx_hmac_sha256(out, key, sizeof(key), d3, sizeof(d3) - 1);
    CHECK_HEX("hmac rfc4231 #6", out, 32,
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

static void test_aead(void)
{
    uint8_t key[32], nonce[12], aad[12], pt[114], ct[114 + 16], back[114];
    uint8_t tag[16];
    size_t ct_len = 0;
    static const char *pt_hex =
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
        "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
        "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
        "637265656e20776f756c642062652069742e";

    CHECK_INT(hex2bin(key, sizeof(key),
                      "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
              sizeof(key));
    CHECK_INT(hex2bin(nonce, sizeof(nonce), "070000004041424344454647"),
              sizeof(nonce));
    CHECK_INT(hex2bin(aad, sizeof(aad), "50515253c0c1c2c3c4c5c6c7"),
              sizeof(aad));
    CHECK_INT(hex2bin(pt, sizeof(pt), pt_hex), (int)sizeof(pt));

    CHECK_INT(popopx_aead_encrypt(key, nonce, aad, sizeof(aad), pt,
                                  sizeof(pt), ct, tag),
              0);
    ct_len = sizeof(pt) + 16;
    CHECK_HEX("aead rfc8439 ct", ct, sizeof(pt),
              "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
              "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
              "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
              "3ff4def08e4b7a9de576d26586cec64b6116");
    CHECK_HEX("aead rfc8439 tag", tag, 16, "1ae10b594f09e26a7e902ecbd0600691");

    CHECK_INT(popopx_aead_decrypt(key, nonce, aad, sizeof(aad), ct,
                                  sizeof(pt), tag, back),
              0);
    CHECK(memcmp(back, pt, sizeof(pt)) == 0);

    ct[0] ^= 0x01;
    CHECK_INT(popopx_aead_decrypt(key, nonce, aad, sizeof(aad), ct,
                                  sizeof(pt), tag, back),
              POPOPX_ERR_AUTH);
    ct[0] ^= 0x01;

    tag[15] ^= 0x80;
    CHECK_INT(popopx_aead_decrypt(key, nonce, aad, sizeof(aad), ct,
                                  sizeof(pt), tag, back),
              POPOPX_ERR_AUTH);
    tag[15] ^= 0x80;

    aad[0] ^= 0x01;
    CHECK_INT(popopx_aead_decrypt(key, nonce, aad, sizeof(aad), ct,
                                  sizeof(pt), tag, back),
              POPOPX_ERR_AUTH);
    (void)ct_len;
}

static void test_x25519(void)
{
    uint8_t scalar[32], point[32], out[32];
    uint8_t alice[32], bob[32], alice_pub[32], bob_pub[32], s1[32], s2[32];
    uint8_t k[32], u[32], zero[32];
    int i;

    CHECK_INT(hex2bin(scalar, 32,
                      "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
              32);
    CHECK_INT(hex2bin(point, 32,
                      "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
              32);
    CHECK_INT(popopx_x25519(out, scalar, point), 0);
    CHECK_HEX("x25519 rfc7748 vec1", out, 32,
              "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

    CHECK_INT(hex2bin(alice, 32,
                      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
              32);
    CHECK_INT(hex2bin(bob, 32,
                      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
              32);
    CHECK_INT(hex2bin(point, 32,
                      "0900000000000000000000000000000000000000000000000000000000000000"),
              32);
    CHECK_INT(popopx_x25519(alice_pub, alice, point), 0);
    CHECK_HEX("x25519 alice pub", alice_pub, 32,
              "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    CHECK_INT(popopx_x25519(bob_pub, bob, point), 0);
    CHECK_HEX("x25519 bob pub", bob_pub, 32,
              "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    CHECK_INT(popopx_x25519(s1, alice, bob_pub), 0);
    CHECK_INT(popopx_x25519(s2, bob, alice_pub), 0);
    CHECK_HEX("x25519 shared", s1, 32,
              "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    CHECK(memcmp(s1, s2, 32) == 0);

    CHECK_INT(hex2bin(k, 32,
                      "0900000000000000000000000000000000000000000000000000000000000000"),
              32);
    memcpy(u, k, 32);
    for (i = 0; i < 1000; i++) {
        CHECK_INT(popopx_x25519(out, k, u), 0);
        memcpy(u, k, 32);
        memcpy(k, out, 32);
    }
    CHECK_HEX("x25519 rfc7748 iter1000", k, 32,
              "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");

    memset(zero, 0, sizeof(zero));
    CHECK_INT(popopx_x25519(out, alice, zero), POPOPX_ERR_CRYPTO);
    memset(zero, 0, sizeof(zero));
    zero[0] = 1;
    CHECK_INT(popopx_x25519(out, alice, zero), POPOPX_ERR_CRYPTO);
}

static void test_ed25519(void)
{
    uint8_t seed[32], pub[32], sig[64], tmpsig[64];
    uint8_t msg[8];
    const uint8_t empty[1] = {0};
    static const uint8_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
        0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};

    CHECK_INT(hex2bin(seed, 32,
                      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
              32);
    popopx_ed25519_public_key(pub, seed);
    CHECK_HEX("ed25519 test1 pub", pub, 32,
              "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    CHECK_INT(popopx_ed25519_sign(sig, seed, empty, 0), 0);
    CHECK_HEX("ed25519 test1 sig", sig, 64,
              "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
              "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    CHECK_INT(popopx_ed25519_verify(pub, empty, 0, sig), 0);

    CHECK_INT(hex2bin(seed, 32,
                      "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
              32);
    popopx_ed25519_public_key(pub, seed);
    CHECK_HEX("ed25519 test2 pub", pub, 32,
              "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    msg[0] = 0x72;
    CHECK_INT(popopx_ed25519_sign(sig, seed, msg, 1), 0);
    CHECK_HEX("ed25519 test2 sig", sig, 64,
              "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
              "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    CHECK_INT(popopx_ed25519_verify(pub, msg, 1, sig), 0);

    CHECK_INT(hex2bin(seed, 32,
                      "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
              32);
    popopx_ed25519_public_key(pub, seed);
    CHECK_HEX("ed25519 test3 pub", pub, 32,
              "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    msg[0] = 0xaf;
    msg[1] = 0x82;
    CHECK_INT(popopx_ed25519_sign(sig, seed, msg, 2), 0);
    CHECK_HEX("ed25519 test3 sig", sig, 64,
              "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
              "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    CHECK_INT(popopx_ed25519_verify(pub, msg, 2, sig), 0);

    msg[0] ^= 1;
    CHECK_INT(popopx_ed25519_verify(pub, msg, 2, sig), POPOPX_ERR_AUTH);
    msg[0] ^= 1;

    memcpy(tmpsig, sig, 64);
    tmpsig[0] ^= 0x40;
    CHECK_INT(popopx_ed25519_verify(pub, msg, 2, tmpsig), POPOPX_ERR_AUTH);

    /* Non-canonical S (= L) must be rejected even though the group
     * equation would accept S and S+L interchangeably for some keys. */
    memcpy(tmpsig, sig, 64);
    memcpy(tmpsig + 32, L, 32);
    CHECK_INT(popopx_ed25519_verify(pub, msg, 2, tmpsig), POPOPX_ERR_AUTH);

    memset(tmpsig, 0, 64);
    CHECK_INT(popopx_ed25519_verify(pub, msg, 2, tmpsig), POPOPX_ERR_AUTH);
}

int main(void)
{
    test_sha();
    test_hmac();
    test_aead();
    test_x25519();
    test_ed25519();
    return test_report("test_crypto");
}
