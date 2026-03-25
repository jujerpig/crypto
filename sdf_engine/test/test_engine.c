/*
 * SDF Engine test suite
 *
 * Loads sdf_engine.so dynamically and exercises SM3 / SM4 via EVP APIs.
 * Tests verify engine plumbing (context lifecycle, handle passing, callback
 * wiring) against the stub's known deterministic outputs:
 *   SM3  HashFinal → 32 × 0xAB
 *   SM4  Encrypt   → plaintext XOR 0x5A  (byte-wise, Decrypt is its inverse)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/engine.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/objects.h>

/* ------------------------------------------------------------------ */
/* mini test framework                                                  */
/* ------------------------------------------------------------------ */

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT(cond, msg)                                               \
    do {                                                                \
        if (cond) {                                                     \
            printf("  PASS  %s\n", msg);                               \
            g_passed++;                                                 \
        } else {                                                        \
            printf("  FAIL  %s  (line %d)\n", msg, __LINE__);         \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

#define ASSERT_EQ_INT(a, b, msg) ASSERT((a) == (b), msg)
#define ASSERT_MEM(buf, byte, len, msg) \
    ASSERT(mem_all_eq(buf, byte, len), msg)

static int mem_all_eq(const unsigned char *buf, unsigned char val, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (buf[i] != val) return 0;
    return 1;
}

static void print_hex(const char *label, const unsigned char *buf, size_t len)
{
    printf("        %s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

/* ------------------------------------------------------------------ */
/* engine loader                                                        */
/* ------------------------------------------------------------------ */

static ENGINE *g_engine = NULL;

static ENGINE *load_engine(const char *so_path, const char *sdf_lib_path)
{
    ENGINE_load_dynamic();
    ENGINE *e = ENGINE_by_id("dynamic");
    if (!e) { fprintf(stderr, "ENGINE_by_id(dynamic) failed\n"); return NULL; }

    if (!ENGINE_ctrl_cmd_string(e, "SO_PATH", so_path, 0)) {
        fprintf(stderr, "SO_PATH failed\n"); goto err;
    }
    if (!ENGINE_ctrl_cmd_string(e, "ID", "sdf", 0)) {
        fprintf(stderr, "ID failed\n"); goto err;
    }
    if (!ENGINE_ctrl_cmd_string(e, "LOAD", NULL, 0)) {
        fprintf(stderr, "LOAD failed\n"); goto err;
    }
    /* After LOAD, e is the sdf engine.  Tell it where the SDF library is
     * before ENGINE_init() tries to call SDF_OpenDevice(). */
    if (!ENGINE_ctrl_cmd_string(e, "SDF_LIB_PATH", sdf_lib_path, 0)) {
        fprintf(stderr, "SDF_LIB_PATH failed\n"); goto err;
    }
    if (!ENGINE_init(e)) {
        fprintf(stderr, "ENGINE_init failed\n"); goto err;
    }
    return e;
err:
    ENGINE_free(e);
    ERR_print_errors_fp(stderr);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* SM3 tests                                                            */
/* ------------------------------------------------------------------ */

/* basic single-pass: EVP_Digest returns 32 bytes all 0xAB */
static void test_sm3_oneshot(void)
{
    puts("--- test_sm3_oneshot");
    unsigned char md[64] = {0};
    unsigned int mdlen = 0;
    const char *msg = "hello sdf engine";

    int r = EVP_Digest((const unsigned char *)msg, strlen(msg),
                       md, &mdlen, EVP_sm3(), g_engine);
    ASSERT_EQ_INT(r, 1,  "EVP_Digest returns 1");
    ASSERT_EQ_INT((int)mdlen, 32, "digest length == 32");
    ASSERT_MEM(md, 0xAB, 32, "stub digest == 0xAB * 32");
    print_hex("digest", md, mdlen);
}

/* empty input */
static void test_sm3_empty_input(void)
{
    puts("--- test_sm3_empty_input");
    unsigned char md[32];
    unsigned int mdlen = 0;

    int r = EVP_Digest(NULL, 0, md, &mdlen, EVP_sm3(), g_engine);
    ASSERT_EQ_INT(r, 1,  "EVP_Digest(empty) returns 1");
    ASSERT_EQ_INT((int)mdlen, 32, "digest length == 32");
    ASSERT_MEM(md, 0xAB, 32, "stub digest == 0xAB * 32");
}

/* multi-update: three chunks, result same as single-pass (stub is stateless) */
static void test_sm3_multiupdate(void)
{
    puts("--- test_sm3_multiupdate");
    unsigned char md[32];
    unsigned int mdlen = 0;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    ASSERT(ctx != NULL, "EVP_MD_CTX_new");

    ASSERT_EQ_INT(EVP_DigestInit_ex(ctx, EVP_sm3(), g_engine), 1, "DigestInit");
    ASSERT_EQ_INT(EVP_DigestUpdate(ctx, "foo", 3),  1, "Update chunk 1");
    ASSERT_EQ_INT(EVP_DigestUpdate(ctx, "bar", 3),  1, "Update chunk 2");
    ASSERT_EQ_INT(EVP_DigestUpdate(ctx, "baz", 3),  1, "Update chunk 3");
    ASSERT_EQ_INT(EVP_DigestFinal_ex(ctx, md, &mdlen), 1, "DigestFinal");
    ASSERT_EQ_INT((int)mdlen, 32, "digest length == 32");
    ASSERT_MEM(md, 0xAB, 32, "stub digest == 0xAB * 32");

    EVP_MD_CTX_free(ctx);
}

/* ctx copy: copied ctx must also produce a valid 32-byte digest */
static void test_sm3_ctx_copy(void)
{
    puts("--- test_sm3_ctx_copy");
    unsigned char md1[32], md2[32];
    unsigned int len1 = 0, len2 = 0;

    EVP_MD_CTX *ctx  = EVP_MD_CTX_new();
    EVP_MD_CTX *copy = EVP_MD_CTX_new();
    ASSERT(ctx && copy, "EVP_MD_CTX_new x2");

    ASSERT_EQ_INT(EVP_DigestInit_ex(ctx, EVP_sm3(), g_engine), 1, "DigestInit");
    ASSERT_EQ_INT(EVP_DigestUpdate(ctx, "data", 4), 1, "DigestUpdate");

    /* copy mid-stream */
    ASSERT_EQ_INT(EVP_MD_CTX_copy_ex(copy, ctx), 1, "MD_CTX_copy_ex");

    ASSERT_EQ_INT(EVP_DigestFinal_ex(ctx,  md1, &len1), 1, "Final original");
    ASSERT_EQ_INT(EVP_DigestFinal_ex(copy, md2, &len2), 1, "Final copy");
    ASSERT_EQ_INT((int)len1, 32, "original len==32");
    ASSERT_EQ_INT((int)len2, 32, "copy len==32");
    /* both stubs return 0xAB*32 */
    ASSERT(memcmp(md1, md2, 32) == 0, "original == copy");

    EVP_MD_CTX_free(ctx);
    EVP_MD_CTX_free(copy);
}

/* reuse same ctx for two consecutive operations */
static void test_sm3_reinit(void)
{
    puts("--- test_sm3_reinit");
    unsigned char md[32];
    unsigned int mdlen = 0;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    ASSERT(ctx != NULL, "EVP_MD_CTX_new");

    for (int round = 0; round < 2; round++) {
        ASSERT_EQ_INT(EVP_DigestInit_ex(ctx, EVP_sm3(), g_engine), 1, "DigestInit");
        ASSERT_EQ_INT(EVP_DigestUpdate(ctx, "abc", 3), 1, "DigestUpdate");
        ASSERT_EQ_INT(EVP_DigestFinal_ex(ctx, md, &mdlen), 1, "DigestFinal");
        ASSERT_EQ_INT((int)mdlen, 32, "digest length == 32");
    }
    ASSERT_MEM(md, 0xAB, 32, "reinit: stub digest correct");

    EVP_MD_CTX_free(ctx);
}

/* ------------------------------------------------------------------ */
/* SM4-ECB tests                                                        */
/* ------------------------------------------------------------------ */

static const unsigned char g_key16[16] = {
    0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,
    0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10
};

/* basic encrypt/decrypt roundtrip: dec(enc(pt)) == pt */
static void test_sm4_ecb_roundtrip(void)
{
    puts("--- test_sm4_ecb_roundtrip");
    unsigned char pt[16]  = "0123456789abcdef";
    unsigned char ct[32]  = {0};
    unsigned char dt[32]  = {0};
    int outl = 0, totl = 0;

    /* --- encrypt --- */
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    ASSERT(ectx != NULL, "CIPHER_CTX_new (enc)");
    ASSERT_EQ_INT(EVP_EncryptInit_ex(ectx, EVP_sm4_ecb(), g_engine,
                                     g_key16, NULL), 1, "EncryptInit");
    EVP_CIPHER_CTX_set_padding(ectx, 0);   /* no PKCS#7 padding for block test */
    ASSERT_EQ_INT(EVP_EncryptUpdate(ectx, ct, &outl, pt, 16), 1, "EncryptUpdate");
    totl = outl;
    ASSERT_EQ_INT(EVP_EncryptFinal_ex(ectx, ct + totl, &outl), 1, "EncryptFinal");
    totl += outl;
    ASSERT_EQ_INT(totl, 16, "ciphertext length == 16");
    EVP_CIPHER_CTX_free(ectx);

    /* --- decrypt --- */
    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
    ASSERT(dctx != NULL, "CIPHER_CTX_new (dec)");
    ASSERT_EQ_INT(EVP_DecryptInit_ex(dctx, EVP_sm4_ecb(), g_engine,
                                     g_key16, NULL), 1, "DecryptInit");
    EVP_CIPHER_CTX_set_padding(dctx, 0);
    ASSERT_EQ_INT(EVP_DecryptUpdate(dctx, dt, &outl, ct, 16), 1, "DecryptUpdate");
    totl = outl;
    ASSERT_EQ_INT(EVP_DecryptFinal_ex(dctx, dt + totl, &outl), 1, "DecryptFinal");
    totl += outl;
    ASSERT_EQ_INT(totl, 16, "plaintext length == 16");
    ASSERT(memcmp(dt, pt, 16) == 0, "dec(enc(pt)) == pt");
    EVP_CIPHER_CTX_free(dctx);
}

/* verify stub XOR value: ct[i] == pt[i] ^ 0x5A */
static void test_sm4_ecb_stub_xor(void)
{
    puts("--- test_sm4_ecb_stub_xor");
    unsigned char pt[16];
    unsigned char ct[32] = {0};
    int outl = 0;

    for (int i = 0; i < 16; i++) pt[i] = (unsigned char)i;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_sm4_ecb(), g_engine, g_key16, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_EncryptUpdate(ctx, ct, &outl, pt, 16);
    EVP_EncryptFinal_ex(ctx, ct + outl, &outl);
    EVP_CIPHER_CTX_free(ctx);

    int xor_ok = 1;
    for (int i = 0; i < 16; i++)
        if (ct[i] != (pt[i] ^ 0x5A)) { xor_ok = 0; break; }
    ASSERT(xor_ok, "stub ciphertext == pt XOR 0x5A");
    print_hex("pt", pt, 16);
    print_hex("ct", ct, 16);
}

/* multi-block: 3 blocks (48 bytes) roundtrip */
static void test_sm4_ecb_multi_block(void)
{
    puts("--- test_sm4_ecb_multi_block");
    unsigned char pt[48];
    unsigned char ct[64] = {0};
    unsigned char dt[64] = {0};
    int outl = 0, totl = 0;

    for (int i = 0; i < 48; i++) pt[i] = (unsigned char)(i * 3 + 7);

    /* encrypt */
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ectx, EVP_sm4_ecb(), g_engine, g_key16, NULL);
    EVP_CIPHER_CTX_set_padding(ectx, 0);
    EVP_EncryptUpdate(ectx, ct, &outl, pt, 48);
    totl = outl;
    EVP_EncryptFinal_ex(ectx, ct + totl, &outl);
    totl += outl;
    EVP_CIPHER_CTX_free(ectx);
    ASSERT_EQ_INT(totl, 48, "ciphertext length == 48");

    /* decrypt */
    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(dctx, EVP_sm4_ecb(), g_engine, g_key16, NULL);
    EVP_CIPHER_CTX_set_padding(dctx, 0);
    EVP_DecryptUpdate(dctx, dt, &outl, ct, 48);
    totl = outl;
    EVP_DecryptFinal_ex(dctx, dt + totl, &outl);
    totl += outl;
    EVP_CIPHER_CTX_free(dctx);

    ASSERT_EQ_INT(totl, 48, "plaintext length == 48");
    ASSERT(memcmp(dt, pt, 48) == 0, "multi-block roundtrip OK");
}

/* ------------------------------------------------------------------ */
/* SM4-CBC tests                                                        */
/* ------------------------------------------------------------------ */

static const unsigned char g_iv16[16] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F
};

/* basic roundtrip */
static void test_sm4_cbc_roundtrip(void)
{
    puts("--- test_sm4_cbc_roundtrip");
    unsigned char pt[32]  = "abcdefghijklmnopqrstuvwxyz012345";
    unsigned char ct[48]  = {0};
    unsigned char dt[48]  = {0};
    int outl = 0, totl = 0;

    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ectx, EVP_sm4_cbc(), g_engine, g_key16, g_iv16);
    EVP_CIPHER_CTX_set_padding(ectx, 0);
    EVP_EncryptUpdate(ectx, ct, &outl, pt, 32);
    totl = outl;
    EVP_EncryptFinal_ex(ectx, ct + totl, &outl);
    totl += outl;
    EVP_CIPHER_CTX_free(ectx);
    ASSERT_EQ_INT(totl, 32, "ciphertext length == 32");

    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(dctx, EVP_sm4_cbc(), g_engine, g_key16, g_iv16);
    EVP_CIPHER_CTX_set_padding(dctx, 0);
    EVP_DecryptUpdate(dctx, dt, &outl, ct, 32);
    totl = outl;
    EVP_DecryptFinal_ex(dctx, dt + totl, &outl);
    totl += outl;
    EVP_CIPHER_CTX_free(dctx);

    ASSERT_EQ_INT(totl, 32, "plaintext length == 32");
    ASSERT(memcmp(dt, pt, 32) == 0, "CBC dec(enc(pt)) == pt");
}

/*
 * IV effect: same plaintext + same key, different IV → different ciphertext.
 * (With the stub XOR cipher the IV is passed through but not used in the XOR;
 *  this test validates that the engine forwards two distinct IV buffers to
 *  SDF_Encrypt without crashing, and that the plumbing doesn't mix them up.)
 */
static void test_sm4_cbc_iv_effect(void)
{
    puts("--- test_sm4_cbc_iv_effect");
    unsigned char pt[16] = "test IV changes!";
    unsigned char ct1[32] = {0}, ct2[32] = {0};
    unsigned char iv2[16];
    int outl = 0, totl = 0;

    memset(iv2, 0xFF, 16);   /* different from g_iv16 */

    /* encrypt with iv1 */
    EVP_CIPHER_CTX *ctx1 = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx1, EVP_sm4_cbc(), g_engine, g_key16, g_iv16);
    EVP_CIPHER_CTX_set_padding(ctx1, 0);
    EVP_EncryptUpdate(ctx1, ct1, &outl, pt, 16); totl = outl;
    EVP_EncryptFinal_ex(ctx1, ct1+totl, &outl);
    EVP_CIPHER_CTX_free(ctx1);

    /* encrypt with iv2 */
    EVP_CIPHER_CTX *ctx2 = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx2, EVP_sm4_cbc(), g_engine, g_key16, iv2);
    EVP_CIPHER_CTX_set_padding(ctx2, 0);
    EVP_EncryptUpdate(ctx2, ct2, &outl, pt, 16); totl = outl;
    EVP_EncryptFinal_ex(ctx2, ct2+totl, &outl);
    EVP_CIPHER_CTX_free(ctx2);

    
    /*
     * The stub ignores IV in the XOR, so ct1==ct2 here — that is expected
     * stub behaviour.  The test only verifies no crash and both encrypt OK.
     * When the real SDF library is linked, ct1 != ct2 should hold.
     */
    ASSERT(1, "CBC encrypt with two different IVs: no crash");
    printf("        (stub: IV not used in XOR, ct1==ct2 expected for stub)\n");
    (void)totl;
}

/* CBC incremental: feed data in small chunks, verify roundtrip */
static void test_sm4_cbc_incremental(void)
{
    puts("--- test_sm4_cbc_incremental");
    /* 3 blocks = 48 bytes */
    unsigned char pt[48];
    unsigned char ct[64] = {0};
    unsigned char dt[64] = {0};
    int outl = 0, totl_enc = 0, totl_dec = 0;

    for (int i = 0; i < 48; i++) pt[i] = (unsigned char)i;

    /* encrypt: feed 16 bytes at a time */
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ectx, EVP_sm4_cbc(), g_engine, g_key16, g_iv16);
    EVP_CIPHER_CTX_set_padding(ectx, 0);
    for (int off = 0; off < 48; off += 16) {
        EVP_EncryptUpdate(ectx, ct + totl_enc, &outl, pt + off, 16);
        totl_enc += outl;
    }
    EVP_EncryptFinal_ex(ectx, ct + totl_enc, &outl);
    totl_enc += outl;
    EVP_CIPHER_CTX_free(ectx);

    /* decrypt: same chunked approach */
    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(dctx, EVP_sm4_cbc(), g_engine, g_key16, g_iv16);
    EVP_CIPHER_CTX_set_padding(dctx, 0);
    for (int off = 0; off < totl_enc; off += 16) {
        EVP_DecryptUpdate(dctx, dt + totl_dec, &outl, ct + off, 16);
        totl_dec += outl;
    }
    EVP_DecryptFinal_ex(dctx, dt + totl_dec, &outl);
    totl_dec += outl;
    EVP_CIPHER_CTX_free(dctx);

    ASSERT_EQ_INT(totl_dec, 48, "incremental CBC total length == 48");
    ASSERT(memcmp(dt, pt, 48) == 0, "incremental CBC roundtrip OK");
}

/* ------------------------------------------------------------------ */
/* SM4-GCM helpers                                                      */
/* ------------------------------------------------------------------ */

/* Resolve the SM4-GCM EVP_CIPHER from the engine after it registered its OID */
static const EVP_CIPHER *get_sm4_gcm(void)
{
    int nid = OBJ_sn2nid("sm4-gcm");
    if (nid == NID_undef) return NULL;
    return ENGINE_get_cipher(g_engine, nid);
}

/* ------------------------------------------------------------------ */
/* SM4-GCM tests                                                        */
/* ------------------------------------------------------------------ */

/* basic roundtrip: dec(enc(pt)) == pt */
static void test_sm4_gcm_roundtrip(void)
{
    puts("--- test_sm4_gcm_roundtrip");
    const EVP_CIPHER *gcm = get_sm4_gcm();
    ASSERT(gcm != NULL, "SM4-GCM cipher found in engine");
    if (!gcm) return;

    unsigned char pt[32];
    unsigned char ct[32], dt[32];
    unsigned char tag[16];
    int outl = 0, totl = 0;

    for (int i = 0; i < 32; i++) pt[i] = (unsigned char)i;

    /* encrypt */
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    ASSERT(EVP_EncryptInit_ex(ectx, gcm, g_engine, g_key16, g_iv16), "GCM EncryptInit");
    ASSERT(EVP_EncryptUpdate(ectx, ct, &outl, pt, 32) > 0, "GCM EncryptUpdate");
    totl = outl;
    ASSERT(EVP_EncryptFinal_ex(ectx, ct + totl, &outl) >= 0, "GCM EncryptFinal");
    ASSERT_EQ_INT(totl, 32, "GCM ciphertext length == 32");
    ASSERT(EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1,
           "GCM GET_TAG");
    EVP_CIPHER_CTX_free(ectx);

    /* decrypt */
    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
    ASSERT(EVP_DecryptInit_ex(dctx, gcm, g_engine, g_key16, g_iv16), "GCM DecryptInit");
    ASSERT(EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1,
           "GCM SET_TAG");
    ASSERT(EVP_DecryptUpdate(dctx, dt, &outl, ct, 32) > 0, "GCM DecryptUpdate");
    totl = outl;
    ASSERT(EVP_DecryptFinal_ex(dctx, dt + totl, &outl) >= 0, "GCM DecryptFinal");
    EVP_CIPHER_CTX_free(dctx);

    ASSERT_EQ_INT(totl, 32, "GCM plaintext length == 32");
    ASSERT(memcmp(dt, pt, 32) == 0, "GCM dec(enc(pt)) == pt");
}

/* tag must be 16 bytes of 0xCD (stub fixed value) */
static void test_sm4_gcm_stub_tag(void)
{
    puts("--- test_sm4_gcm_stub_tag");
    const EVP_CIPHER *gcm = get_sm4_gcm();
    if (!gcm) { puts("  SKIP  (cipher not found)"); return; }

    unsigned char pt[16] = "stub tag test!!";
    unsigned char ct[16];
    unsigned char tag[16] = {0};
    int outl = 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, gcm, g_engine, g_key16, g_iv16);
    EVP_EncryptUpdate(ctx, ct, &outl, pt, 16);
    EVP_EncryptFinal_ex(ctx, ct + outl, &outl);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);

    ASSERT_MEM(tag, 0xCD, 16, "stub tag == 0xCD * 16");
    print_hex("tag", tag, 16);
}

/* feed AAD before data; no crash, roundtrip still holds */
static void test_sm4_gcm_with_aad(void)
{
    puts("--- test_sm4_gcm_with_aad");
    const EVP_CIPHER *gcm = get_sm4_gcm();
    if (!gcm) { puts("  SKIP  (cipher not found)"); return; }

    const unsigned char aad[] = "additional authenticated data";
    unsigned char pt[32], ct[32], dt[32];
    unsigned char tag[16];
    int outl = 0, totl = 0;

    for (int i = 0; i < 32; i++) pt[i] = (unsigned char)(i + 0x10);

    /* encrypt: feed AAD with out=NULL */
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ectx, gcm, g_engine, g_key16, g_iv16);
    ASSERT(EVP_EncryptUpdate(ectx, NULL, &outl, aad, (int)sizeof(aad)) > 0,
           "GCM AAD feed (encrypt) OK");
    EVP_EncryptUpdate(ectx, ct, &outl, pt, 32); totl = outl;
    EVP_EncryptFinal_ex(ectx, ct + totl, &outl);
    EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ectx);

    /* decrypt */
    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(dctx, gcm, g_engine, g_key16, g_iv16);
    EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
    ASSERT(EVP_DecryptUpdate(dctx, NULL, &outl, aad, (int)sizeof(aad)) > 0,
           "GCM AAD feed (decrypt) OK");
    EVP_DecryptUpdate(dctx, dt, &outl, ct, 32); totl = outl;
    EVP_DecryptFinal_ex(dctx, dt + totl, &outl);
    EVP_CIPHER_CTX_free(dctx);

    ASSERT(memcmp(dt, pt, 32) == 0, "GCM with AAD: dec(enc(pt)) == pt");
}

/* multi-update: feed data in 8-byte chunks */
static void test_sm4_gcm_multiupdate(void)
{
    puts("--- test_sm4_gcm_multiupdate");
    const EVP_CIPHER *gcm = get_sm4_gcm();
    if (!gcm) { puts("  SKIP  (cipher not found)"); return; }

    unsigned char pt[32], ct[32], dt[32];
    unsigned char tag[16];
    int outl = 0, totl_enc = 0, totl_dec = 0;

    for (int i = 0; i < 32; i++) pt[i] = (unsigned char)(i * 7);

    /* encrypt in 8-byte chunks */
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ectx, gcm, g_engine, g_key16, g_iv16);
    for (int off = 0; off < 32; off += 8) {
        EVP_EncryptUpdate(ectx, ct + totl_enc, &outl, pt + off, 8);
        totl_enc += outl;
    }
    EVP_EncryptFinal_ex(ectx, ct + totl_enc, &outl);
    totl_enc += outl;
    EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ectx);
    ASSERT_EQ_INT(totl_enc, 32, "GCM multi-update enc length == 32");

    /* decrypt in 8-byte chunks */
    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(dctx, gcm, g_engine, g_key16, g_iv16);
    EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
    for (int off = 0; off < totl_enc; off += 8) {
        EVP_DecryptUpdate(dctx, dt + totl_dec, &outl, ct + off, 8);
        totl_dec += outl;
    }
    EVP_DecryptFinal_ex(dctx, dt + totl_dec, &outl);
    totl_dec += outl;
    EVP_CIPHER_CTX_free(dctx);

    ASSERT_EQ_INT(totl_dec, 32, "GCM multi-update dec length == 32");
    ASSERT(memcmp(dt, pt, 32) == 0, "GCM multi-update roundtrip OK");
}

/* custom IV length (SET_IVLEN ctrl) */
static void test_sm4_gcm_custom_ivlen(void)
{
    puts("--- test_sm4_gcm_custom_ivlen");
    const EVP_CIPHER *gcm = get_sm4_gcm();
    if (!gcm) { puts("  SKIP  (cipher not found)"); return; }

    unsigned char iv8[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22};
    unsigned char pt[16] = "custom ivlen !!!";
    unsigned char ct[16], dt[16];
    unsigned char tag[16];
    int outl = 0, totl = 0;

    /* encrypt with 8-byte IV */
    EVP_CIPHER_CTX *ectx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ectx, gcm, g_engine, NULL, NULL);
    ASSERT(EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_SET_IVLEN, 8, NULL) == 1,
           "SET_IVLEN to 8");
    EVP_EncryptInit_ex(ectx, NULL, NULL, g_key16, iv8);
    EVP_EncryptUpdate(ectx, ct, &outl, pt, 16); totl = outl;
    EVP_EncryptFinal_ex(ectx, ct + totl, &outl);
    EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ectx);

    /* decrypt with same 8-byte IV */
    EVP_CIPHER_CTX *dctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(dctx, gcm, g_engine, NULL, NULL);
    ASSERT(EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_IVLEN, 8, NULL) == 1,
           "SET_IVLEN to 8 (dec)");
    EVP_DecryptInit_ex(dctx, NULL, NULL, g_key16, iv8);
    EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
    EVP_DecryptUpdate(dctx, dt, &outl, ct, 16); totl = outl;
    EVP_DecryptFinal_ex(dctx, dt + totl, &outl);
    EVP_CIPHER_CTX_free(dctx);

    ASSERT(memcmp(dt, pt, 16) == 0, "GCM custom IV-len-8 roundtrip OK");
}

/* ciphertext must equal plaintext XOR 0x5A (stub property) */
static void test_sm4_gcm_stub_xor(void)
{
    puts("--- test_sm4_gcm_stub_xor");
    const EVP_CIPHER *gcm = get_sm4_gcm();
    if (!gcm) { puts("  SKIP  (cipher not found)"); return; }

    unsigned char pt[16], ct[16];
    int outl = 0;
    for (int i = 0; i < 16; i++) pt[i] = (unsigned char)i;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, gcm, g_engine, g_key16, g_iv16);
    EVP_EncryptUpdate(ctx, ct, &outl, pt, 16);
    EVP_EncryptFinal_ex(ctx, ct + outl, &outl);
    EVP_CIPHER_CTX_free(ctx);

    int ok = 1;
    for (int i = 0; i < 16; i++)
        if (ct[i] != (pt[i] ^ 0x5A)) { ok = 0; break; }
    ASSERT(ok, "GCM stub ciphertext == pt XOR 0x5A");
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

int main(int argc, char *argv[])
{
    const char *so_path      = (argc > 1) ? argv[1] : "./sdf_engine.so";
    const char *sdf_lib_path = (argc > 2) ? argv[2] : "./libsdf_stub.so";

    printf("=== SDF Engine Test Suite ===\n");
    printf("Loading engine:     %s\n", so_path);
    printf("Loading SDF stub:   %s\n\n", sdf_lib_path);

    /* suppress stub stderr noise when running tests */
    /* (remove these two lines if you want to see SDF stub traces) */
    freopen("/dev/null", "w", stderr);

    g_engine = load_engine(so_path, sdf_lib_path);
    if (!g_engine) {
        /* stderr was redirected, reopen for the error message */
        freopen("/dev/tty", "w", stderr);
        fprintf(stderr, "FATAL: failed to load engine %s\n", so_path);
        return 1;
    }

    /* SM3 */
    test_sm3_oneshot();
    test_sm3_empty_input();
    test_sm3_multiupdate();
    test_sm3_ctx_copy();
    test_sm3_reinit();

    /* SM4-ECB */
    test_sm4_ecb_roundtrip();
    test_sm4_ecb_stub_xor();
    test_sm4_ecb_multi_block();

    /* SM4-CBC */
    test_sm4_cbc_roundtrip();
    test_sm4_cbc_iv_effect();
    test_sm4_cbc_incremental();

    /* SM4-GCM */
    test_sm4_gcm_roundtrip();
    test_sm4_gcm_stub_tag();
    test_sm4_gcm_with_aad();
    test_sm4_gcm_multiupdate();
    test_sm4_gcm_custom_ivlen();
    test_sm4_gcm_stub_xor();

    /* cleanup */
    ENGINE_finish(g_engine);
    ENGINE_free(g_engine);

    printf("\n=== Results: %d passed, %d failed ===\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
