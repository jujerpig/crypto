/*
 * SM4 cipher implementation for the SDF engine.
 *
 * Context layout:
 *   EVP_CIPHER_meth_set_impl_ctx_size(cipher, sizeof(EngineCtx))
 *   → OpenSSL allocates sizeof(EngineCtx) inside EVP_CIPHER_CTX.cipher_data
 *   → retrieved with EVP_CIPHER_CTX_get_cipher_data(ctx)
 *
 * Supported modes: ECB, CBC  (extend similarly for CFB/OFB/CTR).
 */
#include <string.h>
#include <stdio.h>
#include "ossl_shim.h"  /* OpenSSL function pointer table + call-through macros */
#include "engine_ctx.h"
#include "sdf_api.h"    /* SDF_* macros → calls through g_sdf function pointers */

extern void *g_device_handle;   /* defined in engine_main.c */

/* ------------------------------------------------------------------ */
/* helpers                                                              */
/* ------------------------------------------------------------------ */

static EngineCtx *get_ctx(EVP_CIPHER_CTX *ctx)
{
    return (EngineCtx *)EVP_CIPHER_CTX_get_cipher_data(ctx);
}

/* ------------------------------------------------------------------ */
/* SM4 init  (called for both enc and dec by OpenSSL)                  */
/* ------------------------------------------------------------------ */

static int sdf_sm4_init(EVP_CIPHER_CTX *ctx,
                        const unsigned char *key,
                        const unsigned char *iv,
                        int enc)
{
    printf("=========sdf engine sm4 init ========\n");
    EngineCtx *ectx = get_ctx(ctx);
    (void)enc;  /* enc/dec direction is passed at do_cipher time via SDF */

    /* key / iv may be NULL on first call (OpenSSL quirk) */
    if (!key) return 1;

    memset(ectx, 0, sizeof(*ectx));

    /* determine algorithm ID from the NID of the cipher in use */
    int nid = EVP_CIPHER_CTX_nid(ctx);
    switch (nid) {
    case NID_sm4_ecb: ectx->algId = SGD_SM4_ECB; break;
    case NID_sm4_cbc: ectx->algId = SGD_SM4_CBC; break;
    case NID_sm4_cfb128: ectx->algId = SGD_SM4_CFB; break;
    case NID_sm4_ofb128: ectx->algId = SGD_SM4_OFB; break;
    case NID_sm4_ctr:    ectx->algId = SGD_SM4_CTR; break;
    default:
        return 0;
    }

    memcpy(ectx->key, key, ENGINE_SM4_KEY_LEN);
    ectx->keyLen = ENGINE_SM4_KEY_LEN;

    if (iv) {
        memcpy(ectx->iv, iv, ENGINE_SM4_BLOCK_LEN);
        ectx->ivLen = ENGINE_SM4_BLOCK_LEN;
    }

    if (SDF_OpenSession(g_device_handle, &ectx->sessionHandle) != SDR_OK)
        return 0;

    if (SDF_ImportKey(ectx->sessionHandle,
                      ectx->key, ectx->keyLen,
                      &ectx->keyHandle) != SDR_OK) {
        SDF_CloseSession(ectx->sessionHandle);
        ectx->sessionHandle = NULL;
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* SM4 do_cipher                                                        */
/* ------------------------------------------------------------------ */

static int sdf_sm4_do_cipher(EVP_CIPHER_CTX *ctx,
                             unsigned char *out,
                             const unsigned char *in,
                             size_t inl)
{
    EngineCtx *ectx = get_ctx(ctx);
    SGD_UINT32 outLen = (SGD_UINT32)inl;
    SGD_RV rv;

    /*
     * Pass the current IV from EVP_CIPHER_CTX so that chained-mode state
     * (CBC, CFB …) is kept consistent with OpenSSL's own tracking.
     */
    unsigned char *iv = EVP_CIPHER_CTX_iv_noconst(ctx);

    if (EVP_CIPHER_CTX_encrypting(ctx)) {
        rv = SDF_Encrypt(ectx->sessionHandle, ectx->keyHandle,
                         ectx->algId, iv,
                         (SGD_UCHAR *)in, (SGD_UINT32)inl,
                         out, &outLen);
    } else {
        rv = SDF_Decrypt(ectx->sessionHandle, ectx->keyHandle,
                         ectx->algId, iv,
                         (SGD_UCHAR *)in, (SGD_UINT32)inl,
                         out, &outLen);
    }
    return (rv == SDR_OK) ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* SM4 cleanup                                                          */
/* ------------------------------------------------------------------ */

static int sdf_sm4_cleanup(EVP_CIPHER_CTX *ctx)
{
    EngineCtx *ectx = get_ctx(ctx);
    if (!ectx) return 1;

    if (ectx->keyHandle && ectx->sessionHandle) {
        SDF_DestroyKey(ectx->sessionHandle, ectx->keyHandle);
        ectx->keyHandle = NULL;
    }
    if (ectx->sessionHandle) {
        SDF_CloseSession(ectx->sessionHandle);
        ectx->sessionHandle = NULL;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* EVP_CIPHER factories                                                 */
/* ------------------------------------------------------------------ */
static EVP_CIPHER *make_sm4_cipher(int nid, unsigned long flags, int iv_len)
{
    EVP_CIPHER *c = EVP_CIPHER_meth_new(nid,
                                        ENGINE_SM4_BLOCK_LEN,
                                        ENGINE_SM4_KEY_LEN);
    if (!c) return NULL;

    EVP_CIPHER_meth_set_flags(c, flags);
    EVP_CIPHER_meth_set_impl_ctx_size(c, sizeof(EngineCtx));
    EVP_CIPHER_meth_set_init(c, sdf_sm4_init);
    EVP_CIPHER_meth_set_do_cipher(c, sdf_sm4_do_cipher);
    EVP_CIPHER_meth_set_cleanup(c, sdf_sm4_cleanup);
    (void)iv_len;
    return c;
}

EVP_CIPHER *sdf_sm4_ecb_new(void)
{
    return make_sm4_cipher(NID_sm4_ecb,
                           EVP_CIPH_ECB_MODE | EVP_CIPH_FLAG_DEFAULT_ASN1,
                           0);
}

EVP_CIPHER *sdf_sm4_cbc_new(void)
{
    return make_sm4_cipher(NID_sm4_cbc,
                           EVP_CIPH_CBC_MODE | EVP_CIPH_FLAG_DEFAULT_ASN1,
                           ENGINE_SM4_BLOCK_LEN);
}

/* ================================================================== */
/* SM4-GCM  (AEAD)                                                     */
/* ================================================================== */

extern int g_nid_sm4_gcm;   /* registered in engine_main.c */

static EngineGCMCtx *get_gcm_ctx(EVP_CIPHER_CTX *ctx)
{
    return (EngineGCMCtx *)EVP_CIPHER_CTX_get_cipher_data(ctx);
}

/* ---- ctrl ---- */

static int sdf_sm4_gcm_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr)
{
    EngineGCMCtx *gctx = get_gcm_ctx(ctx);

    switch (type) {
    case EVP_CTRL_INIT:
        gctx->algId         = SGD_SM4_GCM;
        gctx->ivLen         = ENGINE_GCM_IV_LEN;
        gctx->iv            = EVP_CIPHER_CTX_iv_noconst(ctx);
        gctx->ivOwned       = 0;
        gctx->ivSet         = 0;
        gctx->tagLen        = -1;
        gctx->aadBuf        = NULL;
        gctx->aadLen        = 0;
        gctx->sessionHandle = NULL;
        gctx->keyHandle     = NULL;
        return 1;

    case EVP_CTRL_AEAD_SET_IVLEN:
        if (arg <= 0) return 0;
        if ((unsigned int)arg > EVP_MAX_IV_LENGTH) {
            if (gctx->ivOwned) OPENSSL_free(gctx->iv);
            gctx->iv = OPENSSL_malloc(arg);
            if (!gctx->iv) return 0;
            gctx->ivOwned = 1;
        } else if (gctx->ivOwned) {
            OPENSSL_free(gctx->iv);
            gctx->iv      = EVP_CIPHER_CTX_iv_noconst(ctx);
            gctx->ivOwned = 0;
        }
        gctx->ivLen = (unsigned int)arg;
        return 1;

    case EVP_CTRL_AEAD_GET_TAG:
        if (arg <= 0 || arg > ENGINE_GCM_TAG_LEN
            || !EVP_CIPHER_CTX_encrypting(ctx) || gctx->tagLen < 0)
            return 0;
        memcpy(ptr, gctx->tag, arg);
        return 1;

    case EVP_CTRL_AEAD_SET_TAG:
        if (arg <= 0 || arg > ENGINE_GCM_TAG_LEN
            || EVP_CIPHER_CTX_encrypting(ctx))
            return 0;
        memcpy(gctx->tag, ptr, arg);
        gctx->tagLen = arg;
        return 1;

    case EVP_CTRL_GCM_SET_IV_FIXED:
        if (arg == -1) {
            memcpy(gctx->iv, ptr, gctx->ivLen);
            gctx->ivSet = 1;
        } else {
            if (arg < 4 || (int)(gctx->ivLen - arg) < 8) return 0;
            if (arg) memcpy(gctx->iv, ptr, arg);
            if (EVP_CIPHER_CTX_encrypting(ctx)
                && RAND_bytes(gctx->iv + arg, gctx->ivLen - arg) <= 0)
                return 0;
            gctx->ivSet = 1;
        }
        return 1;

    case EVP_CTRL_COPY:
        {
            EVP_CIPHER_CTX *dst      = (EVP_CIPHER_CTX *)ptr;
            EngineGCMCtx   *gctx_dst = get_gcm_ctx(dst);

            if (gctx->ivOwned) {
                gctx_dst->iv = OPENSSL_malloc(gctx->ivLen);
                if (!gctx_dst->iv) return 0;
                memcpy(gctx_dst->iv, gctx->iv, gctx->ivLen);
                gctx_dst->ivOwned = 1;
            } else {
                gctx_dst->iv      = EVP_CIPHER_CTX_iv_noconst(dst);
                gctx_dst->ivOwned = 0;
            }
            if (gctx->aadBuf && gctx->aadLen > 0) {
                gctx_dst->aadBuf = OPENSSL_malloc(gctx->aadLen);
                if (!gctx_dst->aadBuf) return 0;
                memcpy(gctx_dst->aadBuf, gctx->aadBuf, gctx->aadLen);
                gctx_dst->aadLen = gctx->aadLen;
            }
            return 1;
        }

    default:
        return -1;
    }
}

/* ---- init ---- */

static int sdf_sm4_gcm_init(EVP_CIPHER_CTX *ctx,
                             const unsigned char *key,
                             const unsigned char *iv,
                             int enc)
{
    EngineGCMCtx *gctx = get_gcm_ctx(ctx);
    (void)enc;

    /* Both NULL: ctrl-init already handled defaults, nothing to do */
    if (!key && !iv) return 1;

    if (key) {
        /* Tear down any previous session */
        if (gctx->keyHandle && gctx->sessionHandle)
            SDF_DestroyKey(gctx->sessionHandle, gctx->keyHandle);
        if (gctx->sessionHandle)
            SDF_CloseSession(gctx->sessionHandle);
        gctx->keyHandle     = NULL;
        gctx->sessionHandle = NULL;

        OPENSSL_free(gctx->aadBuf);
        gctx->aadBuf = NULL;
        gctx->aadLen = 0;

        memcpy(gctx->key, key, ENGINE_SM4_KEY_LEN);
        gctx->keyLen = ENGINE_SM4_KEY_LEN;

        if (SDF_OpenSession(g_device_handle, &gctx->sessionHandle) != SDR_OK)
            return 0;
        if (SDF_ImportKey(gctx->sessionHandle, gctx->key, gctx->keyLen,
                          &gctx->keyHandle) != SDR_OK) {
            SDF_CloseSession(gctx->sessionHandle);
            gctx->sessionHandle = NULL;
            return 0;
        }
    }

    if (iv) {
        memcpy(gctx->iv, iv, gctx->ivLen);
        gctx->ivSet = 1;
    }
    return 1;
}

/* ---- do_cipher  (EVP_CIPH_FLAG_CUSTOM_CIPHER semantics) ----
 *
 *  Returns: bytes written to `out`, or -1 on error.
 *
 *  in != NULL, out == NULL → AAD input: buffer internally, return len
 *  in != NULL, out != NULL → stream encrypt / decrypt, return len
 *  in == NULL              → finalise: produce / verify tag, return 0
 *
 *  NOTE: real hardware that only supports one-shot GCM must also buffer
 *  the plaintext / ciphertext during the data phase and call the device
 *  in the finalise step.  The stub avoids this by processing data
 *  immediately (XOR) and computing the tag independently.
 */
static int sdf_sm4_gcm_do_cipher(EVP_CIPHER_CTX *ctx,
                                  unsigned char *out,
                                  const unsigned char *in,
                                  size_t len)
{
    EngineGCMCtx *gctx = get_gcm_ctx(ctx);

    if (in != NULL) {
        if (out == NULL) {
            /* ---- AAD ---- */
            unsigned char *tmp =
                OPENSSL_realloc(gctx->aadBuf, gctx->aadLen + len);
            if (!tmp) return -1;
            memcpy(tmp + gctx->aadLen, in, len);
            gctx->aadBuf  = tmp;
            gctx->aadLen += (unsigned int)len;
            return (int)len;
        }

        /* ---- data: encrypt / decrypt ---- */
        SGD_UINT32 outLen = (SGD_UINT32)len;
        SGD_RV rv;
        if (EVP_CIPHER_CTX_encrypting(ctx)) {
            rv = SDF_Encrypt(gctx->sessionHandle, gctx->keyHandle,
                             SGD_SM4_GCM, gctx->iv,
                             (SGD_UCHAR *)in, (SGD_UINT32)len,
                             out, &outLen);
        } else {
            rv = SDF_Decrypt(gctx->sessionHandle, gctx->keyHandle,
                             SGD_SM4_GCM, gctx->iv,
                             (SGD_UCHAR *)in, (SGD_UINT32)len,
                             out, &outLen);
        }
        return (rv == SDR_OK) ? (int)len : -1;
    }

    /* ---- finalise (in == NULL) ---- */
    if (EVP_CIPHER_CTX_encrypting(ctx)) {
        SGD_RV rv = SDF_EncryptGCM(gctx->sessionHandle, gctx->keyHandle,
                                    gctx->iv,     gctx->ivLen,
                                    gctx->aadBuf, gctx->aadLen,
                                    NULL, 0, NULL, NULL,
                                    gctx->tag, ENGINE_GCM_TAG_LEN);
        if (rv != SDR_OK) return -1;
        gctx->tagLen = ENGINE_GCM_TAG_LEN;
        return 0;
    } else {
        if (gctx->tagLen <= 0) return -1;
        SGD_RV rv = SDF_DecryptGCM(gctx->sessionHandle, gctx->keyHandle,
                                    gctx->iv,     gctx->ivLen,
                                    gctx->aadBuf, gctx->aadLen,
                                    NULL, 0, NULL, NULL,
                                    gctx->tag, (SGD_UINT32)gctx->tagLen);
        return (rv == SDR_OK) ? 0 : -1;
    }
}

/* ---- cleanup ---- */

static int sdf_sm4_gcm_cleanup(EVP_CIPHER_CTX *ctx)
{
    EngineGCMCtx *gctx = get_gcm_ctx(ctx);
    if (!gctx) return 1;

    if (gctx->keyHandle && gctx->sessionHandle)
        SDF_DestroyKey(gctx->sessionHandle, gctx->keyHandle);
    if (gctx->sessionHandle)
        SDF_CloseSession(gctx->sessionHandle);
    gctx->keyHandle     = NULL;
    gctx->sessionHandle = NULL;

    if (gctx->ivOwned) {
        OPENSSL_free(gctx->iv);
        gctx->iv      = NULL;
        gctx->ivOwned = 0;
    }
    OPENSSL_free(gctx->aadBuf);
    gctx->aadBuf = NULL;
    gctx->aadLen = 0;
    return 1;
}

/* ---- factory ---- */

EVP_CIPHER *sdf_sm4_gcm_new(int nid)
{
    /* block_size=1 signals stream/AEAD to OpenSSL */
    EVP_CIPHER *c = EVP_CIPHER_meth_new(nid, 1, ENGINE_SM4_KEY_LEN);
    if (!c) return NULL;

    EVP_CIPHER_meth_set_flags(c,
        EVP_CIPH_GCM_MODE           |
        EVP_CIPH_FLAG_CUSTOM_CIPHER |
        EVP_CIPH_ALWAYS_CALL_INIT   |
        EVP_CIPH_CTRL_INIT          |
        EVP_CIPH_CUSTOM_COPY        |
        EVP_CIPH_FLAG_AEAD_CIPHER   |
        EVP_CIPH_CUSTOM_IV);        /* we handle IV ourselves in gcm_init */
    EVP_CIPHER_meth_set_impl_ctx_size(c, sizeof(EngineGCMCtx));
    EVP_CIPHER_meth_set_init(c,      sdf_sm4_gcm_init);
    EVP_CIPHER_meth_set_do_cipher(c, sdf_sm4_gcm_do_cipher);
    EVP_CIPHER_meth_set_cleanup(c,   sdf_sm4_gcm_cleanup);
    EVP_CIPHER_meth_set_ctrl(c,      sdf_sm4_gcm_ctrl);
    return c;
}
