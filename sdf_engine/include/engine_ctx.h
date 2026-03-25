/*
 * EngineCtx – per-operation context embedded in EVP_MD_CTX / EVP_CIPHER_CTX.
 *
 * For SM3  : embedded via EVP_MD_meth_set_app_datasize(); retrieved with
 *            EVP_MD_CTX_md_data().
 * For SM4  : embedded via EVP_CIPHER_meth_set_impl_ctx_size(); retrieved with
 *            EVP_CIPHER_CTX_get_cipher_data().
 */
#ifndef ENGINE_CTX_H
#define ENGINE_CTX_H

#include "sdf_stub.h"

#define ENGINE_SM3_DIGEST_LEN   32
#define ENGINE_SM4_BLOCK_LEN    16
#define ENGINE_SM4_KEY_LEN      16

typedef struct engine_ctx_st {
    SGD_UINT32   algId;                       /* SGD_SM3 / SGD_SM4_* */

    /* key material (SM4 only) */
    unsigned char key[ENGINE_SM4_KEY_LEN];
    unsigned int  keyLen;

    /* IV / counter (SM4 CBC/CFB/OFB/CTR) */
    unsigned char iv[ENGINE_SM4_BLOCK_LEN];
    unsigned int  ivLen;

    /* SDF handles */
    void *sessionHandle;                      /* opened per EVP operation */
    void *keyHandle;                          /* imported symmetric key   */
} EngineCtx;

/* ------------------------------------------------------------------ */
/* GCM context – used only for SM4-GCM, embedded via impl_ctx_size.   */
/*                                                                      */
/* Design note:                                                         */
/*   The EVP GCM API is streaming: EncryptUpdate writes ciphertext to  */
/*   `out` immediately.  The stub supports this by XOR-encrypting each */
/*   chunk on the fly.  Real hardware that only supports one-shot GCM  */
/*   would also need to buffer the plaintext in dataBuf/dataLen here.  */
/* ------------------------------------------------------------------ */

#define ENGINE_GCM_TAG_LEN  16
#define ENGINE_GCM_IV_LEN   12   /* default per NIST SP 800-38D */

typedef struct engine_gcm_ctx_st {
    SGD_UINT32    algId;                   /* SGD_SM4_GCM */

    /* key material */
    unsigned char key[ENGINE_SM4_KEY_LEN];
    unsigned int  keyLen;

    /*
     * IV pointer:
     *   ivOwned == 0  → points into EVP_CIPHER_CTX's built-in iv[16] buffer
     *   ivOwned == 1  → heap-allocated (when ivLen > EVP_MAX_IV_LENGTH)
     */
    unsigned char *iv;
    unsigned int   ivLen;
    int            ivOwned;
    int            ivSet;

    /* authentication tag (16 bytes max) */
    unsigned char tag[ENGINE_GCM_TAG_LEN];
    int           tagLen;          /* -1 = not yet produced/set */

    /* AAD accumulation (fed to SDF_EncryptGCM / SDF_DecryptGCM) */
    unsigned char *aadBuf;
    unsigned int   aadLen;

    /* SDF handles */
    void *sessionHandle;
    void *keyHandle;
} EngineGCMCtx;

#endif /* ENGINE_CTX_H */
