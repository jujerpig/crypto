/*
 * SDF Engine – main entry point for OpenSSL 1.1.1
 *
 * Registers:
 *   - SM3 digest   (NID_sm3)
 *   - SM4-ECB      (NID_sm4_ecb)
 *   - SM4-CBC      (NID_sm4_cbc)
 *   - SM4-GCM      (custom NID, OID 1.2.156.10197.1.104.8)
 */
#include <string.h>
#include <openssl/engine.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include "sdf_stub.h"

/* ---- global device handle ---- */
void *g_device_handle = NULL;

/* ---- SM4-GCM NID (registered at bind time) ---- */
int g_nid_sm4_gcm = NID_undef;

/*
 * SM4-GCM OID: 1.2.156.10197.1.104.8  (GB/T extension)
 * Short name : sm4-gcm
 * Long name  : SM4-GCM
 */
#define SM4_GCM_OID  "1.2.156.10197.1.104.8"
#define SM4_GCM_SN   "sm4-gcm"
#define SM4_GCM_LN   "SM4-GCM"

static int register_sm4_gcm_nid(void)
{
    /* Check if already registered (e.g. engine loaded twice) */
    int nid = OBJ_sn2nid(SM4_GCM_SN);
    if (nid == NID_undef)
        nid = OBJ_create(SM4_GCM_OID, SM4_GCM_SN, SM4_GCM_LN);
    if (nid == NID_undef)
        return 0;
    g_nid_sm4_gcm = nid;
    return 1;
}

/* ---- algorithm NID lists (GCM slot filled in sdf_bind) ---- */
static const int sm3_nids[]        = { NID_sm3 };
static int       sm4_cipher_nids[] = { NID_sm4_ecb, NID_sm4_cbc, NID_undef };

/* ---- forward declarations of factories ---- */
EVP_MD     *sdf_sm3_md_new(void);
EVP_CIPHER *sdf_sm4_ecb_new(void);
EVP_CIPHER *sdf_sm4_cbc_new(void);
EVP_CIPHER *sdf_sm4_gcm_new(int nid);

/* ---- cached EVP objects (created once at engine bind) ---- */
static EVP_MD     *s_sm3_md    = NULL;
static EVP_CIPHER *s_sm4_ecb   = NULL;
static EVP_CIPHER *s_sm4_cbc   = NULL;
static EVP_CIPHER *s_sm4_gcm   = NULL;

/* ------------------------------------------------------------------ */
/* digest selector                                                      */
/* ------------------------------------------------------------------ */

static int sdf_digests(ENGINE *e, const EVP_MD **digest,
                       const int **nids, int nid)
{
    (void)e;
    if (!digest) {
        *nids = sm3_nids;
        return (int)(sizeof(sm3_nids) / sizeof(sm3_nids[0]));
    }
    if (nid == NID_sm3) { *digest = s_sm3_md; return 1; }
    *digest = NULL;
    return 0;
}

/* ------------------------------------------------------------------ */
/* cipher selector                                                      */
/* ------------------------------------------------------------------ */

static int sdf_ciphers(ENGINE *e, const EVP_CIPHER **cipher,
                       const int **nids, int nid)
{
    (void)e;
    if (!cipher) {
        *nids = sm4_cipher_nids;
        return (int)(sizeof(sm4_cipher_nids) / sizeof(sm4_cipher_nids[0]));
    }
    if (nid == NID_sm4_ecb)       { *cipher = s_sm4_ecb; return 1; }
    if (nid == NID_sm4_cbc)       { *cipher = s_sm4_cbc; return 1; }
    if (nid == g_nid_sm4_gcm)     { *cipher = s_sm4_gcm; return 1; }
    *cipher = NULL;
    return 0;
}

/* ------------------------------------------------------------------ */
/* engine lifecycle                                                     */
/* ------------------------------------------------------------------ */

static int sdf_engine_init(ENGINE *e)
{
    (void)e;
    return (SDF_OpenDevice(&g_device_handle) == SDR_OK) ? 1 : 0;
}

static int sdf_engine_finish(ENGINE *e)
{
    (void)e;
    if (g_device_handle) {
        SDF_CloseDevice(g_device_handle);
        g_device_handle = NULL;
    }
    return 1;
}

static int sdf_engine_destroy(ENGINE *e)
{
    (void)e;
    EVP_MD_meth_free(s_sm3_md);      s_sm3_md  = NULL;
    EVP_CIPHER_meth_free(s_sm4_ecb); s_sm4_ecb = NULL;
    EVP_CIPHER_meth_free(s_sm4_cbc); s_sm4_cbc = NULL;
    EVP_CIPHER_meth_free(s_sm4_gcm); s_sm4_gcm = NULL;
    return 1;
}

/* ------------------------------------------------------------------ */
/* bind – called by OpenSSL when loading the engine                    */
/* ------------------------------------------------------------------ */

#define ENGINE_ID   "sdf"
#define ENGINE_NAME "SDF Engine (SM3/SM4)"

static int sdf_bind(ENGINE *e, const char *id)
{
    (void)id;

    /* Register SM4-GCM OID first so the NID is known before we build
     * the EVP_CIPHER object and populate the NID array. */
    if (!register_sm4_gcm_nid())
        goto err;
    sm4_cipher_nids[2] = g_nid_sm4_gcm;   /* patch the static array */

    /* Build EVP method objects */
    s_sm3_md  = sdf_sm3_md_new();
    s_sm4_ecb = sdf_sm4_ecb_new();
    s_sm4_cbc = sdf_sm4_cbc_new();
    s_sm4_gcm = sdf_sm4_gcm_new(g_nid_sm4_gcm);
    if (!s_sm3_md || !s_sm4_ecb || !s_sm4_cbc || !s_sm4_gcm)
        goto err;

    if (!ENGINE_set_id(e, ENGINE_ID)                          ||
        !ENGINE_set_name(e, ENGINE_NAME)                      ||
        !ENGINE_set_init_function(e,    sdf_engine_init)      ||
        !ENGINE_set_finish_function(e,  sdf_engine_finish)    ||
        !ENGINE_set_destroy_function(e, sdf_engine_destroy)   ||
        !ENGINE_set_digests(e,  sdf_digests)                  ||
        !ENGINE_set_ciphers(e,  sdf_ciphers))
        goto err;

    return 1;

err:
    EVP_MD_meth_free(s_sm3_md);
    EVP_CIPHER_meth_free(s_sm4_ecb);
    EVP_CIPHER_meth_free(s_sm4_cbc);
    EVP_CIPHER_meth_free(s_sm4_gcm);
    s_sm3_md  = NULL;
    s_sm4_ecb = NULL;
    s_sm4_cbc = NULL;
    s_sm4_gcm = NULL;
    return 0;
}

IMPLEMENT_DYNAMIC_BIND_FN(sdf_bind)
IMPLEMENT_DYNAMIC_CHECK_FN()
