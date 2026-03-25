/*
 * SDF Engine – main entry point for OpenSSL 1.1.1
 *
 * Registers:
 *   - SM3 digest   (NID_sm3)
 *   - SM4-ECB      (NID_sm4_ecb)
 *   - SM4-CBC      (NID_sm4_cbc)
 *   - SM4-GCM      (custom NID, OID 1.2.156.10197.1.104.8)
 *
 * Dynamic loading:
 *   - OpenSSL symbols: resolved from the loading process at runtime
 *     (no hard link to libcrypto; engine is always loaded by an OpenSSL
 *     process, so libcrypto symbols are already present).
 *   - SDF symbols: loaded via dlopen/dlsym when the user sends the
 *     SDF_LIB_PATH ctrl command before ENGINE_init().
 *
 * Typical initialisation sequence:
 *   ENGINE_ctrl_cmd_string(e, "SO_PATH",     engine_so_path, 0);
 *   ENGINE_ctrl_cmd_string(e, "ID",          "sdf",          0);
 *   ENGINE_ctrl_cmd_string(e, "LOAD",        NULL,           0);
 *   ENGINE_ctrl_cmd_string(e, "SDF_LIB_PATH", sdf_lib_path,  0);
 *   ENGINE_init(e);
 */
#include <string.h>
#include "ossl_shim.h"  /* OpenSSL function pointer table + call-through macros */
#include "sdf_api.h"    /* SDF function pointer table + SDF_* macros */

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
    if (!g_sdf.handle) {
        fprintf(stderr, "[sdf_engine] SDF library not loaded; "
                        "send SDF_LIB_PATH ctrl before ENGINE_init()\n");
        return 0;
    }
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
    sdf_unload();
    return 1;
}

/* ------------------------------------------------------------------ */
/* ctrl – SDF_LIB_PATH command                                         */
/* ------------------------------------------------------------------ */

#define SDF_CMD_LIB_PATH   ENGINE_CMD_BASE

static const ENGINE_CMD_DEFN sdf_cmd_defns[] = {
    {
        SDF_CMD_LIB_PATH,
        "SDF_LIB_PATH",
        "Path to the SDF shared library (dlopen'd at runtime)",
        ENGINE_CMD_FLAG_STRING
    },
    { 0, NULL, NULL, 0 }   /* sentinel */
};

static int sdf_engine_ctrl(ENGINE *e, int cmd, long i,
                            void *p, void (*f)(void))
{
    (void)e; (void)i; (void)f;
    switch (cmd) {
    case SDF_CMD_LIB_PATH:
        return sdf_load((const char *)p);
    default:
        return 0;
    }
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
        !ENGINE_set_ciphers(e,  sdf_ciphers)                  ||
        !ENGINE_set_ctrl_function(e, sdf_engine_ctrl)         ||
        !ENGINE_set_cmd_defns(e, sdf_cmd_defns))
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
