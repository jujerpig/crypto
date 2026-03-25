/*
 * SM3 digest implementation for the SDF engine.
 *
 * Context layout:
 *   EVP_MD_meth_set_app_datasize(md, sizeof(EngineCtx))
 *   → OpenSSL allocates sizeof(EngineCtx) inside EVP_MD_CTX.md_data
 *   → retrieved with EVP_MD_CTX_md_data(ctx)
 */
#include <string.h>
#include "ossl_shim.h"  /* OpenSSL function pointer table + call-through macros */
#include "engine_ctx.h"
#include "sdf_api.h"    /* SDF_* macros → calls through g_sdf function pointers */

extern void *g_device_handle;   /* defined in engine_main.c */

/* ---- init ---- */
static int sdf_sm3_init(EVP_MD_CTX *ctx)
{
    EngineCtx *ectx = (EngineCtx *)EVP_MD_CTX_md_data(ctx);
    memset(ectx, 0, sizeof(*ectx));
    ectx->algId = SGD_SM3;

    if (SDF_OpenSession(g_device_handle, &ectx->sessionHandle) != SDR_OK)
        return 0;

    if (SDF_HashInit(ectx->sessionHandle, SGD_SM3,
                     NULL, NULL, 0) != SDR_OK) {
        SDF_CloseSession(ectx->sessionHandle);
        ectx->sessionHandle = NULL;
        return 0;
    }
    return 1;
}

/* ---- update ---- */
static int sdf_sm3_update(EVP_MD_CTX *ctx,
                          const void *data, size_t count)
{
    EngineCtx *ectx = (EngineCtx *)EVP_MD_CTX_md_data(ctx);
    return (SDF_HashUpdate(ectx->sessionHandle,
                           (SGD_UCHAR *)data,
                           (SGD_UINT32)count) == SDR_OK) ? 1 : 0;
}

/* ---- final ---- */
static int sdf_sm3_final(EVP_MD_CTX *ctx, unsigned char *md)
{
    EngineCtx *ectx = (EngineCtx *)EVP_MD_CTX_md_data(ctx);
    SGD_UINT32 len = 32;
    return (SDF_HashFinal(ectx->sessionHandle, md, &len) == SDR_OK) ? 1 : 0;
}

/* ---- cleanup ---- */
static int sdf_sm3_cleanup(EVP_MD_CTX *ctx)
{
    EngineCtx *ectx = (EngineCtx *)EVP_MD_CTX_md_data(ctx);
    if (ectx && ectx->sessionHandle) {
        SDF_CloseSession(ectx->sessionHandle);
        ectx->sessionHandle = NULL;
    }
    return 1;
}

/* ---- copy ---- */
static int sdf_sm3_copy(EVP_MD_CTX *to, const EVP_MD_CTX *from)
{
    /*
     * A full copy would require the SDF device to support session forking.
     * For now: re-init the destination session.
     * TODO: replace with a proper SDF streaming copy if available.
     */
    (void)from;
    return sdf_sm3_init(to);
}

/* ---- EVP_MD factory ---- */
EVP_MD *sdf_sm3_md_new(void)
{
    EVP_MD *md = EVP_MD_meth_new(NID_sm3, NID_undef);
    if (!md) return NULL;

    EVP_MD_meth_set_result_size(md, 32);
    EVP_MD_meth_set_input_blocksize(md, 64);
    EVP_MD_meth_set_app_datasize(md, sizeof(EngineCtx));
    EVP_MD_meth_set_init(md, sdf_sm3_init);
    EVP_MD_meth_set_update(md, sdf_sm3_update);
    EVP_MD_meth_set_final(md, sdf_sm3_final);
    EVP_MD_meth_set_cleanup(md, sdf_sm3_cleanup);
    EVP_MD_meth_set_copy(md, sdf_sm3_copy);
    return md;
}
