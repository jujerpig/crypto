/*
 * sdf_api.h – Runtime SDF function pointer table.
 *
 * Usage:
 *   1. Call sdf_load(path) to dlopen the SDF library and fill g_sdf.
 *   2. All SDF_* macros below redirect calls through g_sdf automatically,
 *      so existing code in sm3_impl.c / sm4_impl.c needs only to include
 *      this header after engine_ctx.h.
 *   3. Call sdf_unload() on engine destruction.
 *
 * NOTE: sdf_stub.c must NOT include this header – it provides the actual
 * function bodies and must not have SDF_* macros active.
 */
#ifndef SDF_API_H
#define SDF_API_H

#include "sdf_stub.h"   /* SGD_RV, SGD_UINT32, SGD_UCHAR, SDR_* constants */

/* ------------------------------------------------------------------ */
/* Function pointer table                                               */
/* ------------------------------------------------------------------ */

typedef struct {
    void *handle;   /* dlopen handle, NULL when not loaded */

    SGD_RV (*OpenDevice)(void **phDeviceHandle);
    SGD_RV (*CloseDevice)(void *hDeviceHandle);
    SGD_RV (*OpenSession)(void *hDeviceHandle, void **phSessionHandle);
    SGD_RV (*CloseSession)(void *hSessionHandle);

    SGD_RV (*HashInit)(void *hSessionHandle, SGD_UINT32 uiAlgID,
                       void *pucPublicKey, SGD_UCHAR *pucID,
                       SGD_UINT32 uiIDLength);
    SGD_RV (*HashUpdate)(void *hSessionHandle, SGD_UCHAR *pucData,
                         SGD_UINT32 uiDataLength);
    SGD_RV (*HashFinal)(void *hSessionHandle, SGD_UCHAR *pucHash,
                        SGD_UINT32 *puiHashLength);

    SGD_RV (*ImportKey)(void *hSessionHandle, SGD_UCHAR *pucKey,
                        SGD_UINT32 uiKeyLength, void **phKeyHandle);
    SGD_RV (*DestroyKey)(void *hSessionHandle, void *hKeyHandle);

    SGD_RV (*Encrypt)(void *hSessionHandle, void *hKeyHandle,
                      SGD_UINT32 uiAlgID, SGD_UCHAR *pucIV,
                      SGD_UCHAR *pucData, SGD_UINT32 uiDataLength,
                      SGD_UCHAR *pucEncData, SGD_UINT32 *puiEncDataLength);
    SGD_RV (*Decrypt)(void *hSessionHandle, void *hKeyHandle,
                      SGD_UINT32 uiAlgID, SGD_UCHAR *pucIV,
                      SGD_UCHAR *pucData, SGD_UINT32 uiDataLength,
                      SGD_UCHAR *pucDecData, SGD_UINT32 *puiDecDataLength);

    SGD_RV (*EncryptGCM)(void *hSessionHandle, void *hKeyHandle,
                         SGD_UCHAR *pucIV,      SGD_UINT32 uiIVLen,
                         SGD_UCHAR *pucAAD,     SGD_UINT32 uiAADLen,
                         SGD_UCHAR *pucData,    SGD_UINT32 uiDataLen,
                         SGD_UCHAR *pucEncData, SGD_UINT32 *puiEncDataLen,
                         SGD_UCHAR *pucTag,     SGD_UINT32 uiTagLen);
    SGD_RV (*DecryptGCM)(void *hSessionHandle, void *hKeyHandle,
                         SGD_UCHAR *pucIV,      SGD_UINT32 uiIVLen,
                         SGD_UCHAR *pucAAD,     SGD_UINT32 uiAADLen,
                         SGD_UCHAR *pucData,    SGD_UINT32 uiDataLen,
                         SGD_UCHAR *pucDecData, SGD_UINT32 *puiDecDataLen,
                         SGD_UCHAR *pucTag,     SGD_UINT32 uiTagLen);
} sdf_api_t;

/* Global SDF function pointer table – defined in sdf_loader.c */
extern sdf_api_t g_sdf;

/* Load SDF library at the given path; returns 1 on success, 0 on failure */
int  sdf_load(const char *path);

/* Release the loaded SDF library */
void sdf_unload(void);

/* ------------------------------------------------------------------ */
/* Redirect SDF_* calls through the function pointer table.            */
/*                                                                      */
/* These macros override the function declarations in sdf_stub.h.      */
/* They are transparent: call syntax is identical.                      */
/* ------------------------------------------------------------------ */

#define SDF_OpenDevice(...)    g_sdf.OpenDevice(__VA_ARGS__)
#define SDF_CloseDevice(...)   g_sdf.CloseDevice(__VA_ARGS__)
#define SDF_OpenSession(...)   g_sdf.OpenSession(__VA_ARGS__)
#define SDF_CloseSession(...)  g_sdf.CloseSession(__VA_ARGS__)
#define SDF_HashInit(...)      g_sdf.HashInit(__VA_ARGS__)
#define SDF_HashUpdate(...)    g_sdf.HashUpdate(__VA_ARGS__)
#define SDF_HashFinal(...)     g_sdf.HashFinal(__VA_ARGS__)
#define SDF_ImportKey(...)     g_sdf.ImportKey(__VA_ARGS__)
#define SDF_DestroyKey(...)    g_sdf.DestroyKey(__VA_ARGS__)
#define SDF_Encrypt(...)       g_sdf.Encrypt(__VA_ARGS__)
#define SDF_Decrypt(...)       g_sdf.Decrypt(__VA_ARGS__)
#define SDF_EncryptGCM(...)    g_sdf.EncryptGCM(__VA_ARGS__)
#define SDF_DecryptGCM(...)    g_sdf.DecryptGCM(__VA_ARGS__)

#endif /* SDF_API_H */
