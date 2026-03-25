/*
 * SDF interface stubs – software simulation for development / testing.
 * Replace this file (or the link-time library) with a real SDF library.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sdf_stub.h"

/* ---- internal soft-state (stub only) ---- */
static unsigned char g_stub_hash_buf[1024 * 64];
static unsigned int  g_stub_hash_len = 0;

/* ---- device / session ---- */

SGD_RV SDF_OpenDevice(void **phDeviceHandle)
{
    /* stub: return a non-NULL sentinel */
    *phDeviceHandle = (void *)0x1;
    fprintf(stderr, "[SDF stub] OpenDevice OK\n");
    return SDR_OK;
}

SGD_RV SDF_CloseDevice(void *hDeviceHandle)
{
    (void)hDeviceHandle;
    fprintf(stderr, "[SDF stub] CloseDevice OK\n");
    return SDR_OK;
}

SGD_RV SDF_OpenSession(void *hDeviceHandle, void **phSessionHandle)
{
    (void)hDeviceHandle;
    *phSessionHandle = malloc(sizeof(int));   /* stub session token */
    fprintf(stderr, "[SDF stub] OpenSession OK handle=%p\n", *phSessionHandle);
    return SDR_OK;
}

SGD_RV SDF_CloseSession(void *hSessionHandle)
{
    free(hSessionHandle);
    fprintf(stderr, "[SDF stub] CloseSession OK\n");
    return SDR_OK;
}

/* ---- hash ---- */

SGD_RV SDF_HashInit(void *hSessionHandle, SGD_UINT32 uiAlgID,
                    void *pucPublicKey, SGD_UCHAR *pucID,
                    SGD_UINT32 uiIDLength)
{
    (void)hSessionHandle; (void)pucPublicKey;
    (void)pucID; (void)uiIDLength;
    if (uiAlgID != SGD_SM3)
        return SDR_ALGNOTSUPPORT;
    g_stub_hash_len = 0;
    memset(g_stub_hash_buf, 0, sizeof(g_stub_hash_buf));
    fprintf(stderr, "[SDF stub] HashInit SM3 OK\n");
    return SDR_OK;
}

SGD_RV SDF_HashUpdate(void *hSessionHandle,
                      SGD_UCHAR *pucData, SGD_UINT32 uiDataLength)
{
    (void)hSessionHandle;
    if (g_stub_hash_len + uiDataLength > sizeof(g_stub_hash_buf))
        return SDR_UNKNOWERR;
    memcpy(g_stub_hash_buf + g_stub_hash_len, pucData, uiDataLength);
    g_stub_hash_len += uiDataLength;
    fprintf(stderr, "[SDF stub] HashUpdate %u bytes OK\n", uiDataLength);
    return SDR_OK;
}

SGD_RV SDF_HashFinal(void *hSessionHandle,
                     SGD_UCHAR *pucHash, SGD_UINT32 *puiHashLength)
{
    (void)hSessionHandle;
    /*
     * Stub: fill 32 bytes of 0xAB as a placeholder digest.
     * Replace with real SM3 computation against the device.
     */
    memset(pucHash, 0xAB, 32);
    *puiHashLength = 32;
    fprintf(stderr, "[SDF stub] HashFinal OK (stub digest)\n");
    return SDR_OK;
}

/* ---- key management ---- */

SGD_RV SDF_ImportKey(void *hSessionHandle,
                     SGD_UCHAR *pucKey, SGD_UINT32 uiKeyLength,
                     void **phKeyHandle)
{
    (void)hSessionHandle;
    /* stub: copy key bytes into a heap buffer and use as handle */
    unsigned char *kbuf = malloc(uiKeyLength);
    if (!kbuf) return SDR_UNKNOWERR;
    memcpy(kbuf, pucKey, uiKeyLength);
    *phKeyHandle = kbuf;
    fprintf(stderr, "[SDF stub] ImportKey %u bytes OK handle=%p\n",
            uiKeyLength, *phKeyHandle);
    return SDR_OK;
}

SGD_RV SDF_DestroyKey(void *hSessionHandle, void *hKeyHandle)
{
    (void)hSessionHandle;
    free(hKeyHandle);
    fprintf(stderr, "[SDF stub] DestroyKey OK\n");
    return SDR_OK;
}

/* ---- symmetric cipher ---- */

SGD_RV SDF_Encrypt(void *hSessionHandle, void *hKeyHandle,
                   SGD_UINT32 uiAlgID,
                   SGD_UCHAR *pucIV,
                   SGD_UCHAR *pucData, SGD_UINT32 uiDataLength,
                   SGD_UCHAR *pucEncData, SGD_UINT32 *puiEncDataLength)
{
    (void)hSessionHandle; (void)hKeyHandle;
    (void)uiAlgID; (void)pucIV;
    /* stub: XOR each byte with 0x5A */
    for (SGD_UINT32 i = 0; i < uiDataLength; i++)
        pucEncData[i] = pucData[i] ^ 0x5A;
    *puiEncDataLength = uiDataLength;
    fprintf(stderr, "[SDF stub] Encrypt %u bytes OK\n", uiDataLength);
    return SDR_OK;
}

SGD_RV SDF_Decrypt(void *hSessionHandle, void *hKeyHandle,
                   SGD_UINT32 uiAlgID,
                   SGD_UCHAR *pucIV,
                   SGD_UCHAR *pucData, SGD_UINT32 uiDataLength,
                   SGD_UCHAR *pucDecData, SGD_UINT32 *puiDecDataLength)
{
    (void)hSessionHandle; (void)hKeyHandle;
    (void)uiAlgID; (void)pucIV;
    /* stub: same XOR operation is its own inverse */
    for (SGD_UINT32 i = 0; i < uiDataLength; i++)
        pucDecData[i] = pucData[i] ^ 0x5A;
    *puiDecDataLength = uiDataLength;
    fprintf(stderr, "[SDF stub] Decrypt %u bytes OK\n", uiDataLength);
    return SDR_OK;
}

/* ---- AEAD (GCM) ---- */

SGD_RV SDF_EncryptGCM(void *hSessionHandle,
                      void *hKeyHandle,
                      SGD_UCHAR *pucIV,      SGD_UINT32 uiIVLen,
                      SGD_UCHAR *pucAAD,     SGD_UINT32 uiAADLen,
                      SGD_UCHAR *pucData,    SGD_UINT32 uiDataLen,
                      SGD_UCHAR *pucEncData, SGD_UINT32 *puiEncDataLen,
                      SGD_UCHAR *pucTag,     SGD_UINT32 uiTagLen)
{
    (void)hSessionHandle; (void)hKeyHandle;
    (void)pucIV; (void)uiIVLen;
    (void)pucAAD; (void)uiAADLen;

    /* Encrypt data if provided (stub: XOR each byte with 0x5A) */
    if (pucData && pucEncData && puiEncDataLen) {
        for (SGD_UINT32 i = 0; i < uiDataLen; i++)
            pucEncData[i] = pucData[i] ^ 0x5A;
        *puiEncDataLen = uiDataLen;
    }
    /* Produce stub authentication tag (all 0xCD) */
    if (pucTag)
        memset(pucTag, 0xCD, uiTagLen);

    fprintf(stderr, "[SDF stub] EncryptGCM data=%u tag=%u bytes OK\n",
            uiDataLen, uiTagLen);
    return SDR_OK;
}

SGD_RV SDF_DecryptGCM(void *hSessionHandle,
                      void *hKeyHandle,
                      SGD_UCHAR *pucIV,      SGD_UINT32 uiIVLen,
                      SGD_UCHAR *pucAAD,     SGD_UINT32 uiAADLen,
                      SGD_UCHAR *pucData,    SGD_UINT32 uiDataLen,
                      SGD_UCHAR *pucDecData, SGD_UINT32 *puiDecDataLen,
                      SGD_UCHAR *pucTag,     SGD_UINT32 uiTagLen)
{
    (void)hSessionHandle; (void)hKeyHandle;
    (void)pucIV; (void)uiIVLen;
    (void)pucAAD; (void)uiAADLen;
    (void)pucTag; (void)uiTagLen;
    /*
     * Stub: skip tag verification (always pass).
     * Real SDF must verify pucTag matches the computed GHASH.
     */
    if (pucData && pucDecData && puiDecDataLen) {
        for (SGD_UINT32 i = 0; i < uiDataLen; i++)
            pucDecData[i] = pucData[i] ^ 0x5A;
        *puiDecDataLen = uiDataLen;
    }
    fprintf(stderr, "[SDF stub] DecryptGCM data=%u tag=%u bytes OK\n",
            uiDataLen, uiTagLen);
    return SDR_OK;
}
