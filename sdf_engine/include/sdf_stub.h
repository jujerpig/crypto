/*
 * SDF (Security Device Framework) standard interface stubs
 * Based on GM/T 0018-2012
 */
#ifndef SDF_STUB_H
#define SDF_STUB_H

#include <stdint.h>

/* ---------- basic types ---------- */
typedef unsigned int   SGD_UINT32;
typedef unsigned char  SGD_UCHAR;
typedef int            SGD_RV;     /* return value, 0 = success */

/* ---------- algorithm IDs (GM/T 0018) ---------- */
#define SGD_SM3         0x00000001u
#define SGD_SM4_ECB     0x00000401u
#define SGD_SM4_CBC     0x00000402u
#define SGD_SM4_CFB     0x00000404u
#define SGD_SM4_OFB     0x00000408u
#define SGD_SM4_CTR     0x00000410u
#define SGD_SM4_GCM     0x00000420u  /* AEAD, GM/T extension */

/* ---------- error codes ---------- */
#define SDR_OK          0x0
#define SDR_BASE        0x01000000
#define SDR_UNKNOWERR   (SDR_BASE + 0x00000001)
#define SDR_NOTSUPPORT  (SDR_BASE + 0x00000002)
#define SDR_INARGERR    (SDR_BASE + 0x00000004)
#define SDR_OUTARGERR   (SDR_BASE + 0x00000005)
#define SDR_OPENSESSION (SDR_BASE + 0x00000006)
#define SDR_KEYNOTEXIST (SDR_BASE + 0x00000010)
#define SDR_ALGNOTSUPPORT (SDR_BASE + 0x00000011)

/* ---------- device / session ---------- */
SGD_RV SDF_OpenDevice(void **phDeviceHandle);
SGD_RV SDF_CloseDevice(void *hDeviceHandle);
SGD_RV SDF_OpenSession(void *hDeviceHandle, void **phSessionHandle);
SGD_RV SDF_CloseSession(void *hSessionHandle);

/* ---------- hash ---------- */
SGD_RV SDF_HashInit(void *hSessionHandle,
                    SGD_UINT32 uiAlgID,
                    void *pucPublicKey,    /* NULL for plain SM3 */
                    SGD_UCHAR *pucID,      /* NULL for plain SM3 */
                    SGD_UINT32 uiIDLength);

SGD_RV SDF_HashUpdate(void *hSessionHandle,
                      SGD_UCHAR *pucData,
                      SGD_UINT32 uiDataLength);

SGD_RV SDF_HashFinal(void *hSessionHandle,
                     SGD_UCHAR *pucHash,
                     SGD_UINT32 *puiHashLength);

/* ---------- key management ---------- */
SGD_RV SDF_ImportKey(void *hSessionHandle,
                     SGD_UCHAR *pucKey,
                     SGD_UINT32 uiKeyLength,
                     void **phKeyHandle);

SGD_RV SDF_DestroyKey(void *hSessionHandle, void *hKeyHandle);

/* ---------- symmetric cipher ---------- */
SGD_RV SDF_Encrypt(void *hSessionHandle,
                   void *hKeyHandle,
                   SGD_UINT32 uiAlgID,
                   SGD_UCHAR *pucIV,
                   SGD_UCHAR *pucData,
                   SGD_UINT32 uiDataLength,
                   SGD_UCHAR *pucEncData,
                   SGD_UINT32 *puiEncDataLength);

SGD_RV SDF_Decrypt(void *hSessionHandle,
                   void *hKeyHandle,
                   SGD_UINT32 uiAlgID,
                   SGD_UCHAR *pucIV,
                   SGD_UCHAR *pucData,
                   SGD_UINT32 uiDataLength,
                   SGD_UCHAR *pucDecData,
                   SGD_UINT32 *puiDecDataLength);

/*
 * ---------- AEAD (GCM) ----------
 *
 * One-shot GCM interfaces, matching typical hardware SDF device behaviour.
 *
 * Design note: because hardware usually processes data in a single call,
 * the engine layer MUST buffer the full plaintext/ciphertext before
 * calling these functions.  The stub cheats by XOR-encrypting data
 * immediately and producing a fixed stub tag; replace with real HW calls
 * when attaching to an actual device.
 *
 *  pucEncData / pucDecData  may be NULL when only computing / verifying
 *  the tag (i.e. all data was already streamed to the device separately).
 */
SGD_RV SDF_EncryptGCM(void *hSessionHandle,
                      void *hKeyHandle,
                      SGD_UCHAR  *pucIV,       SGD_UINT32 uiIVLen,
                      SGD_UCHAR  *pucAAD,      SGD_UINT32 uiAADLen,
                      SGD_UCHAR  *pucData,     SGD_UINT32 uiDataLen,
                      SGD_UCHAR  *pucEncData,  SGD_UINT32 *puiEncDataLen,
                      SGD_UCHAR  *pucTag,      SGD_UINT32 uiTagLen);

SGD_RV SDF_DecryptGCM(void *hSessionHandle,
                      void *hKeyHandle,
                      SGD_UCHAR  *pucIV,       SGD_UINT32 uiIVLen,
                      SGD_UCHAR  *pucAAD,      SGD_UINT32 uiAADLen,
                      SGD_UCHAR  *pucData,     SGD_UINT32 uiDataLen,
                      SGD_UCHAR  *pucDecData,  SGD_UINT32 *puiDecDataLen,
                      SGD_UCHAR  *pucTag,      SGD_UINT32 uiTagLen);

#endif /* SDF_STUB_H */
