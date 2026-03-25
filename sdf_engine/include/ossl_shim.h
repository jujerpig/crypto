/*
 * ossl_shim.h – Runtime OpenSSL function pointer table.
 *
 * Problem: the engine .so must NOT hard-link against libcrypto.so, because
 * the caller (user process) may use a different build or installation of
 * OpenSSL than what the engine was compiled against.  Instead, we resolve
 * all OpenSSL symbols at runtime from the process's already-loaded libcrypto
 * via dlsym(RTLD_DEFAULT, ...).
 *
 * Design:
 *   1. ossl_api_t holds one function pointer per OpenSSL API used.
 *   2. ossl_shim_init() (marked __attribute__((constructor))) fills the table
 *      the moment dlopen() loads sdf_engine.so – before bind_engine() runs.
 *   3. Every OpenSSL call site is replaced by a function-like macro:
 *        #define ENGINE_set_id(...)  g_ossl.ENGINE_set_id(__VA_ARGS__)
 *      Function-like macros only expand when followed by '(', so struct-field
 *      assignments like  g_ossl.ENGINE_set_id = dlsym(...)  are NOT expanded.
 *
 * Include order:
 *   Include this header INSTEAD OF the individual <openssl/engine.h> etc.
 *   It pulls in those headers itself (for types/constants) then overlays the
 *   function-pointer macros.
 *
 * NOTE: ossl_shim.c must NOT call any OpenSSL function directly.
 */
#ifndef OSSL_SHIM_H
#define OSSL_SHIM_H

#include <stdint.h>
#include <openssl/engine.h>   /* ENGINE, ENGINE_CMD_DEFN, callback typedefs */
#include <openssl/evp.h>      /* EVP_MD, EVP_CIPHER, EVP_MD_CTX, … */
#include <openssl/objects.h>  /* OBJ_sn2nid, OBJ_create */
#include <openssl/rand.h>     /* RAND_bytes */
#include <openssl/crypto.h>   /* CRYPTO_malloc/free/realloc, OPENSSL_init_crypto */

/* ------------------------------------------------------------------ */
/* Function pointer table                                               */
/* ------------------------------------------------------------------ */

typedef struct ossl_api_st {

    /* --- engine.h -------------------------------------------------- */
    void  *(*ENGINE_get_static_state)(void);

    int    (*ENGINE_set_id)(ENGINE *e, const char *id);
    int    (*ENGINE_set_name)(ENGINE *e, const char *name);
    int    (*ENGINE_set_init_function)(ENGINE *e, ENGINE_GEN_INT_FUNC_PTR f);
    int    (*ENGINE_set_finish_function)(ENGINE *e, ENGINE_GEN_INT_FUNC_PTR f);
    int    (*ENGINE_set_destroy_function)(ENGINE *e, ENGINE_GEN_INT_FUNC_PTR f);
    int    (*ENGINE_set_ctrl_function)(ENGINE *e, ENGINE_CTRL_FUNC_PTR f);
    int    (*ENGINE_set_ciphers)(ENGINE *e, ENGINE_CIPHERS_PTR f);
    int    (*ENGINE_set_digests)(ENGINE *e, ENGINE_DIGESTS_PTR f);
    int    (*ENGINE_set_cmd_defns)(ENGINE *e, const ENGINE_CMD_DEFN *defns);

    /* --- crypto.h -------------------------------------------------- */
    int    (*CRYPTO_set_mem_functions)(
               void *(*m)(size_t, const char *, int),
               void *(*r)(void *, size_t, const char *, int),
               void  (*f)(void *, const char *, int));
    int    (*OPENSSL_init_crypto)(uint64_t opts,
                                  const OPENSSL_INIT_SETTINGS *settings);
    void  *(*CRYPTO_malloc)(size_t num, const char *file, int line);
    void  *(*CRYPTO_realloc)(void *addr, size_t num, const char *file, int line);
    void   (*CRYPTO_free)(void *ptr, const char *file, int line);

    /* --- objects.h ------------------------------------------------- */
    int    (*OBJ_sn2nid)(const char *s);
    int    (*OBJ_create)(const char *oid, const char *sn, const char *ln);

    /* --- rand.h ---------------------------------------------------- */
    int    (*RAND_bytes)(unsigned char *buf, int num);

    /* --- evp.h : EVP_MD -------------------------------------------- */
    EVP_MD *(*EVP_MD_meth_new)(int md_type, int pkey_type);
    void    (*EVP_MD_meth_free)(EVP_MD *md);
    int     (*EVP_MD_meth_set_input_blocksize)(EVP_MD *md, int blocksize);
    int     (*EVP_MD_meth_set_result_size)(EVP_MD *md, int resultsize);
    int     (*EVP_MD_meth_set_app_datasize)(EVP_MD *md, int datasize);
    int     (*EVP_MD_meth_set_init)(EVP_MD *md,
                int (*init)(EVP_MD_CTX *ctx));
    int     (*EVP_MD_meth_set_update)(EVP_MD *md,
                int (*update)(EVP_MD_CTX *ctx, const void *data, size_t count));
    int     (*EVP_MD_meth_set_final)(EVP_MD *md,
                int (*final)(EVP_MD_CTX *ctx, unsigned char *md));
    int     (*EVP_MD_meth_set_copy)(EVP_MD *md,
                int (*copy)(EVP_MD_CTX *to, const EVP_MD_CTX *from));
    int     (*EVP_MD_meth_set_cleanup)(EVP_MD *md,
                int (*cleanup)(EVP_MD_CTX *ctx));
    void   *(*EVP_MD_CTX_md_data)(const EVP_MD_CTX *ctx);

    /* --- evp.h : EVP_CIPHER ---------------------------------------- */
    EVP_CIPHER *(*EVP_CIPHER_meth_new)(int cipher_type, int block_size,
                                       int key_len);
    void        (*EVP_CIPHER_meth_free)(EVP_CIPHER *cipher);
    int         (*EVP_CIPHER_meth_set_flags)(EVP_CIPHER *cipher,
                                             unsigned long flags);
    int         (*EVP_CIPHER_meth_set_impl_ctx_size)(EVP_CIPHER *cipher,
                                                     int ctx_size);
    int         (*EVP_CIPHER_meth_set_init)(EVP_CIPHER *cipher,
                    int (*init)(EVP_CIPHER_CTX *ctx,
                                const unsigned char *key,
                                const unsigned char *iv, int enc));
    int         (*EVP_CIPHER_meth_set_do_cipher)(EVP_CIPHER *cipher,
                    int (*do_cipher)(EVP_CIPHER_CTX *ctx,
                                     unsigned char *out,
                                     const unsigned char *in, size_t inl));
    int         (*EVP_CIPHER_meth_set_cleanup)(EVP_CIPHER *cipher,
                    int (*cleanup)(EVP_CIPHER_CTX *));
    int         (*EVP_CIPHER_meth_set_ctrl)(EVP_CIPHER *cipher,
                    int (*ctrl)(EVP_CIPHER_CTX *, int type,
                                int arg, void *ptr));
    void       *(*EVP_CIPHER_CTX_get_cipher_data)(const EVP_CIPHER_CTX *ctx);
    int         (*EVP_CIPHER_CTX_nid)(const EVP_CIPHER_CTX *ctx);
    unsigned char *(*EVP_CIPHER_CTX_iv_noconst)(EVP_CIPHER_CTX *ctx);
    int         (*EVP_CIPHER_CTX_encrypting)(const EVP_CIPHER_CTX *ctx);

} ossl_api_t;

/* Global OpenSSL function pointer table – defined in ossl_shim.c.
 * Populated by the constructor before any engine code runs. */
extern ossl_api_t g_ossl;

/* ------------------------------------------------------------------ */
/* Function-like macros – redirect every OpenSSL call through g_ossl. */
/*                                                                      */
/* Rule: these are FUNCTION-LIKE macros (have '(...)'). A function-like */
/* macro only expands when the identifier is immediately followed by '(' */
/* in the source, so struct-member assignments like                      */
/*   g_ossl.ENGINE_set_id = dlsym(...)                                  */
/* are NOT expanded.  Call sites like ENGINE_set_id(e, "sdf") ARE.      */
/* ------------------------------------------------------------------ */

/* engine.h */
#define ENGINE_get_static_state(...)    g_ossl.ENGINE_get_static_state(__VA_ARGS__)
#define ENGINE_set_id(...)              g_ossl.ENGINE_set_id(__VA_ARGS__)
#define ENGINE_set_name(...)            g_ossl.ENGINE_set_name(__VA_ARGS__)
#define ENGINE_set_init_function(...)   g_ossl.ENGINE_set_init_function(__VA_ARGS__)
#define ENGINE_set_finish_function(...) g_ossl.ENGINE_set_finish_function(__VA_ARGS__)
#define ENGINE_set_destroy_function(...)g_ossl.ENGINE_set_destroy_function(__VA_ARGS__)
#define ENGINE_set_ctrl_function(...)   g_ossl.ENGINE_set_ctrl_function(__VA_ARGS__)
#define ENGINE_set_ciphers(...)         g_ossl.ENGINE_set_ciphers(__VA_ARGS__)
#define ENGINE_set_digests(...)         g_ossl.ENGINE_set_digests(__VA_ARGS__)
#define ENGINE_set_cmd_defns(...)       g_ossl.ENGINE_set_cmd_defns(__VA_ARGS__)

/* crypto.h */
#define CRYPTO_set_mem_functions(...)   g_ossl.CRYPTO_set_mem_functions(__VA_ARGS__)
#define OPENSSL_init_crypto(...)        g_ossl.OPENSSL_init_crypto(__VA_ARGS__)
#define CRYPTO_malloc(...)              g_ossl.CRYPTO_malloc(__VA_ARGS__)
#define CRYPTO_realloc(...)             g_ossl.CRYPTO_realloc(__VA_ARGS__)
#define CRYPTO_free(...)                g_ossl.CRYPTO_free(__VA_ARGS__)
/* OPENSSL_malloc/realloc/free are already macros in crypto.h that expand to
 * CRYPTO_malloc/realloc/free, so the macros above are sufficient. */

/* objects.h */
#define OBJ_sn2nid(...)                 g_ossl.OBJ_sn2nid(__VA_ARGS__)
#define OBJ_create(...)                 g_ossl.OBJ_create(__VA_ARGS__)

/* rand.h */
#define RAND_bytes(...)                 g_ossl.RAND_bytes(__VA_ARGS__)

/* evp.h – EVP_MD */
#define EVP_MD_meth_new(...)            g_ossl.EVP_MD_meth_new(__VA_ARGS__)
#define EVP_MD_meth_free(...)           g_ossl.EVP_MD_meth_free(__VA_ARGS__)
#define EVP_MD_meth_set_input_blocksize(...)  g_ossl.EVP_MD_meth_set_input_blocksize(__VA_ARGS__)
#define EVP_MD_meth_set_result_size(...)      g_ossl.EVP_MD_meth_set_result_size(__VA_ARGS__)
#define EVP_MD_meth_set_app_datasize(...)     g_ossl.EVP_MD_meth_set_app_datasize(__VA_ARGS__)
#define EVP_MD_meth_set_init(...)       g_ossl.EVP_MD_meth_set_init(__VA_ARGS__)
#define EVP_MD_meth_set_update(...)     g_ossl.EVP_MD_meth_set_update(__VA_ARGS__)
#define EVP_MD_meth_set_final(...)      g_ossl.EVP_MD_meth_set_final(__VA_ARGS__)
#define EVP_MD_meth_set_copy(...)       g_ossl.EVP_MD_meth_set_copy(__VA_ARGS__)
#define EVP_MD_meth_set_cleanup(...)    g_ossl.EVP_MD_meth_set_cleanup(__VA_ARGS__)
#define EVP_MD_CTX_md_data(...)         g_ossl.EVP_MD_CTX_md_data(__VA_ARGS__)

/* evp.h – EVP_CIPHER */
#define EVP_CIPHER_meth_new(...)              g_ossl.EVP_CIPHER_meth_new(__VA_ARGS__)
#define EVP_CIPHER_meth_free(...)             g_ossl.EVP_CIPHER_meth_free(__VA_ARGS__)
#define EVP_CIPHER_meth_set_flags(...)        g_ossl.EVP_CIPHER_meth_set_flags(__VA_ARGS__)
#define EVP_CIPHER_meth_set_impl_ctx_size(...)g_ossl.EVP_CIPHER_meth_set_impl_ctx_size(__VA_ARGS__)
#define EVP_CIPHER_meth_set_init(...)         g_ossl.EVP_CIPHER_meth_set_init(__VA_ARGS__)
#define EVP_CIPHER_meth_set_do_cipher(...)    g_ossl.EVP_CIPHER_meth_set_do_cipher(__VA_ARGS__)
#define EVP_CIPHER_meth_set_cleanup(...)      g_ossl.EVP_CIPHER_meth_set_cleanup(__VA_ARGS__)
#define EVP_CIPHER_meth_set_ctrl(...)         g_ossl.EVP_CIPHER_meth_set_ctrl(__VA_ARGS__)
#define EVP_CIPHER_CTX_get_cipher_data(...)   g_ossl.EVP_CIPHER_CTX_get_cipher_data(__VA_ARGS__)
#define EVP_CIPHER_CTX_nid(...)               g_ossl.EVP_CIPHER_CTX_nid(__VA_ARGS__)
#define EVP_CIPHER_CTX_iv_noconst(...)        g_ossl.EVP_CIPHER_CTX_iv_noconst(__VA_ARGS__)
#define EVP_CIPHER_CTX_encrypting(...)        g_ossl.EVP_CIPHER_CTX_encrypting(__VA_ARGS__)

#endif /* OSSL_SHIM_H */
