/*
 * sdf_loader.c – Runtime loader for the SDF shared library.
 *
 * sdf_load(path)   dlopen the library and resolve all SDF_* symbols into
 *                  the g_sdf function pointer table.
 * sdf_unload()     dlclose and zero the table.
 *
 * Called from engine_main.c via the SDF_LIB_PATH engine ctrl command,
 * before ENGINE_init() is invoked.
 */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include "sdf_api.h"

/* Global SDF function pointer table */
sdf_api_t g_sdf;

/* Helper: resolve one symbol; on failure unload and return 0 */
#define LOAD_SYM(field, sym)                                            \
    do {                                                                \
        void *_p = dlsym(g_sdf.handle, (sym));                         \
        if (!_p) {                                                      \
            fprintf(stderr, "[sdf_loader] missing symbol %s: %s\n",   \
                    (sym), dlerror());                                  \
            sdf_unload();                                               \
            return 0;                                                   \
        }                                                               \
        /* Cast via (void*) to silence pedantic pointer warnings */     \
        memcpy(&g_sdf.field, &_p, sizeof(_p));                         \
    } while (0)

int sdf_load(const char *path)
{
    if (!path || !*path) {
        fprintf(stderr, "[sdf_loader] sdf_load: empty path\n");
        return 0;
    }

    /* Release any previously loaded library */
    if (g_sdf.handle)
        sdf_unload();

    memset(&g_sdf, 0, sizeof(g_sdf));

    g_sdf.handle = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
    if (!g_sdf.handle) {
        fprintf(stderr, "[sdf_loader] dlopen(%s) failed: %s\n",
                path, dlerror());
        return 0;
    }

    LOAD_SYM(OpenDevice,   "SDF_OpenDevice");
    LOAD_SYM(CloseDevice,  "SDF_CloseDevice");
    LOAD_SYM(OpenSession,  "SDF_OpenSession");
    LOAD_SYM(CloseSession, "SDF_CloseSession");
    LOAD_SYM(HashInit,     "SDF_HashInit");
    LOAD_SYM(HashUpdate,   "SDF_HashUpdate");
    LOAD_SYM(HashFinal,    "SDF_HashFinal");
    LOAD_SYM(ImportKey,    "SDF_ImportKey");
    LOAD_SYM(DestroyKey,   "SDF_DestroyKey");
    LOAD_SYM(Encrypt,      "SDF_Encrypt");
    LOAD_SYM(Decrypt,      "SDF_Decrypt");
    LOAD_SYM(EncryptGCM,   "SDF_EncryptGCM");
    LOAD_SYM(DecryptGCM,   "SDF_DecryptGCM");

    fprintf(stderr, "[sdf_loader] loaded %s OK\n", path);
    return 1;
}

void sdf_unload(void)
{
    if (g_sdf.handle)
        dlclose(g_sdf.handle);
    memset(&g_sdf, 0, sizeof(g_sdf));
}
