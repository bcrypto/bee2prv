/*
*******************************************************************************
\file bign_sign.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign signature for Bee2prv provider
\created 2025.08.08
\version 2025.08.08
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <stdio.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include <openssl/core_dispatch.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include "bee2/core/blob.h"
#include "bee2/core/der.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/util.h"

#include "bee2prv/bee2prv.h"

static OSSL_FUNC_signature_newctx_fn provBign_newctx;
static OSSL_FUNC_signature_sign_init_fn provBign_sign_init;
static OSSL_FUNC_signature_verify_init_fn provBign_verify_init;
static OSSL_FUNC_signature_sign_fn provBign_sign;
static OSSL_FUNC_signature_verify_fn provBign_verify;
static OSSL_FUNC_signature_digest_sign_init_fn provBign_digest_sign_init;
static OSSL_FUNC_signature_digest_sign_update_fn provBign_digest_signverify_update;
static OSSL_FUNC_signature_digest_sign_final_fn provBign_digest_sign_final;
static OSSL_FUNC_signature_digest_verify_init_fn provBign_digest_verify_init;
static OSSL_FUNC_signature_digest_verify_update_fn provBign_digest_signverify_update;
static OSSL_FUNC_signature_digest_verify_final_fn provBign_digest_verify_final;
static OSSL_FUNC_signature_freectx_fn provBign_freectx;
static OSSL_FUNC_signature_dupctx_fn provBign_dupctx;
static OSSL_FUNC_signature_get_ctx_params_fn provBign_get_ctx_params;
static OSSL_FUNC_signature_gettable_ctx_params_fn provBign_gettable_ctx_params;
static OSSL_FUNC_signature_set_ctx_params_fn provBign_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn provBign_settable_ctx_params;
static OSSL_FUNC_signature_get_ctx_md_params_fn provBign_get_ctx_md_params;
static OSSL_FUNC_signature_gettable_ctx_md_params_fn provBign_gettable_ctx_md_params;
static OSSL_FUNC_signature_set_ctx_md_params_fn provBign_set_ctx_md_params;
static OSSL_FUNC_signature_settable_ctx_md_params_fn provBign_settable_ctx_md_params;
static OSSL_FUNC_signature_set_ctx_params_fn provBign_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn provBign_settable_ctx_params;

void print_params(const OSSL_PARAM params[])
{
    int i = 0;
    int int_val;
    if (params)
    {
        while (params[i].key)
        {
            printf("Param %s: type %u : size %lu : value ", params[i].key, params[i].data_type, params[i].data_size);
            switch (params[i].data_type)
            {
            case OSSL_PARAM_INTEGER:
                OSSL_PARAM_get_int(&params[i], &int_val);
                printf("%d \n", int_val);
                break;
            case OSSL_PARAM_UTF8_STRING:
                printf("%.*s \n", (int)params[i].data_size, (char *)params[i].data);
                break;
            default:
                for (size_t j = 0; j < params[i].data_size; j++)
                    printf("%02x:", *((unsigned char *)params[i].data + j));
                printf("\n");
                break;
            }
            i++;
        }
    }
}
typedef struct bign_pkey_ctx
{
    bign_key *key;
    int params_nid;   /*< идентификатор параметров */
    int hash_nid;     /*< рекомендуемый хэш-алгоритм для ЭЦП */
    u8 flags;         /*< флаги */
    const EVP_MD *md; /*< алгоритм хэширования для ЭЦП */
    blob_t kdf_ukm;   /*< данные для bake-kdf: ukm */
    int kdf_num;      /*< данные для bake-kdf: номер ключа */
    EVP_MD_CTX *mdctx;
} bign_pkey_ctx;

static void provBign_freectx(void *vctx)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("10-bign-sign freectx\n");
    return;
    if (dctx)
    {
        ASSERT(memIsValid(dctx, sizeof(bign_pkey_ctx)));
        if (dctx->mdctx)
            EVP_MD_CTX_free(dctx->mdctx);
        blobClose(dctx->kdf_ukm);
        // blobClose(dctx->key);
        blobClose(dctx);
    }
}

void *provBign_newctx(void *provctx, const char *propquery)
{
    bign_pkey_ctx *dctx;
    printf("11-bign-sign newctx\n");
    // создать контекст
    dctx = (bign_pkey_ctx *)blobCreate(sizeof(bign_pkey_ctx));
    if (!dctx)
        return 0;
    // инициализировать поля
    dctx->params_nid = NID_undef;
    dctx->hash_nid = NID_undef;
    dctx->flags = 0;
    dctx->md = 0;
    dctx->kdf_ukm = 0;
    dctx->kdf_num = 0;
    dctx->key = 0;
    dctx->mdctx = NULL;
    // memSetZero(dctx, sizeof(bign_pkey_ctx));
    return dctx;
}

static int evpBign_pkey_copy(bign_pkey_ctx *dctx, const bign_pkey_ctx *sctx)
{
    ASSERT(memIsValid(sctx, sizeof(bign_pkey_ctx)));
    ASSERT(memIsValid(dctx, sizeof(bign_pkey_ctx)));
    // переписать поля
    dctx->params_nid = sctx->params_nid;
    dctx->hash_nid = sctx->hash_nid;
    dctx->flags = sctx->flags;
    dctx->md = sctx->md;
    if (sctx->kdf_ukm)
    {
        dctx->kdf_ukm = blobCopy(0, sctx->kdf_ukm);
        if (!dctx->kdf_ukm)
            return 0;
    }
    else
        dctx->kdf_ukm = 0;
    dctx->kdf_num = sctx->kdf_num;
    if (sctx->key)
    {
        dctx->key = blobCopy(0, sctx->key);
        if (!dctx->key)
            return 0;
    }
    else
        dctx->key = 0;
    return 1;
}

static void *provBign_dupctx(void *vctx)
{
    bign_pkey_ctx *srcctx = (bign_pkey_ctx *)vctx;
    bign_pkey_ctx *dstctx = blobCreate(sizeof(bign_pkey_ctx));
    printf("118-bign-sign dupctx\n");
    if (dstctx == NULL)
        return NULL;
    if (srcctx == NULL)
        goto err;
    if (srcctx->mdctx != NULL)
    {
        dstctx->mdctx = EVP_MD_CTX_new();
        if (dstctx->mdctx == NULL || !EVP_MD_CTX_copy_ex(dstctx->mdctx, srcctx->mdctx))
            goto err;
    }
    if (evpBign_pkey_copy(dstctx, srcctx))
        return dstctx;
err:
    if (dstctx->mdctx != NULL)
        EVP_MD_CTX_free(dstctx->mdctx);
    blobClose(dstctx);
    return NULL;
}

const OSSL_PARAM *provBign_gettable_ctx_params(void *ctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t("digest-size", NULL),
        OSSL_PARAM_END};
    printf("12-bign-sign gettable_ctx_params");
    return params;
}

static int provBign_get_ctx_params(void *vctx, OSSL_PARAM *params)
{
    printf("13-bign-sign get_ctx_params");
    return 1;
}

static const OSSL_PARAM settable_ctx_params[] = {
    OSSL_PARAM_utf8_string("digest", NULL, 0),
    OSSL_PARAM_size_t("digest-size", NULL),
    OSSL_PARAM_utf8_string("properties", NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM *provBign_settable_ctx_params(void *vctx,
                                                      ossl_unused void *provctx)
{
    printf("14-bign-sign settable_ctx_params");
    return settable_ctx_params;
}

static int provBign_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    bign_pkey_ctx *ctx = (bign_pkey_ctx *)vctx;
    printf("15-bign-sign set_ctx_params\n");
    if (ctx == NULL)
        return 0;
    print_params(params);
    return 1;
}

static int provBign_get_ctx_md_params(void *vctx, OSSL_PARAM *params)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("16-bign-sign get_ctx_md_params");
    if (dctx == NULL || dctx->md == NULL)
        return 0;
    return 0;
    return EVP_MD_CTX_get_params(dctx->mdctx, params);
}

static const OSSL_PARAM *provBign_gettable_ctx_md_params(void *vctx)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("17-bign-sign gettable_ctx_md_params");
    if (dctx == NULL || dctx->md == NULL)
        return 0;

    return EVP_MD_gettable_ctx_params(dctx->md);
}

static int provBign_set_ctx_md_params(void *vctx, const OSSL_PARAM params[])
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("18-bign-sign set_ctx_md_params");
    if (dctx->md == NULL)
        return 0;
    return 0;
    return EVP_MD_CTX_set_params(dctx->mdctx, params);
}

static const OSSL_PARAM *provBign_settable_ctx_md_params(void *vctx)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("19-bign-sign settable_ctx_md_params");
    if (dctx->md == NULL)
        return 0;

    return EVP_MD_settable_ctx_params(dctx->md);
}

/* DigestSign/DigestVerify wrappers */

static int
provBign_signverify_init(bign_pkey_ctx *ctx, void *key,
                         OSSL_FUNC_signature_set_ctx_params_fn *set_ctx_params,
                         const OSSL_PARAM params[], int operation,
                         const char *desc)
{
    printf("1111-signverify_init ctx %p\n", ctx);
    if (!ctx)
        return 0;

    if (key == NULL && ctx->key == NULL)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_NO_KEY_SET);
        return 0;
    }
    printf("1111-signverify_init key %p\n", key);

    if (key != NULL)
    {
        blobClose(ctx->key);
        printf("1111-signverify_init ctx %p\n", ctx);
        printf("1111-signverify_init ctx->key %p\n", ctx->key);
        /// ctx->key = key; SEGFAULT here

        ctx->key = (bign_key *)key;
        // return 0;
    }

    // ctx->operation = operation;

    if (!set_ctx_params(ctx, params))
        return 0;
    return 1;
}

static int provBign_digest_signverify_init(void *vctx, const char *mdname,
                                           void *key, const OSSL_PARAM params[],
                                           int operation, const char *desc)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    int md_size;

    printf("113-bign-sign digest_signverify_init %s\n", mdname);

    if (!provBign_signverify_init(vctx, key, provBign_set_ctx_params, params,
                                  operation, desc))
        return 0;
    printf("113-bign-sign digest_signverify_init %p\n", mdname);

    //     if (mdname != NULL
    //         /* was ecdsa_setup_md already called in ecdsa_signverify_init()? */
    //         && (mdname[0] == '\0' || OPENSSL_strcasecmp(ctx->mdname, mdname) != 0)
    //         && !ecdsa_setup_md(ctx, mdname, NULL, desc))
    //         return 0;

    //     ctx->flag_allow_md = 0;

    dctx->md = EVP_MD_fetch(NULL, mdname, NULL);
    if (dctx->md == NULL)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "%s could not be fetched", mdname);
        return 0;
    }
    md_size = EVP_MD_get_size(dctx->md);
    if (md_size <= 0)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "%s has invalid md size %d", mdname, md_size);
        goto error;
    }
    printf("113-bign-sign digest_signverify_init %d\n", md_size);
    if (dctx->mdctx == NULL)
    {
        dctx->mdctx = EVP_MD_CTX_new();
        if (dctx->mdctx == NULL)
            goto error;
    }

    if (!EVP_DigestInit_ex2(dctx->mdctx, dctx->md, params))
        goto error;
    printf("113-bign-sign digest_signverify_init %d\n", md_size);
    return 1;
error:
    if (dctx->mdctx != NULL)
        EVP_MD_CTX_free(dctx->mdctx);
    dctx->mdctx = NULL;
    return 0;
}

static int provBign_digest_sign_init(void *vctx, const char *mdname, void *key,
                                     const OSSL_PARAM params[])
{
    bign_key *k = (bign_key *)key;
    if (!k)
        return 0;
    printf("113-bign-sign digest_sign_init\n");

    printf("113-bign-sign digest_sign_init flags %d\n", k->flags);
    printf("113-bign-sign digest_sign_init l %lu\n", k->params->l);
    return provBign_digest_signverify_init(vctx, mdname, key, params,
                                           EVP_PKEY_OP_SIGN,
                                           "BIGN Digest Sign Init");
}

static int provBign_signverify_message_update(void *vctx,
                                              const unsigned char *data,
                                              size_t datalen)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("113-bign-sign message_update\n");

    if (dctx == NULL)
        return 0;

    return 1;//EVP_DigestUpdate(dctx->mdctx, data, datalen);
}

static int provBign_digest_signverify_update(void *vctx, const unsigned char *data,
                                             size_t datalen)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;

    printf("115-bign-sign digest_signverify_update\n");
    if (dctx == NULL || dctx->mdctx == NULL)
        return 0;
    printf("115-bign-sign digest_signverify_update 2\n");
    return provBign_signverify_message_update(vctx, data, datalen);
}

static int prvBign_pkey_sign(bign_pkey_ctx *dctx, octet *sig, size_t *siglen,
                             const octet *tbs, size_t tbslen)
{
    bign_key *key;
    const ASN1_OBJECT *obj;
    octet *der;
    size_t der_len;
    int ret;
    // разобрать указатели
    ASSERT(memIsValid(dctx, sizeof(bign_pkey_ctx)));
    ASSERT(dctx->key);
    key = dctx->key;
    ASSERT(memIsValid(key, sizeof(bign_key)));
    // подготовить возврат подписи
    if (!sig)
    {
        *siglen = key->params->l / 8 * 3;
        return 1;
    }
    else if (*siglen < key->params->l / 8 * 3)
        return 0;
    *siglen = key->params->l / 8 * 3;
    // установить флаги подписи
    key->flags = dctx->flags;
    // проанализировать алгоритм хэширования
    // и получить суффикс DER-кодировки oid в [obj->len]obj->data
    if (dctx->md == 0 ||
        EVP_MD_size(dctx->md) != (int)key->params->l / 4 ||
        EVP_MD_size(dctx->md) != (int)tbslen)
        return 0;
    if ((obj = OBJ_nid2obj(EVP_MD_type(dctx->md))) == 0)
        return 0;
    // построить полный DER-код
    der_len = derEnc(0, 6, OBJ_get0_data(obj), OBJ_length(obj));
    if (der_len == SIZE_MAX)
        return 0;
    der = (octet *)blobCreate(der_len);
    if (!der)
        return 0;
    derEnc(der, 6, OBJ_get0_data(obj), OBJ_length(obj));
    // подписать
    if ((key->flags & EVP_BIGN_PKEY_SIG_DETERMINISTIC) || !rngIsValid())
        ret = bignSign2(sig, key->params, der, der_len, tbs,
                        key->privkey, 0, 0) == ERR_OK;
    else
        ret = bignSign(sig, key->params, der, der_len, tbs,
                       key->privkey, rngStepR, 0) == ERR_OK;
    // завершить
    blobClose(der);
    return ret;
}

int provBign_digest_sign_final(void *vctx, unsigned char *sig, size_t *siglen,
                               size_t sigsize)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    int ok = 1;

    if (dctx == NULL)
        return 0;

    // ok = ecdsa_sign_message_final(ctx, sig, siglen, sigsize);

    // ctx->flag_allow_md = 1;
    printf("115-bign-sign digest_sign_final\n");
    printf("115-bign-sign sig %p bytes\n", sig);
    printf("115-bign-sign siglen %lu bytes\n", *siglen);
    printf("115-bign-sign sigsize %lu bytes\n", sigsize);
    // подготовить возврат подписи
    if (!sig)
    {
        *siglen = dctx->key->params->l / 8 * 3;
        return 1;
    }
    else if (*siglen < dctx->key->params->l / 8 * 3)
        return 0;
    *siglen = dctx->key->params->l / 8 * 3;
    if (!EVP_DigestFinal_ex(dctx->mdctx, digest, &dlen))
        return 0;
    printf("115-bign-sign digest %u bytes\n", dlen);
    ok = prvBign_pkey_sign(dctx, sig, siglen, digest, dlen);
    printf("115-bign-sign result %d \n", ok);
    return ok;
}

static int provBign_digest_verify_init(void *vctx, const char *mdname, void *key,
                                       const OSSL_PARAM params[])
{
    return provBign_digest_signverify_init(vctx, mdname, key, params,
                                           EVP_PKEY_OP_VERIFY,
                                           "ECDSA Digest Verify Init");
}

int provBign_digest_verify_final(void *vctx, const unsigned char *sig,
                                 size_t siglen)
{
    // PROV_ECDSA_CTX *ctx = (PROV_ECDSA_CTX *)vctx;
    int ok = 0;

    // if (!ossl_prov_is_running() || ctx == NULL || ctx->mdctx == NULL)
    //     return 0;

    // /* Sigalg implementations shouldn't do digest_verify */
    // if (ctx->flag_sigalg)
    //     return 0;

    // if (ecdsa_verify_set_sig(ctx, sig, siglen))
    //     ok = ecdsa_verify_message_final(ctx);

    // ctx->flag_allow_md = 1;

    return ok;
}

int provBign_sign_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("110-bign-sign sign init");
    return provBign_signverify_init(dctx, provkey, provBign_set_ctx_params, params,
                                    EVP_PKEY_OP_SIGN, "BIGN Sign Init");
}
int provBign_verify_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    return provBign_sign_init(vctx, provkey, params);
}

int provBign_sign(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                  const unsigned char *tbs, size_t tbslen)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    // EVP_MD_CTX *md_ctx = ctx->md_ctx;
    const EVP_MD *md = dctx->md;
    printf("112-bign-sign sign");

    if (dctx->key == NULL || sig == NULL || siglen == NULL || tbs == NULL)
    {
        return 0;
    }

    if (md == NULL)
    {
        return 0; /* Digest not supported */
    }

    // if (EVP_DigestSignInit(md_ctx, NULL, md, NULL, ctx->key) <= 0) {
    //     return 0;
    // }

    // if (EVP_DigestSignUpdate(md_ctx, tbs, tbslen) <= 0) {
    //     return 0;
    // }

    // if (EVP_DigestSignFinal(md_ctx, sig, siglen) <= 0) {
    //     return 0;
    // }

    if (*siglen > sigsize)
    {
        return 0; /* Output buffer too small */
    }

    return 1;
}

/* Perform verification */
int provBign_verify(void *vctx, const unsigned char *sig, size_t siglen,
                    const unsigned char *tbs, size_t tbslen)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    // EVP_MD_CTX *md_ctx = ctx->md_ctx;
    const EVP_MD *md = dctx->md;

    if (dctx->key == NULL || sig == NULL || tbs == NULL)
    {
        return 0;
    }

    if (md == NULL)
    {
        return 0; /* Digest not supported */
    }

    // if (EVP_DigestVerifyInit(md_ctx, NULL, md, NULL, ctx->key) <= 0) {
    //     return 0;
    // }

    // if (EVP_DigestVerifyUpdate(md_ctx, tbs, tbslen) <= 0) {
    //     return 0;
    // }

    // if (EVP_DigestVerifyFinal(md_ctx, sig, siglen) <= 0) {
    //     return 0; /* Signature verification failed */
    // }

    return 1;
}
/*
*******************************************************************************
Таблица функций ЭЦП bign
*******************************************************************************
*/
const OSSL_DISPATCH bign_signature_functions[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))provBign_newctx},
    {OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))provBign_freectx},
    {OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))provBign_dupctx},
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,
     (void (*)(void))provBign_get_ctx_params},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
     (void (*)(void))provBign_gettable_ctx_params},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
     (void (*)(void))provBign_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
     (void (*)(void))provBign_settable_ctx_params},
    {OSSL_FUNC_SIGNATURE_GET_CTX_MD_PARAMS,
     (void (*)(void))provBign_get_ctx_md_params},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_MD_PARAMS,
     (void (*)(void))provBign_gettable_ctx_md_params},
    {OSSL_FUNC_SIGNATURE_SET_CTX_MD_PARAMS,
     (void (*)(void))provBign_set_ctx_md_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_MD_PARAMS,
     (void (*)(void))provBign_settable_ctx_md_params},
    {OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))provBign_sign_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))provBign_verify_init},
    {OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))provBign_sign},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))provBign_verify},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
     (void (*)(void))provBign_digest_sign_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
     (void (*)(void))provBign_digest_signverify_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
     (void (*)(void))provBign_digest_sign_final},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
     (void (*)(void))provBign_digest_verify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
     (void (*)(void))provBign_digest_signverify_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
     (void (*)(void))provBign_digest_verify_final},
    {0, NULL}};

#endif // OPENSSL_VERSION_MAJOR >= 3
