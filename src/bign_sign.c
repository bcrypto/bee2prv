/*
*******************************************************************************
\file bign_sign.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign signature for Bee2prv provider
\created 2025.08.08
\version 2025.08.19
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
#include <openssl/core_names.h>
#include <openssl/obj_mac.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "bee2/core/blob.h"
#include "bee2/core/der.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/str.h"
#include "bee2/core/util.h"

#include "bee2prv/bee2prv.h"

# define MAX_ALGORITHM_ID_SIZE  256 /* AlgorithmIdentifier DER */

typedef struct bign_pkey_ctx
{
	EVP_MD* md;	        /*< алгоритм хэширования для ЭЦП */
    bign_key* key;      /*< ключ */
    EVP_MD_CTX *mdctx;  /*< контекст хэширования */
    unsigned char aid_buf[MAX_ALGORITHM_ID_SIZE];
    size_t  aid_len;
} bign_pkey_ctx;


static void prvBign_freectx(void *vctx)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    if (dctx)
    {
        ASSERT(memIsValid(dctx, sizeof(bign_pkey_ctx)));
        if (dctx->mdctx)
            EVP_MD_CTX_free(dctx->mdctx);
        EVP_MD_free(dctx->md);
        blobClose(dctx->key);
        blobClose(dctx);
    }
}

static void *prvBign_newctx(void *provctx, const char *propquery)
{
    // создать контекст
	bign_pkey_ctx *dctx = (bign_pkey_ctx*)blobCreate(sizeof(bign_pkey_ctx));
    if (!dctx)
        return 0;
    // инициализировать поля
    memSetZero(dctx, sizeof(bign_pkey_ctx));
    return dctx;
}

static void *prvBign_dupctx(void *vctx)
{
    bign_pkey_ctx* sctx = (bign_pkey_ctx*) vctx;
    bign_pkey_ctx* dctx = (bign_pkey_ctx*)blobCreate(sizeof(bign_pkey_ctx));
    ASSERT(memIsValid(sctx, sizeof(bign_pkey_ctx)));
	ASSERT(memIsValid(dctx, sizeof(bign_pkey_ctx)));
    if (!dctx)
        goto err;
	// переписать поля
    *dctx = *sctx;
    dctx->mdctx = NULL;
    if (sctx->md != NULL && !EVP_MD_up_ref(sctx->md))
    {
        dctx->md = NULL;
        goto err;
    }
    if (sctx->mdctx != NULL) {
        dctx->mdctx = EVP_MD_CTX_new();
        if (dctx->mdctx == NULL
            || !EVP_MD_CTX_copy_ex(dctx->mdctx, sctx->mdctx))
            goto err;
    }
    if (sctx->key)
	{
		dctx->key = blobCopy(0, sctx->key);
		if (!dctx->key)
			goto err;
	}
	else
		dctx->key = 0;
    return dctx;
 err:
    if (dctx->mdctx)
        EVP_MD_CTX_free(dctx->mdctx);
    EVP_MD_free(dctx->md);
    blobClose(dctx);
    return NULL;
}

/* Обработка параметров */

void print_params(const OSSL_PARAM params[])
{
    int i = 0;
    int int_val;
    if (params)
    {
        while (params[i].key)
        {
            printf("Param %s: type %u : size %lu : value ", 
                params[i].key, params[i].data_type, params[i].data_size);
            switch (params[i].data_type)
            {
            case OSSL_PARAM_INTEGER:
                OSSL_PARAM_get_int(&params[i], &int_val);
                printf("%d \n", int_val);
                break;
            case OSSL_PARAM_UTF8_STRING:
                printf("%.*s \n", 
                    (int)params[i].data_size, (char *)params[i].data);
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

static const OSSL_PARAM ctx_params[] = 
{
	OSSL_PARAM_utf8_string("sig", NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

/* mdname == NULL: хэш ключа по умолчанию */
static int prvBign_set_md(bign_pkey_ctx *ctx, const char *mdname)
{
    EVP_MD *md;
    int md_size;
    if (mdname == NULL)
        mdname = bign_default_md(ctx->key->params->l);
    if (mdname == NULL || (md = EVP_MD_fetch(NULL, mdname, NULL)) == NULL)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "%s could not be fetched", mdname);
        return 0;
    }
    md_size = EVP_MD_get_size(md);
    if (md_size != (int)ctx->key->params->l / 4)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "%s has invalid md size %d", mdname, md_size);
        EVP_MD_free(md);
        return 0;
    }
    EVP_MD_free(ctx->md);
    ctx->md = md;
    return 1;
}

static const OSSL_PARAM *prvBign_settable_ctx_params(
	void *vctx, void *provctx
) {
    return ctx_params;
}

static int prvBign_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    bign_pkey_ctx *ctx = (bign_pkey_ctx *)vctx;
	const OSSL_PARAM *p;
    if (ctx == NULL)
        return 0;

    p = OSSL_PARAM_locate_const(params, "sig");
    if (p != NULL) {
        if (strEq(p->data, "deterministic") && ctx->key)
			ctx->key->flags |= EVP_BIGN_PKEY_SIG_DETERMINISTIC;
    }
    // EVP_PKEY_CTX_set_signature_md()
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL && (ctx->key == NULL ||
        p->data_type != OSSL_PARAM_UTF8_STRING ||
        !prvBign_set_md(ctx, p->data)))
        return 0;
    return 1;
}

static const OSSL_PARAM *prvBign_gettable_ctx_params(void *vctx) {
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("algorithm-id", NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

static int prvBign_get_ctx_params(void *vctx, OSSL_PARAM *params)
{
    bign_pkey_ctx *ctx = (bign_pkey_ctx *)vctx;
    OSSL_PARAM *p;
    if (ctx == NULL)
        return 0;

    p = OSSL_PARAM_locate(params, "algorithm-id");
    if (p != NULL
        && !OSSL_PARAM_set_octet_string(
            p, ctx->aid_len == 0 ? NULL : ctx->aid_buf, ctx->aid_len))
        return 0;
    return 1;
}

/* Sign/Verify wrappers */

int bign_get_aid(unsigned char* oidbuf, const char *alg_name) {
   X509_ALGOR *algor = X509_ALGOR_new();
   int aidlen = 0;
   unsigned char* p = oidbuf;

   X509_ALGOR_set0(algor, OBJ_txt2obj(alg_name, 0), V_ASN1_UNDEF, NULL);

   aidlen = i2d_X509_ALGOR(algor, &p);
   X509_ALGOR_free(algor);
   return(aidlen);
}

static int prvBign_signverify_init(
    void *vctx, void *key, const OSSL_PARAM params[]
) {
    bign_pkey_ctx *ctx = (bign_pkey_ctx *) vctx;
    size_t l;
    if (!ctx)
        return 0;

    if (key == NULL && ctx->key == NULL)
    {
        ERR_raise(ERR_LIB_PROV, PROV_R_NO_KEY_SET);
        return 0;
    }

    if (key != NULL)
    {
        blobClose(ctx->key);
		// копируем ключ, т.к. в наших объектах нет подсчета ссылок
        ctx->key = blobCopy(0, key);
    }

    if (!prvBign_set_md(ctx, NULL) || !prvBign_set_ctx_params(ctx, params))
        return 0;
    l = ctx->key->params->l;
    ctx->aid_len = bign_get_aid(ctx->aid_buf, bign_alg_id(l));
    return 1;
}

static int prvBign_sign(void *vctx, octet *sig, size_t *siglen,
                        size_t sigsize, const octet *tbs, size_t tbslen)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx*) vctx;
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
    else if (sigsize < key->params->l / 8 * 3)
        return 0;
    *siglen = key->params->l / 8 * 3;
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


static int prvBign_verify(void *vctx, const octet* sig, 
	size_t siglen, const octet* tbs, size_t tbslen)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
	bign_key* key;
	const ASN1_OBJECT* obj;
	octet* der;
	size_t der_len;
	int ret;
	// разобрать указатели
	ASSERT(memIsValid(dctx, sizeof(bign_pkey_ctx)));
	key = dctx->key;
	ASSERT(memIsValid(dctx, sizeof(bign_key)));
	// проверить длину подписи
	if (siglen != key->params->l / 8 * 3)
		return 0;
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
	der = (octet*)blobCreate(der_len);
	if (!der)
		return 0;
	derEnc(der, 6, OBJ_get0_data(obj), OBJ_length(obj));
	// проверить подпись
	ret = bignVerify(key->params, der, der_len, tbs, sig, 
		key->pubkey) == ERR_OK;
	// завершить
	blobClose(der);
	return ret;
}

/* DigestSign/DigestVerify wrappers */

static int prvBign_digest_signverify_init(
    void *vctx, const char *mdname, void *key, const OSSL_PARAM params[]
) {
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    if (!prvBign_signverify_init(vctx, key, params) ||
        (mdname != NULL && !prvBign_set_md(dctx, mdname)))
        return 0;
    if (dctx->mdctx == NULL)
    {
        dctx->mdctx = EVP_MD_CTX_new();
        if (dctx->mdctx == NULL)
            goto error;
    }

    if (!EVP_DigestInit_ex2(dctx->mdctx, dctx->md, params))
        goto error;
    return 1;
error:
    if (dctx->mdctx != NULL)
        EVP_MD_CTX_free(dctx->mdctx);
    dctx->mdctx = NULL;
    return 0;
}

static int prvBign_digest_signverify_update(
	void *vctx, const unsigned char *data, size_t datalen
) {
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    if (dctx == NULL || dctx->mdctx == NULL)
        return 0;
    return EVP_DigestUpdate(dctx->mdctx, data, datalen);
}

static int prvBign_digest_sign_final(
    void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize
) {
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (dctx == NULL || dctx->mdctx == NULL)
        return 0;
    // подготовить возврат подписи
    *siglen = dctx->key->params->l / 8 * 3;
    if (!sig)
        return 1;
    if (!EVP_DigestFinal_ex(dctx->mdctx, digest, &dlen))
        return 0;
    return prvBign_sign(vctx, sig, siglen, sigsize, digest, dlen);
}

static int prvBign_digest_verify_final(
    void *vctx, const unsigned char *sig, size_t siglen
) {
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (dctx == NULL || dctx->mdctx == NULL)
        return 0;
    // подготовить возврат подписи
    if (!EVP_DigestFinal_ex(dctx->mdctx, digest, &dlen))
        return 0;
    return prvBign_verify(dctx, sig, siglen, digest, dlen);
}

/*
*******************************************************************************
Таблица функций ЭЦП bign
*******************************************************************************
*/
const OSSL_DISPATCH bign_signature_functions[] = {
	{OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))prvBign_newctx},
    {OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))prvBign_freectx},
    {OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))prvBign_dupctx}, 
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
        (void (*)(void))prvBign_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
        (void (*)(void))prvBign_settable_ctx_params},
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, 
        (void (*)(void))prvBign_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,
        (void (*)(void))prvBign_gettable_ctx_params },
    {OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))prvBign_signverify_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))prvBign_signverify_init},
    {OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))prvBign_sign},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))prvBign_verify},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
        (void (*)(void))prvBign_digest_signverify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
        (void (*)(void))prvBign_digest_signverify_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
        (void (*)(void))prvBign_digest_sign_final},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
        (void (*)(void))prvBign_digest_signverify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
        (void (*)(void))prvBign_digest_signverify_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
        (void (*)(void))prvBign_digest_verify_final},
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3
