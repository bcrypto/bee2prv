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
#include <openssl/obj_mac.h>
#include <openssl/evp.h>

#include "bee2/core/blob.h"
#include "bee2/core/der.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/str.h"
#include "bee2/core/util.h"

#include "bee2prv/bee2prv.h"

typedef struct bign_pkey_ctx
{
    int params_nid;		/*< идентификатор параметров */	
	int hash_nid;		/*< рекомендуемый хэш-алгоритм для ЭЦП */
	u8 flags;			/*< флаги */
	const EVP_MD* md;	/*< алгоритм хэширования для ЭЦП */
	blob_t kdf_ukm;		/*< данные для bake-kdf: ukm */
	int kdf_num;		/*< данные для bake-kdf: номер ключа */
    bign_key* key;
    EVP_MD_CTX *mdctx;
} bign_pkey_ctx;


static void provBign_freectx(void *vctx)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("10-bign-sign freectx\n");
    if (dctx)
    {
        ASSERT(memIsValid(dctx, sizeof(bign_pkey_ctx)));
        if (dctx->mdctx)
            EVP_MD_CTX_free(dctx->mdctx);
        blobClose(dctx->kdf_ukm);
        blobClose(dctx->key);
        blobClose(dctx);
    }
}

static void *provBign_newctx(void *provctx, const char *propquery)
{
    // создать контекст
	bign_pkey_ctx *dctx = (bign_pkey_ctx*)blobCreate(sizeof(bign_pkey_ctx));
    printf("11-bign-sign newctx\n");
    if (!dctx)
        return 0;
    // инициализировать поля
    memSetZero(dctx, sizeof(bign_pkey_ctx));
    return dctx;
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

static const OSSL_PARAM ctx_params[] = 
{
	OSSL_PARAM_utf8_string("sig", NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *provBign_settable_ctx_params(
	void *vctx, ossl_unused void *provctx
) {
    printf("14-bign-sign settable_ctx_params\n");
    return ctx_params;
}

static int provBign_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    bign_pkey_ctx *ctx = (bign_pkey_ctx *)vctx;
	const OSSL_PARAM *p;
    printf("15-bign-sign set_ctx_params\n");
    if (ctx == NULL)
        return 0;
    print_params(params);
	p = OSSL_PARAM_locate_const(params, "sig");
    if (p != NULL) {
        if (strEq(p->data, "deterministic") && ctx->key)
			ctx->key->flags |= EVP_BIGN_PKEY_SIG_DETERMINISTIC;
    }
	printf("ctx->key->flags %x\n", ctx->key->flags);
    return 1;
}

/* Sign/Verify wrappers */

static int prvBign_signverify_init(
    void *vctx, void *key, const OSSL_PARAM params[]
) {
    bign_pkey_ctx *ctx = (bign_pkey_ctx *) vctx;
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
		// копируем ключ, т.к. в наших объектах нет подсчета ссылок
        ctx->key = blobCopy(0, key);
    }

    if (!provBign_set_ctx_params(ctx, params))
        return 0;
    return 1;
}

static int prvBign_sign(void *vctx, octet *sig, size_t *siglen,
                             const octet *tbs, size_t tbslen)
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
    else if (*siglen < key->params->l / 8 * 3)
        return 0;
    *siglen = key->params->l / 8 * 3;
    // установить флаги подписи
    // key->flags = dctx->flags;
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
	printf("deterministic %x\n", key->flags & EVP_BIGN_PKEY_SIG_DETERMINISTIC);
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
	// установить флаги подписи
	//key->flags = dctx->flags;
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

static int provBign_digest_signverify_init(void *vctx, const char *mdname,
                                           void *key, const OSSL_PARAM params[])
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    int md_size;

    printf("113-bign-sign digest_signverify_init %s\n", mdname);

    if (!prvBign_signverify_init(vctx, key, params))
        return 0;
    printf("113-bign-sign digest_signverify_init %p\n", mdname);

    dctx->md = EVP_MD_fetch(NULL, mdname, NULL);
    if (dctx->md == NULL)
    {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "%s could not be fetched", mdname);
        return 0;
    }
    md_size = EVP_MD_get_size(dctx->md);
    if (md_size <= 0 || (md_size != (int)dctx->key->params->l / 4))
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

static int provBign_digest_signverify_update(
	void *vctx, const unsigned char *data, size_t datalen
) {
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    printf("115-bign-sign digest_signverify_update\n");
    if (dctx == NULL || dctx->mdctx == NULL)
        return 0;
    return EVP_DigestUpdate(dctx->mdctx, data, datalen);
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
    printf("115-bign-sign flags %d \n", dctx->key->flags);

    if (!EVP_DigestFinal_ex(dctx->mdctx, digest, &dlen))
        return 0;
    printf("115-bign-sign digest %u bytes\n", dlen);
    ok = prvBign_sign(vctx, sig, siglen, digest, dlen);
    printf("115-bign-sign result %d \n", ok);
    return ok;
}

int provBign_digest_verify_final(void *vctx, const unsigned char *sig,
                                 size_t siglen)
{
    bign_pkey_ctx *dctx = (bign_pkey_ctx *)vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    int ok = 1;

    if (dctx == NULL)
        return 0;

    // ctx->flag_allow_md = 1;
    printf("115-bign-vfy digest_vfy_final\n");
    printf("115-bign-vfy sig %p bytes\n", sig);
    printf("115-bign-vfy siglen %lu bytes\n", siglen);
    printf("115-bign-vfy flags %d \n", dctx->key->flags);
    // подготовить возврат подписи
    if (!EVP_DigestFinal_ex(dctx->mdctx, digest, &dlen))
        return 0;
    printf("115-bign-vfy digest %u bytes\n", dlen);
    ok = prvBign_verify(dctx, sig, siglen, digest, dlen);
    printf("115-bign-vfy result %d \n", ok);
    return ok;
}

/*
*******************************************************************************
Таблица функций ЭЦП bign
*******************************************************************************
*/
const OSSL_DISPATCH bign_signature_functions[] = {
	{OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))provBign_newctx},
    {OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))provBign_freectx},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
     (void (*)(void))provBign_set_ctx_params},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
     (void (*)(void))provBign_settable_ctx_params},
    {OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))prvBign_signverify_init},
    {OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))prvBign_signverify_init},
    {OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))prvBign_sign},
    {OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))prvBign_verify},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
     (void (*)(void))provBign_digest_signverify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
     (void (*)(void))provBign_digest_signverify_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
     (void (*)(void))provBign_digest_sign_final},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
     (void (*)(void))provBign_digest_signverify_init},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
     (void (*)(void))provBign_digest_signverify_update},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
     (void (*)(void))provBign_digest_verify_final},
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3
