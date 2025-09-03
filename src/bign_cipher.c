/*
*******************************************************************************
\file bign_cipher.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign asymmetric cipher for Bee2prv provider
\created 2025.08.13
\version 2025.08.13
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <openssl/err.h>
#include <openssl/proverr.h>
#include <openssl/core_object.h>
#include <openssl/params.h>

#include "bee2/core/blob.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/util.h"

#include "bee2prv/bee2prv.h"

# define MAX_ALGORITHM_ID_SIZE  256 /* AlgorithmIdentifier DER */
typedef struct bign_asym_ctx
{
    bign_key* key;      /*< ключ */
    unsigned char aid_buf[MAX_ALGORITHM_ID_SIZE];
    size_t  aid_len;
} bign_asym_ctx;


static void prvBign_freectx(void *vctx)
{
    bign_asym_ctx *dctx = (bign_asym_ctx *)vctx;
    printf("prvBign_freectx start\n");
    if (dctx)
    {
        ASSERT(memIsValid(dctx, sizeof(bign_asym_ctx)));
        blobClose(dctx->key);
        blobClose(dctx);
    }
}

static void *prvBign_newctx(void *provctx)
{
    // создать контекст
	bign_asym_ctx *dctx = (bign_asym_ctx*)blobCreate(sizeof(bign_asym_ctx));
    if (!dctx)
        return 0;
    // инициализировать поля
    memSetZero(dctx, sizeof(bign_asym_ctx));
    return dctx;
}

static int prvBign_init(void *vctx, void *key, const OSSL_PARAM params[])
{
    bign_asym_ctx *ctx = (bign_asym_ctx *) vctx;
    printf("prvBign_init start\n");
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

    //if (!prvBign_set_ctx_params(ctx, params))
    //    return 0;
    ctx->aid_len = bign_get_aid(ctx->aid_buf, "bign-keytransport");
    return 1;
}

static int prvBign_encrypt(
    void *vctx, unsigned char *out, size_t *outlen, size_t outsize,
    const unsigned char *in, size_t inlen
) {
    bign_asym_ctx *ctx = (bign_asym_ctx *) vctx;
    bign_key* key;
    int ret = 0;
    printf("prvBign_encrypt start\n");
	// разобрать указатели
    if (!ctx)
        return 0;
	key = ctx->key;
	ASSERT(memIsValid(key, sizeof(bign_key)));
	// контроль входных данных и генератора
	if (inlen < 16 || !outlen || !rngIsValid())
		return 0;
	// установить длину выходных данных
	*outlen = inlen + 16 + key->params->l / 4;
	if (!out) 
		return 1;
	// зашифровать (установить защиту)
	ret = bignKeyWrap(out, key->params, in, inlen, 0, key->pubkey, 
		rngStepR, 0) == ERR_OK;
    printf("prvBign_encrypt finish %d\n", ret);
    for(size_t i = 0; i < inlen; i++)
        printf("%02x", out[i]);
    printf("\n");
    return ret;
}

static int prvBign_decrypt(
    void *vctx, unsigned char *out, size_t *outlen, size_t outsize,
    const unsigned char *in, size_t inlen
) {
    bign_asym_ctx *ctx = (bign_asym_ctx *) vctx;
    bign_key* key;
	// разобрать указатели
    if (!ctx)
        return 0;
	key = ctx->key;
	ASSERT(memIsValid(key, sizeof(bign_key)));
	// контроль входных данных
	if (inlen < 16 + 16 + key->params->l / 4 || !outlen)
		return 0;
	// установить длину выходных данных
	*outlen = inlen - 16 - key->params->l / 4;
	if (!out)
		return 1;
	// расшифровать (снять защиту)
	return bignKeyUnwrap(out, key->params, in, inlen, 0, 
		key->privkey) == ERR_OK;
}

static const OSSL_PARAM *prvBign_gettable_ctx_params(void *vctx) {
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("algorithm-id", NULL, 0),
        OSSL_PARAM_octet_string("algorithm-id-params", NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

static int prvBign_get_ctx_params(void *vctx, OSSL_PARAM *params)
{
    bign_asym_ctx *ctx = (bign_asym_ctx *)vctx;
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

const OSSL_DISPATCH bign_cipher_functions[] = {
    { OSSL_FUNC_ASYM_CIPHER_NEWCTX, (void (*)(void))prvBign_newctx },
    { OSSL_FUNC_ASYM_CIPHER_FREECTX, (void (*)(void))prvBign_freectx },
    { OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT, (void (*)(void))prvBign_init},
    { OSSL_FUNC_ASYM_CIPHER_ENCRYPT, (void (*)(void))prvBign_encrypt },
    { OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT, (void (*)(void))prvBign_init},
    { OSSL_FUNC_ASYM_CIPHER_DECRYPT, (void (*)(void))prvBign_decrypt },
    { OSSL_FUNC_ASYM_CIPHER_GET_CTX_PARAMS, 
        (void (*)(void))prvBign_get_ctx_params },
    { OSSL_FUNC_ASYM_CIPHER_GETTABLE_CTX_PARAMS,
        (void (*)(void))prvBign_gettable_ctx_params },
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3