/*
*******************************************************************************
\file bash_md.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bash hashing algorithm (bash) for Bee2prv provider
\created 2025.07.02
\version 2025.12.02
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3
#include <openssl/evp.h>
#include <openssl/params.h>
#include "bee2/core/blob.h"
#include "bee2/crypto/bash.h"
#include "bee2prv/bee2prv.h"


typedef struct bash_ctx
{	
	void* state;		/* внутреннее состояние */	
	size_t md_len;		/* длина хэш-значения */	
} bash_ctx;

/*
*******************************************************************************
Алгоритмы bash
*******************************************************************************
*/
static void* prvBash_newctx(size_t md_len) 
{
    blob_t blob = blobCreate(sizeof(bash_ctx)+bashHash_keep());
	bash_ctx* ctx = (bash_ctx*) blob;
	ctx->state = (void*) blob + sizeof(bash_ctx);
	ctx->md_len = md_len;
	return ctx;
}

static int prvBash_init(void *vctx) 
{
	bash_ctx* ctx = (bash_ctx*) vctx;
    if (ctx == NULL) 
		return 0;
	bashHashStart(ctx->state, ctx->md_len * 4);
    return 1;
}

static int prvBash_update(
	void *vctx, const unsigned char *data, size_t datalen
) {
	bash_ctx* ctx = (bash_ctx*) vctx;
    if (ctx == NULL) 
		return 0;
	bashHashStepH(data, datalen, ctx->state);
    return 1;
}

static int prvBash_final(
	void *vctx, unsigned char *out, size_t *outlen, size_t outsize
) {
	bash_ctx* ctx = (bash_ctx*) vctx;
    if (ctx == NULL) 
		return 0;
    if (outsize < ctx->md_len) return 0;  
	bashHashStepG(out, ctx->md_len, ctx->state);
    *outlen = ctx->md_len;
    return 1;
}

static void prvBash_free(void *vctx) 
{
	blob_t blob = (blob_t) vctx;
    blobClose(blob);
}

static void *prvBash_dupctx(void *vctx) 
{
	blob_t blob = blobCopy(0, vctx);
    bash_ctx* ctx = (bash_ctx*) blob;
	ctx->state = (void*) blob + sizeof(bash_ctx);
    return (void*)blob;
}

/*
*******************************************************************************
Алгоритм bash256
*******************************************************************************
*/
static void* prvBash256_newctx(void *provctx) 
{
    return prvBash_newctx(32);
}

static int prvBash256_get_params(OSSL_PARAM params[]) 
{
    return md_get_params(params, 128, 32, EVP_MD_FLAG_DIGALGID_NULL);
}

/*
*******************************************************************************
Алгоритм bash384
*******************************************************************************
*/
static void* prvBash384_newctx(void *provctx) 
{
	return prvBash_newctx(48);
}

static int prvBash384_get_params(OSSL_PARAM params[]) 
{
    return md_get_params(params, 96, 48, EVP_MD_FLAG_DIGALGID_NULL);
}

/*
*******************************************************************************
Алгоритм bash512
*******************************************************************************
*/
static void* prvBash512_newctx(void *provctx) 
{
    return prvBash_newctx(64);
}

static int prvBash512_get_params(OSSL_PARAM params[]) 
{
    return md_get_params(params, 64, 64, EVP_MD_FLAG_DIGALGID_NULL);
}

/*
*******************************************************************************
Таблицы функций алгоритмов bash
*******************************************************************************
*/
const OSSL_DISPATCH prvBash256_functions[] = 
{
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))prvBash256_newctx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))prvBash_init },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))prvBash_update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))prvBash_final },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))prvBash_free },
    { OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))prvBash_dupctx },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))md_gettable_params },
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))prvBash256_get_params },
    { 0, NULL }
};

const OSSL_DISPATCH prvBash384_functions[] = 
{
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))prvBash384_newctx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))prvBash_init },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))prvBash_update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))prvBash_final },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))prvBash_free },
    { OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))prvBash_dupctx },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))md_gettable_params },
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))prvBash384_get_params },
    { 0, NULL }
};

const OSSL_DISPATCH prvBash512_functions[] = 
{
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))prvBash512_newctx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))prvBash_init },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))prvBash_update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))prvBash_final },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))prvBash_free },
    { OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))prvBash_dupctx },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))md_gettable_params },
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))prvBash512_get_params },
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3
