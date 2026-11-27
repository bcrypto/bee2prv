/*
*******************************************************************************
\file bash_cipher.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bash ciphers for Bee2prv provider
\created 2025.08.06
\version 2026.10.22
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/proverr.h>

#include "bee2/core/blob.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/str.h"
#include "bee2/core/util.h"
#include "bee2/crypto/bash.h"

#include "bee2prv/bee2prv.h"

/*
*******************************************************************************
Алгоритм bash_prg_ae
*******************************************************************************
*/

#define FLAGS_bash_prg_ae ( EVP_CIPH_FLAG_AEAD_CIPHER |\
	EVP_CIPH_CTRL_INIT | EVP_CIPH_ALWAYS_CALL_INIT | EVP_CIPH_RAND_KEY |\
	EVP_CIPH_FLAG_CUSTOM_CIPHER | EVP_CIPH_CUSTOM_COPY | EVP_CIPH_CUSTOM_IV |\
	EVP_CIPH_FLAG_DEFAULT_ASN1)

typedef struct bash_prg_ctx
{
    int encrypt;            /* 1 = encryption, 0 = decryption */
	size_t keylen;			/*< длина ключа и имитовставки */ 
	size_t l;			    /*< уровень стойкости */ 
    size_t d;			    /*< емкость */ 
	octet block[32];		/*< блок данных (ловим имитовставку) */
	octet iv[32];		    /*< блок данных для проверки имитовставки */
	size_t block_len;		/*< длина блока */
	enum { BASH_READY, BASH_ABSORBING_AAD, BASH_PROCESSING_PAYLOAD } operation;
	int key_set;			/*< ключ установлен? */
	octet key[60];			/*< ключ */
	size_t key_len;			/*< длина ключа */
	octet ann[60];			/*< анонс (синхропосылка) */
	size_t ann_len;			/*< длина анонса */
	octet state[];			/*< состояние bashPrg */
} bash_prg_ctx;

/* Повторная инициализация без ключа перезапускает автомат на прежнем ключе
с новым анонсом (у bashPrg нет Refresh, поэтому ключ хранится в контексте) */
static int prvBashPrgAE_init(bash_prg_ctx *ctx, const unsigned char *key,
	size_t keylen, const unsigned char *iv, size_t ivlen, int encrypt
) {
	if (iv && ivlen > sizeof(ctx->ann))
		return 0;
	if (keylen > sizeof(ctx->key))
		keylen = sizeof(ctx->key);
	if (key)
	{
		memCopy(ctx->key, key, keylen);
		ctx->key_len = keylen;
		ctx->key_set = 1;
	}
	if (iv)
	{
		memCopy(ctx->ann, iv, ivlen);
		ctx->ann_len = ivlen;
	}
	if (ctx->key_set && (key || iv))
	{
		bashPrgStart(ctx->state, ctx->l, ctx->d, ctx->ann, ctx->ann_len,
			ctx->key, ctx->key_len);
		ctx->operation = BASH_READY;
	}
	ctx->block_len = 0;
	ctx->encrypt = encrypt;
	return 1;
}


static int prvBashPrgAE_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBashPrgAE_init((bash_prg_ctx *)vctx, key, keylen, iv, ivlen,
		1);
}

/* Initialize the cipher context for decryption */
static int prvBashPrgAE_decrypt_init(
    void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBashPrgAE_init((bash_prg_ctx *)vctx, key, keylen, iv, ivlen,
		0);
}

static void bash_start_payload(bash_prg_ctx *ctx)
{
    if (ctx->operation != BASH_PROCESSING_PAYLOAD)
    {
        if (ctx->encrypt)
            bashPrgEncrStart(ctx->state);
        else
            bashPrgDecrStart(ctx->state);
        ctx->operation = BASH_PROCESSING_PAYLOAD;
    }
}

static int prvBashPrgAE_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    bash_prg_ctx *ctx = (bash_prg_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
	if (!ctx->key_set)
        return 0;
    if (!out)
    {
        if (ctx->operation == BASH_PROCESSING_PAYLOAD)
            return 0;
        if (ctx->operation == BASH_READY)
        {
            bashPrgAbsorbStart(ctx->state);
            ctx->operation = BASH_ABSORBING_AAD;
        }
        bashPrgAbsorbStep(in, inlen, ctx->state);
        *outlen = 0;
        return 1;
    }
    bash_start_payload(ctx);
    // установить защиту
	if (ctx->encrypt)
	{
		// обработать критические данные
		memMove(out, in, inlen);
		bashPrgEncrStep(out, inlen, ctx->state);
		*outlen = inlen;
	}
	// снять защиту
	else
	{
		*outlen = 0;
		// есть что обрабатывать?
		if (ctx->block_len + inlen > ctx->keylen)
		{
			// сколько всего обработать октетов
			size_t l = ctx->block_len + inlen - ctx->keylen;
			// сколько обработать октетов block
			size_t lb = MIN2(ctx->block_len, l);
			// обработать октеты block
			memCopy(out, ctx->block, lb);
			bashPrgDecrStep(out, lb, ctx->state);
			out += lb, *outlen += lb;
			// обработать октеты in
			memMove(out, in, l - lb);
            bashPrgDecrStep(out, l - lb, ctx->state);
			*outlen += l - lb;
			// обновить block
			if (lb < ctx->block_len)
			{
				memMove(ctx->block, ctx->block + lb,
					ctx->block_len - lb);
				memCopy(ctx->block + lb, in, ctx->keylen - ctx->block_len + lb);
			}
			else
				memCopy(ctx->block, in + inlen - ctx->keylen, ctx->keylen);
			ctx->block_len = ctx->keylen;
		}
		// обрабатывать нечего, просто расширить блок
		else
		{
			memCopy(ctx->block + ctx->block_len, in, inlen);
			ctx->block_len += inlen;
		}
	}
    return 1;
}

static int prvBashPrgAE_final(
	void *vctx, unsigned char *out, size_t *outlen, size_t outsize
) {
    bash_prg_ctx *ctx = (bash_prg_ctx *)vctx;
    if (ctx == NULL || !ctx->key_set)
		return 0;
    bash_start_payload(ctx);
    if (ctx->encrypt)
    {
        // вычислить и отправить имитовставку
        bashPrgSqueeze(out, ctx->keylen, ctx->state);
        *outlen = ctx->keylen;
        return 1;
    }
    // проверить имитовставку
    *outlen = 0;
	if (ctx->block_len == ctx->keylen) 
    {
        bashPrgSqueeze(ctx->iv, ctx->keylen, ctx->state);
        return memEq(ctx->iv, ctx->block, ctx->keylen);
    } else
        return 0;
    return 1;
}

static void prvBashPrgAE_freectx(void *vctx) 
{
	blob_t blob = (blob_t) vctx;
    blobClose(blob);
}

int prvBashPrgAE_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
	bash_prg_ctx *ctx = (bash_prg_ctx *)vctx;
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, "ivlen");
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->ann_len)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
        return 0;
    }
    p = OSSL_PARAM_locate(params, "keylen");
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->keylen)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
        return 0;
    }
    return 1;
}

static const OSSL_PARAM *bash_settable(void *ctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t("ivlen", NULL),
        OSSL_PARAM_size_t("keylen", NULL),
        OSSL_PARAM_END
    };
    return params;
}

static int bash_set_params(void *vctx, const OSSL_PARAM params[])
{
    bash_prg_ctx *ctx = vctx;
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, "keylen");
    size_t len;
    if (p && (!OSSL_PARAM_get_size_t(p, &len) || len != ctx->keylen))
        return 0;
    p = OSSL_PARAM_locate_const(params, "ivlen");
    if (p) {
        if (!OSSL_PARAM_get_size_t(p, &len) || len > sizeof(ctx->ann) || len % 4)
            return 0;
        ctx->ann_len = len;
    }
    return 1;
}

static void *bash_dupctx(void *ctx)
{
    return blobCopy(0, ctx);
}

#define BASH_PRG_AE_NEWCTX(ll, dd) \
static void *prvBashPrgAE## ll ## dd ##_newctx(void *provctx) \
{ \
	bash_prg_ctx* ctx = blobCreate(sizeof(bash_prg_ctx) + bashPrg_keep()); \
	memSetZero(ctx, sizeof(bash_prg_ctx) + bashPrg_keep()); \
    ctx->l = ll; \
    ctx->d = dd; \
	ctx->ann_len = ctx->keylen = ctx->l / 8; \
    return (void*)ctx; \
}

#define DISPATCH_BASH_CIPHER(l, d) \
const OSSL_DISPATCH prvBashPrgAE## l ## d ##_functions[] = { \
    { OSSL_FUNC_CIPHER_NEWCTX, \
		(void (*)(void))prvBashPrgAE## l ## d ##_newctx }, \
    { OSSL_FUNC_CIPHER_DUPCTX, (void (*)(void))bash_dupctx }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (void (*)(void))bash_settable }, \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (void (*)(void))bash_set_params }, \
    { OSSL_FUNC_CIPHER_FREECTX, (void (*)(void))prvBashPrgAE_freectx }, \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, \
		(void (*)(void))prvBashPrgAE_encrypt_init }, \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, \
		(void (*)(void))prvBashPrgAE_decrypt_init }, \
    { OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))prvBashPrgAE_update }, \
    { OSSL_FUNC_CIPHER_FINAL, (void (*)(void))prvBashPrgAE_final }, \
    { OSSL_FUNC_CIPHER_GET_PARAMS, \
		(void (*)(void))prvBashPrgAE## l ##_get_params}, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, \
		(void (*)(void))cipher_gettable_params}, \
	{ OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, \
		(void (*)(void))cipher_gettable_ctx_params }, \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, \
		(void (*)(void))prvBashPrgAE_get_ctx_params }, \
    { 0, NULL } \
};
/*
*******************************************************************************
Алгоритм bash_prg_ae-1281
*******************************************************************************
*/
static int prvBashPrgAE128_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_bash_prg_ae, 16, 16, 16
	);
}

BASH_PRG_AE_NEWCTX(128, 1)
DISPATCH_BASH_CIPHER(128, 1)
/*
*******************************************************************************
Алгоритм bash_prg_ae-1282
*******************************************************************************
*/
BASH_PRG_AE_NEWCTX(128, 2)
DISPATCH_BASH_CIPHER(128, 2)
/*
*******************************************************************************
Алгоритм bash_prg_ae-1921
*******************************************************************************
*/
static int prvBashPrgAE192_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_bash_prg_ae, 16, 16, 16
	);
}

BASH_PRG_AE_NEWCTX(192, 1)
DISPATCH_BASH_CIPHER(192, 1)
/*
*******************************************************************************
Алгоритм bash_prg_ae-1922
*******************************************************************************
*/
BASH_PRG_AE_NEWCTX(192, 2)
DISPATCH_BASH_CIPHER(192, 2)
/*
*******************************************************************************
Алгоритм bash_prg_ae-2561
*******************************************************************************
*/
static int prvBashPrgAE256_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_bash_prg_ae, 32, 32, 32
	);
}

BASH_PRG_AE_NEWCTX(256, 1)
DISPATCH_BASH_CIPHER(256, 1)
/*
*******************************************************************************
Алгоритм bash_prg_ae-2562
*******************************************************************************
*/
BASH_PRG_AE_NEWCTX(256, 2)
DISPATCH_BASH_CIPHER(256, 2)

#endif // OPENSSL_VERSION_MAJOR >= 3
