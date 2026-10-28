/*
*******************************************************************************
\file belt_cipher.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Belt ciphers for Bee2prv provider
\created 2025.08.04
\version 2026.10.22
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/proverr.h>

#include "bee2/core/blob.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/str.h"
#include "bee2/core/util.h"
#include "bee2/crypto/belt.h"

#include "bee2prv/bee2prv.h"

/*
*******************************************************************************
Общие функции для параметров симметричных шифров
*******************************************************************************
*/
static const OSSL_PARAM cipher_params[] = {
    OSSL_PARAM_uint("mode", NULL),
    OSSL_PARAM_size_t("keylen", NULL),
    OSSL_PARAM_size_t("ivlen", NULL),
    OSSL_PARAM_size_t("blocksize", NULL),
    OSSL_PARAM_int("aead", NULL),
    OSSL_PARAM_int("custom-iv", NULL),
    OSSL_PARAM_int("cts", NULL),
    OSSL_PARAM_int("tls-multi", NULL),
    OSSL_PARAM_int("has-randkey", NULL),
    OSSL_PARAM_END
};

const OSSL_PARAM* cipher_gettable_params(void *provctx)
{
    return cipher_params;
}

#define SET_INT_PARAM(name, value) \
    p = OSSL_PARAM_locate(params, name); \
	if (p != NULL && !OSSL_PARAM_set_int(p, (value))) { \
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER); \
        return 0; \
    }
#define SET_SIZE_PARAM(name, value) \
    p = OSSL_PARAM_locate(params, name); \
	if (p != NULL && !OSSL_PARAM_set_size_t(p, (value))) { \
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER); \
        return 0; \
    }

int cipher_get_params(
	OSSL_PARAM params[], unsigned int mode, uint64_t flags, 
	size_t keylen, size_t blocksize, size_t ivlen
) {
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, "mode");
    if (p != NULL && !OSSL_PARAM_set_uint(p, mode)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
        return 0;
    }
	SET_INT_PARAM("aead", (flags & EVP_CIPH_FLAG_AEAD_CIPHER) != 0)
	SET_INT_PARAM("custom-iv", (flags & EVP_CIPH_CUSTOM_IV) != 0)
	SET_INT_PARAM("cts", (flags & EVP_CIPH_FLAG_CTS) != 0)
	SET_INT_PARAM("tls-multi", (flags & EVP_CIPH_FLAG_TLS1_1_MULTIBLOCK) != 0)
	SET_INT_PARAM("has-randkey", (flags & EVP_CIPH_RAND_KEY) != 0)

	SET_SIZE_PARAM("keylen", keylen)
	SET_SIZE_PARAM("blocksize", blocksize)
	SET_SIZE_PARAM("ivlen", ivlen)
    return 1;
}

static const OSSL_PARAM cipher_ctx_params[] = 
{                 
    OSSL_PARAM_size_t("keylen", NULL),                         
    OSSL_PARAM_size_t("ivlen", NULL),                         
    OSSL_PARAM_uint("num", NULL),                              
    OSSL_PARAM_octet_string("iv", NULL, 0),                    
    OSSL_PARAM_octet_string("updated-iv", NULL, 0),
	OSSL_PARAM_octet_ptr("tls-mac",  NULL, 0),
    OSSL_PARAM_END                                                             
};

const OSSL_PARAM* cipher_gettable_ctx_params(void *ctx, void *provctx)      
{                                                                            
    return cipher_ctx_params;                            
}

/*
*******************************************************************************
Параметры belt-ecb и belt-kwp кодируются типом NULL (как в bee2evp).

Для этого поддерживается параметр OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS:
если он объявлен, то OpenSSL не применяет к шифру стандартные правила
кодирования параметров (синхропосылки) в AlgorithmIdentifier.
*******************************************************************************
*/

/* до OpenSSL 3.4 параметр назывался так */
#define ALGORITHM_ID_PARAMS_OLD "alg_id_param"

static const octet der_null[] = {0x05, 0x00};

static const OSSL_PARAM cipher_ctx_params_null[] = 
{                 
    OSSL_PARAM_size_t("keylen", NULL),                         
    OSSL_PARAM_size_t("ivlen", NULL),                         
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
    OSSL_PARAM_octet_string(ALGORITHM_ID_PARAMS_OLD, NULL, 0),
    OSSL_PARAM_END                                                             
};

static const OSSL_PARAM* cipher_gettable_ctx_params_null(
	void *ctx, void *provctx
) {
    return cipher_ctx_params_null;
}

static int cipher_get_params_null(OSSL_PARAM params[])
{
    OSSL_PARAM *p;
	if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS))
		&& !OSSL_PARAM_set_octet_string(p, der_null, sizeof(der_null)))
		return 0;
	if ((p = OSSL_PARAM_locate(params, ALGORITHM_ID_PARAMS_OLD))
		&& !OSSL_PARAM_set_octet_string(p, der_null, sizeof(der_null)))
		return 0;
	return 1;
}

/* параметры при декодировании AlgorithmIdentifier: принимаются любые */
static int cipher_set_params_null(void *vctx, const OSSL_PARAM params[])
{
	return 1;
}

/* belt не дополняет данные: допускается только padding = 0 */
static const OSSL_PARAM cipher_settable_ctx_params_list[] =
{
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM* cipher_settable_ctx_params(
	void *ctx, void *provctx
) {
    return cipher_settable_ctx_params_list;
}

static int cipher_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{ 
	unsigned int pad;	// ignore padding
	for (; params != NULL && params->key != NULL; params++)
		if (!strEq(params->key, OSSL_CIPHER_PARAM_PADDING) ||
			!OSSL_PARAM_get_uint(params, &pad))
			return 0;
	return 1;
}

#define PADDING_PARAMS_FUNCTIONS \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, \
		(void (*)(void))cipher_set_ctx_params }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, \
		(void (*)(void))cipher_settable_ctx_params },

#define NULL_PARAMS_FUNCTIONS \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, \
		(void (*)(void))cipher_set_params_null }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, \
		(void (*)(void))cipher_gettable_ctx_params_null },

/*
*******************************************************************************
Алгоритмы belt
*******************************************************************************
*/
typedef struct belt_ctx
{
    int encrypt;            /* 1 = encryption, 0 = decryption */
	int key_set;			/*< ключ задан */
	size_t keylen;			/*< длина ключа */ 
	size_t ivlen;			/*< длина синхропосылки */ 
	octet iv[16];			/*< синхропосылка */
	octet key[32];			/*< ключ */
	octet state[];			/*< состояние beltXXX (выровнено на 8) */
} belt_ctx;

/* Повторная инициализация без ключа перезапускает режим (cms_pwri.c) */
typedef void (*belt_start_i)(void* state, const octet key[], size_t len,
	const octet iv[16]);
typedef void (*belt_refresh_i)(void* state, const octet iv[16]);

static int prvBelt_init(belt_ctx *ctx, belt_start_i start, 
	belt_refresh_i refresh, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, int encrypt
) {
	if (key && keylen != ctx->keylen)
		return 0;
	if (iv)
		memCopy(ctx->iv, iv, ctx->ivlen);
	else	
		iv = ctx->iv;
	if (key)
		start(ctx->state, key, ctx->keylen, iv);
	else if (iv)
		refresh(ctx->state, iv);	
	ctx->encrypt = encrypt;
	return 1;
}

static void prvBelt_freectx(void *vctx) {
	blob_t blob = (blob_t) vctx;
    blobClose(blob);
}

static void* prvBelt_dupctx(void *vctx) {
	blob_t blob = blobCopy(0, (blob_t)vctx);
    return blob;
}

static int prvBelt_final(
	void *vctx, unsigned char *out, size_t *outlen, size_t outsize
) {
    *outlen = 0; 
    return 1;
}

int prvBelt_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
	belt_ctx *ctx = (belt_ctx *)vctx;
    OSSL_PARAM *p;
	SET_SIZE_PARAM("ivlen", ctx->ivlen)
	SET_SIZE_PARAM("keylen", ctx->keylen)
	// синхропосылка: копией или указателем (EVP_CIPHER_CTX_original_iv())
	p = OSSL_PARAM_locate(params, "iv");
	if (p != NULL && !(p->data_type == OSSL_PARAM_OCTET_PTR ?
			OSSL_PARAM_set_octet_ptr(p, ctx->iv, ctx->ivlen) :
			OSSL_PARAM_set_octet_string(p, ctx->iv, ctx->ivlen)))
		return 0;
    return 1;
}

#define BELT_NEWCTX(mode, key, iv) \
static void *prvBelt## mode ## key ##_newctx(void *provctx) { \
	belt_ctx* ctx = (belt_ctx*) blobCreate( \
		sizeof(belt_ctx)+belt## mode ##_keep()); \
	memSetZero(ctx, sizeof(belt_ctx) + belt## mode ##_keep()); \
	ctx->keylen = key / 8; \
    ctx->ivlen = iv / 8; \
    return ctx; \
} 

#define BELT_GET_PARAMS(mode, key, iv) \
static int prvBelt## mode ## key ##_get_params(OSSL_PARAM params[]) { \
	return cipher_get_params( \
		params, FLAGS_BELT_##mode & EVP_CIPH_MODE, FLAGS_BELT_##mode, \
		key / 8, 16, iv / 8); \
}

#define DISPATCH_BELT_CIPHER(mode, keylen) \
	DISPATCH_BELT_CIPHER_EX(mode, keylen, cipher_gettable_ctx_params, \
		PADDING_PARAMS_FUNCTIONS)

#define DISPATCH_BELT_CIPHER_EX(mode, keylen, gettable_ctx, extra) \
const OSSL_DISPATCH prvBelt## mode ## keylen ##_functions[] = { \
    { OSSL_FUNC_CIPHER_NEWCTX, \
		(void (*)(void))prvBelt## mode ## keylen ##_newctx }, \
    { OSSL_FUNC_CIPHER_FREECTX, (void (*)(void))prvBelt_freectx }, \
	{ OSSL_FUNC_CIPHER_DUPCTX, (void (*)(void))prvBelt_dupctx }, \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, \
		(void (*)(void))prvBelt## mode ##_encrypt_init }, \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, \
		(void (*)(void))prvBelt## mode ##_decrypt_init }, \
    { OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))prvBelt## mode ##_update }, \
    { OSSL_FUNC_CIPHER_FINAL, (void (*)(void))prvBelt## mode ##_final }, \
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, \
		(void (*)(void))gettable_ctx }, \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, \
		(void (*)(void))prvBelt## mode ##_get_ctx_params}, \
    { OSSL_FUNC_CIPHER_GET_PARAMS, \
		(void (*)(void))prvBelt## mode ## keylen ##_get_params}, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, \
		(void (*)(void))cipher_gettable_params},\
    extra \
    { 0, NULL } \
};

/*
*******************************************************************************
Алгоритм belt-ecb
*******************************************************************************
*/

#define FLAGS_BELT_ECB (EVP_CIPH_ECB_MODE | EVP_CIPH_FLAG_CTS |\
	EVP_CIPH_CTRL_INIT | EVP_CIPH_RAND_KEY | EVP_CIPH_CUSTOM_COPY)

static int prvBeltECB_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
	return prvBelt_get_ctx_params(vctx, params) &&
		cipher_get_params_null(params);
}

#define DISPATCH_BELT_ECB(keylen) \
	DISPATCH_BELT_CIPHER_EX(ECB, keylen, cipher_gettable_ctx_params_null, \
		NULL_PARAMS_FUNCTIONS)
#define prvBeltECB_final prvBelt_final

static int prvBeltECB_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_ctx *ctx = (belt_ctx *)vctx;
	if (key)
		beltECBStart(ctx->state, key, ctx->keylen);
	ctx->encrypt = 1;
    return 1;
}

static int prvBeltECB_decrypt_init(
	void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_ctx *ctx = (belt_ctx *)vctx;
	if (key)
		beltECBStart(ctx->state, key, keylen);
	ctx->encrypt = 0;
	return 1;
}

static int prvBeltECB_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_ctx *ctx = (belt_ctx *)vctx;
	// не менее одного блока
	if (inlen > 0 && inlen < 16)
	{
		ERR_raise(ERR_LIB_PROV, PROV_R_WRONG_FINAL_BLOCK_LENGTH);
		return 0;
	}
	memMove(out, in, inlen);
	if (ctx->encrypt)
		beltECBStepE(out, inlen, ctx->state);
	else
		beltECBStepD(out, inlen, ctx->state);
    *outlen = inlen;
    return 1;
}

/*
*******************************************************************************
Алгоритм belt-ecb-128
*******************************************************************************
*/
BELT_NEWCTX(ECB, 128, 0) 
BELT_GET_PARAMS(ECB, 128, 0)
DISPATCH_BELT_ECB(128)
/*
*******************************************************************************
Алгоритм belt-ecb-192
*******************************************************************************
*/
BELT_NEWCTX(ECB, 192, 0) 
BELT_GET_PARAMS(ECB, 192, 0)
DISPATCH_BELT_ECB(192)
/*
*******************************************************************************
Алгоритм belt-ecb-256
*******************************************************************************
*/
BELT_NEWCTX(ECB, 256, 0) 
BELT_GET_PARAMS(ECB, 256, 0)
DISPATCH_BELT_ECB(256)

/*
*******************************************************************************
Алгоритм belt-cbc
*******************************************************************************
*/

#define FLAGS_BELT_CBC (EVP_CIPH_CBC_MODE |\
	EVP_CIPH_CTRL_INIT | EVP_CIPH_RAND_KEY | EVP_CIPH_CUSTOM_COPY |\
	EVP_CIPH_FLAG_DEFAULT_ASN1)

#define prvBeltCBC_get_ctx_params prvBelt_get_ctx_params
#define prvBeltCBC_final prvBelt_final

int prvBeltCBC_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBelt_init((belt_ctx *)vctx, beltCBCStart, beltCBCRefresh, 
		key, keylen, iv, 1);
}

int prvBeltCBC_decrypt_init(
	void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBelt_init((belt_ctx *)vctx, beltCBCStart, beltCBCRefresh,
		key, keylen, iv, 0);
}

int prvBeltCBC_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_ctx *ctx = (belt_ctx *)vctx;
	// не менее одного блока
	if (inlen > 0 && inlen < 16)
	{
		ERR_raise(ERR_LIB_PROV, PROV_R_WRONG_FINAL_BLOCK_LENGTH);
		return 0;
	}
	memMove(out, in, inlen);
	if (ctx->encrypt)
		beltCBCStepE(out, inlen, ctx->state);
	else
		beltCBCStepD(out, inlen, ctx->state);

    *outlen = inlen;
    return 1;
}

/*
*******************************************************************************
Алгоритм belt-cbc-128
*******************************************************************************
*/
BELT_NEWCTX(CBC, 128, 128) 
BELT_GET_PARAMS(CBC, 128, 128)
DISPATCH_BELT_CIPHER(CBC, 128)
/*
*******************************************************************************
Алгоритм belt-cbc-192
*******************************************************************************
*/
BELT_NEWCTX(CBC, 192, 128) 
BELT_GET_PARAMS(CBC, 192, 128)
DISPATCH_BELT_CIPHER(CBC, 192)
/*
*******************************************************************************
Алгоритм belt-cbc-256
*******************************************************************************
*/
BELT_NEWCTX(CBC, 256, 128) 
BELT_GET_PARAMS(CBC, 256, 128)
DISPATCH_BELT_CIPHER(CBC, 256)

/*
*******************************************************************************
Алгоритм belt-cfb
*******************************************************************************
*/

#define FLAGS_BELT_CFB (EVP_CIPH_CFB_MODE |\
	EVP_CIPH_CTRL_INIT | EVP_CIPH_RAND_KEY | EVP_CIPH_CUSTOM_COPY |\
	EVP_CIPH_FLAG_DEFAULT_ASN1)

#define prvBeltCFB_get_ctx_params prvBelt_get_ctx_params
#define prvBeltCFB_final prvBelt_final

int prvBeltCFB_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBelt_init((belt_ctx *)vctx, beltCFBStart, beltCFBRefresh,
		key, keylen, iv, 1);
}

int prvBeltCFB_decrypt_init(
	void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBelt_init((belt_ctx *)vctx, beltCFBStart, beltCFBRefresh,
		key, keylen, iv, 0);
}

int prvBeltCFB_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_ctx *ctx = (belt_ctx *)vctx;
	memMove(out, in, inlen);
	if (ctx->encrypt)
		beltCFBStepE(out, inlen, ctx->state);
	else
		beltCFBStepD(out, inlen, ctx->state);

    *outlen = inlen;
    return 1;
}

/*
*******************************************************************************
Алгоритм belt-cfb-128
*******************************************************************************
*/
BELT_NEWCTX(CFB, 128, 128) 
BELT_GET_PARAMS(CFB, 128, 128)
DISPATCH_BELT_CIPHER(CFB, 128)
/*
*******************************************************************************
Алгоритм belt-cfb-192
*******************************************************************************
*/
BELT_NEWCTX(CFB, 192, 128) 
BELT_GET_PARAMS(CFB, 192, 128)
DISPATCH_BELT_CIPHER(CFB, 192)
/*
*******************************************************************************
Алгоритм belt-cfb-256
*******************************************************************************
*/
BELT_NEWCTX(CFB, 256, 128) 
BELT_GET_PARAMS(CFB, 256, 128)
DISPATCH_BELT_CIPHER(CFB, 256)
/*
*******************************************************************************
Алгоритм belt-ctr
*******************************************************************************
*/


#define FLAGS_BELT_CTR (EVP_CIPH_CTR_MODE |\
	EVP_CIPH_CTRL_INIT | EVP_CIPH_ALWAYS_CALL_INIT | EVP_CIPH_RAND_KEY |\
	EVP_CIPH_CUSTOM_COPY | EVP_CIPH_CUSTOM_IV |\
	EVP_CIPH_FLAG_DEFAULT_ASN1)

#define prvBeltCTR_get_ctx_params prvBelt_get_ctx_params
#define prvBeltCTR_final prvBelt_final

int prvBeltCTR_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBelt_init((belt_ctx *)vctx, beltCTRStart, beltCTRRefresh,
		key, keylen, iv, 1);
}

int prvBeltCTR_decrypt_init(
	void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBelt_init((belt_ctx *)vctx, beltCTRStart,  beltCTRRefresh,
		key, keylen, iv, 0);
}

int prvBeltCTR_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_ctx *ctx = (belt_ctx *)vctx;
	memMove(out, in, inlen);
	if (ctx->encrypt)
		beltCTRStepE(out, inlen, ctx->state);
	else
		beltCTRStepD(out, inlen, ctx->state);

    *outlen = inlen;
    return 1;
}

/*
*******************************************************************************
Алгоритм belt-ctr-128
*******************************************************************************
*/
BELT_NEWCTX(CTR, 128, 128)
BELT_GET_PARAMS(CTR, 128, 128)
DISPATCH_BELT_CIPHER(CTR, 128)
/*
*******************************************************************************
Алгоритм belt-ctr-192
*******************************************************************************
*/
BELT_NEWCTX(CTR, 192, 128)
BELT_GET_PARAMS(CTR, 192, 128)
DISPATCH_BELT_CIPHER(CTR, 192)
/*
*******************************************************************************
Алгоритм belt-ctr-256
*******************************************************************************
*/
BELT_NEWCTX(CTR, 256, 128)
BELT_GET_PARAMS(CTR, 256, 128)
DISPATCH_BELT_CIPHER(CTR, 256)

/*
*******************************************************************************
Алгоритм belt_dwp
*******************************************************************************
*/

#define FLAGS_BELT_DWP ( EVP_CIPH_FLAG_AEAD_CIPHER |\
	EVP_CIPH_CTRL_INIT | EVP_CIPH_ALWAYS_CALL_INIT | EVP_CIPH_RAND_KEY |\
	EVP_CIPH_FLAG_CUSTOM_CIPHER | EVP_CIPH_CUSTOM_COPY | EVP_CIPH_CUSTOM_IV |\
	EVP_CIPH_FLAG_DEFAULT_ASN1)

typedef struct belt_aead_ctx
{
    int encrypt;            /* 1 = encryption, 0 = decryption */
	size_t keylen;			/*< длина ключа */ 
	size_t ivlen;			/*< длина синхропосылки */ 
	octet iv[16];			/*< синхропосылка */
	octet block[8];			/*< блок данных (ловим имитовставку) */
	size_t block_len;		/*< длина блока */
	octet state[];			/*< состояние beltDWP / beltCHE */
} belt_aead_ctx;

/* Ключ хранится в state. Повторная инициализация без ключа перезапускает
режим на прежнем ключе с новой синхропосылкой */
static int prvBeltAEAD_init(belt_aead_ctx *ctx, belt_start_i start,
	belt_refresh_i refresh, const unsigned char *key, size_t keylen,
	const unsigned char *iv, int encrypt
) {
	if (key && keylen != ctx->keylen)
		return 0;
	if (iv)
	{
		memCopy(ctx->iv, iv, ctx->ivlen);
		if (iv)
			refresh(ctx->state, iv);
	}
	else	
		iv = ctx->iv;
	if (key)
		start(ctx->state, key, keylen, iv);
	ctx->block_len = 0;
	ctx->encrypt = encrypt;
	return 1;
}

static int prvBeltDWP_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBeltAEAD_init((belt_aead_ctx *)vctx, beltDWPStart,
		beltDWPRefresh, key, keylen, iv, 1);
}

static int prvBeltDWP_decrypt_init(
    void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBeltAEAD_init((belt_aead_ctx *)vctx, beltDWPStart,
		beltDWPRefresh, key, keylen, iv, 0);
}

static int prvBeltDWP_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_aead_ctx *ctx = (belt_aead_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
	if (!out)
	{
		beltDWPStepI(in, inlen, ctx->state);
		if (outlen != NULL)
            *outlen = 0;
		return 1;
	}
	// установить защиту
	if (ctx->encrypt)
	{
		// обработать критические данные
		memMove(out, in, inlen);
		beltDWPStepE(out, inlen, ctx->state);
		beltDWPStepA(out, inlen, ctx->state);
		*outlen = inlen;
	}
	// снять защиту
	else
	{
		*outlen = 0;
		// есть что обрабатывать?
		if (ctx->block_len + inlen > 8)
		{
			// сколько всего обработать октетов
			size_t l = ctx->block_len + inlen - 8;
			// сколько обработать октетов block
			size_t lb = MIN2(ctx->block_len, l);
			if (lb)
			{
				// обработать октеты block
				memCopy(out, ctx->block, lb);
				beltDWPStepA(out, lb, ctx->state);
				beltDWPStepD(out, lb, ctx->state);
				out += lb, *outlen += lb;
			}
			// обработать октеты in
			memMove(out, in, l - lb);
			beltDWPStepA(out, l - lb, ctx->state);
			beltDWPStepD(out, l - lb, ctx->state);
			out += l - lb, *outlen += l - lb;
			// обновить block
			if (lb < ctx->block_len)
			{
				memMove(ctx->block, ctx->block + lb,
					ctx->block_len - lb);
				memCopy(ctx->block + lb, in, 8 - ctx->block_len + lb);
			}
			else
				memCopy(ctx->block, in + inlen - 8, 8);
			ctx->block_len = 8;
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

static int prvBeltDWP_final(
	void *vctx, unsigned char *out, size_t *outlen, size_t outsize
) {
    belt_aead_ctx *ctx = (belt_aead_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
    if (ctx->encrypt)
    {
        // вычислить и отправить имитовставку
        beltDWPStepG(out, ctx->state);
        *outlen = 8;
        return 1;
    }
    // проверить имитовставку
    *outlen = 0;
	if (ctx->block_len != 8 ||
        !beltDWPStepV(ctx->block, ctx->state))
        return 0;
    return 1;
}

int prvBeltDWP_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
	belt_aead_ctx *ctx = (belt_aead_ctx *)vctx;
    OSSL_PARAM *p;
	SET_SIZE_PARAM("ivlen", 16)
	SET_SIZE_PARAM("keylen", ctx->keylen)
    return 1;
}

#define NEWCTX(type, mode, key) \
static void *prvBelt## mode ## key ##_newctx(void *provctx) { \
	type* ctx = (type*) blobCreate( \
		sizeof(type)+belt## mode ##_keep()); \
	memSetZero(ctx, sizeof(type) + belt## mode ##_keep()); \
	ctx->keylen = key / 8; \
    return ctx; \
}
/*
*******************************************************************************
Алгоритм belt_dwp-128
*******************************************************************************
*/ 

static int prvBeltDWP128_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_BELT_DWP, 16, 8, 16
	);
}

NEWCTX(belt_aead_ctx, DWP, 128)
DISPATCH_BELT_CIPHER(DWP, 128)
/*
*******************************************************************************
Алгоритм belt_dwp-192
*******************************************************************************
*/
static int prvBeltDWP192_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_BELT_DWP, 24, 8, 16
	);
}

NEWCTX(belt_aead_ctx, DWP, 192)
DISPATCH_BELT_CIPHER(DWP, 192)
/*
*******************************************************************************
Алгоритм belt_dwp-256
*******************************************************************************
*/
static int prvBeltDWP256_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_BELT_DWP, 32, 8, 16
	);
}

NEWCTX(belt_aead_ctx, DWP, 256)
DISPATCH_BELT_CIPHER(DWP, 256)

/*
*******************************************************************************
Алгоритм belt_che
*******************************************************************************
*/

#define FLAGS_BELT_CHE FLAGS_BELT_DWP
#define prvBeltCHE_get_ctx_params prvBeltDWP_get_ctx_params
#define prvBeltCHE128_get_params prvBeltDWP128_get_params
#define prvBeltCHE192_get_params prvBeltDWP192_get_params
#define prvBeltCHE256_get_params prvBeltDWP256_get_params

static int prvBeltCHE_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBeltAEAD_init((belt_aead_ctx *)vctx, beltCHEStart,
		beltCHERefresh, key, keylen, iv, 1);
}

static int prvBeltCHE_decrypt_init(
    void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	return prvBeltAEAD_init((belt_aead_ctx *)vctx, beltCHEStart,
		beltCHERefresh, key, keylen, iv, 0);
}

static int prvBeltCHE_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_aead_ctx *ctx = (belt_aead_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
	if (!out)
	{
		beltCHEStepI(in, inlen, ctx->state);
		if (outlen != NULL)
            *outlen = 0;
		return 1;
	}
	// установить защиту
	if (ctx->encrypt)
	{
		// обработать критические данные
		memMove(out, in, inlen);
		beltCHEStepE(out, inlen, ctx->state);
		beltCHEStepA(out, inlen, ctx->state);
		*outlen = inlen;
	}
	// снять защиту
	else
	{
		*outlen = 0;
		// есть что обрабатывать?
		if (ctx->block_len + inlen > 8)
		{
			// сколько всего обработать октетов
			size_t l = ctx->block_len + inlen - 8;
			// сколько обработать октетов block
			size_t lb = MIN2(ctx->block_len, l);
			// обработать октеты block
			memCopy(out, ctx->block, lb);
			beltCHEStepA(out, lb, ctx->state);
			beltCHEStepD(out, lb, ctx->state);
			out += lb, *outlen += lb;
			// обработать октеты in
			memMove(out, in, l - lb);
			beltCHEStepA(out, l - lb, ctx->state);
			beltCHEStepD(out, l - lb, ctx->state);
			out += l - lb, *outlen += l - lb;
			// обновить block
			if (lb < ctx->block_len)
			{
				memMove(ctx->block, ctx->block + lb,
					ctx->block_len - lb);
				memCopy(ctx->block + lb, in, 8 - ctx->block_len + lb);
			}
			else
				memCopy(ctx->block, in + inlen - 8, 8);
			ctx->block_len = 8;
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

static int prvBeltCHE_final(
	void *vctx, unsigned char *out, size_t *outlen, size_t outsize
) {
    belt_aead_ctx *ctx = (belt_aead_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
    if (ctx->encrypt)
    {
        // вычислить и отправить имитовставку
        beltCHEStepG(out, ctx->state);
        *outlen = 8;
        return 1;
    }
    *outlen = 0;
	// проверить имитовставку
    if (ctx->block_len != 8 ||
        !beltCHEStepV(ctx->block, ctx->state))
        return 0;
    return 1;
}

/*
*******************************************************************************
Алгоритм belt_che-128
*******************************************************************************
*/
NEWCTX(belt_aead_ctx, CHE, 128)
DISPATCH_BELT_CIPHER(CHE, 128)
/*
*******************************************************************************
Алгоритм belt_che-192
*******************************************************************************
*/
NEWCTX(belt_aead_ctx, CHE, 192)
DISPATCH_BELT_CIPHER(CHE, 192)
/*
*******************************************************************************
Алгоритм belt_che-256
*******************************************************************************
*/
NEWCTX(belt_aead_ctx, CHE, 256)
DISPATCH_BELT_CIPHER(CHE, 256)

/*
*******************************************************************************
Алгоритм belt-kwp
*******************************************************************************
*/
#define FLAGS_BELT_KWP (EVP_CIPH_WRAP_MODE |\
	EVP_CIPH_CTRL_INIT | EVP_CIPH_RAND_KEY |\
	EVP_CIPH_FLAG_CUSTOM_CIPHER | EVP_CIPH_CUSTOM_COPY | EVP_CIPH_CUSTOM_IV |\
	EVP_CIPH_FLAG_DEFAULT_ASN1)

typedef struct belt_kwp_ctx
{
    int encrypt;            /* 1 = encryption, 0 = decryption */
	size_t keylen;			/*< длина ключа */ 
	octet header[16];		/*< заголовок (после снятия защиты) */
	octet state[];			/*< состояние beltKWP */
} belt_kwp_ctx;


static int prvBeltKWP_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_kwp_ctx *ctx = (belt_kwp_ctx *)vctx;
	if (keylen > ctx->keylen)
		keylen = ctx->keylen;
	ctx->encrypt = 1;
	if (key)
		beltKWPStart(ctx->state, key, keylen);
    return 1;
}

static int prvBeltKWP_decrypt_init(
    void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_kwp_ctx *ctx = (belt_kwp_ctx *)vctx;
	if (keylen > ctx->keylen)
		keylen = ctx->keylen;
	ctx->encrypt = 0;
	if (key)
		beltKWPStart(ctx->state, key, keylen);
	return 1;
}

static int prvBeltKWP_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_kwp_ctx *ctx = (belt_kwp_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
	// установить защиту
	if (ctx->encrypt)
	{
		memMove(out, in, inlen);
		memSetZero(out + inlen, 16);
		beltKWPStepE(out, inlen + 16, ctx->state);
		*outlen = inlen + 16;
	}
	// снять защиту
	else
	{
		if (inlen < 32)
			return 0;
		memMove(out, in, inlen - 16);
		memCopy(ctx->header, in + inlen - 16, 16);
		beltKWPStepD2(out, ctx->header, inlen, ctx->state);
		*outlen = inlen - 16;
	}
    return 1;
}

static int prvBeltKWP_final(
	void *vctx, unsigned char *out, size_t *outlen, size_t outsize
) {
    belt_kwp_ctx *ctx = (belt_kwp_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
    *outlen = 0;
	// проверить имитовставку
	if (!ctx->encrypt && !memIsZero(ctx->header, 16))
		return 0;
    return 1;
}

int prvBeltKWP_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
	belt_kwp_ctx *ctx = (belt_kwp_ctx *)vctx;
    OSSL_PARAM *p;
	SET_SIZE_PARAM("ivlen", 0)
	SET_SIZE_PARAM("keylen", ctx->keylen)
    return cipher_get_params_null(params);
}
/*
*******************************************************************************
Алгоритм belt-kwp-128
*******************************************************************************
*/
static int prvBeltKWP128_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_WRAP_MODE, FLAGS_BELT_KWP, 16, 16, 0
	);
}

NEWCTX(belt_kwp_ctx, KWP, 128)
DISPATCH_BELT_CIPHER_EX(KWP, 128, cipher_gettable_ctx_params_null,
	NULL_PARAMS_FUNCTIONS)

/*
*******************************************************************************
Алгоритм belt-kwp-192
*******************************************************************************
*/
static int prvBeltKWP192_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_WRAP_MODE, FLAGS_BELT_KWP, 24, 16, 0
	);
}

NEWCTX(belt_kwp_ctx, KWP, 192)
DISPATCH_BELT_CIPHER_EX(KWP, 192, cipher_gettable_ctx_params_null,
	NULL_PARAMS_FUNCTIONS)
/*
*******************************************************************************
Алгоритм belt-kwp-256
*******************************************************************************
*/
static int prvBeltKWP256_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_WRAP_MODE, FLAGS_BELT_KWP, 32, 16, 0
	);
}

NEWCTX(belt_kwp_ctx, KWP, 256)
DISPATCH_BELT_CIPHER_EX(KWP, 256, cipher_gettable_ctx_params_null,
	NULL_PARAMS_FUNCTIONS)

#endif // OPENSSL_VERSION_MAJOR >= 3
