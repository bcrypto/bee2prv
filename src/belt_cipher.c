/*
*******************************************************************************
\file belt_cipher.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Belt ciphers for Bee2prv provider
\created 2025.08.04
\version 2025.12.01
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
#include <openssl/core_names.h>

#include "bee2/core/blob.h"
#include "bee2/core/der.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/str.h"
#include "bee2/core/util.h"
#include "bee2/crypto/belt.h"

#include "bee2prv/bee2prv.h"
#include "bee2prv/oids.h"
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
#define SET_OCTET_PARAM(name, value, len) \
    p = OSSL_PARAM_locate(params, name); \
	if (p != NULL && !OSSL_PARAM_set_octet_string(p, value, len)) { \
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
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),                         
    OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),                         
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_NUM, NULL),                              
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),                    
    OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV, NULL, 0),
	OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC,  NULL, 0),
	OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
    OSSL_PARAM_END                                                             
};

const OSSL_PARAM* cipher_gettable_ctx_params(void *ctx, void *provctx)      
{                                                                            
    return cipher_ctx_params;                            
}

/*
*******************************************************************************
Алгоритмы belt
*******************************************************************************
*/
typedef struct belt_ctx
{
    int encrypt;            /* 1 = encryption, 0 = decryption */
	size_t keylen;			/*< длина ключа */ 
	size_t ivlen;			/*< длина синхропосылки */ 
	size_t der_len;
	octet der_oid[24];
	octet state[];			/*< состояние beltXXX */
} belt_ctx;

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
	SET_SIZE_PARAM(OSSL_CIPHER_PARAM_IVLEN, ctx->ivlen)
	SET_SIZE_PARAM(OSSL_CIPHER_PARAM_KEYLEN, ctx->keylen)
	SET_OCTET_PARAM(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, 
		ctx->der_oid, ctx->der_len)
    return 1;
}


int prvBelt_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
	printf("08-ecb-ctx-set-params start \n");
	print_params(params);
//    belt_ctx *ctx = (belt_ctx *)vctx;
//    const OSSL_PARAM *p;
    return 1;
}

#define BELT_NEWCTX(mode, key, iv, oid) \
static void *prvBelt## mode ## key ##_newctx(void *provctx) { \
	belt_ctx* ctx = (belt_ctx*) blobCreate( \
		sizeof(belt_ctx)+belt## mode ##_keep()); \
	memSetZero(ctx, sizeof(belt_ctx) + belt## mode ##_keep()); \
	ctx->keylen = key / 8; \
    ctx->ivlen = iv / 8; \
	ctx->der_len = derOIDEnc(ctx->der_oid, oid);\
    return ctx; \
} 

#define BELT_GET_PARAMS(mode, key, iv) \
static int prvBelt## mode ## key ##_get_params(OSSL_PARAM params[]) { \
	return cipher_get_params( \
		params, EVP_CIPH_CFB_MODE, FLAGS_BELT_##mode, key / 8, 16, iv / 8); \
}

#define DISPATCH_BELT_CIPHER(mode, keylen) \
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
		(void (*)(void))cipher_gettable_ctx_params }, \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, \
		(void (*)(void))prvBelt## mode ##_get_ctx_params}, \
    { OSSL_FUNC_CIPHER_GET_PARAMS, \
		(void (*)(void))prvBelt## mode ## keylen ##_get_params}, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, \
		(void (*)(void))cipher_gettable_params},\
	{ OSSL_FUNC_CIPHER_SET_CTX_PARAMS, \
		(void (*)(void))prvBelt_set_ctx_params }, \
	{ OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, \
		(void (*)(void))cipher_gettable_params},\
    { 0, NULL } \
};

/*
*******************************************************************************
Алгоритм belt-ecb
*******************************************************************************
*/

#define FLAGS_BELT_ECB (EVP_CIPH_ECB_MODE |\
	EVP_CIPH_CTRL_INIT | EVP_CIPH_RAND_KEY | EVP_CIPH_CUSTOM_COPY)

#define prvBeltECB_get_ctx_params prvBelt_get_ctx_params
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
BELT_NEWCTX(ECB, 128, 0, OID_belt_ecb128) 
BELT_GET_PARAMS(ECB, 128, 0)
DISPATCH_BELT_CIPHER(ECB, 128)
/*
*******************************************************************************
Алгоритм belt-ecb-192
*******************************************************************************
*/
BELT_NEWCTX(ECB, 192, 0, OID_belt_ecb192) 
BELT_GET_PARAMS(ECB, 192, 0)
DISPATCH_BELT_CIPHER(ECB, 192)
/*
*******************************************************************************
Алгоритм belt-ecb-256
*******************************************************************************
*/
BELT_NEWCTX(ECB, 256, 0, OID_belt_ecb256) 
BELT_GET_PARAMS(ECB, 256, 0)
DISPATCH_BELT_CIPHER(ECB, 256)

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
	belt_ctx *ctx = (belt_ctx *)vctx;
	if (key)
		beltCBCStart(ctx->state, key, keylen, iv);
	ctx->encrypt = 1;
    return 1;
}

int prvBeltCBC_decrypt_init(
	void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_ctx *ctx = (belt_ctx *)vctx;
	if (key)
		beltCBCStart(ctx->state, key, keylen, iv);
	ctx->encrypt = 0;
	return 1;
}

int prvBeltCBC_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_ctx *ctx = (belt_ctx *)vctx;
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
BELT_NEWCTX(CBC, 128, 128, OID_belt_cbc128) 
BELT_GET_PARAMS(CBC, 128, 128)
DISPATCH_BELT_CIPHER(CBC, 128)
/*
*******************************************************************************
Алгоритм belt-cbc-192
*******************************************************************************
*/
BELT_NEWCTX(CBC, 192, 128, OID_belt_cbc192) 
BELT_GET_PARAMS(CBC, 192, 128)
DISPATCH_BELT_CIPHER(CBC, 192)
/*
*******************************************************************************
Алгоритм belt-cbc-256
*******************************************************************************
*/
BELT_NEWCTX(CBC, 256, 128, OID_belt_cbc256) 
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
	belt_ctx *ctx = (belt_ctx *)vctx;
	if (key)
		beltCFBStart(ctx->state, key, keylen, iv);
	ctx->encrypt = 1;
    return 1;
}

int prvBeltCFB_decrypt_init(
	void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_ctx *ctx = (belt_ctx *)vctx;
	if (key)
		beltCFBStart(ctx->state, key, keylen, iv);
	ctx->encrypt = 0;
	return 1;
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
BELT_NEWCTX(CFB, 128, 128, OID_belt_cfb128) 
BELT_GET_PARAMS(CFB, 128, 128)
DISPATCH_BELT_CIPHER(CFB, 128)
/*
*******************************************************************************
Алгоритм belt-cfb-192
*******************************************************************************
*/
BELT_NEWCTX(CFB, 192, 128, OID_belt_cfb192) 
BELT_GET_PARAMS(CFB, 192, 128)
DISPATCH_BELT_CIPHER(CFB, 192)
/*
*******************************************************************************
Алгоритм belt-cfb-256
*******************************************************************************
*/
BELT_NEWCTX(CFB, 256, 128, OID_belt_cfb256) 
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
	belt_ctx *ctx = (belt_ctx *)vctx;
	if (key)
		beltCTRStart(ctx->state, key, keylen, iv);
	ctx->encrypt = 1;
    return 1;
}

int prvBeltCTR_decrypt_init(
	void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_ctx *ctx = (belt_ctx *)vctx;
	if (key)
		beltCTRStart(ctx->state, key, keylen, iv);
	ctx->encrypt = 0;
	return 1;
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
BELT_NEWCTX(CTR, 128, 128, OID_belt_ctr128)
BELT_GET_PARAMS(CTR, 128, 128)
DISPATCH_BELT_CIPHER(CTR, 128)
/*
*******************************************************************************
Алгоритм belt-ctr-192
*******************************************************************************
*/
BELT_NEWCTX(CTR, 192, 128, OID_belt_ctr192)
BELT_GET_PARAMS(CTR, 192, 128)
DISPATCH_BELT_CIPHER(CTR, 192)
/*
*******************************************************************************
Алгоритм belt-ctr-256
*******************************************************************************
*/
BELT_NEWCTX(CTR, 256, 128, OID_belt_ctr256)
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

typedef struct belt_dwp_ctx
{
    int encrypt;            /* 1 = encryption, 0 = decryption */
	size_t keylen;			/*< длина ключа */ 
	//size_t ivlen;			/*< длина синхропосылки */  
	octet block[8];			/*< блок данных (ловим имитовставку) */
	size_t block_len;		/*< длина блока */
	octet state[];			/*< состояние beltDWP */
} belt_dwp_ctx;

static int prvBeltDWP_encrypt_init(
	void *vctx, const unsigned char *key, size_t keylen, 
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
	if (keylen > ctx->keylen)
		keylen = ctx->keylen;
	ctx->encrypt = 1;
	if (key)
		beltDWPStart(ctx->state, key, keylen, iv);
    return 1;
}

static int prvBeltDWP_decrypt_init(
    void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
	if (keylen > ctx->keylen)
		keylen = ctx->keylen;
	ctx->encrypt = 0;
	if (key && keylen == ctx->keylen)
		beltDWPStart(ctx->state, key, keylen, iv);
	return 1;
}

static int prvBeltDWP_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
	if (!out)
	{
		beltDWPStepI(in, inlen, ctx->state);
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
    belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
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
	belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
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

NEWCTX(belt_dwp_ctx, DWP, 128)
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

NEWCTX(belt_dwp_ctx, DWP, 192)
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

NEWCTX(belt_dwp_ctx, DWP, 256)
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
	belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
	if (keylen > ctx->keylen)
		keylen = ctx->keylen;
	ctx->encrypt = 1;
	if (key && keylen == ctx->keylen)
		beltCHEStart(ctx->state, key, keylen, iv);
    return 1;
}

static int prvBeltCHE_decrypt_init(
    void *vctx, const unsigned char *key, size_t keylen,
	const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[]
) {
	belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
	if (keylen > ctx->keylen)
		keylen = ctx->keylen;
	ctx->encrypt = 0;
	if (key)
		beltCHEStart(ctx->state, key, keylen, iv);
	return 1;
}

static int prvBeltCHE_update(
	void *vctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen
) {
    belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
    if (ctx == NULL) 
		return 0;
	if (out == NULL)
	{
		beltCHEStepI(in, inlen, ctx->state);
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
    belt_dwp_ctx *ctx = (belt_dwp_ctx *)vctx;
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
NEWCTX(belt_dwp_ctx, CHE, 128)
DISPATCH_BELT_CIPHER(CHE, 128)
/*
*******************************************************************************
Алгоритм belt_che-192
*******************************************************************************
*/
NEWCTX(belt_dwp_ctx, CHE, 192)
DISPATCH_BELT_CIPHER(CHE, 192)
/*
*******************************************************************************
Алгоритм belt_che-256
*******************************************************************************
*/
NEWCTX(belt_dwp_ctx, CHE, 256)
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
    return 1;
}
/*
*******************************************************************************
Алгоритм belt-kwp-128
*******************************************************************************
*/
static int prvBeltKWP128_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_BELT_KWP, 16, 16, 0
	);
}

NEWCTX(belt_kwp_ctx, KWP, 128)
DISPATCH_BELT_CIPHER(KWP, 128)

/*
*******************************************************************************
Алгоритм belt-kwp-192
*******************************************************************************
*/
static int prvBeltKWP192_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_BELT_KWP, 24, 16, 0
	);
}

NEWCTX(belt_kwp_ctx, KWP, 192)
DISPATCH_BELT_CIPHER(KWP, 192)
/*
*******************************************************************************
Алгоритм belt-kwp-256
*******************************************************************************
*/
static int prvBeltKWP256_get_params(OSSL_PARAM params[]) 
{
	return cipher_get_params(
		params, EVP_CIPH_OCB_MODE, FLAGS_BELT_KWP, 32, 16, 0
	);
}

NEWCTX(belt_kwp_ctx, KWP, 256)
DISPATCH_BELT_CIPHER(KWP, 256)

#endif // OPENSSL_VERSION_MAJOR >= 3
