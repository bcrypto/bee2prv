/*
*******************************************************************************
\file belt_pbkdf.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Belt-based PBKDF for Bee2prv provider
\created 2025.07.02
\version 2025.07.02
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/params.h>
#include "bee2/core/blob.h"
#include <bee2/core/mem.h>
#include "bee2/crypto/belt.h"
#include "bee2prv/bee2prv.h"
#include "bee2prv/oids.h"

/*
*******************************************************************************
Алгоритм belt-pbkdf
*******************************************************************************
*/

typedef struct 
{
    unsigned char *salt;      /* Salt value */
    size_t saltlen;           /* Length of the salt */
    size_t iter;              /* Number of iter */
    size_t keylen;            /* Desired key length */
    unsigned char *password;  /* Password */
    size_t passlen;           /* Length of the password */
} BELT_PBKDF_CTX;

static void prvBeltPBKDF_resetctx(void *vctx) 
{
    BELT_PBKDF_CTX *ctx = (BELT_PBKDF_CTX *)vctx;
    if (ctx) 
    {
        blobClose(ctx->salt);
        blobClose(ctx->password);
        memSetZero(ctx, sizeof(BELT_PBKDF_CTX));
        ctx->iter = 10000;
        ctx->keylen = 32;
    }
}

static void *prvBeltPBKDF_newctx(void *provctx) 
{
    BELT_PBKDF_CTX *ctx = blobCreate(sizeof(BELT_PBKDF_CTX));
    if (!ctx)
        return NULL;
    prvBeltPBKDF_resetctx(ctx);
    return ctx;
}

static void prvBeltPBKDF_freectx(void *vctx) 
{
    prvBeltPBKDF_resetctx(vctx);
    blobClose(vctx);
}

static void *prvBeltPBKDF_dupctx(void *vctx) 
{
    const BELT_PBKDF_CTX *src = (const BELT_PBKDF_CTX *)vctx;
    BELT_PBKDF_CTX *dest = blobCreate(sizeof(BELT_PBKDF_CTX));
    if (!dest)
        return NULL;
    memSetZero(dest, sizeof(BELT_PBKDF_CTX));
    dest->iter = src->iter;
    dest->keylen = src->keylen;
    if (src->saltlen)
    {
        dest->salt = blobCopy(dest->salt, src->salt);
        if(!dest->salt) 
        {
            blobClose(dest);
            return NULL;
        }
        dest->saltlen = src->saltlen;
    }
    if (src->passlen) 
    {
        dest->password = blobCopy(dest->password, src->password);
        if(!dest->password)
        {
            blobClose(dest->salt);
            blobClose(dest);
            return NULL;
        }
        dest->passlen = src->passlen;
    }
    return dest;
}

static const OSSL_PARAM *prvBeltPBKDF_gettable_ctx_params(
    void *ctx, void *provctx
) {
    static const OSSL_PARAM params[] = 
    {
        OSSL_PARAM_size_t("iter", NULL),
        OSSL_PARAM_size_t("keylen", NULL),
        OSSL_PARAM_octet_string("salt", NULL, 0),
        OSSL_PARAM_octet_string("password", NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

static int prvBeltPBKDF_get_ctx_params(void *vctx, OSSL_PARAM *params) 
{
    BELT_PBKDF_CTX *ctx = (BELT_PBKDF_CTX *)vctx;
    OSSL_PARAM *p;

    if (((p = OSSL_PARAM_locate(params, "iter")) != NULL) 
            && (!OSSL_PARAM_set_size_t(p, ctx->iter)))
        return 0;
    if (((p = OSSL_PARAM_locate(params, "keylen")) != NULL) 
            && (!OSSL_PARAM_set_size_t(p, ctx->keylen)))
        return 0;
    return 1;
}

static int prvBeltPBKDF_set_ctx_params(void *vctx, const OSSL_PARAM params[]) 
{
    BELT_PBKDF_CTX *ctx = (BELT_PBKDF_CTX *)vctx;
    const OSSL_PARAM *p;

    if (((p = OSSL_PARAM_locate_const(params, "salt")) != NULL) 
        && (p->data_size > 0))
    {
        ctx->salt = blobCreate(p->data_size);
        if (ctx->salt == NULL) 
            return 0;
        memCopy(ctx->salt, p->data, p->data_size);
        ctx->saltlen = p->data_size;
    }

    if (((p = OSSL_PARAM_locate_const(params, "iter")) != NULL) 
            && (!OSSL_PARAM_get_size_t(p, &ctx->iter)))
        return 0;

    if (((p = OSSL_PARAM_locate_const(params, "keylen")) != NULL) 
            && (!OSSL_PARAM_get_size_t(p, &ctx->keylen)))
        return 0;

    if (((p = OSSL_PARAM_locate_const(params, "pass")) != NULL) 
        && (p->data_size > 0))
    {
        ctx->password = blobCreate(p->data_size);
        if (ctx->password == NULL) 
            return 0;
        memCopy(ctx->password, p->data, p->data_size);
        ctx->passlen = p->data_size;
    }
    return 1;
}

static const OSSL_PARAM *prvBeltPBKDF_settable_ctx_params(
    ossl_unused void *ctx,
    ossl_unused void *p_ctx
) {
    static const OSSL_PARAM known_settable_ctx_params[] = 
    {
        OSSL_PARAM_octet_string("pass", NULL, 0),
        OSSL_PARAM_octet_string("salt", NULL, 0),
        OSSL_PARAM_uint64("iter", NULL),
        OSSL_PARAM_uint64("keylen", NULL),
        OSSL_PARAM_END
    };
    return known_settable_ctx_params;
}

static int prvBeltPBKDF_derive(
    void *vctx, unsigned char *out, size_t outlen, const OSSL_PARAM params[]
) {
    BELT_PBKDF_CTX *ctx = (BELT_PBKDF_CTX *)vctx;
    blob_t key = 0;

    if (params && !prvBeltPBKDF_set_ctx_params(ctx, params)) 
        return 0;
    // проверить параметры
    if (ctx->password == NULL || ctx->salt == NULL) 
        return 0; 
    if (ctx->keylen > 32 || outlen != ctx->keylen) 
        return 0;
    // настроить синхропосылку
    if (ctx->saltlen < 8) {
        ctx->saltlen = 8;
        if (ctx->salt)
            blobClose(ctx->salt);
        ctx->salt = blobCreate(ctx->saltlen);
        if (ctx->salt == NULL)
            return 0;
        if (RAND_bytes(ctx->salt, ctx->saltlen) < 0)
			return 0;
    }
    // настроить число итераций
    if (ctx->iter < 10000) 
        ctx->iter = 10000;
    // построить ключ
    key = blobCreate(32);
	if (!key)
		return 0;

    if (beltPBKDF2((octet*)key, (const octet*)ctx->password, ctx->passlen, 
        ctx->iter, ctx->salt, ctx->saltlen) == ERR_OK) 
    {
        // задать ключ
        memCopy(out, key, outlen);
        blobClose(key);
        return 1;
    }
	blobClose(key);
    return 0; 
}


/*
*******************************************************************************
Алгоритм belt-pbkdf --- это реализация схемы PBKDF2 на основе алгоритмов belt.
Подробности -- в PKCS#5, а также в СТБ 34.101.45 (Е.2).

Для подключения belt-pbkdf следует:
1	Выполнить регистрацию, вызвав EVP_PBE_alg_add_type(EVP_PBE_TYPE_PRF,
	NID_belt_hmac, -1, NID_belt_hash, 0).
2	Задавать параметры в команде pkcs8: 
    -iter 10000 -v2 belt-kwp -v2prf belt-hmac.

Параметрами belt-pbkdf являются число итераций и синхропосылка (соль).
В СТБ 34.101.45 рекомендуется использовать не менее чем 64-битовую
синхропосылку (соль) и не менее чем 10000 итераций.

В evp.h заданы стандартные для OpenSSL длина синхропосылки и число итераций:
	#define PKCS5_SALT_LEN		8
	#define PKCS5_DEFAULT_ITER	2048
Таким образом, рекомендации по длине синхропосылки поддерживаются, а по числу
итераций -- нет. Рекомендации можно выполнить, если зарегистрировать
функцию интерфейса EVP_PBE_KEYGEN (объявленного в evp.h), которая их
поддерживает.
*******************************************************************************
*/

// const char OID_belt_pbkdf[] = "1.2.112.0.2.0.34.101.31.111";
// const char SN_belt_pbkdf[] = "belt-pbkdf";
// const char LN_belt_pbkdf[] = "belt-pbkdf";
// #define NID_belt_pbkdf OBJ_sn2nid(SN_belt_pbkdf)

const char OID_belt_hmac[] = "1.2.112.0.2.0.34.101.47.12";
const char SN_belt_hmac[] = "belt-hmac";
const char LN_belt_hmac[] = "belt-hmac";

int evpBeltPBKDF_keyivgen(EVP_CIPHER_CTX* ctx,
	const char* pass,
	int passlen,
	ASN1_TYPE* param,
	const EVP_CIPHER* c,
	const EVP_MD* md,
	int en_de)
{
	int key_len;
	const octet* der;
	int der_len;
	PBKDF2PARAM* kdf = 0;
	const octet* salt;
	int salt_len;
	long iter;
	blob_t key = 0;
	int ret = 0;
	// определить длину ключа
	if (!ctx || !EVP_CIPHER_CTX_cipher(ctx))
		return 0;
	key_len = EVP_CIPHER_CTX_key_length(ctx);
	if (key_len > 32)
		return 0;
	// декодировать параметры
	if (!param || param->type != V_ASN1_SEQUENCE)
		return 0;
	der = ASN1_STRING_get0_data(param->value.sequence);
	der_len = ASN1_STRING_length(param->value.sequence);
	kdf = d2i_PBKDF2PARAM(0, &der, der_len);
	if (!kdf)
		return 0;
	// проверить параметры
	if (kdf->keylength && ASN1_INTEGER_get(kdf->keylength) != (int)key_len ||
		OBJ_obj2nid(kdf->prf->algorithm) != NID_belt_hmac ||
		kdf->prf->parameter->type != V_ASN1_NULL ||
		kdf->salt->type != V_ASN1_OCTET_STRING)
		goto err;
	// настроить синхропосылку
	salt_len = ASN1_STRING_length(kdf->salt->value.octet_string);
	if (salt_len < 8)
	{
		octet buf[8];
		salt_len = 8;
		if (RAND_bytes(buf, salt_len) <= 0 ||
			!ASN1_OCTET_STRING_set(kdf->salt->value.octet_string, buf,
				salt_len))
			goto err;
	}
	salt = ASN1_STRING_get0_data(kdf->salt->value.octet_string);
	// настроить число итераций
	iter = ASN1_INTEGER_get(kdf->iter);
	if (iter < 10000)
	{
		iter = 10000;
		if (!ASN1_INTEGER_set(kdf->iter, iter))
			goto err;
	}
	// построить ключ
	key = blobCreate(32);
	if (!key)
		goto err;
	if (beltPBKDF2((octet*)key,
			(const octet*)pass,
			passlen,
			(size_t)iter,
			salt,
			salt_len) != ERR_OK)
		goto err;
	// задать ключ
	ret = EVP_CipherInit_ex(ctx, 0, 0, (const octet*)key, 0, en_de);
err:
	blobClose(key);
	PBKDF2PARAM_free(kdf);
	return ret;
}

/*
*******************************************************************************
Таблица функций алгоритма belt_pbkdf
*******************************************************************************
*/
const OSSL_DISPATCH prvBeltPBKDF_functions[] = 
{
    { OSSL_FUNC_KDF_NEWCTX, (void (*)(void))prvBeltPBKDF_newctx },
    { OSSL_FUNC_KDF_DUPCTX, (void(*)(void))prvBeltPBKDF_dupctx },
    { OSSL_FUNC_KDF_FREECTX, (void (*)(void))prvBeltPBKDF_freectx },
    { OSSL_FUNC_KDF_RESET, (void(*)(void))prvBeltPBKDF_resetctx },
    { OSSL_FUNC_KDF_DERIVE, (void (*)(void))prvBeltPBKDF_derive },
    { OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS,
        (void(*)(void))prvBeltPBKDF_settable_ctx_params },
    { OSSL_FUNC_KDF_SET_CTX_PARAMS, 
        (void (*)(void))prvBeltPBKDF_set_ctx_params },
    { OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS, 
        (void (*)(void))prvBeltPBKDF_gettable_ctx_params },
    { OSSL_FUNC_KDF_GET_CTX_PARAMS, 
        (void (*)(void))prvBeltPBKDF_get_ctx_params },
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3