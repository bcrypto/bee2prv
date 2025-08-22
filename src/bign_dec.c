/*
*******************************************************************************
\file bign_dec.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign key decoders for Bee2prv provider
\created 2025.07.31
\version 2025.07.31
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3
#include <ctype.h>

#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/core_object.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include "bee2/core/b64.h"
#include "bee2/core/blob.h"
#include "bee2/core/mem.h"
#include "bee2prv/bee2prv.h"

/*
При генерации параметров опция outform игнорируется, параметры выводятся 
только в PEM, поэтому необходим их декодер только из формата PEM.
Для стандартных структур реализованы декодеры из DER.
*/

/*
*******************************************************************************
Функции импорта bign
*******************************************************************************
*/

static int evpBign_pub_decode0(bign_key* key, int params_type, 
	const void* params)
{
	// параметры заданы явно?
	if (params_type == V_ASN1_SEQUENCE)
	{
		const ASN1_STRING* str = (const ASN1_STRING*)params;
		const octet* in = str->data;
		int in_len = str->length;
		bool_t specified;
		return evpBign_asn1_d2i_params(key, &specified, &in, in_len) &&
			specified;
	}
	// параметры заданы неявно?
	if (params_type == V_ASN1_OBJECT)
	{
		int nid = OBJ_obj2nid((const ASN1_OBJECT*)params);
		return evpBign_nid2params(key->params, nid);
	}
	return 0;
}

static int evpBign_pub_decode(bign_key* key, const X509_PUBKEY* pk)
{
	const octet* pubkey;
	int pubkey_len;
	const void* params;
	X509_ALGOR* palg;
	int params_type;
	// разобрать SubjectPublicKeyInfo
	if (!X509_PUBKEY_get0_param(0, &pubkey, &pubkey_len, &palg, pk))
		return 0;
	X509_ALGOR_get0(0, &params_type, &params, palg);
	// декодировать параметры открытого ключа
	if (!evpBign_pub_decode0(key, params_type, params))
		goto err;
	// декодировать открытый ключ
	if (!evpBign_asn1_o2i_pubkey(key, &pubkey, pubkey_len))
		goto err;
	return 1;
err:
	if (key)
		blobClose(key);
	return 0;
}

static int evpBign_priv_decode(bign_key* key, const PKCS8_PRIV_KEY_INFO* p8)
{
	const octet* privkey;
	int privkey_len;
	const void* params;
	const X509_ALGOR* palg;
	int params_type;
	// разобрать PrivateKeyInfo
	if (!PKCS8_pkey_get0(0, &privkey, &privkey_len, &palg, p8))
		return 0;
	X509_ALGOR_get0(0, &params_type, &params, palg);
	// декодировать параметры открытого ключа
	if (!evpBign_pub_decode0(key, params_type, params))
		goto err;
	// проверить длину личного ключа
	if (privkey_len * 4 != (int)key->params->l)
		goto err;
	// сохранить личный ключ
	memCopy(key->privkey, privkey, privkey_len);
	// вычислить открытый ключ
	if (bignPubkeyCalc(key->pubkey, key->params, key->privkey) != ERR_OK)
		goto err;
	return 1;
err:
	if (key)
		blobClose(key);
	return 0;
}

static int pem_params_parse(const char* pem, char* der, size_t* len)
{
    const char* walker;
    const char* checker;
    const char header[] = "-----BEGIN bign PARAMETERS-----";
    const char footer[] = "-----END bign PARAMETERS-----";
    char buf[PARAM_BUF_SIZE];
    char* setter;
    walker = pem;
    while(isspace(*walker))
        walker++;
    checker = header;
    while (*walker++ == *checker++);
    checker--;
    if(*checker) {
        return 0;
    }
    setter = buf;
    while(*walker) {
        if(*walker == '-')
            break;
        if (!isspace(*walker))
            *setter++ = *walker;
        walker++;
    }
    *setter = 0;
    checker = footer;
    while (*walker++ == *checker++);
    checker--;
    if(*checker) {
        return 0;
    }
    if (der)
        b64To(der, len, buf);
    return *len;
}


/*
 * Start blatant code steal. Alternative: Open up d2i_X509_PUBKEY_INTERNAL
 * as per https://github.com/openssl/openssl/issues/16697 (TBD)
 * Code from openssl/crypto/x509/x_pubkey.c as
 * ossl_d2i_X509_PUBKEY_INTERNAL is presently not public
 */
struct X509_pubkey_st {
    X509_ALGOR *algor;
    ASN1_BIT_STRING *public_key;

    EVP_PKEY *pkey;

    /* extra data for the callback, used by d2i_PUBKEY_ex */
    OSSL_LIB_CTX *libctx;
    char *propq;
};

ASN1_SEQUENCE(X509_PUBKEY_INTERNAL) = {
        ASN1_SIMPLE(X509_PUBKEY, algor, X509_ALGOR),
        ASN1_SIMPLE(X509_PUBKEY, public_key, ASN1_BIT_STRING)
} static_ASN1_SEQUENCE_END_name(X509_PUBKEY, X509_PUBKEY_INTERNAL)

static X509_PUBKEY *d2i_X509_PUBKEY_INTERNAL(
    const unsigned char **pp, long len, OSSL_LIB_CTX *libctx
) {
    X509_PUBKEY *xpub = OPENSSL_zalloc(sizeof(*xpub));

    if (xpub == NULL)
        return NULL;
    return (X509_PUBKEY *)ASN1_item_d2i_ex(
        (ASN1_VALUE **)&xpub, pp, len, 
        ASN1_ITEM_rptr(X509_PUBKEY_INTERNAL), libctx, NULL);
}
/* end steal https://github.com/openssl/openssl/issues/16697 */

/*
*******************************************************************************
Декодер bign
*******************************************************************************
*/

typedef struct 
{
	int save_parameters;
    bee2_prv_ctx* prv;
} bign_decoder_ctx;

static void *bign_key_decoder_newctx(void *provctx) 
{
    bign_decoder_ctx *ctx = blobCreate(sizeof(bign_decoder_ctx));
     printf("bign_key_decoder_newctx start\n");
    if (ctx == NULL) {
        return NULL;
    }
    ctx->prv = provctx;
    ctx->save_parameters = 1;
    return ctx;
}

static void bign_key_decoder_freectx(void *vctx) 
{
    bign_decoder_ctx *ctx = (bign_decoder_ctx *)vctx;
    if (ctx) {
        blobClose(ctx);
    }
}

static int bign_key_decoder_does_selection(void *provctx, int selection) 
{ 
    printf("bign_key_decoder_does_selection start %d\n", selection & BIGN_POSSIBLE_SELECTIONS);
	return (selection & BIGN_POSSIBLE_SELECTIONS) ? 1 : 0;
}

static int bign_key_decoder_decode(void *vctx, OSSL_CORE_BIO *in, 
    int selection, OSSL_CALLBACK *data_cb, void *data_cbarg, 
    OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg
) {
    bign_decoder_ctx *ctx = (bign_decoder_ctx *)vctx;
	octet buf[PARAM_BUF_SIZE];
	octet der[PARAM_BUF_SIZE];
	size_t read = 0;
    const unsigned char* walker;
    int ret = 0;
    PKCS8_PRIV_KEY_INFO* p8;
    bign_key* key = 0;
    X509_PUBKEY* pubkey;
    printf("bign_key_decoder_decode start\n");
    if (in == NULL) {
        return 0;
    }
    if(!ctx->prv->core_func.c_bio_read_ex(in, buf, PARAM_BUF_SIZE, &read))
		return 0;

    printf("bign_key_decoder_decode read %ld\n", read);
    if (!(selection & BIGN_POSSIBLE_SELECTIONS)) {
        return 0;
    }
    // создать ключ
	key = (bign_key*)blobCreate(sizeof(bign_key));
	if (!key)
		return 0;
	memSetZero(key, sizeof(bign_key));
    printf("bign_key_decoder_decode selection %d\n", selection);
    walker = buf;
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) 
    {
        printf("bign_key_decoder_decode private key\n");
        p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &walker, read);
        if (!p8)
            goto err;
        // декодировать параметры личного ключа
        if (!evpBign_priv_decode(key, p8))
            goto err;
    }  
    else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)   
    {
        // Вызов d2i_X509_PUBKEY порождает рекурсию
        // pubkey = d2i_X509_PUBKEY(NULL, &walker, read);
        pubkey = d2i_X509_PUBKEY_INTERNAL(&walker, read, NULL);
        if (!pubkey)
            goto err;
        printf("bign_key_decoder_decode public key decoded\n");
        // декодировать параметры открытого ключа
        if(!evpBign_pub_decode(key, pubkey))
            goto err;
    }
    else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) 
    {
        printf("bign_key_decoder_decode parameters only\n");
        bool_t specified;
        if (!pem_params_parse((char*)buf, (char*)der, &read))
            goto err;
        walker = der;
        if (!evpBign_asn1_d2i_params(key, &specified, &walker, read))
            goto err;
        if (specified)
            key->flags |= EVP_BIGN_PKEY_ENC_PARAMS_SPECIFIED
                | EVP_BIGN_PKEY_ENC_PARAMS_COFACTOR;
    }
 
	// Передача ключа по ссылке во внешнее окружение
    if (key != NULL) {
        OSSL_PARAM params[4];
        int object_type = OSSL_OBJECT_UNKNOWN;
        printf("bign_key_decoder_decode bign_key export\n");

        params[0] =
            OSSL_PARAM_construct_int("type", &object_type);
        params[1] =
            OSSL_PARAM_construct_utf8_string("data-type", (char *)"bign", 0);    
        // Адрес ключа передается как строка октетов
        params[2] =
            OSSL_PARAM_construct_octet_string("reference",
                                              &key, sizeof(bign_key));
        params[3] = OSSL_PARAM_construct_end();
        ret = data_cb(params, data_cbarg);
    }
    printf("bign_key_decoder_decode finish %d\n", ret);
    return ret;
err:
    if (key)
 		blobClose(key);
    return ret;
}

/* Settable parameters for the decoder context */
static const OSSL_PARAM *bign_key_decoder_settable_ctx_params(void *provctx) {
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int("save-parameters", NULL), 
        OSSL_PARAM_END
    };
    return params;
}

/* Set decoder parameters */
static int bign_key_decoder_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
    const OSSL_PARAM *p;
    bign_decoder_ctx *ctx = (bign_decoder_ctx *)vctx;

	p = OSSL_PARAM_locate_const(params, "save-parameters");
    if (p != NULL) {
        if (!OSSL_PARAM_get_int(p, &ctx->save_parameters))
            return 0;
    }
    return 1;
}

const OSSL_DISPATCH bign_key_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (void (*)(void))bign_key_decoder_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (void (*)(void))bign_key_decoder_freectx },
    { OSSL_FUNC_DECODER_DECODE, (void (*)(void))bign_key_decoder_decode },
    { OSSL_FUNC_DECODER_SETTABLE_CTX_PARAMS,
      (void (*)(void))bign_key_decoder_settable_ctx_params },
    { OSSL_FUNC_DECODER_SET_CTX_PARAMS,
      (void (*)(void))bign_key_decoder_set_ctx_params },
    { OSSL_FUNC_DECODER_DOES_SELECTION, 
        (void (*)(void)) bign_key_decoder_does_selection},
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3