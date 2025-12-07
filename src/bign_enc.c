/*
*******************************************************************************
\file bign_enc.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign key encoders for Bee2prv provider
\created 2025.07.31
\version 2025.08.18
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <string.h>

#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include "bee2/core/b64.h"
#include "bee2/core/blob.h"
#include "bee2/core/err.h"
#include "bee2/core/hex.h"
#include "bee2/core/mem.h"
#include "bee2/core/str.h"
#include "bee2/core/util.h"
#include "bee2prv/bee2prv.h"
#include "bee2prv/oids.h"

/*
*******************************************************************************
Функции экспорта bign
*******************************************************************************
*/

static int bign_pub_encode0(void** params, int* params_type,
	const bign_key* key)
{
	octet* out = 0;
	int out_len;
	bool_t specified;
	// кодировать
	out_len = evpBign_asn1_i2d_params(&out, &specified, key);
	if (out_len <= 0)
		return 0;
	// явные параметры?
	if (specified)
	{
		ASN1_STRING* str;
		str = ASN1_STRING_new();
		if (!str)
		{
			OPENSSL_free(out);
			return 0;
		}
		str->data = out;
		str->length = out_len;
		*params = str;
		*params_type = V_ASN1_SEQUENCE;
	}
	// именованные параметры?
	else
	{
		ASN1_OBJECT* obj;
		OPENSSL_free(out);
		obj = OBJ_nid2obj(evpBign_params2nid(key->params));
		if (!obj)
			return 0;
		*params = obj;
		*params_type = V_ASN1_OBJECT;
	}
	return 1;
}

static int bign_pub_encode(X509_PUBKEY* pk, const bign_key* key)
{
	void* params = 0;
	int params_type = 0;
	octet* pubkey = 0;
	int pubkey_len;
	// кодировать параметры
	if (!bign_pub_encode0(&params, &params_type, key))
		goto err;
	// кодировать открытый ключ
	pubkey_len = evpBign_asn1_i2o_pubkey(&pubkey, key);
	if (pubkey_len <= 0)
		goto err;
	// кодировать SubjectPublicKeyInfo
	if (X509_PUBKEY_set0_param(pk, OBJ_nid2obj(NID_bign_pubkey),
			params_type, params, pubkey, pubkey_len))
		return 1;
err:
	if (params_type == V_ASN1_SEQUENCE)
		ASN1_STRING_free((ASN1_STRING*)params);
	else if (params_type == V_ASN1_OBJECT)
		ASN1_OBJECT_free((ASN1_OBJECT*)params);
	if (pubkey)
		OPENSSL_free(pubkey);
	return 0;
}

static int bign_priv_encode(PKCS8_PRIV_KEY_INFO* p8, const bign_key* key)
{
	void* params = 0;
	int params_type = 0;
	octet* privkey = 0;
	// кодировать параметры
	if (!bign_pub_encode0(&params, &params_type, key))
		goto err;
	// кодировать личный ключ
	privkey = (octet*)OPENSSL_malloc(key->params->l / 4);
	if (privkey == 0)
		goto err;
	memCopy(privkey, key->privkey, key->params->l / 4);
	// кодировать PrivateKeyInfo
	if (PKCS8_pkey_set0(p8, OBJ_nid2obj(NID_bign_pubkey), 0,
		params_type, params, privkey, (int)key->params->l / 4))
		return 1;
err:
	if (params_type == V_ASN1_SEQUENCE)
		ASN1_STRING_free((ASN1_STRING*)params);
	else if (params_type == V_ASN1_OBJECT)
		ASN1_OBJECT_free((ASN1_OBJECT*)params);
	if (privkey)
		OPENSSL_free(privkey);
	return 0;
}

/*
*******************************************************************************
Кодер bign
*******************************************************************************
*/

typedef struct 
{
	int save_parameters;
    bee2_prv_ctx* prv;
} bign_encoder_ctx;

static void *bign_key_encoder_newctx(void *provctx) 
{
    bign_encoder_ctx *ctx = blobCreate(sizeof(bign_encoder_ctx));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->prv = provctx;
    ctx->save_parameters = 1;
    return ctx;
}

static void bign_key_encoder_freectx(void *vctx) 
{
    bign_encoder_ctx *ctx = (bign_encoder_ctx *)vctx;
    if (ctx) {
        blobClose(ctx);
    }
}

static int bign_key_encoder_does_selection(void *vctx, int selection) 
{ 
	return (selection & BIGN_POSSIBLE_SELECTIONS) ? 1 : 0;
}


static size_t bign_key_encode_der(
    octet** out, const bign_key *pkey, int selection
) {
	size_t len = 0;
    PKCS8_PRIV_KEY_INFO* p8 = NULL;
    X509_PUBKEY* pubkey;

    if (pkey == NULL || !(selection & BIGN_POSSIBLE_SELECTIONS)) 
        return 0;

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) 
    {
        p8 = PKCS8_PRIV_KEY_INFO_new();
        if (p8)
		{
			if (bign_priv_encode(p8, pkey)) 
				len = i2d_PKCS8_PRIV_KEY_INFO(p8, out);
			PKCS8_PRIV_KEY_INFO_free(p8);
		}
    } 
    else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) 
    {
        pubkey = X509_PUBKEY_new();
        if (pubkey) 
		{
			if(bign_pub_encode(pubkey, pkey))
				len = i2d_X509_PUBKEY(pubkey, out);
			X509_PUBKEY_free(pubkey);
		}	
    }  
    else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) 
    {
	    bool_t specified;
	    // кодировать
		len = evpBign_asn1_i2d_params(out, &specified, pkey);
    }   
    return len;
}


static int bign_key_encoder_der_encode(
    void *vctx, OSSL_CORE_BIO *out, const void *key, const OSSL_PARAM params[], 
    int selection, OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg
) {
    const bign_key *pkey = (const bign_key *)key;
    bign_encoder_ctx *ctx = (bign_encoder_ctx *)vctx;
	octet* der;
	octet* p;
	size_t len = 0;
	size_t written = 0;
	int ret = 0;
	if (out == NULL) {
        return 0;
    }
	len = bign_key_encode_der(NULL, pkey, selection);
	p = der = blobCreate(len);
	if (len == bign_key_encode_der(&p, pkey, selection)
		&& ctx->prv->core_func.c_bio_write_ex(out, der, len, &written))
		ret = 1;
	blobClose(der);
    return ret;
}

static int bign_key_encoder_pem_encode(
    void *vctx, OSSL_CORE_BIO *out, const void *key, const OSSL_PARAM params[], 
    int selection, OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg
) {
    const bign_key *pkey = (const bign_key *)key;
    bign_encoder_ctx *ctx = (bign_encoder_ctx *)vctx;
	octet* der;
	octet* p;
	size_t len = 0;
	char* buf = 0;
	size_t buf_len = 0;
	size_t written = 0;
	const char* header = 0;
	const char* footer = 0;
    char* walker = 0;
    int ret = 0;

	if (out == NULL) {
        return 0;
    }
	len = bign_key_encode_der(NULL, pkey, selection);
	p = der = blobCreate(len);
	if (len != bign_key_encode_der(&p, pkey, selection))
	{
		blobClose(der);
		return 0;
	}
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) 
    {
		header = "-----BEGIN PRIVATE KEY-----\n";
		footer = "\n-----END PRIVATE KEY-----\n";
    } 
    else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) 
    {
		header = "-----BEGIN PUBLIC KEY-----\n";
		footer = "\n-----END PUBLIC KEY-----\n";   
    }  
    else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) 
    {
		header = "-----BEGIN bign PARAMETERS-----\n";
		footer = "\n-----END bign PARAMETERS-----\n"; 
	}
	buf_len = 4 * ((len + 2) / 3) + strLen(header) + strLen(footer) + 1;
	buf = blobCreate(buf_len);

    strCopy(buf, header);
    walker = buf + strlen(buf);
    b64From(walker, der, len);
    walker = buf + strlen(buf);
    strCopy(walker, footer);
	len = strlen(buf);
	blobClose(der);

	if(ctx->prv->core_func.c_bio_write_ex(out, buf, len, &written))
		ret = 1;
	blobClose(buf);
    return ret;
}

static int evpBign_print_hex(BIO* bp, const void* buf, size_t len)
{
	const octet* tmp = (const octet*)buf;
	while (len--)
		if (BIO_printf(bp, "%02x", *tmp++) <= 0)
			return 0;
	return 1;
}

static int evpBign_param_print(BIO* bp, const bign_key* key, int indent)
{
	int nid;
	// именованная кривая?
	nid = evpBign_params2nid(key->params);
	if (nid)
	{
		if (!BIO_indent(bp, indent, 128) ||
			BIO_printf(bp, "Std Params: %s\n", OBJ_nid2sn(nid)) <= 0)
			return 0;
	}
	else
	{
		size_t len = O_OF_B(key->params->l) * 2;
		if (len != 32 && len != 48 && len != 64 ||
			!BIO_indent(bp, indent, 128) || BIO_printf(bp, "p:    ") <= 0 ||
			!evpBign_print_hex(bp, key->params->p, len) ||
			BIO_printf(bp, "\nq:    ") <= 0 ||
			!evpBign_print_hex(bp, key->params->q, len) ||
			BIO_printf(bp, "\na:    ") <= 0 ||
			!evpBign_print_hex(bp, key->params->a, len) ||
			BIO_printf(bp, "\nb:    ") <= 0 ||
			!evpBign_print_hex(bp, key->params->b, len) ||
			BIO_printf(bp, "\nyG:   ") <= 0 ||
			!evpBign_print_hex(bp, key->params->yG, len) ||
			BIO_printf(bp, "\nseed: ") <= 0 ||
			!evpBign_print_hex(bp, key->params->seed, 8) ||
			BIO_printf(bp, "\n") <= 0)
			return 0;
	}
	return 1;
}

static int bign_key_encoder_text_encode(
    void *vctx, OSSL_CORE_BIO *out, const void *key, const OSSL_PARAM params[], 
    int selection, OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg
) {
    const bign_key *bkey = (const bign_key *)key;
    bign_encoder_ctx *ctx = (bign_encoder_ctx *)vctx;
	size_t len = 0;
	char* buf = 0;
	size_t buf_len = 0;
	size_t written = 0;
    int ret = 0;
	size_t indent = 0;
	BIO* bp = BIO_new(BIO_s_mem());
	if (!bp)
		goto err;

	if (out == NULL || bkey->params == NULL) {
        goto err;
    }
	len = O_OF_B(bkey->params->l) * 2;
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) 
    {
		if(!BIO_indent(bp, indent, 128) ||
			BIO_printf(bp, "Privkey: ") <= 0 ||
			!evpBign_print_hex(bp, bkey->privkey, len) ||
			BIO_printf(bp, "\n") <= 0)
		{
			goto err;
		}
    } 
    else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) 
    {
		if(!BIO_indent(bp, indent, 128) ||
			BIO_printf(bp, "Pubkey: ") <= 0 ||
			!evpBign_print_hex(bp, bkey->pubkey, len * 2) ||
			BIO_printf(bp, "\n") <= 0)
		{
			goto err;
		}   
    }  
    else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) 
    {
		if(!evpBign_param_print(bp, bkey, indent))
			goto err;
	}

	buf_len = BIO_get_mem_data(bp, &buf);
	if(ctx->prv->core_func.c_bio_write_ex(out, buf, buf_len, &written))
		ret = 1;
err:
	BIO_free(bp);
    return ret;
}

static const OSSL_PARAM *bign_key_encoder_settable_ctx_params(void *provctx) {
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int("save-parameters", NULL), 
        OSSL_PARAM_END
    };
    return params;
}

static int bign_key_encoder_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
    const OSSL_PARAM *p;

    bign_encoder_ctx *ctx = (bign_encoder_ctx *)vctx;
	p = OSSL_PARAM_locate_const(params, "save-parameters");
    if (p != NULL) {
        if (!OSSL_PARAM_get_int(p, &ctx->save_parameters))
            return 0;
    }
    return 1;
}

/*
*******************************************************************************
Таблица функций кодирования bign
*******************************************************************************
*/

/* Dispatch table for the encoder functions */
const OSSL_DISPATCH bign_key_encoder_der_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX, (void (*)(void))bign_key_encoder_newctx },
    { OSSL_FUNC_ENCODER_FREECTX, (void (*)(void))bign_key_encoder_freectx },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, 
        (void (*)(void))bign_key_encoder_does_selection },
    { OSSL_FUNC_ENCODER_ENCODE, (void (*)(void))bign_key_encoder_der_encode },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS, 
        (void (*)(void))bign_key_encoder_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, 
        (void (*)(void))bign_key_encoder_set_ctx_params },
    { 0, NULL }
};

/* Dispatch table for the encoder functions */
const OSSL_DISPATCH bign_key_encoder_pem_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX, (void (*)(void))bign_key_encoder_newctx },
    { OSSL_FUNC_ENCODER_FREECTX, (void (*)(void))bign_key_encoder_freectx },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, 
        (void (*)(void))bign_key_encoder_does_selection },
    { OSSL_FUNC_ENCODER_ENCODE, (void (*)(void))bign_key_encoder_pem_encode },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS, 
        (void (*)(void))bign_key_encoder_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, 
        (void (*)(void))bign_key_encoder_set_ctx_params },
    { 0, NULL }
};

/* Dispatch table for the encoder functions */
const OSSL_DISPATCH bign_key_encoder_text_functions[] = {
    { OSSL_FUNC_ENCODER_NEWCTX, (void (*)(void))bign_key_encoder_newctx },
    { OSSL_FUNC_ENCODER_FREECTX, (void (*)(void))bign_key_encoder_freectx },
    { OSSL_FUNC_ENCODER_DOES_SELECTION, 
        (void (*)(void))bign_key_encoder_does_selection },
    { OSSL_FUNC_ENCODER_ENCODE, (void (*)(void))bign_key_encoder_text_encode },
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS, 
        (void (*)(void))bign_key_encoder_settable_ctx_params },
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, 
        (void (*)(void))bign_key_encoder_set_ctx_params },
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3