/*
*******************************************************************************
\file bign_kmgmt.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign key management for Bee2prv provider
\created 2025.07.31
\version 2025.09.02
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <openssl/core_names.h>
#include <stdio.h>
#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>

#include "bee2/core/blob.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/str.h"
#include "bee2/core/util.h"

#include "bee2prv/bee2prv.h"
#include "bee2prv/oids.h"

/*
Функция очистки ключей OSSL_FUNC_KEYMGMT_FREE является обязательной.
Должна быть реализована хотя бы одна из следующих функций:
1) функция создания ключей OSSL_FUNC_KEYMGMT_NEW;
2) функция загрузки ключей OSSL_FUNC_KEYMGMT_LOAD;
3) функция импорта ключей OSSL_FUNC_KEYMGMT_IMPORT.
Функция проверки наличия ключей OSSL_FUNC_KEYMGMT_HAS является обязательной.
Функция генерации ключей OSSL_FUNC_KEYMGMT_GEN требует наличия функций 
инициализации генерации OSSL_FUNC_KEYMGMT_GEN_INIT и очистки контекста 
генерации OSSL_FUNC_KEYMGMT_GEN_CLEANUP.
Функция чтения параметров OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS требует наличия 
OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS.
Функция установки параметров OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS требует наличия 
OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS.
OSSL_FUNC_KEYMGMT_GET_PARAMS требует наличия OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS.
OSSL_FUNC_KEYMGMT_SET_PARAMS требует наличия  OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS.
OSSL_FUNC_KEYMGMT_EXPORT требует наличия OSSL_FUNC_KEYMGMT_EXPORT_TYPES
OSSL_FUNC_KEYMGMT_IMPORT требует наличия OSSL_FUNC_KEYMGMT_IMPORT_TYPES
*/

const char* bign_default_md(int l) 
{
    switch(l) 
    {
        case 128:
            return "belt-hash";
        case 192:
            return "bash386";
        case 256:
            return "bash512";
        default:
            return NULL;
    }
}

const char* bign_alg_id(int l) 
{
    switch(l) 
    {
        case 128:
            return SN_bign_with_hbelt;
        case 192:
            return SN_bign_with_bash384;
        case 256:
            return SN_bign_with_bash512;
        default:
            return NULL;
    }
}

const char* bign_alg_curve(int l) 
{
    switch(l) 
    {
        case 128:
            return SN_bign_curve256v1;
        case 192:
            return SN_bign_curve384v1;
        case 256:
            return SN_bign_curve512v1;
        default:
            return NULL;
    }
}

typedef struct bign_gen_ctx
{
	int params_nid;		    /*< идентификатор параметров */	
	u8 flags;			    /*< флаги */
	bign_params params[1];  /*< параметры */	
    int selection;          /*< выбор объектов генерации */
} bign_gen_ctx;

// Функция OSSL_FUNC_keymgmt_has() должна проверять наличие всех опций,
// указанных в селекторе и возвращать 1 только в случае наличия всех объектов,
// заданных битами селектора. В случае отсуствия ключей или параметров
// соотвествующая область памяти обнуляется.
static int prvBign_key_has(const void *keydata, int selection)
{
    const bign_key *key = keydata;
    int ok = 1;
    printf("prvBign_key_has start\n");
    if (key == NULL)
        return 0;
    if ((selection & BIGN_POSSIBLE_SELECTIONS) == 0)
        return 0; 

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
        ok = ok && !memIsZero(key->pubkey, sizeof(key->pubkey));
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        ok = ok && !memIsZero(key->privkey, sizeof(key->privkey));
    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0)
        ok = ok && !memIsZero(key->params, sizeof(key->params));
    return ok;
}

static void *prvBign_key_newctx(void *provctx) 
{
    bign_key *ctx = blobCreate(sizeof(bign_key));
    printf("prvBign_key_newctx start\n");
    if (ctx == NULL) 
        return NULL;
    memSetZero(ctx, sizeof(bign_key));
    return ctx;
}

static void prvBign_key_freectx(void *vctx) {
    printf("prvBign_key_freectx start\n");
    blobClose(vctx);
}

static void *prvBign_dup(const void *keydata_from, int selection)
{
    bign_key* key = blobCopy(0, (blob_t) keydata_from);
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY == 0)
        memSetZero(key->privkey, sizeof(key->privkey));
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY == 0)
        memSetZero(key->pubkey, sizeof(key->pubkey));
    return key;
}

void print_bign_key(bign_key* key)
{
    size_t l = key->params->l;
    printf("Bign key\nPrivate:\n");
    for(size_t i = 0; i < l / 4; i++)
        printf("%02x", key->privkey[i]);
    printf("\nPublic:\n");
    for(size_t i = 0; i < l / 2; i++)
        printf("%02x", key->pubkey[i]);
    printf("\nParams:\n l = %zu\n", l);
}

 void *prvBign_key_load(const void *reference, size_t size) 
 {
    bign_key *ctx;
    ASN1_OBJECT *otmp = OBJ_nid2obj(NID_belt_ecb128);
    printf("prvBign_key_load start\n");
    printf("cipher nid %d\n", OBJ_sn2nid("belt-ecb128"));
    printf("cipher alg %p\n", otmp);
    if(otmp)
        printf("nid %p\n", OBJ_get0_data(otmp));
    

    if (size == sizeof(bign_key)) 
    {
        /* В ссылке передается адрес объекта */
        ctx = *(bign_key **)reference;
        print_bign_key(ctx);

        /* Захватываем объект и обнуляем исходную ссылку */
        *(bign_key **)reference = NULL;
        return ctx;
    }
    return NULL;
}

static int prvBign_param_cmp(const bign_key* keya, const bign_key* keyb)
{
	size_t len;
	// обработать уровень стойкости
	if (keya->params->l != keyb->params->l ||
		(keya->params->l != 128 && 
			keya->params->l != 192 && 
				keya->params->l != 256))
		return 0;
	len = 2 * O_OF_B(keya->params->l);
	// сравнить параметры
	return memEq(keya->params->p, keyb->params->p, len) &&
		memEq(keya->params->q, keyb->params->q, len) &&
		memEq(keya->params->a, keyb->params->a, len) &&
		memEq(keya->params->b, keyb->params->b, len) &&
		memEq(keya->params->yG, keyb->params->yG, len);
}

static int prvBign_match(const void *key1, const void *key2, int selection)
{
    const bign_key *keya = key1;
    const bign_key *keyb = key2;
    int ok = 1;
    printf("prvBign_match start\n");

    ok = prvBign_param_cmp(keya, keyb);

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
        if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
            ok = ok && memEq(
                keya->pubkey, keyb->pubkey, O_OF_B(keya->params->l) * 4);
        }
        if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
            ok = ok && memEq(
                keya->pubkey, keyb->pubkey, O_OF_B(keya->params->l) * 4);
        }
    }
    return ok;
}

static int prvBign_validate(const void *keydata, int selection, int checktype)
{
    const bign_key *key = keydata;
    int ok = 1;
    printf("prvBign_validate start\n");

    if ((selection & BIGN_POSSIBLE_SELECTIONS) == 0)
        return 1;

    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0)
        ok = ok && (bignParamsVal(key->params) == ERR_OK);

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
        ok = ok && (bignPubkeyVal(key->params, key->pubkey) == ERR_OK);

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
        == OSSL_KEYMGMT_SELECT_KEYPAIR)
       ok = ok && (bignKeypairVal(
            key->params, key->privkey, key->pubkey) == ERR_OK);
    return ok;
}


// Обязательные параметры. Используются при проверке подписи.
static const OSSL_PARAM *prvBign_key_gettable_params(void *provctx) 
{
    static const OSSL_PARAM params[] = 
    {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int("security-category", NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_END
    };
    printf("prvBign_key_gettable_params start\n");
    return params;
}  

static int prvBign_key_get_params(void *keydata, OSSL_PARAM params[]) 
{
    bign_key *key = (bign_key *)keydata;
    OSSL_PARAM *p;
    int l;
    printf("prvBign_key_get_params start\n");
    print_params(params);
    if (!key)
        return 1;
    l = key->params->l;
    if (((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST)) 
        != NULL) && (l == 128 || l == 192 || l == 256) 
        && !OSSL_PARAM_set_utf8_string(p, bign_default_md(l)))
        return 0;     
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL
        && !OSSL_PARAM_set_int(p, l / 8 * 3))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, l * 2))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, l))
        return 0;
    if ((p = OSSL_PARAM_locate(params, "security-category")) != NULL
        && !OSSL_PARAM_set_int(p, 0))
        return 0;
    if (((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME)) != NULL)
        && !OSSL_PARAM_set_utf8_string(p, bign_alg_curve(l)))
        return 0; 
    if ((p = OSSL_PARAM_locate(params, "encoded-pub-key")) != NULL) {
        printf("prvBign_key_get_params encoded-pub-key !!!!!!!!!\n");
        if (!OSSL_PARAM_set_octet_string(p, NULL, 0))
            return 0;
    }
    return 1;
}

/*
*******************************************************************************
Генерация ключей и параметров bign
*******************************************************************************
*/

static void *prvBign_gen_init(
    void *provctx, int selection,const OSSL_PARAM params[]
) {
    struct bign_gen_ctx *gctx = NULL;
    printf("prvBign_gen_init start\n");

    if ((selection & BIGN_POSSIBLE_SELECTIONS) == 0)
        return NULL;

    if ((gctx = blobCreate(sizeof(*gctx))) != NULL) 
    {
        gctx->selection = selection;
        gctx->params_nid = NID_undef;
        gctx->flags = 0;
    }
    return gctx;
}

static int prvBign_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    struct bign_gen_ctx *gctx = genctx;
    const OSSL_PARAM *p;
    char curve[16];
    int nid;
    printf("prvBign_gen_set_params start\n");

    if (gctx == NULL)
        return 0;
    
    // долговременные параметры
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != NULL || ((p = OSSL_PARAM_locate_const(params, "params")) != NULL)) 
    {
        if (p->data_type != OSSL_PARAM_UTF8_STRING || p->data_size > 15) 
        {
            ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
            return 0;
        }
        memCopy(curve, p->data, p->data_size);
        curve[p->data_size] = 0;
		nid = OBJ_sn2nid(curve);
		if (nid == NID_undef)
			nid = OBJ_ln2nid(curve);
		if (nid == NID_undef)
			return 0;
        gctx->params_nid = nid;
    }

    // опции кодирования параметров
    p = OSSL_PARAM_locate_const(params, "enc_params");
    if (p != NULL) 
    {
        if (strEq(p->data, "specified"))
			gctx->flags |= EVP_BIGN_PKEY_ENC_PARAMS_SPECIFIED;
		if (strEq(p->data, "cofactor"))
			gctx->flags |= EVP_BIGN_PKEY_ENC_PARAMS_COFACTOR;
    }
    return 1;
}

static const OSSL_PARAM *prvBign_gen_settable_params(
    void *genctx, void *provctx
) {
    static OSSL_PARAM settable[] = 
    {
        // Имя кривой для поддержки TLS
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        // Имя кривой для совместимости с Bee2evp
        OSSL_PARAM_utf8_string("params", NULL, 0), 
        // Опции кодирования параметров                        
        OSSL_PARAM_utf8_string("enc_params", NULL, 0),                                                
        OSSL_PARAM_END
    };
    printf("prvBign_gen_settable_params start\n");
    return settable;
}

static int prvBign_gen_set_template(void *genctx, void *templ)
{
    struct bign_gen_ctx *gctx = genctx;
    bign_key *key = templ;
    printf("prvBign_gen_set_template start\n");

    if (gctx == NULL || key == NULL)
        return 0;
    *(gctx->params) = *(key->params);
    gctx->flags = key->flags;
    return 1;
}


static void* prvBign_key_generate(void *vctx, OSSL_CALLBACK *cb, void *cbarg) 
{
    bign_gen_ctx *gctx = (bign_gen_ctx *)vctx;
    bign_key* key;
    printf("prvBign_key_generate start\n");

	// разобрать указатели
	ASSERT(memIsValid(gctx, sizeof(bign_gen_ctx)));
	// генератор не работает? 
	if (!rngIsValid())
		return 0;

	// создать ключ
    key = (bign_key*)blobCreate(sizeof(bign_key));
	if (!key)
		return 0;

	// ключ уже есть в контексте
	if (!memIsZero(gctx->params, sizeof(bign_params)))
	{
		// переписать параметры
		memCopy(&key->params, &gctx->params, sizeof(bign_params));
	}
	// ключа нет в контексте
	else
	{
    	// не задан идентификатор параметров?
        if (!gctx->params_nid)
            return 0;    
		// загрузить параметры
		if (!evpBign_nid2params(key->params, gctx->params_nid))
		{
			blobClose(key);
			return 0;
		}
	}
    // установить флаги кодирования
	key->flags = gctx->flags;
    if (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
    {
        // сгенерировать пару ключей
        if(bignKeypairGen(key->privkey, key->pubkey, key->params, 
            rngStepR, 0) != ERR_OK) 
        {
            blobClose(key);
            return 0;
        }
    }
    return key;
}

static void prvBign_gen_cleanup(void *genctx)
{
    struct bign_gen_ctx *gctx = genctx;
    printf("prvBign_gen_cleanup start\n");
    if (gctx)
        blobClose(gctx);
}

#define BUFSIZE 1000
#if defined(NDEBUG) || defined(OPENSSL_NO_STDIO)
static void debug_print(const char *fmt, ...)
{
}
#else
static void debug_print(const char *fmt, ...)
{
    char out[BUFSIZE];
    va_list argptr;

    va_start(argptr, fmt);
    vsnprintf(out, BUFSIZE, fmt, argptr);
    va_end(argptr);
    fprintf(stderr, "TEMPLATE_KM: %s", out);
}
#endif

static int key_to_params(void *key, OSSL_PARAM_BLD *tmpl,
                         OSSL_PARAM params[], int include_private)
{
    if (key == NULL)
        return 0;

    /* add public and/or private key parts to templ as possible */

    return 1;
}

static int template_export(void *key, int selection, OSSL_CALLBACK *param_cb,
                           void *cbarg)
{
    OSSL_PARAM_BLD *tmpl;
    OSSL_PARAM *params = NULL;
    int ret = 0;

    debug_print("export %p\n", key);
    if (key == NULL)
        return 0;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;

    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL)
        return 0;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
        int include_private = ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0);

        if (!key_to_params(key, tmpl, NULL, include_private))
            goto err;
    }

    params = OSSL_PARAM_BLD_to_param(tmpl);
    if (params == NULL)
        goto err;

    ret = param_cb(params, cbarg);
    OSSL_PARAM_free(params);
err:
    OSSL_PARAM_BLD_free(tmpl);
    debug_print("export result %d\n", ret);
    return ret;
}

static ossl_inline int ossl_param_is_empty(const OSSL_PARAM params[])
{
    return params == NULL || params->key == NULL;
}

static int ossl_template_key_fromdata(void *key,
                                      const OSSL_PARAM params[],
                                      int include_private)
{
    const OSSL_PARAM *param_priv_key = NULL, *param_pub_key;

    if (key == NULL)
        return 0;
    if (ossl_param_is_empty(params))
        return 0;

    /* validate integrity of key (algorithm type specific) */

    param_pub_key = OSSL_PARAM_locate_const(params, "pub");
    if (include_private)
        param_priv_key =
            OSSL_PARAM_locate_const(params, "priv");

    if (param_pub_key == NULL && param_priv_key == NULL)
        return 0;

    if (param_priv_key != NULL) {
        /* retrieve private key and check integrity */
    }

    if (param_pub_key != NULL) {
        /* retrieve public key and check integrity */
    }

    return 1;
}

static int template_import(void *key, int selection, const OSSL_PARAM params[])
{
    int ok = 1;
    int include_private;

    debug_print("import %p\n", key);
    if (key == NULL)
        return 0;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;

    include_private = selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY ? 1 : 0;
    ok = ok && ossl_template_key_fromdata(key, params, include_private);

    debug_print("import result %d\n", ok);
    return ok;
}
   
static const OSSL_PARAM template_key_types[] = {
    OSSL_PARAM_octet_string("pub", NULL, 0),
    OSSL_PARAM_octet_string("priv", NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *template_imexport_types(int selection)
{
    debug_print("getting imexport types\n");
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0)
        return template_key_types;
    return NULL;
}
/*
*******************************************************************************
Таблица функций управления ключами bign
*******************************************************************************
*/

const OSSL_DISPATCH bign_key_functions[] = 
{
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))prvBign_key_newctx },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))prvBign_key_freectx },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))prvBign_dup },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))prvBign_key_has },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))prvBign_key_load },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))prvBign_match },
    { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))prvBign_validate },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))prvBign_key_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, 
        (void (*)(void))prvBign_key_gettable_params },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))prvBign_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE, 
        (void (*)(void))prvBign_gen_set_template },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,
      (void (*)(void))prvBign_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
      (void (*)(void))prvBign_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))prvBign_key_generate },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))prvBign_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))template_imexport_types },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))template_imexport_types },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))template_import },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))template_export },
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3

