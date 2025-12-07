/*
*******************************************************************************
\file bee2prv.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief Registration of Bee2prv provider in OpenSSL
\created 2025.07.02
\version 2025.12.02
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/types.h>
#include <openssl/params.h>

#include "bee2/core/blob.h"
#include <bee2/core/mem.h>
#include "bee2/core/rng.h"
#include "bee2prv/bee2prv.h"
#include "bee2prv/info.h"
#include "bee2prv/oids.h"

/*
*******************************************************************************
Управление контекстом
*******************************************************************************
*/

static void core_func_dispatch(core_func_table* func, const OSSL_DISPATCH *fns)
{
    for (; fns->function_id != 0; fns++) 
    {
        switch (fns->function_id) 
        {
        case OSSL_FUNC_BIO_READ_EX:
            func->c_bio_read_ex = OSSL_FUNC_BIO_read_ex(fns);
            break;
        case OSSL_FUNC_BIO_WRITE_EX:
            func->c_bio_write_ex = OSSL_FUNC_BIO_write_ex(fns);
            break;
        case OSSL_FUNC_CORE_OBJ_CREATE:
            func->c_core_obj_create = OSSL_FUNC_core_obj_create(fns);
            break;
        case OSSL_FUNC_CORE_OBJ_ADD_SIGID:
            func->c_core_obj_add_sigid_fn = OSSL_FUNC_core_obj_add_sigid(fns);
            break;
        }
    }
}

#define OBJ_REG(name)\
	if (NID_##name == NID_undef) \
		prv->core_func.c_core_obj_create(core, OID_##name, SN_##name, LN_##name);

#define SIG_REG(sig, hash, hashname)\
    OBJ_REG(sig ##_with_## hash); \
    prv->core_func.c_core_obj_add_sigid_fn( \
        core, OID_## sig ##_with_## hash, hashname, "bign");



static void register_objects(void *provctx, const OSSL_CORE_HANDLE *core)
{
    bee2_prv_ctx* prv = (bee2_prv_ctx*) provctx;
    OBJ_REG(belt_hash);
    OBJ_REG(bash256);
    OBJ_REG(bash384);
    OBJ_REG(bash512);
    OBJ_REG(belt_hmac);
    OBJ_REG(belt_kwp256);
    OBJ_REG(belt_ecb256);
    OBJ_REG(bign);
    OBJ_REG(bign_pubkey);
    OBJ_REG(bign_curve256v1);
    OBJ_REG(bign_curve384v1);
    OBJ_REG(bign_curve512v1);
    OBJ_REG(bign_primefield);
    OBJ_REG(bign_keytransport);
    SIG_REG(bign, hbelt, "belt-hash");
    SIG_REG(bign, bash384, "bash384");
    SIG_REG(bign, bash512, "bash512");
    // связать belt-pbkdf + belt-hmac
	EVP_PBE_alg_add_type(EVP_PBE_TYPE_PRF,
        NID_belt_hmac,
        -1,
        NID_belt_hash,
        evpBeltPBKDF_keyivgen);
}

/* Инициализация провайдера */
static void *bee2_provider_ctx_new(
    const OSSL_CORE_HANDLE *core, const OSSL_DISPATCH *in
) {
    bee2_prv_ctx* ctx = blobCreate(sizeof(bee2_prv_ctx));
    if (!ctx) {
        return NULL;
    }
    /* Инициализация полей контекста */
    memSetZero(&(ctx->core_func), sizeof(core_func_table));
    core_func_dispatch(&(ctx->core_func), in);
    register_objects(ctx, core);
    //ctx->core_handle = core;
    if (rngCreate(0, 0) != ERR_OK) {
        blobClose(ctx);
        return NULL;
    }
    return ctx;
}

/* Очистка провайдера */
static void bee2_provider_ctx_free(void *provctx) {
    blob_t blob = (blob_t) provctx;
    if (blob) {
        if(rngIsValid())
            rngClose();
        blobClose(blob);
    }
}

/*
*******************************************************************************
Параметры провайдера

Для провайдеров поддерживаются следующие параметры:
    - name - уникальное имя провайдера
    - version - версия
    - buildinfo - номер сборки
    - status - флаги
Параметры провайдера выводятся в списке провайдеров, который вызывается по 
команде: openssl list -providers
*******************************************************************************
*/
static const OSSL_PARAM bee2prv_param_types[] = {
    {"name", OSSL_PARAM_UTF8_PTR, NULL, 0, 0},
    {"version", OSSL_PARAM_UTF8_PTR, NULL, 0, 0},
    {"status", OSSL_PARAM_INTEGER, NULL, 0, 0},
    OSSL_PARAM_END      /* Окончание списка параметров */
};

const OSSL_PARAM *bee2_provider_gettable_params(void *provctx) {
    return bee2prv_param_types;
}

int bee2_provider_get_params(void *provctx, OSSL_PARAM params[]) {
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, "name");
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "Bee2prv Provider"))
        return 0;
    p = OSSL_PARAM_locate(params, "version");
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, BEE2PRV_VERSION))
        return 0;
    p = OSSL_PARAM_locate(params, "status");
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

/*
*******************************************************************************
Алгоритмы провайдера
*******************************************************************************
*/

/* Хэширование */
static const OSSL_ALGORITHM bee2_provider_digests[] = 
{
    { "belt-hash:1.2.112.0.2.0.34.101.31.81", "provider=bee2prv", 
        prvBeltHash_functions, "The Belt hashing algorithm (belt-hash)"},
    { "bash256:1.2.112.0.2.0.34.101.77.11", "provider=bee2prv", 
        prvBash256_functions, "The Bash hashing algorithm (bash256)"},
    { "bash384:1.2.112.0.2.0.34.101.77.12", "provider=bee2prv", 
        prvBash384_functions, "The Bash hashing algorithm (bash384)"},
    { "bash512:1.2.112.0.2.0.34.101.77.13", "provider=bee2prv", 
        prvBash512_functions, "The Bash hashing algorithm (bash512)"},
    { NULL, NULL, NULL, NULL }
};

/* Алгоритм belt-pbkdf */
static const OSSL_ALGORITHM bee2_provider_kdfs[] = {
    { "belt-pbkdf:1.2.112.0.2.0.34.101.31.111", "provider=bee2prv", 
        prvBeltPBKDF_functions, "Belt-pbkdf password-based kdf" },
    { NULL, NULL, NULL, NULL }
};

/* Алгоритмы управления ключами bign */
static const OSSL_ALGORITHM bee2_provider_keymgmt[] = {
    { "bign:bign-pubkey", "provider=bee2prv", 
        bign_key_functions,  "BIGN key management"},
    { NULL, NULL, NULL, NULL }
};

/* Кодеры ключей и параметров bign */
static const OSSL_ALGORITHM bee2_provider_encoders[] = {
    { "bign", "provider=bee2prv,output=PEM,structure=type-specific", 
        bign_key_encoder_pem_functions, "Encoder for BIGN domain parameters" },
    { "bign", "provider=bee2prv,output=PEM,structure=PrivateKeyInfo", 
        bign_key_encoder_pem_functions, "Encoder for BIGN private key" },
    { "bign", "provider=bee2prv,output=PEM,structure=SubjectPublicKeyInfo", 
        bign_key_encoder_pem_functions, "Encoder for BIGN public key" },
    { "bign", "provider=bee2prv,output=DER,structure=PrivateKeyInfo", 
        bign_key_encoder_der_functions, "Encoder for BIGN private key" },
    { "bign", "provider=bee2prv,output=DER,structure=SubjectPublicKeyInfo", 
        bign_key_encoder_der_functions, "Encoder for BIGN public key" },
    { "bign", "provider=bee2prv,output=TEXT", 
        bign_key_encoder_text_functions, "Encoder for BIGN keys and params" },
    { NULL, NULL, NULL, NULL }
};

/* Декодеры ключей и параметров bign */
static const OSSL_ALGORITHM bee2_provider_decoders[] = {
    { "bign", "provider=bee2prv,input=PEM,structure=type-specific", 
        bign_key_decoder_functions, "Decoder for BIGN domain parameters" },
    { "bign", "provider=bee2prv,input=DER,structure=PrivateKeyInfo", 
        bign_key_decoder_functions, "Decoder for BIGN private key" },
    { "bign", "provider=bee2prv,input=DER,structure=SubjectPublicKeyInfo", 
        bign_key_decoder_functions, "Decoder for BIGN public key" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM bee2_provider_signatures[] = {
    { "bign:bign-pubkey", "provider=bee2prv", bign_signature_functions, 
        "STB 34.101.45 (bign): digital signature" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM bee2_provider_keyexch[] = {
    { "bign:bign-pubkey", "provider=bee2prv", bign_keyexch_functions,
     "STB 34.101.45 (bign): key exchange"},
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM bee2_provider_asym_ciphers[] = {
    { "bign:bign-pubkey:1.2.112.0.2.0.34.101.45.41", "provider=bee2prv", 
        bign_cipher_functions, "STB 34.101.45 (bign): asymmetric cipher" },
    { NULL, NULL, NULL, NULL }
};

#define BELT_CIPHER(name, mode, keylen, id) \
{ #name ":1.2.112.0.2.0.34.101.31." #id, "provider=bee2prv", \
prvBelt## mode ## keylen ##_functions, \
"Belt encryption algorithm" #mode "(" #keylen ")" }

static const OSSL_ALGORITHM bee2_provider_ciphers[] = {
    BELT_CIPHER(belt-ecb128, ECB, 128, 11),
    BELT_CIPHER(belt-ecb192, ECB, 192, 12),
    BELT_CIPHER(belt-ecb256, ECB, 256, 13),
    BELT_CIPHER(belt-cbc128, CBC, 128, 21),
    BELT_CIPHER(belt-cbc192, CBC, 192, 22),
    BELT_CIPHER(belt-cbc256, CBC, 256, 23),
    BELT_CIPHER(belt-cfb128, CFB, 128, 31),
    BELT_CIPHER(belt-cfb192, CFB, 192, 32),
    BELT_CIPHER(belt-cfb256, CFB, 256, 33),
    BELT_CIPHER(belt-ctr128, CTR, 128, 41),
    BELT_CIPHER(belt-ctr192, CTR, 192, 42),
    BELT_CIPHER(belt-ctr256, CTR, 256, 43),
    
    BELT_CIPHER(belt-dwp128, DWP, 128, 61),
    BELT_CIPHER(belt-dwp192, DWP, 192, 62),
    BELT_CIPHER(belt-dwp256, DWP, 256, 63),
    BELT_CIPHER(belt-che128, CHE, 128, 64),
    BELT_CIPHER(belt-che192, CHE, 192, 65),
    BELT_CIPHER(belt-che256, CHE, 256, 66),
    BELT_CIPHER(belt-kwp128, KWP, 128, 71),
    BELT_CIPHER(belt-kwp192, KWP, 192, 72),
    BELT_CIPHER(belt-kwp256, KWP, 256, 73),

    { "bash-prg-ae1281:1.2.112.0.2.0.34.101.77.31", "provider=bee2prv", 
        prvBashPrgAE1281_functions, "Bash encryption algorithm (128, 1)" },
    { "bash-prg-ae1282:1.2.112.0.2.0.34.101.77.32", "provider=bee2prv", 
        prvBashPrgAE1282_functions, "Bash encryption algorithm (128, 2)" },
    { "bash-prg-ae1921:1.2.112.0.2.0.34.101.77.34", "provider=bee2prv", 
        prvBashPrgAE1921_functions, "Bash encryption algorithm (192, 1)" },
    { "bash-prg-ae1922:1.2.112.0.2.0.34.101.77.34", "provider=bee2prv", 
        prvBashPrgAE1922_functions, "Bash encryption algorithm (192, 2)" },
    { "bash-prg-ae2561:1.2.112.0.2.0.34.101.77.35", "provider=bee2prv", 
        prvBashPrgAE2561_functions, "Bash encryption algorithm (256, 1)" },
    { "bash-prg-ae2562:1.2.112.0.2.0.34.101.77.36", "provider=bee2prv", 
        prvBashPrgAE2562_functions, "Bash encryption algorithm (256, 2)" },
    { NULL, NULL, NULL, NULL }
};

/* Функция запроса реализованных в провайдере алгоритмов */
static const OSSL_ALGORITHM *bee2_provider_query_operation(
    void *provctx, int operation_id, int *no_cache
) { 
    /* Кэширование результатов в OpenSSL: 0 - нет, 1 - есть */
    *no_cache = 0; 
    switch (operation_id) {
        case OSSL_OP_DIGEST:
            /* Хэширование */
            return bee2_provider_digests;
        case OSSL_OP_KDF:
            /* Алгоритм belt-pbkdf */
            return bee2_provider_kdfs; 
        case OSSL_OP_KEYMGMT:
            /* Алгоритмы управления ключами bign */
            return bee2_provider_keymgmt;
        case OSSL_OP_ENCODER:
            /* Кодеры ключей и параметров bign */
            return bee2_provider_encoders;
        case OSSL_OP_DECODER:
            /* Декодеры ключей и параметров bign */
           return bee2_provider_decoders;
        case OSSL_OP_SIGNATURE:
            /* Алгоритмы ЭЦП bign */
            return bee2_provider_signatures;
        case OSSL_OP_ASYM_CIPHER:
            /* Асимметричное шифрование */
            return bee2_provider_asym_ciphers;
        case OSSL_OP_CIPHER:
            /* Симметричное шифрование */
            return bee2_provider_ciphers; 
        case OSSL_OP_KEYEXCH:
            return bee2_provider_keyexch;
        default:
            return NULL; /* Операция не поддерживается */
    }
}

/*
*******************************************************************************
Таблица функций провайдера
*******************************************************************************
*/
/* Список функций, реализованных в провайдере */
static const OSSL_DISPATCH bee2_provider_dispatch_table[] = {
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, 
        (void (*)(void))bee2_provider_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))bee2_provider_get_params },
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))bee2_provider_ctx_free },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, 
        (void (*)(void))bee2_provider_query_operation },
    { OSSL_FUNC_PROVIDER_GET_CAPABILITIES,
        (void (*)(void))prov_get_capabilities },
    { 0, NULL } /* Окончание списка */
};

/*
*******************************************************************************
Загрузка провайдера в среде OpenSSL
*******************************************************************************
*/
int OSSL_provider_init(
    const OSSL_CORE_HANDLE *core, const OSSL_DISPATCH *in, 
    const OSSL_DISPATCH **out, void **provctx
) {
    /* Инициализация контекста провайдера */
    *provctx = bee2_provider_ctx_new(core, in);
    if (*provctx == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_MALLOC_FAILURE);
        return 0; /* Инициализация неуспешна */
    }
    /* Задается таблица функций провайдера */
    *out = bee2_provider_dispatch_table;
    return 1; /* Инициализация успешна */
}

#endif // OPENSSL_VERSION_MAJOR >= 3
