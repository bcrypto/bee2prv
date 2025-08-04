/*
*******************************************************************************
\file bee2prv.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief Registration of Bee2prv provider in OpenSSL
\created 2025.07.02
\version 2025.08.01
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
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
        }
    }
}

#define OBJ_REG(name)\
	if (NID_##name == NID_undef) \
		prv->core_func.c_core_obj_create(core, OID_##name, SN_##name, LN_##name);


static void register_objects(void *provctx, const OSSL_CORE_HANDLE *core)
{
    bee2_prv_ctx* prv = (bee2_prv_ctx*) provctx;
    OBJ_REG(bign_pubkey);
    OBJ_REG(bign_curve256v1);
    OBJ_REG(bign_curve384v1);
    OBJ_REG(bign_curve512v1);
    OBJ_REG(bign_primefield);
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
static const OSSL_PARAM bee2pro_param_types[] = {
    {"name", OSSL_PARAM_UTF8_PTR, NULL, 0, 0},
    {"version", OSSL_PARAM_UTF8_PTR, NULL, 0, 0},
    {"status", OSSL_PARAM_INTEGER, NULL, 0, 0},
    OSSL_PARAM_END      /* Окончание списка параметров */
};

const OSSL_PARAM *bee2_provider_gettable_params(void *provctx) {
    return bee2pro_param_types;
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
    { "belt-hash:1.2.112.0.2.0.34.101.31.81", "provider=bee2pro", 
        prvBeltHash_functions, "The Belt hashing algorithm (belt-hash)"},
    { "bash256:1.2.112.0.2.0.34.101.77.11", "provider=bee2pro", 
        prvBash256_functions, "The Bash hashing algorithm (bash256)"},
    { "bash384:1.2.112.0.2.0.34.101.77.12", "provider=bee2pro", 
        prvBash384_functions, "The Bash hashing algorithm (bash384)"},
    { "bash512:1.2.112.0.2.0.34.101.77.13", "provider=bee2pro", 
        prvBash512_functions, "The Bash hashing algorithm (bash512)"},
    { NULL, NULL, NULL, NULL }
};

/* Алгоритм belt-pbkdf */
static const OSSL_ALGORITHM bee2_provider_kdfs[] = {
    { "belt-pbkdf:1.2.112.0.2.0.34.101.31.111", "provider=bee2pro", 
        prvBeltPBKDF_functions, "Belt-pbkdf password-based kdf" },
    { NULL, NULL, NULL, NULL }
};

/* Алгоритмы управления ключами bign */
static const OSSL_ALGORITHM bee2_provider_keymgmt[] = {
    { "bign", "provider=bee2pro", 
        bign_key_functions,  "BIGN key management"},
    { NULL, NULL, NULL, NULL }
};

/* Кодеры ключей и параметров bign */
static const OSSL_ALGORITHM bee2_provider_encoders[] = {
    { "bign", "provider=bee2pro,output=PEM,structure=type-specific", 
        bign_key_encoder_functions, "Encoder for BIGN domain parameters" },
    { "bign", "provider=bee2pro,output=PEM,structure=PrivateKeyInfo", 
        bign_key_encoder_functions, "Encoder for BIGN private key" },
    { "bign", "provider=bee2pro,output=PEM,structure=SubjectPublicKeyInfo", 
        bign_key_encoder_functions, "Encoder for BIGN public key" },
    { NULL, NULL, NULL, NULL }
};

/* Декодеры ключей и параметров bign */
static const OSSL_ALGORITHM bee2_provider_decoders[] = {
    { "bign", "provider=bee2pro,input=PEM,structure=type-specific", 
        bign_key_decoder_functions, "Decoder for BIGN domain parameters" },
    { "bign", "provider=bee2pro,input=DER,structure=PrivateKeyInfo", 
        bign_key_decoder_functions, "Decoder for BIGN private key" },
    { "bign", "provider=bee2pro,input=DER,structure=SubjectPublicKeyInfo", 
        bign_key_decoder_functions, "Decoder for BIGN public key" },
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
        case OSSL_OP_CIPHER:
            /* Симметричное шифрование */
            return NULL; 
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
