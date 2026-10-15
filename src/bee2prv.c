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



/* Идентификаторы алгоритмов, по которым они ищутся в контейнерах
   (PKCS#8, CMS, PKCS#12): OID -> имя -> алгоритм провайдера */
static const struct
{
    const char* oid;
    const char* sn;
} cipher_oids[] = {
    {"1.2.112.0.2.0.34.101.31.11", "belt-ecb128"},
    {"1.2.112.0.2.0.34.101.31.12", "belt-ecb192"},
    {"1.2.112.0.2.0.34.101.31.13", "belt-ecb256"},
    {"1.2.112.0.2.0.34.101.31.21", "belt-cbc128"},
    {"1.2.112.0.2.0.34.101.31.22", "belt-cbc192"},
    {"1.2.112.0.2.0.34.101.31.23", "belt-cbc256"},
    {"1.2.112.0.2.0.34.101.31.31", "belt-cfb128"},
    {"1.2.112.0.2.0.34.101.31.32", "belt-cfb192"},
    {"1.2.112.0.2.0.34.101.31.33", "belt-cfb256"},
    {"1.2.112.0.2.0.34.101.31.41", "belt-ctr128"},
    {"1.2.112.0.2.0.34.101.31.42", "belt-ctr192"},
    {"1.2.112.0.2.0.34.101.31.43", "belt-ctr256"},
    {"1.2.112.0.2.0.34.101.31.51", "belt-mac128"},
    {"1.2.112.0.2.0.34.101.31.52", "belt-mac192"},
    {"1.2.112.0.2.0.34.101.31.53", "belt-mac256"},
    {"1.2.112.0.2.0.34.101.31.61", "belt-dwp128"},
    {"1.2.112.0.2.0.34.101.31.62", "belt-dwp192"},
    {"1.2.112.0.2.0.34.101.31.63", "belt-dwp256"},
    {"1.2.112.0.2.0.34.101.31.64", "belt-che128"},
    {"1.2.112.0.2.0.34.101.31.65", "belt-che192"},
    {"1.2.112.0.2.0.34.101.31.66", "belt-che256"},
    {"1.2.112.0.2.0.34.101.31.71", "belt-kwp128"},
    {"1.2.112.0.2.0.34.101.31.72", "belt-kwp192"},
    {"1.2.112.0.2.0.34.101.31.73", "belt-kwp256"},
    {"1.2.112.0.2.0.34.101.31.111", "belt-pbkdf"},
    {"1.2.112.0.2.0.34.101.77.35", "bash-prg-ae2561"},
};

static void register_objects(void *provctx, const OSSL_CORE_HANDLE *core)
{
    bee2_prv_ctx* prv = (bee2_prv_ctx*) provctx;
    size_t i;
    for (i = 0; i < sizeof(cipher_oids) / sizeof(cipher_oids[0]); ++i)
        if (OBJ_txt2nid(cipher_oids[i].oid) == NID_undef)
            prv->core_func.c_core_obj_create(core, cipher_oids[i].oid,
                cipher_oids[i].sn, cipher_oids[i].sn);
    OBJ_REG(belt_hash);
    OBJ_REG(bash256);
    OBJ_REG(bash384);
    OBJ_REG(bash512);
    OBJ_REG(belt_hmac);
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
    ctx->libctx = OSSL_LIB_CTX_new_child(core, in);
    if (!ctx->libctx || rngCreate(0, 0) != ERR_OK) {
        OSSL_LIB_CTX_free(ctx->libctx);
        blobClose(ctx);
        return NULL;
    }
    return ctx;
}

/* Очистка провайдера */
static void bee2_provider_ctx_free(void *provctx) {
    blob_t blob = (blob_t) provctx;
    if (blob) {
        OSSL_LIB_CTX_free(((bee2_prv_ctx*)blob)->libctx);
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

#define BELT_MAC(name, alg, id, kind, descr) \
{ #alg ":1.2.112.0.2.0." #id, "provider=bee2prv", \
name ## kind, descr }

#define BELT_MACS(kind, descr) \
    BELT_MAC(belt_mac128, belt-mac128, 34.101.31.51, kind, descr), \
    BELT_MAC(belt_mac192, belt-mac192, 34.101.31.52, kind, descr), \
    BELT_MAC(belt_mac256, belt-mac256, 34.101.31.53, kind, descr), \
    BELT_MAC(belt_hmac, belt-hmac, 34.101.47.12, kind, descr)

/* Алгоритмы имитозащиты belt-mac, belt-hmac */
static const OSSL_ALGORITHM bee2_provider_macs[] = {
    BELT_MACS(_functions, "STB 34.101.31/47: MAC"),
    { NULL, NULL, NULL, NULL }
};

/* Алгоритмы управления ключами bign и ключами имитозащиты */
static const OSSL_ALGORITHM bee2_provider_keymgmt[] = {
    { "bign:bign-pubkey", "provider=bee2prv", 
        bign_key_functions,  "BIGN key management"},
    BELT_MACS(_keymgmt_functions, "STB 34.101.31/47: MAC keys"),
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
    BELT_MACS(_signature_functions, "STB 34.101.31/47: MAC as signature"),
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

    /* Редакции для TLS 1.2 (СТБ 34.101.65) и TLS 1.3 (СТБ 34.101.90) */
    { "belt-dwpt:belt-dwp-tls", "provider=bee2prv", belt_dwpt_functions,
        "belt-dwp for TLS 1.2" },
    { "belt-ctrt:belt-ctr-tls", "provider=bee2prv", belt_ctrt_functions,
        "belt-ctr + belt-mac for TLS 1.2" },
    { "belt-chet:belt-che-tls", "provider=bee2prv", belt_chet_functions,
        "belt-che for TLS 1.3" },
    { "bash-prg-aet:bash-prg-ae-tls", "provider=bee2prv",
        bash_prg_aet_functions, "bash-prg-ae for TLS 1.3" },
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
        case OSSL_OP_MAC:
            /* Имитозащита */
            return bee2_provider_macs;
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
