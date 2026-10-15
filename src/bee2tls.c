/*
*******************************************************************************
\file bee2tls.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief Registration of Bee2prv provider TLS capabilities in OpenSSL
\created 2025.09.02
\version 2025.09.02
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/


#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/prov_ssl.h>

#include "bee2prv/bee2prv.h"
#include "bee2prv/oids.h"

typedef struct tls_group_constants_st {
    unsigned int group_id;   /* Group ID */
    unsigned int secbits;    /* Bits of security */
    int mintls;              /* Minimum TLS version, -1 unsupported */
    int maxtls;              /* Maximum TLS version (or 0 for undefined) */
    int mindtls;             /* Minimum DTLS version, -1 unsupported */
    int maxdtls;             /* Maximum DTLS version (or 0 for undefined) */
    int is_kem;              /* Indicates utility as KEM */
} TLS_GROUP_CONSTANTS;

static const TLS_GROUP_CONSTANTS group_list[] = {
    { 0xFE01, 128, TLS1_3_VERSION, 0, -1, -1, 0 },
    { 0xFE02, 192, TLS1_3_VERSION, 0, -1, -1, 0 },
    { 0xFE03, 256, TLS1_3_VERSION, 0, -1, -1, 0 },
};

#define TLS_GROUP_ENTRY(tlsname, realname, algorithm, idx)          \
{                                                                   \
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME,          \
        (void*)tlsname, sizeof(tlsname)),                           \
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL, \
        (void*)realname, sizeof(realname)),                         \
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_ALG,           \
        (void*)algorithm, sizeof(algorithm)),                       \
    OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_ID,                   \
        (unsigned int *)&group_list[idx].group_id),                 \
    OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS,        \
        (unsigned int *)&group_list[idx].secbits),                  \
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_TLS,               \
        (unsigned int *)&group_list[idx].mintls),                   \
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_TLS,               \
        (unsigned int *)&group_list[idx].maxtls),                   \
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_DTLS,              \
        (unsigned int *)&group_list[idx].mindtls),                  \
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_DTLS,              \
        (unsigned int *)&group_list[idx].maxdtls),                  \
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_IS_KEM,                \
        (unsigned int *)&group_list[idx].is_kem),                   \
    OSSL_PARAM_END                                                  \
}

static const OSSL_PARAM param_group_list[][11] = {
    TLS_GROUP_ENTRY("bign-curve256v1", "bign-curve256v1", "bign", 0),
    TLS_GROUP_ENTRY("bign-curve384v1", "bign-curve384v1", "bign", 1),
    TLS_GROUP_ENTRY("bign-curve512v1", "bign-curve512v1", "bign", 2),
};

static int tls_group_capability(OSSL_CALLBACK *cb, void *arg)
{
    size_t i;
    for (i = 0; i < 3; i++)
        if (!cb(param_group_list[i], arg))
            return 0;
    return 1;
}

typedef struct tls_sigalg_constants_st {
    unsigned int code_point;
    unsigned int sec_bits;    /* Bits of security */
    int min_tls;              /* Minimum TLS version, -1 unsupported */
    int max_tls;              /* Maximum TLS version (or 0 for undefined) */
    int min_dtls;             /* Minimum DTLS version, -1 unsupported */
    int max_dtls;             /* Maximum DTLS version (or 0 for undefined) */
} TLS_SIGALG_CONSTANTS;

static const TLS_SIGALG_CONSTANTS sigalg_constants_list[3] = {
    { 0xFE01, 128, TLS1_3_VERSION, 0, -1, -1 },
    { 0xFE02, 192, TLS1_3_VERSION, 0, -1, -1 },
    { 0xFE03, 256, TLS1_3_VERSION, 0, -1, -1 },
};

/* Тип ключа задается явно: иначе libssl ищет управление ключами по имени
   алгоритма ЭЦП (bign-with-hbelt), не находит его и отбрасывает алгоритм.
   Хэш не задается: libssl знает только свои хэши (ssl_get_md_idx()),
   для остальных обнуляет стойкость и отбрасывает алгоритм. Без хэша
   используется хэш ключа по умолчанию (OSSL_PKEY_PARAM_DEFAULT_DIGEST). */
# define TLS_SIGALG_ENTRY(tlsname, algorithm, oid, idx)             \
{                                                                   \
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME,    \
        (void*)tlsname, sizeof(tlsname)),                           \
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_NAME,         \
        (void*)algorithm, sizeof(algorithm)),                       \
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_OID,          \
        (void*)oid, sizeof(oid)),                                   \
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_KEYTYPE,      \
        (void*)"bign-pubkey", sizeof("bign-pubkey")),               \
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_KEYTYPE_OID,  \
        (void*)"1.2.112.0.2.0.34.101.45.2.1",                       \
        sizeof("1.2.112.0.2.0.34.101.45.2.1")),                     \
    OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT,          \
        (unsigned int *)&sigalg_constants_list[idx].code_point),    \
    OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_SECURITY_BITS,       \
        (unsigned int *)&sigalg_constants_list[idx].sec_bits),      \
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_TLS,              \
        (unsigned int *)&sigalg_constants_list[idx].min_tls),       \
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_TLS,              \
        (unsigned int *)&sigalg_constants_list[idx].max_tls),       \
    OSSL_PARAM_END                                                  \
}

static const OSSL_PARAM param_sigalg_list[][10] = {
    TLS_SIGALG_ENTRY("bign-with-hbelt", "bign-with-hbelt", 
        "1.2.112.0.2.0.34.101.45.12", 0),
    TLS_SIGALG_ENTRY("bign-with-bash384", "bign-with-bash384", 
        "1.2.112.0.2.0.34.101.45.14", 1),
    TLS_SIGALG_ENTRY("bign-with-bash512", "bign-with-bash512", 
        "1.2.112.0.2.0.34.101.45.15", 2),
};

static int tls_sigalg_capability(OSSL_CALLBACK *cb, void *arg)
{
    size_t i;
    for (i = 0; i < 3; i++)
        if (!cb(param_sigalg_list[i], arg))
            return 0;
    return 1;
}

int prov_get_capabilities(
    void *provctx, const char *capability, OSSL_CALLBACK *cb, void *arg
) {
    if (OPENSSL_strcasecmp(capability, "TLS-GROUP") == 0)
        return tls_group_capability(cb, arg);
    if (OPENSSL_strcasecmp(capability, "TLS-SIGALG") == 0)
        return tls_sigalg_capability(cb, arg);

    /* We don't support this capability */
    return 0;
}

#endif // OPENSSL_VERSION_MAJOR >= 3
