/*
*******************************************************************************
\file bee2prv.h
\project bee2prv [Provider for bee2 usage in OpenSSL]
\brief Definitions and interfaces for Bee2prv provider
\created 2025.07.02
\version 2025.09.02
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

/*!
*******************************************************************************
\file bee2prv.h
\brief Определения и интерфейсы для провайдера
*******************************************************************************
*/

#ifndef __BEE2PRV_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3
#include <openssl/types.h>
#include <openssl/core_dispatch.h>

#include "bee2/crypto/bign.h"

#define PARAM_BUF_SIZE 2048
typedef struct 
{
    OSSL_FUNC_BIO_read_ex_fn *c_bio_read_ex;
    OSSL_FUNC_BIO_write_ex_fn *c_bio_write_ex;
    OSSL_FUNC_core_obj_create_fn *c_core_obj_create;
    OSSL_FUNC_core_obj_add_sigid_fn *c_core_obj_add_sigid_fn;
} core_func_table;

/* Контекст провайдера */
typedef struct 
{
    core_func_table core_func;
    OSSL_LIB_CTX* libctx;   /* дочерний контекст (видит провайдеры ядра) */
} bee2_prv_ctx;

/*!
*******************************************************************************
\file bee2prv.h

\section Hash Алгоритмы хэширования

СТБ 34.101.31 (belt)
Реализован алгоритм belt-hash (размер хэша 256 бит)

СТБ 34.101.77-2016 (bash)
Реализованы алгоритмы семейства bash стандартных уровней стойкости 
l = 128, 192, 256. Используются названия алгоритмов, заданные в приложении Б 
к СТБ 34.101.77: к префиксу "bash" добавляется удвоенный уровень стойкости.
*******************************************************************************
*/

/* Общие функции для алгоритмов хэширования */

/*!	\brief Получить названия и типы параметров алгоритма хэширования

    Для алгоритмов хэширования поддерживаются следующие параметры:
    - blocksize - длина блока данных
    - size - размер хэш-значения
    - flags - флаги

    \todo : разобрать значения флагов

	\return Массив (таблица) параметров.
*/
const OSSL_PARAM *md_gettable_params(
    void *provctx       /*!< [in] контекст провайдера, не используется */
);

/*!	\brief Получить значения параметров алгоритма хэширования

    Заполняются значения параметров, определенных в функции md_gettable_params.
	\return Признак успеха (<= 0 в случае ошибки).
*/
int md_get_params(
    OSSL_PARAM params[],        /*!< [in,out] таблица параметров */
    unsigned int blocksize,     /*!< [in] длина блока данных */
    unsigned int size,          /*!< [in] размер хэш-значения */
    unsigned int flags          /*!< [in] флаги */
);

/* Таблицы функций алгоритмов хэширования */
extern const OSSL_DISPATCH prvBeltHash_functions[];
extern const OSSL_DISPATCH prvBash256_functions[];
extern const OSSL_DISPATCH prvBash384_functions[];
extern const OSSL_DISPATCH prvBash512_functions[];

/* Таблица функций алгоритмa belt-pbkdf */
extern const OSSL_DISPATCH prvBeltPBKDF_functions[];


/*!
*******************************************************************************
\file bee2prv.h

\section bee2prv-bign Алгоритмы и другие объекты СТБ 34.101.45-2013 (bign)

Используются названия, заданные в приложениях к СТБ 34.101.45.

Открытый ключ кодируется по правилам, описанным в приложении Д 
(типы DomainParameters, ECParameters), личный ключ -- по правилам, описанным 
в приложение Г к СТБ П 34.101.45 (тип PrivateKey).

Ключи сопровождаются атрибутами-флагами, которые задают опции кодирования, 
выработки ЭЦП, построения общего ключа. По умолчанию все флаги сброшены.

Флаги кодирования:
-	EVP_BIGN_PKEY_ENC_PARAMS_SPECIFIED: в типе DomainParameters
	даже стандартные параметры задаются в форме specified;
-	EVP_BIGN_PKEY_ENC_PARAMS_COFACTOR: в типе ECParameters
	задается необязательный компонент cofactor.

Флаг EVP_BIGN_PKEY_SIG_DETERMINISTIC задает использование алгоритма bign-genk
при генерации одноразового личного ключа во время выработки ЭЦП. При установке
флага одноразовый личный ключ строится по долговременному личному ключу 
и хэш-значению подписываемого сообщения.

Открытый ключ СТБ 34.101.45 может использоваться в протоколе Диффи -- Хеллмана
так, как это описано в СТБ 34.101.66 (приложение A). Реализованы два метода
построения секретного ключа по общему ключу Диффи -- Хеллмана
(эти методы принято обозначать аббревиатурой KDF, от key derivation function):
базовый и метод bake-kdf. Флаг EVP_BIGN_PKEY_KDF_BAKE задает выбор второго 
метода.

Базовый метод --- обе координаты ключа Диффи -- Хеллмана напрямую преобразуются 
в строку октетов. Этот метод используется в криптонаборах СТБ 34.101.65 
(приложение В). Максимальная длина строки -- l / 2, где l --- уровень 
стойкости.

Метод bake-kdf -- x-координата ключа Диффи --- Хеллмана, дополнительные 
открытые данные (синхропосылка или user key material, UKM) и номер ключа 
обрабатываются алгоритмом bake-kdf, заданным в СТБ 34.101.66. Максимальная 
длина ключа алгоритма bake-kdf --- 32 октета. 

Для настройки алгоритмов и объектов bign можно использовать следующие 
строковые команды:
-	params --- долговременные параметры (bign-curve256v1, bign-curve384v1
	или bign-curve512v1);
-	enc_params --- опции кодирования стандартных долговременных
	параметров в DomainParameters (specified -- обязательное явное 
	кодирование, cofactor -- при явном кодировании указывается кофактор);
-	sig --- режим выработки ЭЦП (deterministic -- одноразовый личный ключ 
	вырабатывается с помощью алгоритма bign-genk);
-	kdf --- алгоритм построения ключа (bake -- алгоритм bake-kdf).

Алгоритм хэширования hash должен быть совместим с параметрами params 
(см. далее).

Строковые команды будут учитываться, например, при вызове
\code
	openssl genpkey -algorithm bign\
		-pkeyopt params:bign-curve256v1\
		-pkeyopt enc_params:specified\
		-pkeyopt enc_params:cofactor\
        -out privkey.pem

    openssl dgst\
        -sign privkey.pem\
        -sigopt sig:deterministic\
		-belt-hash\
        file_to_sign
\endcode

Алгоритмы ЭЦП работают в связке с алгоритмами хэширования. Разрешенные сочетания:
- алгоритмы bign уровня l = 128  вместе с belt-hash (bign-with-hspec);
- алгоритмы bign уровня l = 192  вместе с bash384 (bign-with-bash384);
- алгоритмы bign уровня l = 256  вместе с bash512 (bign-with-bash512);
- алгоритмы bign уровня l = 128  вместе с bash256 (bign-with-bash256);
- алгоритмы bign уровня l  вместе с 2l-битовым хэш-алгоритмом, отличным 
  от предыдущих (bign-with-hspec).

Первые три сочетания являются основными, они используются по умолчанию.
Четвертое сочетание является экспериментальным. В нем поддерживаются любые 
алгоритмы с совместимыми размерностями (например, sha256, sha384, sha512).

Алгоритмы с идентификаторами bign-with-hbelt, bign-with-bashXXX не имеют 
параметров -- они описываются типом NULL. Параметром алгоритма bign-with-hspec 
является идентификатор связанного алгоритма хэширования.
*******************************************************************************
*/

/*! \brief Флаг явного кодирования параметров */
#define EVP_BIGN_PKEY_ENC_PARAMS_SPECIFIED	1
/*! \brief Флаг кодирования кофактора */
#define EVP_BIGN_PKEY_ENC_PARAMS_COFACTOR	2
/*! \brief Флаг детерминированной выработки ЭЦП */
#define EVP_BIGN_PKEY_SIG_DETERMINISTIC		4
/*! \brief Флаг использования bake-kdf */
#define EVP_BIGN_PKEY_KDF_BAKE				8

typedef struct bign_key
{
	bign_params params[1];		/*< долговременные параметры */
	octet privkey[64];			/*< личный ключ */
	octet pubkey[128];			/*< открытый ключ */
	u8 flags;					/*< флаги */
	int hash_nid;				/*< рекомендуемый алгоритм хэширования */
} bign_key;

#define BIGN_POSSIBLE_SELECTIONS \
    (OSSL_KEYMGMT_SELECT_KEYPAIR | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)

extern const OSSL_DISPATCH bign_key_functions[];
extern const OSSL_DISPATCH bign_key_encoder_pem_functions[];
extern const OSSL_DISPATCH bign_key_encoder_der_functions[];
extern const OSSL_DISPATCH bign_key_encoder_text_functions[];
extern const OSSL_DISPATCH bign_key_decoder_functions[];
extern const OSSL_DISPATCH bign_signature_functions[];
extern const OSSL_DISPATCH bign_cipher_functions[];
extern const OSSL_DISPATCH bign_keyexch_functions[];

int prov_get_capabilities(void *provctx, const char *capability,
    OSSL_CALLBACK *cb, void *arg);

const char* bign_default_md(int l);
const char* bign_alg_id(int l);
int bign_get_aid(unsigned char* oidbuf, const char *alg_name);

// Функции кодирования/декодирования ASN.1
int evpBign_params2nid(const bign_params* params);
int evpBign_nid2params(bign_params* params, int nid);

int evpBign_asn1_i2d_params(octet** out, bool_t* specified, 
	const bign_key* key);
int evpBign_asn1_i2o_pubkey(octet** out, const bign_key* key);

int evpBign_asn1_d2i_params(bign_key* key, bool_t* specified, 
	const octet** in, long len);
int evpBign_asn1_o2i_pubkey(bign_key* key, const octet** in, long len);

// ciphers
const OSSL_PARAM* cipher_gettable_params(void *provctx);
int cipher_get_params(
	OSSL_PARAM params[], unsigned int mode, uint64_t flags, 
	size_t keylen, size_t blksize, size_t ivlen
);
const OSSL_PARAM* cipher_gettable_ctx_params(void *ctx, void *provctx); 

#define BELT_CIPHER_FUNC(mode) \
extern const OSSL_DISPATCH prvBelt ## mode ##128_functions[];\
extern const OSSL_DISPATCH prvBelt ## mode ##192_functions[];\
extern const OSSL_DISPATCH prvBelt ## mode ##256_functions[];

BELT_CIPHER_FUNC(ECB)
BELT_CIPHER_FUNC(CBC)
BELT_CIPHER_FUNC(CFB)
BELT_CIPHER_FUNC(CTR)

BELT_CIPHER_FUNC(DWP)
BELT_CIPHER_FUNC(CHE)
BELT_CIPHER_FUNC(KWP)

extern const OSSL_DISPATCH prvBashPrgAE1281_functions[];
extern const OSSL_DISPATCH prvBashPrgAE1282_functions[];
extern const OSSL_DISPATCH prvBashPrgAE1921_functions[];
extern const OSSL_DISPATCH prvBashPrgAE1922_functions[];
extern const OSSL_DISPATCH prvBashPrgAE2561_functions[];
extern const OSSL_DISPATCH prvBashPrgAE2562_functions[];

/* Алгоритмы имитозащиты: EVP_MAC и пары "управление ключами + подпись" */
#define BELT_MAC_FUNC(name) \
extern const OSSL_DISPATCH name ## _functions[];\
extern const OSSL_DISPATCH name ## _keymgmt_functions[];\
extern const OSSL_DISPATCH name ## _signature_functions[];

BELT_MAC_FUNC(belt_mac128)
BELT_MAC_FUNC(belt_mac192)
BELT_MAC_FUNC(belt_mac256)
BELT_MAC_FUNC(belt_hmac)

/* Редакции шифров для TLS: 1.2 (СТБ 34.101.65), 1.3 (СТБ 34.101.90) */
extern const OSSL_DISPATCH belt_dwpt_functions[];
extern const OSSL_DISPATCH belt_ctrt_functions[];
extern const OSSL_DISPATCH belt_chet_functions[];
extern const OSSL_DISPATCH bash_prg_aet_functions[];

int evpBeltPBKDF_keyivgen(EVP_CIPHER_CTX* ctx,
	const char* pass,
	int passlen,
	ASN1_TYPE* param,
	const EVP_CIPHER* c,
	const EVP_MD* md,
	int en_de);

#endif // OPENSSL_VERSION_MAJOR >= 3

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* __BEE2PRV_H */