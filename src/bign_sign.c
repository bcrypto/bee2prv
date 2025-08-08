/*
*******************************************************************************
\file bign_sign.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign signature for Bee2prv provider
\created 2025.08.08
\version 2025.08.08
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/


#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <openssl/core_dispatch.h>

#include "bee2/core/blob.h"
#include "bee2/core/mem.h"

#include "bee2prv/bee2prv.h"

typedef struct bign_pkey_ctx
{
    int params_nid;		/*< идентификатор параметров */	
	int hash_nid;		/*< рекомендуемый хэш-алгоритм для ЭЦП */
	u8 flags;			/*< флаги */
	const EVP_MD* md;	/*< алгоритм хэширования для ЭЦП */
	blob_t kdf_ukm;		/*< данные для bake-kdf: ukm */
	int kdf_num;		/*< данные для bake-kdf: номер ключа */
    bign_key* key;
    EVP_MD_CTX *mdctx;
} bign_pkey_ctx;

/*
*******************************************************************************
Таблица функций ЭЦП bign
*******************************************************************************
*/
const OSSL_DISPATCH bign_signature_functions[] = {
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3
