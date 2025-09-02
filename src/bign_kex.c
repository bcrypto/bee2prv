/*
*******************************************************************************
\file bign_kex.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign key exchange for Bee2prv provider
\created 2025.09.01
\version 2025.09.02
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/


#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <stdio.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include <openssl/core_dispatch.h>
#include <openssl/obj_mac.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "bee2/core/blob.h"
#include "bee2/core/der.h"
#include "bee2/core/mem.h"
#include "bee2/core/rng.h"
#include "bee2/core/str.h"
#include "bee2/core/util.h"

#include "bee2prv/bee2prv.h"

typedef struct bign_kex_ctx
{
    bign_key* key;      /*< ключ */
    bign_key* peerkey;  /*< ключ  */
    void *provctx;
} bign_kex_ctx;

static void *prvBign_newctx(void *provctx)
{
    // создать контекст
	bign_kex_ctx *dctx = (bign_kex_ctx*)blobCreate(sizeof(bign_kex_ctx));
    if (!dctx)
        return 0;
    // инициализировать поля
    memSetZero(dctx, sizeof(bign_kex_ctx));
    return dctx;
}

static void prvBign_freectx(void *vctx)
{
    bign_kex_ctx *dctx = (bign_kex_ctx *)vctx;
    if (dctx)
    {
        ASSERT(memIsValid(dctx, sizeof(bign_kex_ctx)));
        blobClose(dctx->key);
        blobClose(dctx->peerkey);
        blobClose(dctx);
    }
}

static void *prvBign_dupctx(void *vctx)
{
    bign_kex_ctx *ctx = (bign_kex_ctx *)vctx;
    bign_kex_ctx *dctx = (bign_kex_ctx *) blobCopy(0, vctx);
    dctx->key = blobCopy(0, ctx->key);
    dctx->peerkey = blobCopy(0, ctx->peerkey);
    return (void*)dctx;
}

static int prvBign_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    bign_kex_ctx *dctx = (bign_kex_ctx *)vctx;

    if (dctx == NULL || vkey == NULL)
        return 0;
    dctx->key = blobCopy(0, vkey);
    return 1;
}

static int prvBign_set_peer(void *vctx, void *vpeerkey)
{
    bign_kex_ctx *dctx = (bign_kex_ctx *)vctx;

    if (dctx == NULL || vpeerkey == NULL)
        return 0;
    dctx->peerkey = blobCopy(0, vpeerkey);
    return 1;
}

static int prvBign_derive(
    void *vctx, unsigned char *secret, size_t *secretlen, size_t outlen
) {
    bign_kex_ctx *dctx = (bign_kex_ctx *)vctx;

    // установлены свой и чужой ключи?
    if (dctx->key == NULL || dctx->peerkey == NULL)
        return 0;

    // однотипные ключи? с одинаковыми параметрами?
	//if (EVP_PKEY_cmp(mypkey, peerpkey))
	//	return 0;

   // возвратить максимальную длину ключа?
	if (!secret)
	{
		*secretlen = dctx->key->params->l / 2;
		return 1;
	}
    // построить ключ
	*secretlen = MIN2(outlen, dctx->key->params->l / 2);
	return bignDH(secret, dctx->key->params, dctx->key->privkey, 
		dctx->peerkey->pubkey, *secretlen) == ERR_OK;
}

/*
*******************************************************************************
Таблица функций  bign
*******************************************************************************
*/
const OSSL_DISPATCH bign_keyexch_functions[] = {
    { OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))prvBign_newctx },
    { OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))prvBign_init },
    { OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))prvBign_derive },
    { OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))prvBign_set_peer },
    { OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))prvBign_freectx },
    { OSSL_FUNC_KEYEXCH_DUPCTX, (void (*)(void))prvBign_dupctx },
    OSSL_DISPATCH_END
};

#endif // OPENSSL_VERSION_MAJOR >= 3