/*
*******************************************************************************
\file bign_cipher.c
\project bee2prv [Plugin for bee2 usage in OpenSSL]
\brief The Bign asymmetric cipher for Bee2prv provider
\created 2025.08.13
\version 2025.08.13
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

#include <openssl/opensslv.h>

#if OPENSSL_VERSION_MAJOR >= 3

#include <openssl/core_object.h>
#include <openssl/params.h>

#include "bee2prv/bee2prv.h"

const OSSL_DISPATCH bign_cipher_functions[] = {
    { 0, NULL }
};

#endif // OPENSSL_VERSION_MAJOR >= 3