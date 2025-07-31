/*
*******************************************************************************
\file oids.h
\project bee2prv [Provider for bee2 usage in OpenSSL]
\brief Objects identifiers for Bee2prv provider
\created 2025.07.31
\version 2025.07.31
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

/*!
*******************************************************************************
\file oids.h
\brief Идентификаторы объектов для провайдера
*******************************************************************************
*/

#ifndef __OIDS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/objects.h>

/* bign-pubkey */
extern const char OID_bign_pubkey[];
extern const char SN_bign_pubkey[];
extern const char LN_bign_pubkey[];
#define NID_bign_pubkey OBJ_sn2nid(SN_bign_pubkey)

/* bign-curve256v1 */
extern const char OID_bign_curve256v1[];
extern const char SN_bign_curve256v1[];
extern const char LN_bign_curve256v1[];
#define NID_bign_curve256v1 OBJ_sn2nid(SN_bign_curve256v1)

/* bign-curve384v1 */
extern const char OID_bign_curve384v1[];
extern const char SN_bign_curve384v1[];
extern const char LN_bign_curve384v1[];
#define NID_bign_curve384v1 OBJ_sn2nid(SN_bign_curve384v1)

/* bign-curve512v1 */
extern const char OID_bign_curve512v1[];
extern const char SN_bign_curve512v1[];
extern const char LN_bign_curve512v1[];
#define NID_bign_curve512v1 OBJ_sn2nid(SN_bign_curve512v1)

/* bign-primefield */
extern const char OID_bign_primefield[];
extern const char SN_bign_primefield[];
extern const char LN_bign_primefield[];
#define NID_bign_primefield OBJ_sn2nid(SN_bign_primefield)

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* __OIDS_H */