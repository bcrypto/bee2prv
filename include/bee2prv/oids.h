/*
*******************************************************************************
\file oids.h
\project bee2prv [Provider for bee2 usage in OpenSSL]
\brief Objects identifiers for Bee2prv provider
\created 2025.07.31
\version 2025.09.08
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

/* belt-hash256 */
extern const char OID_belt_hash[]; 
#ifndef NID_belt_hash
extern const char SN_belt_hash[];
extern const char LN_belt_hash[];
#define NID_belt_hash OBJ_sn2nid(SN_belt_hash)
#endif 

/* bash256 */
extern const char OID_bash256[];
#ifndef NID_bash256
extern const char SN_bash256[];
extern const char LN_bash256[];
#define NID_bash256 OBJ_sn2nid(SN_bash256)
#endif 

/* bash384 */
extern const char OID_bash384[];
#ifndef NID_bash384
extern const char SN_bash384[];
extern const char LN_bash384[];
#define NID_bash384 OBJ_sn2nid(SN_bash384)
#endif 

/* bash512 */
extern const char OID_bash512[];
#ifndef NID_bash512
extern const char SN_bash512[];
extern const char LN_bash512[];
#define NID_bash512 OBJ_sn2nid(SN_bash512)
#endif 

/* bign */
extern const char OID_bign[];
#ifndef NID_bign
extern const char SN_bign[];
extern const char LN_bign[];
#define NID_bign OBJ_sn2nid(SN_bign)
#endif 

/* bign-pubkey */
extern const char OID_bign_pubkey[];
#ifndef NID_bign_pubkey
extern const char SN_bign_pubkey[];
extern const char LN_bign_pubkey[];
#define NID_bign_pubkey OBJ_sn2nid(SN_bign_pubkey)
#endif 

/* bign-curve256v1 */
extern const char OID_bign_curve256v1[];
#ifndef NID_bign_curve256v1
extern const char SN_bign_curve256v1[];
extern const char LN_bign_curve256v1[];
#define NID_bign_curve256v1 OBJ_sn2nid(SN_bign_curve256v1)
#endif 

/* bign-curve384v1 */
extern const char OID_bign_curve384v1[];
#ifndef NID_bign_curve384v1
extern const char SN_bign_curve384v1[];
extern const char LN_bign_curve384v1[];
#define NID_bign_curve384v1 OBJ_sn2nid(SN_bign_curve384v1)
#endif 

/* bign-curve512v1 */
extern const char OID_bign_curve512v1[];
#ifndef NID_bign_curve512v1
extern const char SN_bign_curve512v1[];
extern const char LN_bign_curve512v1[];
#define NID_bign_curve512v1 OBJ_sn2nid(SN_bign_curve512v1)
#endif 

/* bign-primefield */
extern const char OID_bign_primefield[];
#ifndef NID_bign_primefield
extern const char SN_bign_primefield[];
extern const char LN_bign_primefield[];
#define NID_bign_primefield OBJ_sn2nid(SN_bign_primefield)
#endif 

/* bign-with-hspec */
extern const char OID_bign_with_hspec[];
#ifndef NID_bign_with_hspec
extern const char SN_bign_with_hspec[];
extern const char LN_bign_with_hspec[];
#define NID_bign_with_hspec OBJ_sn2nid(SN_bign_with_hspec)
#endif 

/* bign-with-hbelt */
extern const char OID_bign_with_hbelt[];
#ifndef NID_bign_with_hbelt
extern const char SN_bign_with_hbelt[];
extern const char LN_bign_with_hbelt[];
#define NID_bign_with_hbelt OBJ_sn2nid(SN_bign_with_hbelt)
#endif 

/* bign-with-bash256 */
extern const char OID_bign_with_bash256[];
#ifndef NID_bign_with_bash256
extern const char SN_bign_with_bash256[];
extern const char LN_bign_with_bash256[];
#define NID_bign_with_bash256 OBJ_sn2nid(SN_bign_with_bash256)
#endif 

/* bign-with-bash384 */
extern const char OID_bign_with_bash384[];
#ifndef NID_bign_with_bash384
extern const char SN_bign_with_bash384[];
extern const char LN_bign_with_bash384[];
#define NID_bign_with_bash384 OBJ_sn2nid(SN_bign_with_bash384)
#endif 

/* bign-with-bash512 */
extern const char OID_bign_with_bash512[];
#ifndef NID_bign_with_bash512
extern const char SN_bign_with_bash512[];
extern const char LN_bign_with_bash512[];
#define NID_bign_with_bash512 OBJ_sn2nid(SN_bign_with_bash512)
#endif 

/* bign-keytransport */
extern const char OID_bign_keytransport[];
#ifndef NID_bign_keytransport
extern const char SN_bign_keytransport[];
extern const char LN_bign_keytransport[];
#define NID_bign_keytransport OBJ_sn2nid(SN_bign_keytransport)
#endif 

/* belt-ecb128 */
extern const char OID_belt_ecb128[];
#ifndef NID_belt_ecb128
extern const char SN_belt_ecb128[];
extern const char LN_belt_ecb128[];
#define NID_belt_ecb128 OBJ_sn2nid(SN_belt_ecb128)
#endif

/* belt-ecb192 */
extern const char OID_belt_ecb192[];
#ifndef NID_belt_ecb192
extern const char SN_belt_ecb192[];
extern const char LN_belt_ecb192[];
#define NID_belt_ecb192 OBJ_sn2nid(SN_belt_ecb192)
#endif

/* belt-ecb256 */
extern const char OID_belt_ecb256[];
#ifndef NID_belt_ecb256
extern const char SN_belt_ecb256[];
extern const char LN_belt_ecb256[];
#define NID_belt_ecb256 OBJ_sn2nid(SN_belt_ecb256)
#endif

/* belt-cbc128 */
extern const char OID_belt_cbc128[];
#ifndef NID_belt_cbc128
extern const char SN_belt_cbc128[];
extern const char LN_belt_cbc128[];
#define NID_belt_cbc128 OBJ_sn2nid(SN_belt_cbc128)
#endif

/* belt-cbc192 */
extern const char OID_belt_cbc192[];
#ifndef NID_belt_cbc192
extern const char SN_belt_cbc192[];
extern const char LN_belt_cbc192[];
#define NID_belt_cbc192 OBJ_sn2nid(SN_belt_cbc192)
#endif

/* belt-cbc256 */
extern const char OID_belt_cbc256[];
#ifndef NID_belt_cbc256
extern const char SN_belt_cbc256[];
extern const char LN_belt_cbc256[];
#define NID_belt_cbc256 OBJ_sn2nid(SN_belt_cbc256)
#endif

/* belt-cfb128 */
extern const char OID_belt_cfb128[];
#ifndef NID_belt_cfb128
extern const char SN_belt_cfb128[];
extern const char LN_belt_cfb128[];
#define NID_belt_cfb128 OBJ_sn2nid(SN_belt_cfb128)
#endif

/* belt-cfb192 */
extern const char OID_belt_cfb192[];
#ifndef NID_belt_cfb192
extern const char SN_belt_cfb192[];
extern const char LN_belt_cfb192[];
#define NID_belt_cfb192 OBJ_sn2nid(SN_belt_cfb192)
#endif

/* belt-cfb256 */
extern const char OID_belt_cfb256[];
#ifndef NID_belt_cfb256
extern const char SN_belt_cfb256[];
extern const char LN_belt_cfb256[];
#define NID_belt_cfb256 OBJ_sn2nid(SN_belt_cfb256)
#endif

/* belt-ctr128 */
extern const char OID_belt_ctr128[];
#ifndef NID_belt_ctr128
extern const char SN_belt_ctr128[];
extern const char LN_belt_ctr128[];
#define NID_belt_ctr128 OBJ_sn2nid(SN_belt_ctr128)
#endif

/* belt-ctr192 */
extern const char OID_belt_ctr192[];
#ifndef NID_belt_ctr192
extern const char SN_belt_ctr192[];
extern const char LN_belt_ctr192[];
#define NID_belt_ctr192 OBJ_sn2nid(SN_belt_ctr192)
#endif

/* belt-ctr256 */
extern const char OID_belt_ctr256[];
#ifndef NID_belt_ctr256
extern const char SN_belt_ctr256[];
extern const char LN_belt_ctr256[];
#define NID_belt_ctr256 OBJ_sn2nid(SN_belt_ctr256)
#endif

/* belt-dwp128 */
extern const char OID_belt_dwp128[];
#ifndef NID_belt_dwp128
extern const char SN_belt_dwp128[];
extern const char LN_belt_dwp128[];
#define NID_belt_dwp128 OBJ_sn2nid(SN_belt_dwp128)
#endif

/* belt-dwp192 */
extern const char OID_belt_dwp192[];
#ifndef NID_belt_dwp192
extern const char SN_belt_dwp192[];
extern const char LN_belt_dwp192[];
#define NID_belt_dwp192 OBJ_sn2nid(SN_belt_dwp192)
#endif

/* belt-dwp256 */
extern const char OID_belt_dwp256[];
#ifndef NID_belt_dwp256
extern const char SN_belt_dwp256[];
extern const char LN_belt_dwp256[];
#define NID_belt_dwp256 OBJ_sn2nid(SN_belt_dwp256)
#endif

/* belt-che128 */
extern const char OID_belt_che128[];
#ifndef NID_belt_che128
extern const char SN_belt_che128[];
extern const char LN_belt_che128[];
#define NID_belt_che128 OBJ_sn2nid(SN_belt_che128)
#endif

/* belt-che192 */
extern const char OID_belt_che192[];
#ifndef NID_belt_che192
extern const char SN_belt_che192[];
extern const char LN_belt_che192[];
#define NID_belt_che192 OBJ_sn2nid(SN_belt_che192)
#endif

/* belt-che256 */
extern const char OID_belt_che256[];
#ifndef NID_belt_che256
extern const char SN_belt_che256[];
extern const char LN_belt_che256[];
#define NID_belt_che256 OBJ_sn2nid(SN_belt_che256)
#endif

/* belt-kwp128 */
extern const char OID_belt_kwp128[];
#ifndef NID_belt_kwp128
extern const char SN_belt_kwp128[];
extern const char LN_belt_kwp128[];
#define NID_belt_kwp128 OBJ_sn2nid(SN_belt_kwp128)
#endif

/* belt-kwp192 */
extern const char OID_belt_kwp192[];
#ifndef NID_belt_kwp192
extern const char SN_belt_kwp192[];
extern const char LN_belt_kwp192[];
#define NID_belt_kwp192 OBJ_sn2nid(SN_belt_kwp192)
#endif

/* belt-kwp256 */
extern const char OID_belt_kwp256[];
#ifndef NID_belt_kwp256
extern const char SN_belt_kwp256[];
extern const char LN_belt_kwp256[];
#define NID_belt_kwp256 OBJ_sn2nid(SN_belt_kwp256)
#endif

/* belt-hmac (hmac-hbelt) */
extern const char OID_belt_hmac[];
#ifndef NID_belt_hmac
extern const char SN_belt_hmac[];
extern const char LN_belt_hmac[];
#define NID_belt_hmac OBJ_sn2nid(SN_belt_hmac)
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* __OIDS_H */