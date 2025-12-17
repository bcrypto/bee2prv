/*
*******************************************************************************
\file oids.c
\project bee2prv [Provider for bee2 usage in OpenSSL]
\brief Objects identifiers for Bee2prv provider
\created 2025.07.31
\version 2025.09.08
\copyright The Bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/
#include "bee2prv/oids.h"

/* belt-hash256 */
const char OID_belt_hash[] = "1.2.112.0.2.0.34.101.31.81";
#ifndef SN_belt_hash
const char SN_belt_hash[] = "belt-hash";
const char LN_belt_hash[] = "belt-hash";
#endif 

/* bash */
const char OID_bash256[] = "1.2.112.0.2.0.34.101.77.11";
#ifndef SN_bash256
const char SN_bash256[] = "bash256";
const char LN_bash256[] = "bash256";
#endif 

const char OID_bash384[] = "1.2.112.0.2.0.34.101.77.12";
#ifndef SN_bash384
const char SN_bash384[] = "bash384";
const char LN_bash384[] = "bash384";
#endif 

const char OID_bash512[] = "1.2.112.0.2.0.34.101.77.13";
#ifndef SN_bash512
const char SN_bash512[] = "bash512";
const char LN_bash512[] = "bash512";
#endif 

/* bign */
const char OID_bign[] = "1.2.112.0.2.0.34.101.45";
#ifndef SN_bign
const char SN_bign[] = "bign";
const char LN_bign[] = "bign";
#endif 

/* bign-pubkey */
const char OID_bign_pubkey[] = "1.2.112.0.2.0.34.101.45.2.1";
#ifndef SN_bign_pubkey
const char SN_bign_pubkey[] = "bign-pubkey";
const char LN_bign_pubkey[] = "bign-pubkey";
#endif 

/* bign-curve256v1 */
const char OID_bign_curve256v1[] = "1.2.112.0.2.0.34.101.45.3.1";
#ifndef SN_bign_curve256v1
const char SN_bign_curve256v1[] = "bign-curve256v1";
const char LN_bign_curve256v1[] = "bign-curve256v1";
#endif 

/* bign-curve384v1 */
const char OID_bign_curve384v1[] = "1.2.112.0.2.0.34.101.45.3.2";
#ifndef SN_bign_curve384v1
const char SN_bign_curve384v1[] = "bign-curve384v1";
const char LN_bign_curve384v1[] = "bign-curve384v1";
#endif 

/* bign-curve512v1 */
const char OID_bign_curve512v1[] = "1.2.112.0.2.0.34.101.45.3.3";
#ifndef SN_bign_curve512v1
const char SN_bign_curve512v1[] = "bign-curve512v1";
const char LN_bign_curve512v1[] = "bign-curve512v1";
#endif 

/* bign-primefield */
const char OID_bign_primefield[] = "1.2.112.0.2.0.34.101.45.4.1";
#ifndef SN_bign_primefield
const char SN_bign_primefield[] = "bign-primefield";
const char LN_bign_primefield[] = "bign-primefield";
#endif 

/* bign algorithms */
const char OID_bign_with_hspec[] = "1.2.112.0.2.0.34.101.45.11";
#ifndef SN_bign_with_hspec
const char SN_bign_with_hspec[] = "bign-with-hspec";
const char LN_bign_with_hspec[] = "bign-with-hspec";
#endif 

const char OID_bign_with_hbelt[] = "1.2.112.0.2.0.34.101.45.12";
#ifndef SN_bign_with_hbelt
const char SN_bign_with_hbelt[] = "bign-with-hbelt";
const char LN_bign_with_hbelt[] = "bign-with-hbelt";
#endif 

const char OID_bign_with_bash256[] = "1.2.112.0.2.0.34.101.45.13";
#ifndef SN_bign_with_bash256
const char SN_bign_with_bash256[] = "bign-with-bash256";
const char LN_bign_with_bash256[] = "bign-with-bash256";
#endif 

const char OID_bign_with_bash384[] = "1.2.112.0.2.0.34.101.45.14";
#ifndef SN_bign_with_bash384
const char SN_bign_with_bash384[] = "bign-with-bash384";
const char LN_bign_with_bash384[] = "bign-with-bash384";
#endif 

const char OID_bign_with_bash512[] = "1.2.112.0.2.0.34.101.45.15";
#ifndef SN_bign_with_bash512
const char SN_bign_with_bash512[] = "bign-with-bash512";
const char LN_bign_with_bash512[] = "bign-with-bash512";
#endif 

const char OID_bign_keytransport[] = "1.2.112.0.2.0.34.101.45.41";
#ifndef SN_bign_keytransport
const char SN_bign_keytransport[] = "bign-keytransport";
const char LN_bign_keytransport[] = "bign-keytransport";
#endif 

/* belt_ecb */
const char OID_belt_ecb128[] = "1.2.112.0.2.0.34.101.31.11";
#ifndef SN_belt_ecb128
const char SN_belt_ecb128[] = "belt-ecb128";
const char LN_belt_ecb128[] = "belt-ecb128";
#endif 

const char OID_belt_ecb192[] = "1.2.112.0.2.0.34.101.31.12";
#ifndef SN_belt_ecb192
const char SN_belt_ecb192[] = "belt-ecb192";
const char LN_belt_ecb192[] = "belt-ecb192";
#endif 

const char OID_belt_ecb256[] = "1.2.112.0.2.0.34.101.31.13";
#ifndef SN_belt_ecb256
const char SN_belt_ecb256[] = "belt-ecb256";
const char LN_belt_ecb256[] = "belt-ecb256";
#endif 

/* belt_cfb */
const char OID_belt_cfb128[] = "1.2.112.0.2.0.34.101.31.31";
const char SN_belt_cfb128[] = "belt-cfb128";
const char LN_belt_cfb128[] = "belt-cfb128";

const char OID_belt_cfb192[] = "1.2.112.0.2.0.34.101.31.32";
const char SN_belt_cfb192[] = "belt-cfb192";
const char LN_belt_cfb192[] = "belt-cfb192";

const char OID_belt_cfb256[] = "1.2.112.0.2.0.34.101.31.33";
const char SN_belt_cfb256[] = "belt-cfb256";
const char LN_belt_cfb256[] = "belt-cfb256";

/* belt_cbc */
const char OID_belt_cbc128[] = "1.2.112.0.2.0.34.101.31.21";
const char SN_belt_cbc128[] = "belt-cbc128";
const char LN_belt_cbc128[] = "belt-cbc128";

const char OID_belt_cbc192[] = "1.2.112.0.2.0.34.101.31.22";
const char SN_belt_cbc192[] = "belt-cbc192";
const char LN_belt_cbc192[] = "belt-cbc192";

const char OID_belt_cbc256[] = "1.2.112.0.2.0.34.101.31.23";
const char SN_belt_cbc256[] = "belt-cbc256";
const char LN_belt_cbc256[] = "belt-cbc256";

/* belt_ctr */
const char OID_belt_ctr128[] = "1.2.112.0.2.0.34.101.31.41";
const char SN_belt_ctr128[] = "belt-ctr128";
const char LN_belt_ctr128[] = "belt-ctr128";

const char OID_belt_ctr192[] = "1.2.112.0.2.0.34.101.31.42";
const char SN_belt_ctr192[] = "belt-ctr192";
const char LN_belt_ctr192[] = "belt-ctr192";

const char OID_belt_ctr256[] = "1.2.112.0.2.0.34.101.31.43";
const char SN_belt_ctr256[] = "belt-ctr256";
const char LN_belt_ctr256[] = "belt-ctr256";

/* belt_dwp */
const char OID_belt_dwp128[] = "1.2.112.0.2.0.34.101.31.61";
const char SN_belt_dwp128[] = "belt-dwp128";
const char LN_belt_dwp128[] = "belt-dwp128";

const char OID_belt_dwp192[] = "1.2.112.0.2.0.34.101.31.62";
const char SN_belt_dwp192[] = "belt-dwp192";
const char LN_belt_dwp192[] = "belt-dwp192";

const char OID_belt_dwp256[] = "1.2.112.0.2.0.34.101.31.63";
const char SN_belt_dwp256[] = "belt-dwp256";
const char LN_belt_dwp256[] = "belt-dwp256";

/* belt_che */
const char OID_belt_che128[] = "1.2.112.0.2.0.34.101.31.64";
const char SN_belt_che128[] = "belt-che128";
const char LN_belt_che128[] = "belt-che128";

const char OID_belt_che192[] = "1.2.112.0.2.0.34.101.31.65";
const char SN_belt_che192[] = "belt-che192";
const char LN_belt_che192[] = "belt-che192";

const char OID_belt_che256[] = "1.2.112.0.2.0.34.101.31.66";
const char SN_belt_che256[] = "belt-che256";
const char LN_belt_che256[] = "belt-che256";

/* belt_kwp */
const char OID_belt_kwp128[] = "1.2.112.0.2.0.34.101.31.71";
#ifndef SN_belt_kwp128
const char SN_belt_kwp128[] = "belt-kwp128";
const char LN_belt_kwp128[] = "belt-kwp128";
#endif 

const char OID_belt_kwp192[] = "1.2.112.0.2.0.34.101.31.72";
#ifndef SN_belt_kwp192
const char SN_belt_kwp192[] = "belt-kwp192";
const char LN_belt_kwp192[] = "belt-kwp192";
#endif 

const char OID_belt_kwp256[] = "1.2.112.0.2.0.34.101.31.73";
#ifndef SN_belt_kwp256
const char SN_belt_kwp256[] = "belt-kwp256";
const char LN_belt_kwp256[] = "belt-kwp256";
#endif 
