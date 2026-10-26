# Bee2prv: an OpenSSL provider

## What is Bee2prv?

Bee2prv is a cryptographic library which encapsulates 
[Bee2](https://github.com/agievich/bee2)
into [OpenSSL](openssl.org). Bee2prv provides cryptographic services using the 
[provider](https://docs.openssl.org/3.0/man7/provider/) 
interface. Bee2prv is organized as an OpenSSL provider.

## Build

```
[git submodule update --init]
mkdir build
cd build
cmake [-DCMAKE_BUILD_TYPE={Release|Debug|Coverage|ASan|ASanDbg|MemSan|MemSanDbg|Check}] ..
make
[make install]
```

Build types (Release by default):
   
*  Coverage -- test coverage; 
*  ASan, ASanDbg -- [address sanitizer](http://en.wikipedia.org/wiki/AddressSanitizer);
*  MemSan, MemSanDbg -- [memory sanitizer](http://code.google.com/p/memory-sanitizer/);
*  Check -- strict compile rules.

Full automated build script is available in `build.sh`:
```
OPENSSL_TAG=openssl-4.0.0 scripts/build.sh -s -b
scripts/test.sh
```

## Preparations

Before building Bee2prv, it is necessary to build and configure Bee2 and OpenSSL. 
Bee2prv requires OpenSSL version 3.0 or higher.

### Building Bee2

See instructions in [github.com/agievich/bee2](https://github.com/agievich/bee2).

### Building OpenSSL

1. Download the latest source files from [openssl.org/source](https://openssl.org/source).
2. Unpack files into some directory, for example, `openssl-3.0`.
3. Go to this directory.
4. Run the following commands:
   ```		
   mkdir build
   cd build
   ../config 
   make
   make install
   ```

By default, OpenSSL {headers|binaries|libraries} will be installed
in the directory `/usr/local/{include|bin|lib}`.

### Configuring OpenSSL

1. Rename `/usr/local/ssl/openssl.cnf.dist` -> `/usr/local/lib/openssl.cnf`.
2. Open `/usr/local/lib/openssl.cnf`.
3. Add the line to `[provider_sect]` section:
   ```
    bee2prv = bee2prv_section
   ```
3. Add (or uncomment) the line to `[default_sect]` section:
   ```
    activate = 1
   ```
3. Add the following lines (after the `[default_sect]` section):
   ```
   [bee2prv_section]
   identity = bee2prv
   module = /usr/local/lib/libbee2prv.so 
   activate = 1
   ```
4. Make sure `LD_LIBRARY_PATH` includes `/usr/local/lib`.

### Check providers:
```
openssl list -providers
```

## Algorithms

* Hashing: belt-hash, bash256/384/512; belt-pbkdf.
* MAC: belt-mac128/192/256, belt-hmac. Available both as `EVP_MAC`
  (`openssl mac -macopt hexkey:<key> belt-mac256`) and as MAC keys
  (`openssl dgst -mac belt-hmac -macopt hexkey:<key>`).
* Encryption: belt-ecb/cbc/cfb/ctr/dwp/che/kwp, bash-prg-ae.
* TLS editions of ciphers: belt-dwpt, belt-ctrt (TLS 1.2, STB 34.101.65),
  belt-chet, bash-prg-aet (TLS 1.3, STB 34.101.90). They are used by a
  patched libssl (see [bee2evp](https://github.com/bcrypto/bee2evp)).
* bign: keys and parameters (DER/PEM/text), signature, key transport,
  Diffie-Hellman; bign curves are declared as TLS groups.

Private keys can be protected in PKCS#8 (EncryptedPrivateKeyInfo, PBES2 with
PBKDF2 on belt-hmac, 10000 iterations):
```
openssl pkey -in key.pem -belt-kwp256 -passout pass:<pwd> -out key_enc.pem
```

## Build in Docker
```
docker build --progress="plain" -t bcrypto/bee2prv .  
```
Run bash on prepared docker image:
```
docker run --rm -it -v .:/usr/src  bcrypto/bee2prv bash
```

## License

Bee2prv is distributed under the Apache License version 2.0. See 
[Apache 2.0](http://www.apache.org/licenses/LICENSE-2.0) or 
[LICENSE](LICENSE.txt) for details.
