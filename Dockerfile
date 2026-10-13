FROM openssl:bign

RUN apt-get clean 
RUN apt-get update
RUN DEBIAN_FRONTEND=noninteractive apt-get install cmake python3 -y -q


RUN apt-get install -y -q \
	build-essential \
	git \
	libssl-dev \
	pkg-config \
	ed xxd

COPY . /usr/src

WORKDIR '/usr/src'
RUN git submodule update --init
RUN mkdir -p ./_build

WORKDIR '/usr/src/_build'
RUN cmake ..
RUN make
RUN make install

RUN openssl version
RUN openssl version -d


RUN sed -i -e '/^.default_sect.$/a activate = 1' /usr/local/ssl/openssl.cnf

RUN sed -i -e '/^.provider_sect.$/a bee2prv = bee2prv_section' /usr/local/ssl/openssl.cnf

RUN sed -i -e '0,/[#]\{5,\}/s/[#]\{5,\}/[bee2prv_section] \n\
identity = bee2prv \n\
module = \/usr\/local\/lib\/libbee2prv.so \n\
activate = 1 \n\
\n\#########################/g' /usr/local/ssl/openssl.cnf

#RUN cat /usr/local/ssl/openssl.cnf

RUN openssl list -providers

RUN echo -n "hello world" | openssl dgst -provider bee2prv -belt-hash

RUN openssl kdf -keylen 32 -kdfopt digest:belt-hash -kdfopt pass:password \
    -kdfopt salt:00112233445566778899AABBCCDDEEFF -kdfopt iter:10000 PBKDF2

RUN openssl kdf -keylen 32 -kdfopt iter:2 -kdfopt pass:password\
    -kdfopt salt:00112233445566778899AABBCCDDEEFF -provider bee2prv belt-pbkdf

RUN openssl kdf -keylen 32 -kdfopt iter:2 -kdfopt pass:password\
    -kdfopt salt:00112233445566778899AABBCCDD -provider bee2prv belt-pbkdf

 RUN openssl kdf -keylen 32 -kdfopt digest:bash256 -kdfopt pass:password \
    -kdfopt salt:00112233445566778899AABBCCDDEEFF -kdfopt iter:10000 PBKDF2

RUN	openssl genpkey -provider bee2prv -genparam \
    -algorithm bign -out params256 -pkeyopt params:bign-curve256v1 \
    -pkeyopt enc_params:specified -pkeyopt enc_params:cofactor 

RUN cat params256

RUN	openssl genpkey -provider bee2prv -genparam \
    -algorithm bign -out params256-named \
    -pkeyopt params:bign-curve256v1 

RUN cat params256-named

RUN	openssl genpkey -provider bee2prv -genparam \
    -algorithm bign -out params512 \
    -pkeyopt enc_params:specified -pkeyopt params:bign-curve512v1 

RUN cat params512

RUN	openssl genpkey -provider bee2prv -genparam \
    -algorithm bign -out params384-named \
    -pkeyopt params:bign-curve384v1 

RUN cat params384-named

RUN openssl genpkey -provider bee2prv \
    -paramfile params256 -out privkey_plain.pem

RUN cat privkey_plain.pem

RUN openssl genpkey -provider bee2prv \
    -paramfile params256-named -out privkey_plain2.pem

RUN cat privkey_plain2.pem

RUN openssl pkey -provider bee2prv -in privkey_plain.pem -pubout \
    -out public_key.pem 

RUN cat public_key.pem

RUN openssl genpkey -paramfile params256 -belt-ecb128 -pass pass:root \
    -out pkey_ecb.pem 

RUN cat pkey_ecb.pem

RUN openssl pkey -in pkey_ecb.pem -check -passin pass:root   

RUN openssl pkey -in privkey_plain.pem -belt-kwp256 -passout pass:root \
    -out pkey_kwp.pem && grep -q "ENCRYPTED PRIVATE KEY" pkey_kwp.pem

RUN openssl pkey -in pkey_kwp.pem -passin pass:root -out pkey_kwp_dec.pem \
    && cmp privkey_plain.pem pkey_kwp_dec.pem

# belt-mac256: СТБ 34.101.31, A.17
RUN echo b194bac80a08f53b366d008e584a5de48504fa9d1bb6c7ac252e72c202fdce0d\
5be3d61217b96181fe6786ad716b890b | xxd -r -p | openssl mac \
    -macopt hexkey:e9dee72c8f0c0fa62ddb49f46f73964706075316ed247a3739cba38303a98bf6 \
    belt-mac256 | grep -q 2DAB59771B4B16D0

#RUN openssl enc -belt-dwp128 -provider bee2prv -in ../.gitmodules \
#    -out text.bin -K 00112233445566778899AABBCCDDEEFF -iv 00112233445566778899AABBCCDDEEFF

#RUN od -t x1 -An text.bin

#RUN openssl enc -d -belt-dwp128 -provider bee2prv -in text.bin -out text.txt \
#     -K 00112233445566778899AABBCCDDEEFF -iv 00112233445566778899AABBCCDDEEFF

#RUN cat text.txt

#RUN openssl enc -belt-che256 -provider bee2prv -in ../.gitmodules \
#    -out text2.bin  -iv 00112233445566778899AABBCCDDEEFF \
#    -K 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF

#RUN od -t x1 -An text2.bin

#RUN openssl enc -d -belt-che256 -provider bee2prv -in text2.bin \
#      -out text2.txt -iv 00112233445566778899AABBCCDDEEFF \
#     -K 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF

#RUN openssl enc -bash-prg-ae2561 -provider bee2prv -in ../.gitmodules \
#    -out text3.bin  \
#    -iv 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF \
#    -K 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF

#RUN od -t x1 -An text3.bin

#RUN openssl enc -d -bash-prg-ae2561 -provider bee2prv -in text3.bin \
#      -out text3.txt \
#      -iv 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF \
#     -K 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF

#RUN cat text3.txt

RUN openssl enc -belt-ecb128 -provider bee2prv -in ../.gitmodules \
    -out text.bin -K 00112233445566778899AABBCCDDEEFF

RUN od -t x1 -An text.bin

RUN openssl enc -d -belt-ecb128 -provider bee2prv -in text.bin \
    -out text.txt -K 00112233445566778899AABBCCDDEEFF

RUN cat text.txt

RUN openssl enc -belt-cbc192 -provider bee2prv -in ../.gitmodules \
    -out text.bin -iv 00112233445566778899AABBCCDDEEFF \
    -K 00112233445566778899AABBCCDDEEFF0011223344556677 

RUN od -t x1 -An text.bin

RUN openssl enc -d -belt-cbc192 -provider bee2prv -in text.bin \
    -out text.txt -iv 00112233445566778899AABBCCDDEEFF \
    -K 00112233445566778899AABBCCDDEEFF0011223344556677

RUN cat text.txt

RUN openssl enc -belt-cfb192 -provider bee2prv -in ../.gitmodules \
    -out text.bin -iv 00112233445566778899AABBCCDDEEFF \
    -K 00112233445566778899AABBCCDDEEFF0011223344556677 

RUN od -t x1 -An text.bin

RUN openssl enc -d -belt-cfb192 -provider bee2prv -in text.bin \
    -out text.txt -iv 00112233445566778899AABBCCDDEEFF \
    -K 00112233445566778899AABBCCDDEEFF0011223344556677

RUN cat text.txt

RUN openssl enc -belt-ctr256 -provider bee2prv -in ../.gitmodules \
    -out text.bin -iv 00112233445566778899AABBCCDDEEFF \
    -K 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF

RUN od -t x1 -An text.bin

RUN openssl enc -d -belt-ctr256 -provider bee2prv -in text.bin \
    -out text.txt -iv 00112233445566778899AABBCCDDEEFF \
    -K 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF

RUN cat text.txt

#RUN OPENSSL_CONF=openssl.cnf openssl dgst -belt-hash -sign privkey_plain.pem \
#    -keyform PEM -sigopt sig:deterministic -out text.sig text.txt

#RUN OPENSSL_CONF=openssl.cnf openssl dgst -belt-hash -verify privkey_plain.pem \
#    -keyform PEM -signature text.sig text.txt

#RUN OPENSSL_CONF=openssl.cnf openssl pkeyutl -sign -in text.txt \
#    -inkey privkey_plain.pem -digest belt-hash -out sig2.txt

#RUN OPENSSL_CONF=openssl.cnf openssl pkeyutl -verify -in text.txt \
#    -inkey privkey_plain.pem -digest belt-hash -sigfile sig2.txt

#RUN OPENSSL_CONF=openssl.cnf openssl pkeyutl -encrypt -in text.txt \
#    -inkey privkey_plain.pem  -out text.bign

#RUN OPENSSL_CONF=openssl.cnf openssl pkeyutl -decrypt -in text.bign \
#    -inkey privkey_plain.pem  -out text.lst 

#RUN OPENSSL_CONF=openssl.cnf openssl pkeyutl -sign -in text.txt \
#    -inkey privkey_plain.pem -digest belt-hash -out sig2.txt \
#    -pkeyopt sig:deterministic 

RUN openssl req -new -utf8 -nameopt multiline,utf8 \
    -key privkey_plain.pem \
    -subj "/CN=www.example.org/O=BCrypto/C=BY" -out csr.pem

RUN cat csr.pem

RUN openssl req -in csr.pem -verify

RUN openssl req -x509 \
    -subj "/CN=www.example.org/O=BCrypto/C=BY" \
	-new -key privkey_plain.pem -nodes -out bign.cert

RUN cat bign.cert

RUN openssl verify -check_ss_sig -CAfile bign.cert bign.cert 

#RUN OPENSSL_TRACE=ENCODER openssl cms -encrypt -provider bee2prv \
# -in text.txt  -print bign.cert

#RUN openssl cms -sign -in text.txt -outform PEM \
#    -out mail.msg -signer bign.cert -inkey privkey_plain.pem

#RUN cat mail.msg

#RUN openssl cms -verify -in mail.msg -inform pem \
#  -CAfile bign.cert -out verified_cert.pem -outform pem -purpose any

#RUN cat verified_cert.pem

#RUN OPENSSL_TRACE=HTTP openssl s_server -tls1_3 -rev -key privkey_plain.pem -cert bign.cert 

#RUN OPENSSL_TRACE=HTTP openssl s_client -tls1_3 -cipher TLS-BASH-PRG-AE2561-BASH256

EXPOSE 4433