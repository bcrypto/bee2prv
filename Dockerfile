FROM openssl:bign

RUN apt-get clean 
RUN apt-get update
RUN DEBIAN_FRONTEND=noninteractive apt-get install cmake pkg-config valgrind -y -q


COPY . /usr/src/bee

WORKDIR '/usr/src/bee'
RUN mkdir -p ./_build

WORKDIR '/usr/src/bee/_build'
RUN cmake -DCMAKE_BUILD_TYPE=Debug ..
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

RUN	openssl genpkey -provider bee2prv -genparam \
    -algorithm bign -out params256 -pkeyopt params:bign-curve256v1 

RUN cat params256

RUN	openssl genpkey -provider bee2prv -genparam \
    -algorithm bign -out params512 \
    -pkeyopt enc_params:specified -pkeyopt params:bign-curve512v1 

RUN cat params512

RUN	openssl genpkey -provider bee2prv -genparam \
    -algorithm bign -out params384-named \
    -pkeyopt params:bign-curve384v1 

RUN cat params384-named

RUN OPENSSL_TRACE=ENCODER openssl genpkey -provider bee2prv \
    -paramfile params256 -out privkey_plain.pem

RUN cat privkey_plain.pem

RUN openssl pkey -provider bee2prv -in privkey_plain.pem -pubout \
    -out public_key.pem 

RUN cat public_key.pem

RUN openssl genpkey -paramfile params256 -belt-ecb128 -pass pass:root \
    -out pkey_ecb.pem 

RUN cat pkey_ecb.pem

RUN openssl pkey -in pkey_ecb.pem -check -passin pass:root   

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

RUN openssl pkeyutl -sign -in text.txt \
    -inkey privkey_plain.pem -digest belt-hash -out sig2.txt

RUN openssl pkeyutl -verify -in text.txt \
    -inkey privkey_plain.pem -digest belt-hash -sigfile sig2.txt

RUN openssl pkeyutl -encrypt -in text.txt \
    -inkey privkey_plain.pem  -out text.bign

RUN openssl pkeyutl -decrypt -in text.bign \
    -inkey privkey_plain.pem  -out text.lst 

RUN openssl pkeyutl -sign -in text.txt \
    -inkey privkey_plain.pem -digest belt-hash -out sig2.txt \
    -pkeyopt sig:deterministic 

RUN openssl req -new -utf8 -nameopt multiline,utf8 \
    -key privkey_plain.pem -belt-hash \
    -subj "/CN=www.example.org/O=BCrypto/C=BY" -out csr.pem

RUN cat csr.pem

RUN openssl req -in csr.pem -verify

RUN openssl req -x509 \
    -subj "/CN=www.example.org/O=BCrypto/C=BY" \
	-new -key privkey_plain.pem -nodes -out bign.cert

RUN cat bign.cert

RUN openssl verify -check_ss_sig -CAfile bign.cert bign.cert 

RUN openssl ciphers -s -tls1_3 \
    -ciphersuites "TLS_BASH_PRG_AE2561_BASH256:TLS_BELT_CHE256_BELT_HASH"

#RUN OPENSSL_TRACE=ENCODER openssl cms -encrypt -provider bee2prv \
# -in text.txt  -print bign.cert

#RUN openssl cms -sign -in text.txt -outform PEM \
#    -out mail.msg -signer bign.cert -inkey privkey_plain.pem

#RUN cat mail.msg

#RUN openssl cms -verify -in mail.msg -inform pem \
#  -CAfile bign.cert -out verified_cert.pem -outform pem -purpose any

#RUN cat verified_cert.pem

#RUN OPENSSL_TRACE=TLS openssl s_server -tls1_3 -rev -key privkey_plain.pem \
# -cert bign.cert -ciphersuites "TLS_BASH_PRG_AE2561_BASH256:TLS_BELT_CHE256_BELT_HASH"

#RUN OPENSSL_TRACE=TLS openssl s_client -tls1_3 \
# -cipher TLS-BASH-PRG-AE2561-BASH256 \
# -ciphersuites "TLS_BASH_PRG_AE2561_BASH256:TLS_BELT_CHE256_BELT_HASH"

EXPOSE 4433