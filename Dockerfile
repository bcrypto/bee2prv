# docker build [--build-arg OPENSSL_TAG=openssl-4.0.0] [--target build] .
# The default target also runs scripts/test.sh.

FROM debian:bookworm-slim AS build

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
	build-essential ca-certificates cmake git perl python3 \
	&& rm -rf /var/lib/apt/lists/*

ARG OPENSSL_TAG=openssl-4.0.0
ENV BEE2PRV_INSTALL_DIR=/opt/bee2prv
COPY . /usr/src/bee2prv
WORKDIR /usr/src/bee2prv
RUN OPENSSL_TAG=$OPENSSL_TAG scripts/build.sh -s -b

ENV PATH=/opt/bee2prv/bin:$PATH \
	OPENSSL_CONF=/opt/bee2prv/openssl.cnf \
	LD_LIBRARY_PATH=/opt/bee2prv/lib
EXPOSE 4433

FROM build AS test
RUN scripts/test.sh
