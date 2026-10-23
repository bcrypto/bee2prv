#!/usr/bin/env bash
# Builds OpenSSL patched with BTLS (bpatch) and bee2prv, installs them into
# build/local and attaches bee2prv in build/local/openssl.cnf.
# OPENSSL_TAG -- OpenSSL git tag (openssl-4.0.0);
# BUILD_TYPE -- bee2prv build type (Release).
set -e
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

openssl_tag=${OPENSSL_TAG:-openssl-4.0.0}
openssl_src=$build_root/$openssl_tag
build_type=${BUILD_TYPE:-Release}
jobs=$(getconf _NPROCESSORS_ONLN)

case $(uname -s) in
  Darwin) lib_name=libbee2prv.dylib ;;
  CYGWIN*|MINGW*|MSYS*) lib_name=msys-bee2prv-1.0.dll ;;
  *) lib_name=libbee2prv.so ;;
esac

build_openssl(){
  echo "[-] build $openssl_tag"
  git -C "$bee2prv" submodule update --init
  [[ -d $openssl_src ]] || git clone -q -b "$openssl_tag" --depth 1 \
    https://github.com/openssl/openssl.git "$openssl_src"
  "$bee2prv/bpatch/apply.sh" "$openssl_src" --provider
  mkdir -p "$openssl_src-build" && cd "$openssl_src-build"
  "$openssl_src/Configure" shared no-tests \
    --prefix="$local" --openssldir="$local" --libdir=lib
  # obj_mac.h из objects.txt
  make update
  make -j"$jobs"
  make install_sw install_ssldirs > /dev/null
}

build_bee2prv(){
  echo "[-] build bee2prv"
  mkdir -p "$build_root/bee2prv-$openssl_tag" && cd "$build_root/bee2prv-$openssl_tag"
  cmake -DCMAKE_BUILD_TYPE="$build_type" \
    -DBUILD_DOC=OFF \
    -DOPENSSL_INCLUDE_DIRS="$local/include" \
    -DOPENSSL_LIBRARY_DIRS="$lib_path" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$local" "$bee2prv"
  cmake --build . -j"$jobs"
  cmake --install .
  ls -la "$lib_path/$lib_name"
}

attach_bee2prv(){
  echo "[-] attach bee2prv"
  cp "$local/openssl.cnf.dist" "$OPENSSL_CONF"
  # секции дополняют одноименные выше
  cat >> "$OPENSSL_CONF" <<EOF

[provider_sect]
bee2prv = bee2prv_sect

[default_sect]
activate = 1

[bee2prv_sect]
identity = bee2prv
module = $lib_path/$lib_name
activate = 1
EOF
  openssl list -providers
}

build_openssl
build_bee2prv
attach_bee2prv
