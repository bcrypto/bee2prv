rm -rf build
mkdir build 

scripts_dir="$( dirname "${BASH_SOURCE[0]}" )"
bee2evp=$(cd $scripts_dir/../../bee2evp && pwd)
build_root=$bee2evp/build
openssl=$bee2evp/openssl
build_openssl=$build_root/openssl
local=${BEE2EVP_INSTALL_DIR:-$build_root/local}
lib_path=$local/lib
bee2prv=$(cd $scripts_dir/.. && pwd)
build_bee2prv=$bee2prv/build
lib_name=libbee2prv.dylib
build_type=Debug

build_bee2prv(){
  echo "[-] build bee2prv"
  mkdir -p $build_bee2prv && cd $build_bee2prv
  cmake -DCMAKE_BUILD_TYPE=$build_type \
    -DBUILD_DOC=OFF \
    -DBEE2_LIBRARY_DIRS=$lib_path \
    -DBEE2_INCLUDE_DIRS=$local/include \
    -DOPENSSL_LIBRARY_DIRS=$lib_path \
    -DOPENSSL_INCLUDE_DIRS=$local/include \
    -DCMAKE_INSTALL_LIBDIR=$lib_path \
    -DCMAKE_INSTALL_PREFIX=$local $bee2prv
  cmake --build . --config $build_type
  cmake --install .
  ls -la $lib_path/$lib_name
}

build_bee2prv

attach_bee2prv(){
  echo "[-] attach bee2prv"
  cp $local/openssl.cnf.dist $local/openssl.cnf
  sed -i -e '/^.default_sect.$/a activate = 1' $local/openssl.cnf

  sed -i -e '/^.provider_sect.$/a bee2prv = bee2prv_section' \
  $local/openssl.cnf

  sed -i -e "0,/[#]\{5,\}/s/[#]\{5,\}/[bee2prv_section] \n\
\n\#########################/g" $local/openssl.cnf

 sed -i "/.bee2prv_section./a \
identity = bee2prv \n\
module = $lib_path/$lib_name \n\
activate = 1 \n" $local/openssl.cnf
  
}

attach_bee2prv

test_bee2prv(){
  cd $local || exit
  #cp -a $bee2evp/test/. .
  export PATH=$local/bin:$PATH
  export OPENSSL_CONF=$local/openssl.cnf
  export LD_LIBRARY_PATH="$lib_path:${LD_LIBRARY_PATH}"
  echo "[-] test evp"
  $build_root/bee2evp/test/testb2e
  #echo "[-] test bee2evp"
  #python3 test.py
  export LD_LIBRARY_PATH=$(echo "$LD_LIBRARY_PATH" | \
    sed -e "s|$lib_path:||")
}
test_bee2prv