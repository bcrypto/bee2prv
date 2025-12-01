
scripts_dir="$( dirname "${BASH_SOURCE[0]}" )"
bee2evp=$(cd $scripts_dir/../../bee2evp && pwd)
build_root=$bee2evp/build
local=${BEE2EVP_INSTALL_DIR:-$build_root/local}
lib_path=$local/lib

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