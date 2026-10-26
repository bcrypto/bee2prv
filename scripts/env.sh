# Paths and environment shared by build.sh, openssl.sh and test.sh.
# BEE2PRV_INSTALL_DIR -- where OpenSSL and bee2prv are installed (build/local).

bee2prv=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
build_root=$bee2prv/build
local=${BEE2PRV_INSTALL_DIR:-$build_root/local}
lib_path=$local/lib

export PATH=$local/bin:$PATH
export OPENSSL_CONF=$local/openssl.cnf
export LD_LIBRARY_PATH=$lib_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
