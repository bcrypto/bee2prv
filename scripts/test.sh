#!/usr/bin/env bash
# Runs tests against openssl built by build.sh with bee2prv attached.
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
python3 "$bee2prv/test/test.py"
