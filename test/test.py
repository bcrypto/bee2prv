# *****************************************************************************
# \file test.py
# \project bee2prv [Plugin for bee2 usage in OpenSSL]
# \brief Python tests for openssl[bee2prv]
# \created 2026.10.19
# \version 2026.10.22
# \copyright The Bee2prv authors
# \license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
# *****************************************************************************

from aead import aead_test
from bash import bash_test
from belt import belt_test
from bign import bign_test
from btls import btls_test
from cms import cms_test
from openssl import openssl
import util
from util import process_result

import re
import sys

def version_test():
	retcode, out, __ = openssl('version')
	match = re.search(r"OpenSSL (\d+)\.(\d+)\.", out.decode())
	process_result('version', retcode == 0 and match)
	print(out.decode())
	return int(match.group(1)), int(match.group(2))

def provider_test():
	retcode, out, __ = openssl('list -providers')
	process_result('provider', retcode == 0 and b'bee2prv' in out)
	print(out.decode())

if __name__ == '__main__':
	version = version_test()
	provider_test()
	bash_test()
	belt_test()
	aead_test()
	bign_test()
	cms_test()
	# BTLS через провайдер -- начиная с OpenSSL 3.5
	if version >= (3, 5):
		btls_test()
	else:
		print('btls: skipped (OpenSSL {}.{} < 3.5)'.format(*version))
	if util.fail:
		sys.exit(1)
