# *****************************************************************************
# \file aead.py
# \project bee2prv [Plugin for bee2 usage in OpenSSL]
# \brief AEAD reinitialization tests (new iv, same key) via libcrypto
# \created 2026.10.22
# \version 2026.10.22
# \copyright The Bee2prv authors
# \license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
# *****************************************************************************

import ctypes, glob, os, shutil
from util import process_result

def load_crypto():
	lib = os.path.join(os.path.dirname(shutil.which('openssl')), '..', 'lib')
	path = (glob.glob(os.path.join(lib, 'libcrypto.dylib')) +
		glob.glob(os.path.join(lib, 'libcrypto.so')) +
		glob.glob(os.path.join(lib, 'libcrypto*.dll')))[0]
	c = ctypes.CDLL(path)
	# OPENSSL_INIT_LOAD_CONFIG: подключить bee2prv из OPENSSL_CONF
	c.OPENSSL_init_crypto(ctypes.c_uint64(0x40), None)
	c.EVP_CIPHER_fetch.restype = ctypes.c_void_p
	c.EVP_CIPHER_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
		ctypes.c_char_p]
	c.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
	c.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
	c.EVP_CIPHER_free.argtypes = [ctypes.c_void_p]
	c.EVP_CipherInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
		ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
	c.EVP_CipherUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
		ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
	c.EVP_CipherFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
		ctypes.POINTER(ctypes.c_int)]
	return c

# Обработать data на ctx; None при ошибке (в т.ч. неверной имитовставке)
def run(c, ctx, data):
	out = ctypes.create_string_buffer(len(data) + 64)
	n, m = ctypes.c_int(0), ctypes.c_int(0)
	if c.EVP_CipherUpdate(ctx, out, ctypes.byref(n), data, len(data)) != 1:
		return None
	if c.EVP_CipherFinal_ex(ctx, ctypes.cast(ctypes.byref(out, n.value),
			ctypes.c_char_p), ctypes.byref(m)) != 1:
		return None
	return out.raw[:n.value + m.value]

def once(c, cipher, key, iv, data, enc):
	ctx = c.EVP_CIPHER_CTX_new()
	c.EVP_CipherInit_ex(ctx, cipher, None, key, iv, enc)
	res = run(c, ctx, data)
	c.EVP_CIPHER_CTX_free(ctx)
	return res

def reinit_test(c, name, keylen, ivlen):
	cipher = c.EVP_CIPHER_fetch(None, name.encode(), b'provider=bee2prv')
	if not cipher:
		process_result('{} reinit'.format(name), False)
		return
	key, iv1, iv2 = b'\x42' * keylen, b'\x01' * ivlen, b'\x02' * ivlen
	msg = b'Bee2prv AEAD reinit test message!'
	c1 = once(c, cipher, key, iv1, msg, 1)
	c2 = once(c, cipher, key, iv2, msg, 1)
	# один контекст: ключ + iv1, затем только iv2
	for enc, src1, src2, dst1, dst2 in ((1, msg, msg, c1, c2),
			(0, c1, c2, msg, msg)):
		ctx = c.EVP_CIPHER_CTX_new()
		c.EVP_CipherInit_ex(ctx, cipher, None, key, iv1, enc)
		r1 = run(c, ctx, src1)
		c.EVP_CipherInit_ex(ctx, None, None, None, iv2, enc)
		r2 = run(c, ctx, src2)
		c.EVP_CIPHER_CTX_free(ctx)
		process_result('{} reinit {}'.format(name, 'enc' if enc else 'dec'),
			c1 != c2 and r1 == dst1 and r2 == dst2)
	c.EVP_CIPHER_free(cipher)

def aead_test():
	c = load_crypto()
	for bits in (128, 192, 256):
		reinit_test(c, 'belt-dwp{}'.format(bits), bits // 8, 16)
		reinit_test(c, 'belt-che{}'.format(bits), bits // 8, 16)
	for name, l in (('bash-prg-ae1281', 16), ('bash-prg-ae1921', 24),
			('bash-prg-ae2561', 32)):
		reinit_test(c, name, l, l)
