# *****************************************************************************
# \file btls.py
# \project bee2prv [Plugin for bee2 usage in OpenSSL]
# \brief BTLS ciphersuites (STB 34.101.65, STB 34.101.90)
# \created 2026.10.19
# \version 2026.10.19
# \copyright The Bee2prv authors
# \license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
# *****************************************************************************

import os, re, shutil, signal, tempfile, time
from openssl import openssl, openssl2
from util import process_result

CURVES = ('bign-curve256v1', 'bign-curve384v1', 'bign-curve512v1')
PSK = '-psk 123456'

def handshake(tmp, name, suite, srv_opts, cli_opts):
	"""suite=None: the handshake must fail"""
	log = os.path.join(tmp, 'srv.log')
	open(log, 'wb').close()
	# port 0: the OS picks a free one, s_server prints it in "ACCEPT"
	server = openssl2('s_server -accept 0 -rev {} >{} 2>&1'
		.format(srv_opts, log))
	port = 0
	try:
		for _ in range(50):
			m = re.search(rb'ACCEPT .*:(\d+)', open(log, 'rb').read())
			if m:
				port = int(m.group(1))
				break
			time.sleep(0.1)
		# -rev server closes on "CLOSE"; -ign_eof keeps the client until then
		_, out, err = openssl('s_client -ign_eof -connect localhost:{} {}'
			.format(port, cli_opts), prefix='printf "hello-btls\\nCLOSE\\n" |',
			check=False)
	finally:
		os.killpg(os.getpgid(server.pid), signal.SIGTERM)
		server.wait()
	if suite:
		ok = (b'Cipher is ' + suite.encode()) in out and b'sltb-olleh' in out
	else:
		ok = b'sltb-olleh' not in out
	process_result(name, ok)
	if not ok:
		errors = (open(log, 'rb').read() + err).decode(errors='replace')
		for line in [l for l in errors.splitlines() if 'error' in l][:3]:
			print('\t' + line)

def btls_test():
	tmp = tempfile.mkdtemp()
	for c in CURVES + ('client',):
		p = 'bign-curve256v1' if c == 'client' else c
		key, cert = os.path.join(tmp, c + '.sk'), os.path.join(tmp, c + '.cert')
		openssl('genpkey -algorithm bign -pkeyopt params:{} -out {}'
			.format(p, key))
		openssl('req -x509 -new -subj "/CN=btls-{}/O=BCrypto/C=BY" '
			'-key {} -out {}'.format(c, key, cert))

	for c in CURVES:
		cert = '-key {0}.sk -cert {0}.cert'.format(os.path.join(tmp, c))
		# СТБ 34.101.65 (TLS 1.2)
		for mode in ('BELT-DWP', 'BELT-CTR-MAC'):
			s = 'DHE-BIGN-WITH-{}-HBELT'.format(mode)
			handshake(tmp, '{}[{}]'.format(s, c), s,
				'-tls1_2 ' + cert, '-tls1_2 -cipher ' + s)
			s = 'DHT-BIGN-WITH-{}-HBELT'.format(mode)
			handshake(tmp, '{}[{}]'.format(s, c), s,
				'-tls1_2 ' + cert, '-tls1_2 -cipher ' + s)
			s = 'DHE-PSK-BIGN-WITH-{}-HBELT'.format(mode)
			handshake(tmp, '{}[{}]'.format(s, c), s,
				'-tls1_2 -nocert ' + PSK,
				'-tls1_2 -cipher {} {} -curves {}'.format(s, PSK, c))
			s = 'DHT-PSK-BIGN-WITH-{}-HBELT'.format(mode)
			handshake(tmp, '{}[{}]'.format(s, c), s,
				'-tls1_2 {} {}'.format(cert, PSK),
				'-tls1_2 -cipher {} {}'.format(s, PSK))
			handshake(tmp, '{}[{}] hint'.format(s, c), s,
				'-tls1_2 {} {} -psk_hint btls'.format(cert, PSK),
				'-tls1_2 -cipher {} {}'.format(s, PSK))
		# СТБ 34.101.90 (TLS 1.3)
		for s in ('TLS_BELT_CHE256_BELT_HASH', 'TLS_BASH_PRG_AE2561_BASH256'):
			opts = '-tls1_3 -ciphersuites {} -curves {}'.format(s, c)
			handshake(tmp, '{}[{}]'.format(s, c), s,
				'{} {}'.format(opts, cert), opts)
			handshake(tmp, '{}[{}] psk_dhe_ke'.format(s, c), s,
				'{} -nocert {}'.format(opts, PSK), '{} {}'.format(opts, PSK))
			handshake(tmp, '{}[{}] psk_ke'.format(s, c), s,
				'{} -nocert {} -allow_no_dhe_kex'.format(opts, PSK),
				'{} {} -allow_no_dhe_kex'.format(opts, PSK))

	# mTLS
	c = os.path.join(tmp, 'bign-curve256v1')
	client = os.path.join(tmp, 'client')
	cert = '-key {0}.sk -cert {0}.cert -Verify 1 -CAfile {1}.cert'.format(
		c, client)
	for s in ('DHE-BIGN-WITH-BELT-DWP-HBELT', 'TLS_BELT_CHE256_BELT_HASH'):
		if s.startswith('TLS_'):
			opts = '-tls1_3 -ciphersuites ' + s
		else:
			opts = '-tls1_2 -cipher ' + s
		handshake(tmp, 'mTLS ' + s, s, '{} {}'.format(opts, cert),
			'{0} -key {1}.sk -cert {1}.cert -CAfile {2}.cert'.format(
				opts, client, c))
		handshake(tmp, 'mTLS {} no client cert'.format(s), None,
			'{} {}'.format(opts, cert), opts)

	shutil.rmtree(tmp)
