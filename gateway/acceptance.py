"""Linux acceptance gate. Use an unpacked release directory as the optional argument."""

from contextlib import ExitStack
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import selectors
import ssl
import subprocess
import sys
import tempfile
from threading import Thread


class Vendor(BaseHTTPRequestHandler):
    def do_GET(self):
        accepted = self.headers.get('Authorization') in self.server.accepted
        self.server.receipts.append((self.path, accepted))
        self.send_response(self.server.status if accepted else 401)
        self.end_headers()
        self.wfile.write(b'{"login":"pilot-account","private_note":"not-for-clients"}')

    def log_message(self, *args):
        pass


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, timeout=10, check=True, **kwargs)


def provision(directory):
    def openssl(*args):
        return run('openssl', *args, cwd=directory)

    openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '1', '-subj', '/CN=pilot-fixture-ca',
            '-addext', 'basicConstraints=critical,CA:TRUE')
    ids = {}
    for name in ('server', 'vendor', 'alpha', 'beta'):
        openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=' + name)
        usage = 'serverAuth' if name in ('server', 'vendor') else 'clientAuth'
        ext = 'extendedKeyUsage=' + usage + '\nsubjectAltName=DNS:gateway.test,IP:127.0.0.1\n'
        (directory / 'extensions').write_text(ext)
        openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
                '-CAcreateserial', '-days', '1', '-out', name + '.pem', '-extfile', 'extensions')
        ids[name] = sha256(openssl('x509', '-in', name + '.pem', '-outform', 'DER').stdout).hexdigest().upper()
    return ids


def acceptance(release):
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        root = Path(temp)
        certs, config, public = [root / name for name in ('certs', 'config', 'public')]
        for folder in (certs, config, public):
            folder.mkdir()
        ids = provision(certs)
        def replace(name, value):
            pending = config / (name + '.new')
            pending.write_bytes(value if isinstance(value, bytes) else value.encode())
            pending.replace(config / name)

        for name, source in [('server-key.pem', 'server.key'), ('server.pem', 'server.pem'),
                             ('client-ca.pem', 'ca.pem'), ('vendor-ca.pem', 'ca.pem')]:
            replace(name, (certs / source).read_bytes())
        old, new = (secrets.token_urlsafe(24) for _ in range(2))
        replace('vendor-token', old)
        replace('clients.json', json.dumps([ids['alpha'], ids['beta']]))
        vendor = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Vendor))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certs / 'vendor.pem', certs / 'vendor.key')
        vendor.socket = tls.wrap_socket(vendor.socket, server_side=True)
        vendor.accepted = {'Bearer ' + old}
        vendor.status = 200
        vendor.receipts = []
        Thread(target=vendor.serve_forever, daemon=True).start()
        stack.callback(vendor.shutdown)
        target = f'https://127.0.0.1:{vendor.server_port}/user'
        replace('upstream-url', target)
        sock = public / 'gateway.sock'
        gateway = subprocess.Popen(['node', str(release / 'server.mjs'), str(config), str(sock)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        def cleanup():
            if gateway.poll() is None:
                gateway.kill()
                gateway.communicate()
        stack.callback(cleanup)
        with selectors.DefaultSelector() as ready:
            ready.register(gateway.stdout, selectors.EVENT_READ)
            assert ready.select(5) and json.loads(gateway.stdout.readline())['result'] == 'ready', 'startup failed'

        isolation = ['bwrap', '--die-with-parent', '--new-session', '--unshare-all', '--clearenv',
                     '--cap-drop', 'ALL', '--ro-bind', '/usr', '/usr', '--dev', '/dev',
                     '--ro-bind', str(public), '/gate']
        for lib in ('/lib', '/lib64'):
            if Path(lib).exists():
                isolation.extend(['--ro-bind', lib, lib])
        curl = ['/usr/bin/curl', '-q', '-sS', '--max-time', '5', '--noproxy', '*']
        def call(name, path='/v1/account', method='GET'):
            binds = ['--ro-bind', str(certs / 'ca.pem'), '/ca.pem']
            auth = []
            if name:
                binds.extend(['--ro-bind', str(certs / (name + '.pem')), '/client.pem',
                              '--ro-bind', str(certs / (name + '.key')), '/client.key'])
                auth = ['--cert', '/client.pem', '--key', '/client.key']
            result = run(*isolation, *binds, *curl, '--unix-socket', '/gate/gateway.sock',
                         '--cacert', '/ca.pem', *auth, '-X', method, '-w', '\n%{http_code}', 'https://gateway.test' + path)
            body, status = result.stdout.rsplit(b'\n', 1)
            return int(status), json.loads(body)

        def blocked(*command):
            try:
                run(*command)
            except subprocess.CalledProcessError as error:
                assert error.returncode == 7, 'expected connection failure'
            else:
                raise AssertionError('unexpected connection')

        def direct_blocked():
            blocked(*isolation, '--ro-bind', str(certs / 'ca.pem'), '/ca.pem', *curl, '--cacert', '/ca.pem', target)

        assert call('alpha', '/readyz') == (200, {'ready': True})
        try:
            call(None)
        except subprocess.CalledProcessError as error:
            assert error.returncode in (35, 55, 56), 'expected TLS refusal'
        else:
            raise AssertionError('missing certificate was accepted')
        direct_blocked()
        expected = (200, {'login': 'pilot-account'})
        assert call('alpha') == call('beta') == expected
        assert call('beta', method='POST')[0] == 403
        assert call('beta', '/v1/account?extra=1')[0] == 403
        vendor.accepted.add('Bearer ' + new)
        replace('vendor-token', new)
        vendor.accepted.remove('Bearer ' + old)
        assert call('beta') == expected
        replace('clients.json', json.dumps([ids['beta']]))
        assert call('alpha')[0] == 403
        assert call('beta') == expected
        assert vendor.receipts == [('/user', True)] * 4
        vendor.status = 302
        assert call('beta') == (502, {'error': 'upstream_rejected'})
        assert len(vendor.receipts) == 5
        vendor.server_close()
        assert call('beta') == (502, {'error': 'upstream_unavailable'})
        replace('clients.json', 'invalid')
        assert call('beta')[0] == 503
        gateway.terminate()
        stdout, stderr = gateway.communicate(timeout=8)
        assert gateway.returncode == 0 and not stderr
        assert old.encode() not in stdout and new.encode() not in stdout and b'not-for-clients' not in stdout
        events = [json.loads(line) for line in stdout.splitlines()]
        assert any(event.get('result') == 'identity_denied' and event['identity'] == ids['alpha'] for event in events)
        assert any(event.get('result') == 'upstream_unavailable' and event['decision'] == 'allow' for event in events)
        assert any(event.get('result') == 'upstream_rejected' and event['upstream_status'] == 302 for event in events)
        direct_blocked()
        print('PASS: mutual TLS, isolated client, one fixed operation, live rotation, selective revocation, '
              'vendor receipts, sanitized failures, secret-free audit, shutdown')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions must be enabled')
    acceptance(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent)