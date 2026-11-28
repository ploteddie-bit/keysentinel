"""Loopback-only proof for a fixed route; no real credentials or remote APIs."""

from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import secrets
import socketserver
import subprocess
import tempfile
from threading import Thread
from time import monotonic


POLICY = {'host': 'vendor.test', 'method': 'GET', 'path': '/v1/status'}


class Vendor(BaseHTTPRequestHandler):
    def do_GET(self):
        valid = self.headers.get('Authorization') == self.server.credential
        self.send_response(204 if self.path == POLICY['path'] and valid else 403)
        self.end_headers()

    def log_request(self, code='-', size='-'):
        self.server.receipts.append({'expected_route': self.command == 'GET' and self.path == '/v1/status',
                                     'status': int(code)})

    def log_message(self, *args):
        pass


class Gate(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        frame = self.rfile.readline(2049)
        try:
            message = json.loads(frame) if len(frame) <= 2048 and frame.endswith(b'\n') else None
        except (ValueError, RecursionError):
            message = None
        status = 403
        if message == POLICY:
            upstream = HTTPConnection('127.0.0.1', self.server.vendor_port, timeout=2)
            try:
                upstream.request('GET', '/v1/status', headers={'Authorization': self.server.credential})
                status = upstream.getresponse().status
            except OSError:
                status = 502
            finally:
                upstream.close()
        self.server.events.append({'ms': round(1000 * (monotonic() - self.server.started)),
                       'allowed': message == POLICY})
        self.wfile.write(json.dumps({'status': status}).encode() + b'\n')


@contextmanager
def serving(server):
    thread = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()


def run_cell(folder, port, phase):
    command = ['bwrap', '--unshare-all', '--unshare-net', '--die-with-parent', '--new-session',
               '--clearenv', '--cap-drop', 'ALL', '--ro-bind', '/usr', '/usr']
    for library in ('/lib', '/lib64'):
        if Path(library).exists():
            command.extend(['--ro-bind', library, library])
    command.extend(['--dev', '/dev', '--chdir', '/', '--ro-bind', str(folder), '/gate',
                    '--ro-bind', str(Path(__file__).with_name('client.py').resolve()), '/client.py',
                    '/usr/bin/python3', '-IB', '/client.py', str(port), phase])
    result = subprocess.run(command, check=True, timeout=10, stdout=subprocess.PIPE,
                            stdin=subprocess.DEVNULL, text=True)
    return json.loads(result.stdout)


def demonstrate():
    with tempfile.TemporaryDirectory() as directory, HTTPServer(('127.0.0.1', 0), Vendor) as vendor:
        folder = Path(directory)
        credential = 'Bearer demo-' + secrets.token_hex(16)
        vendor.credential = credential
        vendor.receipts = []
        with serving(vendor):
            with socketserver.UnixStreamServer(str(folder / 'relay.sock'), Gate) as relay:
                relay.vendor_port = vendor.server_port
                relay.credential = credential
                relay.events = []
                relay.started = monotonic()
                with serving(relay):
                    online = run_cell(folder, vendor.server_port, 'online')
            offline = run_cell(folder, vendor.server_port, 'stopped')
        if online != {'direct': 'blocked', 'statuses': [204, 403, 403, 403]}:
            raise RuntimeError(f'Unexpected active-relay result: {online}')
        if offline != {'direct': 'blocked', 'relay': 'unavailable'}:
            raise RuntimeError(f'Unexpected stopped-relay result: {offline}')
        if vendor.receipts != [{'expected_route': True, 'status': 204}]:
            raise RuntimeError('Unexpected vendor receipts')
        report = json.dumps({'online': online, 'stopped': offline, 'vendor_receipts': vendor.receipts,
                     'events': relay.events})
        if credential in report or credential.removeprefix('Bearer ') in report:
            raise RuntimeError('Demo credential found in report')
        return report


if __name__ == '__main__':
    print(demonstrate())