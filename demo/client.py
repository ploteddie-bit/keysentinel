import json
import socket
import sys


def request(message):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(2)
        connection.connect('/gate/relay.sock')
        connection.sendall(json.dumps(message).encode() + b'\n')
        with connection.makefile('rb') as response:
            return json.loads(response.readline(128))['status']


def main(port, phase):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=1):
            raise RuntimeError('Direct API connection unexpectedly succeeded')
    except (ConnectionRefusedError, OSError) as error:
        if error.errno not in {101, 111, 113}:
            raise

    allowed = {'host': 'vendor.test', 'method': 'GET', 'path': '/v1/status'}
    if phase == 'stopped':
        try:
            request(allowed)
        except (FileNotFoundError, ConnectionRefusedError):
            return {'direct': 'blocked', 'relay': 'unavailable'}
        raise RuntimeError('Stopped relay accepted a connection')
    statuses = [request(allowed)]
    for field, value in [('host', 'other.test'), ('method', 'POST'), ('path', '/other')]:
        statuses.append(request({**allowed, field: value}))
    return {'direct': 'blocked', 'statuses': statuses}


if __name__ == '__main__':
    print(json.dumps(main(int(sys.argv[1]), sys.argv[2])))