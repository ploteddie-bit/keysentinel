import { randomUUID } from 'node:crypto';
import { createServer, get } from 'node:https';
import { isAbsolute } from 'node:path';
import { loadSettings } from './policy.mjs';

function audit(fields) {
  console.log(JSON.stringify({ time: new Date().toISOString(), ...fields }));
}

async function readAccount(settings, ca, token, signal) {
  const response = await new Promise((resolve, reject) => {
    get(settings.target, { ca, signal, agent: false, minVersion: 'TLSv1.2', rejectUnauthorized: true,
      maxHeaderSize: 16384, headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json',
        'user-agent': 'KeySentinel-pilot' } }, resolve).once('error', reject);
  });
  const status = response.statusCode;
  try {
    if (status !== 200) return { status };
    const chunks = [];
    let size = 0;
    for await (const chunk of response) {
      size += chunk.length;
      if (size > 32768) return { status };
      chunks.push(chunk);
    }
    let account;
    try { account = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return { status }; }
    if (typeof account?.login !== 'string' || !/^[a-zA-Z0-9_[\]-]{1,100}$/.test(account.login) || account.login === token) {
      return { status };
    }
    return { status, login: account.login };
  } finally {
    response.destroy();
  }
}

function start(directory, socketPath) {
  if (!socketPath || !isAbsolute(socketPath) || process.platform === 'win32') throw new Error('Linux socket required');
  const settings = loadSettings(directory);
  let vendorCA;
  try { vendorCA = settings.read('vendor-ca.pem'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  let active = 0;
  let draining = false;
  const server = createServer({ key: settings.read('server-key.pem'), cert: settings.read('server.pem'),
    ca: settings.read('client-ca.pem'), requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.2',
    handshakeTimeout: 4000, requestTimeout: 5000, headersTimeout: 4000, maxHeaderSize: 8192,
    keepAliveTimeout: 1000 }, async (request, response) => {
    const id = randomUUID();
    const peer = request.socket.getPeerCertificate();
    const identity = peer.fingerprint256?.replaceAll(':', '') ?? null;
    const send = (status, payload) => {
      response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-request-id': id });
      response.end(JSON.stringify(payload));
    };
    const reject = (status, reason) => {
      audit({ id, identity, decision: 'deny', result: reason });
      send(status, { error: reason });
    };
    let token;
    try {
      if (!request.socket.authorized || !settings.allowlist().has(identity) || !(Date.parse(peer.valid_to) > Date.now())) {
        return reject(403, 'identity_denied');
      }
      if (request.method !== 'GET' || !['/v1/account', '/readyz'].includes(request.url) ||
          request.headers['transfer-encoding'] || (request.headers['content-length'] ?? '0') !== '0') {
        return reject(403, 'operation_denied');
      }
      if (draining || active >= 16) return reject(503, 'unavailable');
      token = settings.credential();
    } catch {
      return reject(503, 'configuration_unavailable');
    }
    if (request.url === '/readyz') return send(200, { ready: true });
    active++;
    const deadline = AbortSignal.timeout(3000);
    const disconnected = new AbortController();
    response.once('close', () => disconnected.abort());
    audit({ id, identity, decision: 'allow', result: 'dispatch_started' });
    try {
      const account = await readAccount(settings, vendorCA, token, AbortSignal.any([deadline, disconnected.signal]));
      const result = account.login ? 'account_read' : account.status === 200 ? 'invalid_response' : 'upstream_rejected';
      audit({ id, decision: 'allow', result, upstream_status: account.status });
      send(account.login ? 200 : 502, account.login ? { login: account.login } : { error: result });
    } catch {
      const result = deadline.aborted ? 'upstream_timeout' : disconnected.signal.aborted ? 'client_closed' : 'upstream_unavailable';
      audit({ id, decision: 'allow', result });
      if (!response.destroyed) send(deadline.aborted ? 504 : 502, { error: result });
    } finally { active--; }
  });
  server.maxConnections = 64;
  server.maxRequestsPerSocket = 100;
  server.setTimeout(6000, connection => connection.destroy());
  server.on('error', () => { audit({ result: 'listener_error' }); process.exitCode = 1; });
  process.umask(0o007);
  server.listen(socketPath, () => audit({ result: 'ready' }));
  const stop = () => {
    if (draining) return;
    draining = true;
    server.close();
    setTimeout(() => process.exit(1), 6500).unref();
  };
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
}

try { start(...process.argv.slice(2)); } catch {
  audit({ result: 'startup_configuration_invalid' });
  process.exitCode = 1;
}