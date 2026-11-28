# Read-only gateway pilot

Target: one identified Linux application, one fixed HTTPS operation, a dedicated test account. This is a staging candidate; no provider or hosting account is provisioned by the package. Use a maintained Node.js 22+ runtime at `/usr/bin/node`. No npm install is needed. The client uses HTTPS over a **local Unix socket**, not a TCP listener. Deploy the client and gateway on the same Linux host, in distinct security contexts. Do not expose the socket through an unauthenticated bridge.

## Artifact and installation

On a Linux build machine with GNU tar, gzip, Node.js, Python 3, OpenSSL, curl, Bubblewrap and working unprivileged namespaces, run `bash gateway/release.sh` from the repository. This verifies the **extracted artifact** with throwaway certificates and credentials. In `dist/`, verify `sha256sum -c keysentinel-gateway-<id>.tgz.sha256` against a digest delivered by a trusted release channel. A checksum is not a signature. Do not rebuild between acceptance and deployment. Maintain the tested Node runtime alongside the release record; it is not bundled.

On the operator's staging host:

1. Provision a non-login service user `keysentinel`, a socket-access group `keysentinel-callers`, and a separate secrets-reader group `keysentinel-config`. Only the gateway gets the secrets-reader group; the client only gets socket access. Do not share service UIDs or writable directories.
2. Extract the verified archive to a new root-owned `/opt/keysentinel/releases/<id>/`. Point `/opt/keysentinel/current` at it using an atomic symlink replacement. Install `keysentinel.service` in `/etc/systemd/system/` and review it against local requirements.
3. Use the platform secret manager to mount or atomically project the files below into `/etc/keysentinel/` (directory `root:keysentinel-config`, mode `0750`; files read-only to the service, e.g. `0640`). No cleartext credentials in source, CLI arguments, environment dumps, journals or backups of the artifact. Do not place keys under `/run/keysentinel/`, which is visible to clients.
4. Enforce network isolation for the actual client: deny direct vendor egress, do not expose host proxy or other forwarding sockets, and mount **only** the gateway socket directory and that client's keys. The service unit hardens the gateway; it does **not** configure client egress controls. Install the reviewed unit, reload systemd, start it and run the acceptance checks from the deployed client before enabling traffic.

| File | Contents | Reload |
| --- | --- | --- |
| `upstream-url` | One operator-reviewed HTTPS read endpoint. For GitHub: `https://api.github.com/user`. No query, user info or fragment. | Restart |
| `vendor-token` | Dedicated, expiring test-account bearer token. For GitHub `/user` a fine-grained PAT does not need added permissions. | Next request |
| `clients.json` | JSON array of uppercase SHA-256 fingerprints of approved client leaf certificates, 64 hex characters with no separators. `[]` denies all. | Next request |
| `server.pem`, `server-key.pem` | Gateway server certificate chain with the client-expected DNS SAN, and its private key. | Restart |
| `client-ca.pem` | Dedicated trust anchor for client-auth certificates; never its signing key. | Restart |
| `vendor-ca.pem` | Optional trusted CA for a private staging provider. Omit for GitHub to use Node's default roots. | Restart |

To obtain a public certificate fingerprint: `openssl x509 -in client.pem -noout -fingerprint -sha256`. Remove the prefix and colons before enrollment. No self-enrollment. Client-supplied authorization headers are not forwarded. The only upstream request is a GET to the fixed URL. The gateway does not follow redirects; it projects a valid response to `{"login":"..."}` only.

## Live acceptance and rotation

Run inside the protected client, using paths provided by the local credential manager:

```bash
curl --fail --silent --show-error --noproxy '*' --max-time 5 \
  --unix-socket /run/keysentinel/gateway.sock --cacert "$GATEWAY_CA" \
  --cert "$CLIENT_CERT" --key "$CLIENT_KEY" https://gateway.internal/v1/account
```

Use the certificate's actual DNS SAN instead of `gateway.internal`. `/readyz` uses the same client authentication; it only checks local configuration, **not** provider availability. Before rollout, verify the account login is the intended test account. From the same workload, confirm direct access to the supplier fails at the network layer, both with the relay up and down (a supplier HTTP 401 is **not** network isolation).

1. Provision a second provider key for the same restricted account; keep the first temporarily valid. Replace `vendor-token` atomically, verify a successful account read, revoke the old key **at the provider**, and verify another successful account read. Prove old-key rejection via the operator's approved secret-handling process. Do not test with production credentials.
2. Atomically replace `clients.json` excluding client A. A must receive 403 without a new upstream request; B must continue receiving its expected login. Already dispatched requests cannot be recalled. Across multiple hosts, revocation is only as fast as the slowest config projection. The pilot assumes one gateway instance.
3. Correlate the generated request ID with the JSON journal. `dispatch_started` means attempted, not delivered. Distinguish `identity_denied`, `configuration_unavailable`, `upstream_unavailable`, `upstream_timeout`, `upstream_rejected` and `account_read`. Do not enable HTTP wire debugging or TLS key logging. Limit access and retention for certificate fingerprints.
4. Stop the gateway, verify there is no fallback to a direct connection, restart it, and repeat the A/B check. For rollback, switch **code only** to a compatible verified release and restart; never restore retired keys or a superseded authorization list. If compatibility is uncertain, keep traffic stopped. Stop and restart are not zero-downtime deployments.

## Launch gate

Record the digest, runtime, on-call owner, expected traffic and observed p95 added latency, outage behavior, evidence from the target workload, tested rollback, and secret/certificate expiry alerts. Set alert thresholds with the application owner and exercise slow-provider, capacity and restart cases on the actual host. The pilot caps concurrent upstream calls at 16, upstream time at 3 seconds and payload at 32 KiB; these are limits, not measured SLOs. Keep traffic on one staging workload until this checklist is signed off. There is no LLM enforcement, high availability, or general-purpose forwarding in this release.