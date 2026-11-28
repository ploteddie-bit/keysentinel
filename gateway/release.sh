#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-"$root/dist"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/package" "$stage/extracted"
install -m 0644 -t "$stage/package" "$root/gateway/"{server.mjs,policy.mjs,keysentinel.service,OPERATIONS.md} "$root/LICENSE"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' -C "$stage/package" -cf - . | gzip -n > "$stage/release.tgz"
digest=$(sha256sum "$stage/release.tgz" | cut -d' ' -f1)
name="keysentinel-gateway-${digest:0:16}.tgz"
tar -xzf "$stage/release.tgz" -C "$stage/extracted"
test "$(stat -c %a "$stage/extracted/keysentinel.service")" = 644
systemd-analyze verify "$stage/extracted/keysentinel.service"
node --test "$root/gateway/policy.test.mjs"
python3 -B "$root/gateway/acceptance.py" "$stage/extracted"
cp "$stage/release.tgz" "$out/$name"
printf '%s  %s\n' "$digest" "$name" > "$out/$name.sha256"
printf 'Verified release: %s/%s\nSHA-256: %s\n' "$out" "$name" "$digest"