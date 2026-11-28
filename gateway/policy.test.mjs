import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { loadSettings } from './policy.mjs';

test('operator files govern the next decision and invalid state does not reuse old values', context => {
  const directory = mkdtempSync(join(tmpdir(), 'keysentinel-policy-'));
  context.after(() => rmSync(directory, { recursive: true, force: true }));
  const put = (name, text) => writeFileSync(join(directory, name), text);
  const identity = 'A'.repeat(64);
  put('upstream-url', 'https://vendor.test/v1/status');
  put('clients.json', JSON.stringify([identity]));
  put('vendor-token', 'fixture-one\n');
  const settings = loadSettings(directory);
  assert.ok(settings.allowlist().has(identity));
  put('clients.json', '[]');
  assert.equal(settings.allowlist().has(identity), false);
  put('vendor-token', 'fixture-two');
  assert.equal(settings.credential(), 'fixture-two');
  put('clients.json', '{}');
  assert.throws(settings.allowlist);
  put('vendor-token', 'invalid bearer');
  assert.throws(settings.credential);
  put('upstream-url', 'http://vendor.test/status');
  assert.throws(() => loadSettings(directory), /HTTPS/);
});