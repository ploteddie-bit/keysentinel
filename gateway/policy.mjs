import { readFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

export function loadSettings(directory) {
  if (!directory || !isAbsolute(directory)) throw new Error('Absolute configuration directory required');
  const read = name => readFileSync(join(directory, name));
  const target = new URL(read('upstream-url').toString().trim());
  if (target.protocol !== 'https:' || target.username || target.password || target.search || target.hash) {
    throw new Error('Expected one HTTPS operation without credentials, query or fragment');
  }
  const allowlist = () => {
    const fingerprints = JSON.parse(read('clients.json'));
    if (!Array.isArray(fingerprints) || !fingerprints.every(item => typeof item === 'string' && /^[A-F0-9]{64}$/.test(item))) {
      throw new Error('Invalid client policy');
    }
    return new Set(fingerprints);
  };
  const credential = () => {
    const value = read('vendor-token').toString().replace(/\r?\n$/, '');
    if (!/^[A-Za-z0-9._~+/=-]{1,4096}$/.test(value)) throw new Error('Invalid bearer credential');
    return value;
  };
  allowlist();
  credential();
  return { read, target, allowlist, credential };
}