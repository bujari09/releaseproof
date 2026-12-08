import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULTS, Registry, VERDICT, canonicalize, sha256Hex, parseTarId, buildReleaseRecord,
  registerRelease, revokeRelease, verifyRelease,
} from '../src/core.js';

test('canonicalize sorts keys recursively and drops undefined (RFC 8785 subset)', () => {
  assert.equal(canonicalize({ b: 1, a: { d: [true, null], c: 'x' }, z: undefined }), '{"a":{"c":"x","d":[true,null]},"b":1}');
});

test('canonical form hashes like the Registry does', async () => {
  // Value observed from the Registry for the payload {"name":"hello","type":"Test"}.
  assert.equal(await sha256Hex(canonicalize({ type: 'Test', name: 'hello' })),
    '22d83228488ff0721e7d0051feac6a235c9ae9c7468ad251729eb144e1584899');
});

test('parseTarId reads chain id and contract address', () => {
  assert.deepEqual(parseTarId('urn:tar:eip155.31337:0x5FbDB2315678afecb367f032d93F642f64180aa3'),
    { chainId: 31337, address: '0x5fbdb2315678afecb367f032d93f642f64180aa3' });
  assert.throws(() => parseTarId('not-a-tar'));
});

test('buildReleaseRecord requires product, version and publisher', () => {
  assert.throws(() => buildReleaseRecord({ profileId: 'p', sha256: 'x' }));
  const r = buildReleaseRecord({ profileId: 'p', sha256: 'x', product: 'A', version: '1', publisher: 'B', fileName: 'a.zip', sizeBytes: 1 });
  assert.equal(r.status, 'active');
  assert.equal(r['@context'], 'p');
});

// End-to-end against a running Registry (docker compose up -d). Skipped when it is not running.
const reg = new Registry(process.env.RP_API ?? DEFAULTS.api);
const registryUp = await reg.find({ 'data.type': '__ping__' }).then(() => true, () => false);

test('register, verify, detect a modified file, revoke', { skip: !registryUp && 'Registry is not running' }, async () => {
  const rpc = process.env.RP_RPC ?? DEFAULTS.rpc;
  const content = `test artefact ${Date.now()} ${Math.random()}`;
  const sha256 = await sha256Hex(content);
  const fileName = `test-${sha256.slice(0, 8)}.bin`;

  await registerRelease(reg, { fileName, sha256, sizeBytes: content.length, product: 'TestApp', version: '0.0.1', publisher: 'Test' });
  await assert.rejects(registerRelease(reg, { fileName, sha256, sizeBytes: 1, product: 'TestApp', version: '0.0.1', publisher: 'Test' }), /already registered/);

  assert.equal((await verifyRelease({ reg, rpc, sha256, fileName })).verdict, VERDICT.VERIFIED);

  const modified = await sha256Hex(content + 'X');
  assert.equal((await verifyRelease({ reg, rpc, sha256: modified, fileName })).verdict, VERDICT.TAMPERED_FILE);
  assert.equal((await verifyRelease({ reg, rpc, sha256: modified, fileName: 'other.bin' })).verdict, VERDICT.UNKNOWN);

  await revokeRelease(reg, sha256, 'test');
  const revoked = await verifyRelease({ reg, rpc, sha256, fileName });
  assert.equal(revoked.verdict, VERDICT.REVOKED);
  assert.equal(revoked.tar.version, 2);
});
