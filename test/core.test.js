import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULTS, Registry, VERDICT, canonicalize, sha256Hex, parseTarId, buildReleaseRecord,
  registerRelease, revokeRelease, verifyRelease, approveRelease, generatePublisherKey, signRecord, checkPublisher, publisherDocUrl, describeSbom,
} from '../src/core.js';
import { Taxii, TAXII_DEFAULT, CTI_STATUS, shareRevocation, readFeed, revocationIndicator } from '../src/cti.js';
import { AFFECTED, findAffected, revokeAffected } from '../src/sbom.js';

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

test('publisherDocUrl uses https, and http only for localhost', () => {
  assert.equal(publisherDocUrl('demo-software.example'), 'https://demo-software.example/.well-known/releaseproof.json');
  assert.equal(publisherDocUrl('localhost:4001'), 'http://localhost:4001/.well-known/releaseproof.json');
  assert.throws(() => publisherDocUrl('evil.example/path'));
  assert.throws(() => publisherDocUrl('user@evil.example'));
});

test('publisher signature: valid, altered record, foreign key, wrong name, unsigned', async () => {
  const pub = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
  const resolve = async (domain) => (domain === 'demo.example' ? pub.publicDoc : Promise.reject(new Error('no such site')));
  const record = buildReleaseRecord({ profileId: 'p', sha256: 'ab', product: 'A', version: '1', publisher: 'Demo Software LLC', publisherDomain: 'demo.example' });

  const signed = await signRecord(record, pub.signer);
  assert.equal((await checkPublisher(signed, resolve)).ok, true);

  assert.equal((await checkPublisher({ ...signed, sha256: 'cd' }, resolve)).ok, false, 'altered after signing');

  const attacker = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
  assert.equal((await checkPublisher(await signRecord(record, attacker.signer), resolve)).ok, false, 'key not published by the domain');

  const renamed = await signRecord({ ...record, publisher: 'Other Corp' }, pub.signer);
  assert.equal((await checkPublisher(renamed, resolve)).ok, false, 'name does not match the domain');

  assert.equal((await checkPublisher(record, resolve)).ok, false, 'unsigned');
  assert.equal((await checkPublisher({ ...signed, publisherDomain: 'gone.example' }, resolve)).ok, false, 'key file unreachable');
});

test('describeSbom reads CycloneDX and SPDX JSON', () => {
  assert.deepEqual(describeSbom(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [{}, {}] })), { format: 'CycloneDX 1.5', components: 2 });
  assert.deepEqual(describeSbom(JSON.stringify({ spdxVersion: 'SPDX-2.3', packages: [{}] })), { format: 'SPDX-2.3', components: 1 });
  assert.throws(() => describeSbom('{"hello":1}'));
  assert.throws(() => describeSbom('not json'));
});

// End-to-end against a running Registry (docker compose up -d). Skipped when it is not running.
const reg = new Registry(process.env.RP_API ?? DEFAULTS.api);
const registryUp = await reg.find({ 'data.type': '__ping__' }).then(() => true, () => false);
// CI sets RP_REQUIRE_REGISTRY so that a Registry that failed to start fails the run instead of skipping the test.
if (process.env.RP_REQUIRE_REGISTRY && !registryUp) throw new Error(`Registry API is not reachable at ${process.env.RP_API ?? DEFAULTS.api}`);

test('register, verify, detect a modified file, impersonation, revoke', { skip: !registryUp && 'Registry is not running' }, async () => {
  const rpc = process.env.RP_RPC ?? DEFAULTS.rpc;
  const pub = await generatePublisherKey({ publisher: 'Test', domain: 'test.example' });
  const resolvePublisher = async () => pub.publicDoc;
  const signer = pub.signer;
  const content = `test artefact ${Date.now()} ${Math.random()}`;
  const sha256 = await sha256Hex(content);
  const fileName = `test-${sha256.slice(0, 8)}.bin`;

  const sbomText = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [{ name: content }] });
  const sbom = { fileName: `${fileName}.cdx.json`, sha256: await sha256Hex(sbomText), ...describeSbom(sbomText) };
  await registerRelease(reg, { fileName, sha256, sizeBytes: content.length, product: 'TestApp', version: '0.0.1', sbom }, signer);
  await assert.rejects(registerRelease(reg, { fileName, sha256, sizeBytes: 1, product: 'TestApp', version: '0.0.1' }, signer), /already registered/);

  assert.equal((await verifyRelease({ reg, rpc, sha256, fileName, resolvePublisher })).verdict, VERDICT.VERIFIED);
  assert.equal((await verifyRelease({ reg, rpc, sha256, fileName, resolvePublisher, expectDomain: 'other.example' })).verdict, VERDICT.UNTRUSTED_PUBLISHER);

  const bySbom = await verifyRelease({ reg, rpc, sha256: sbom.sha256, fileName: sbom.fileName, resolvePublisher });
  assert.equal(bySbom.verdict, VERDICT.VERIFIED);
  assert.equal(bySbom.subject, 'sbom');
  const editedSbom = await verifyRelease({ reg, rpc, sha256: await sha256Hex(sbomText + ' '), fileName: sbom.fileName, resolvePublisher });
  assert.equal(editedSbom.verdict, VERDICT.TAMPERED_FILE);

  const modified = await sha256Hex(content + 'X');
  assert.equal((await verifyRelease({ reg, rpc, sha256: modified, fileName, resolvePublisher })).verdict, VERDICT.TAMPERED_FILE);
  assert.equal((await verifyRelease({ reg, rpc, sha256: modified, fileName: 'other.bin', resolvePublisher })).verdict, VERDICT.UNKNOWN);

  // An attacker registers another file under the same publisher name with its own key.
  const attacker = await generatePublisherKey({ publisher: 'Test', domain: 'test.example' });
  const fake = await sha256Hex(content + ' backdoor');
  await registerRelease(reg, { fileName: `fake-${fake.slice(0, 8)}.bin`, sha256: fake, sizeBytes: 1, product: 'TestApp', version: '0.0.2' }, attacker.signer);
  assert.equal((await verifyRelease({ reg, rpc, sha256: fake, resolvePublisher })).verdict, VERDICT.UNTRUSTED_PUBLISHER);

  await revokeRelease(reg, sha256, 'test', signer);
  const revoked = await verifyRelease({ reg, rpc, sha256, fileName, resolvePublisher });
  assert.equal(revoked.verdict, VERDICT.REVOKED);
  assert.equal(revoked.tar.version, 2);

  // A Registry that serves the old, active version 1 is caught by the real chain, which holds version 2.
  const rolledBack = Object.assign(Object.create(reg), { get: (id) => reg.getVersion(id, 1) });
  const hidden = await verifyRelease({ reg: rolledBack, rpc, sha256, fileName, resolvePublisher });
  assert.equal(hidden.verdict, VERDICT.TAMPERED_RECORD);
  assert.match(hidden.integrity.checks.find((c) => !c.ok).label, /a newer version is being hidden/);

  // A signed revocation is final, also when the active record of version 1 is submitted again as version 3.
  const tarId = revoked.tar.id;
  await reg.update(tarId, (await reg.getVersion(tarId, 1)).data);
  const after = await verifyRelease({ reg, rpc, sha256, fileName, resolvePublisher });
  assert.equal(after.tar.version, 3);
  assert.equal(after.verdict, VERDICT.REVOKED);
});

// End-to-end with Compellio BCBCTI (part of the same docker compose). Skipped when it is not running.
const taxii = new Taxii(process.env.RP_TAXII ?? TAXII_DEFAULT);
const bcbctiUp = registryUp && await taxii.request('GET', '/').then(() => true, () => false);
if (process.env.RP_REQUIRE_BCBCTI && !bcbctiUp) throw new Error(`BCBCTI is not reachable at ${taxii.base}`);

test('share a signed revocation through BCBCTI, and read it back from the feed', { skip: !bcbctiUp && 'BCBCTI is not running' }, async () => {
  const rpc = process.env.RP_RPC ?? DEFAULTS.rpc;
  const pub = await generatePublisherKey({ publisher: 'Test', domain: 'test.example' });
  const resolvePublisher = async () => pub.publicDoc;
  const make = async (label) => {
    const sha256 = await sha256Hex(`cti ${label} ${Date.now()} ${Math.random()}`);
    const tar = await registerRelease(reg, { fileName: `cti-${sha256.slice(0, 8)}.bin`, sha256, sizeBytes: 1, product: 'TestApp', version: label }, pub.signer);
    return { sha256, tar };
  };

  const bad = await make('1.0.0');
  await revokeRelease(reg, bad.sha256, 'test revocation', pub.signer);
  const shared = await shareRevocation({ reg, rpc, taxii, sha256: bad.sha256, resolvePublisher });
  assert.match(shared.ctiTarId, /^urn:tar:eip155\.31337:0x/);
  const cti = await reg.get(shared.ctiTarId);
  assert.equal(cti.data['@type'], 'stixBundle');

  // A forged indicator, submitted without the publisher's revocation, for a genuine release.
  const good = await make('1.0.1');
  const forged = revocationIndicator({ ...good.tar, data: { ...good.tar.data, status: 'revoked', revokedReason: 'forged' } });
  const status = await taxii.submit([forged]);
  for (let i = 0; i < 60 && (await taxii.status(status.id)).status !== 'complete'; i++) await new Promise((r) => setTimeout(r, 1000));

  const feed = await readFeed({ reg, rpc, taxii, resolvePublisher });
  const mine = feed.find((r) => r.id === shared.indicator.id);
  const fake = feed.find((r) => r.id === forged.id);
  assert.equal(mine.status, CTI_STATUS.CONFIRMED, JSON.stringify(mine.anchor.checks));
  assert.equal(fake.status, CTI_STATUS.UNCONFIRMED);
  assert.ok(fake.anchor.ok, 'the real Registry anchors what BCBCTI sends, and ReleaseProof recomputes that checksum');
});

test('two-person release: pipeline signs, approver approves, both anchored on the real chain', { skip: !registryUp && 'Registry is not running' }, async () => {
  const rpc = process.env.RP_RPC ?? DEFAULTS.rpc;
  const build = await generatePublisherKey({ publisher: 'Test Ledger', domain: 'ledger.test' });
  const manager = await generatePublisherKey({ publisher: 'Test Ledger', domain: 'ledger.test', role: 'approver', existingDoc: build.publicDoc });
  const resolvePublisher = async () => manager.publicDoc;
  const sha256 = await sha256Hex(`two-person ${Date.now()} ${Math.random()}`);
  await registerRelease(reg, { fileName: `ledger-${sha256.slice(0, 8)}.bin`, sha256, sizeBytes: 1, product: 'TestLedger', version: '1.0.0' }, build.signer);
  const before = await verifyRelease({ reg, rpc, sha256, resolvePublisher });
  assert.equal(before.verdict, VERDICT.UNTRUSTED_PUBLISHER);
  assert.match(before.message, /requires a second signature/);

  const approved = await approveRelease({ reg, rpc, sha256, approver: manager.signer, resolvePublisher });
  assert.equal(approved.version, 2);
  const after = await verifyRelease({ reg, rpc, sha256, resolvePublisher });
  assert.equal(after.verdict, VERDICT.VERIFIED);
  assert.ok(after.integrity.ok, 'the approval is anchored on-chain as version 2');
});

test('affected: the releases whose anchored SBOM ships a vulnerable component are found and revoked in one run', { skip: !registryUp && 'Registry is not running' }, async () => {
  const rpc = process.env.RP_RPC ?? DEFAULTS.rpc;
  const pub = await generatePublisherKey({ publisher: 'Test Affected', domain: 'affected.test' });
  const resolvePublisher = async () => pub.publicDoc;
  const tag = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const component = `vulnlib-${tag}`;
  const releases = [];
  for (const [version, libVersion] of [['1.0.0', '1.4.0'], ['1.1.0', '1.4.2'], ['1.2.0', '2.0.0']]) {
    const sbomText = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', metadata: { component: { name: `app-${tag}`, version } }, components: [{ type: 'library', name: component, version: libVersion }] });
    const sha256 = await sha256Hex(`affected ${tag} ${version}`);
    const sbom = { fileName: `app-${version}.cdx.json`, sha256: await sha256Hex(sbomText), ...describeSbom(sbomText) };
    await registerRelease(reg, { fileName: `app-${tag}-${version}.zip`, sha256, sizeBytes: 1, product: 'TestAffected', version, sbom }, pub.signer);
    releases.push({ sha256, sbomFile: { fileName: sbom.fileName, bytes: new TextEncoder().encode(sbomText) } });
  }
  const sboms = releases.map((r) => r.sbomFile);
  const results = await findAffected({ reg, rpc, sboms, spec: `${component}@<2.0.0`, resolvePublisher });
  assert.deepEqual(results.map((r) => r.status), [AFFECTED.ACTIVE, AFFECTED.ACTIVE, AFFECTED.NOT_AFFECTED]);

  const done = await revokeAffected({ reg, results, reason: 'CVE-2026-9999', signer: pub.signer });
  assert.equal(done.filter((d) => d.revoked).length, 2);
  for (const r of releases.slice(0, 2)) assert.equal((await verifyRelease({ reg, rpc, sha256: r.sha256, resolvePublisher })).verdict, VERDICT.REVOKED);
  assert.equal((await verifyRelease({ reg, rpc, sha256: releases[2].sha256, resolvePublisher })).verdict, VERDICT.VERIFIED);
  const after = await findAffected({ reg, rpc, sboms, spec: `${component}@<2.0.0`, resolvePublisher });
  assert.deepEqual(after.map((r) => r.status), [AFFECTED.REVOKED, AFFECTED.REVOKED, AFFECTED.NOT_AFFECTED]);
});
