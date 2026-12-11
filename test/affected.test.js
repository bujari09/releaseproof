// "Which of our releases ship this component?": SBOM matching, version ranges, and revoking the affected releases,
// against an in-memory Registry and a stand-in chain. No Docker needed.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { VERDICT, sha256Hex, buildReleaseRecord, signRecord, generatePublisherKey, verifyRelease, describeSbom } from '../src/core.js';
import {
  AFFECTED, parseComponentSpec, compareVersions, versionMatches, sbomComponents, findAffected, revokeAffected,
} from '../src/sbom.js';
import { startChain, MemoryRegistry } from './fakes.js';

let rpc, closeChain;
before(async () => { ({ rpc, close: closeChain } = await startChain()); });
after(() => closeChain());

const vendor = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
const other = await generatePublisherKey({ publisher: 'Example IT LLC', domain: 'example-it.example' });
const docs = { 'demo.example': vendor.publicDoc, 'example-it.example': other.publicDoc };
const resolvePublisher = async (domain) => {
  if (!docs[domain]) throw new Error(`no site at ${domain}`);
  return docs[domain];
};

const cdx = (components) => JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, components });
const log4j = (version) => ({ type: 'library', group: 'org.apache.logging.log4j', name: 'log4j-core', version, purl: `pkg:maven/org.apache.logging.log4j/log4j-core@${version}` });
const lib = (name, version) => ({ type: 'library', name, version, purl: `pkg:npm/${name}@${version}` });

// Registers a release with its SBOM (which names the release, as real SBOMs do) and returns the SBOM file
// as the publisher keeps it.
async function release(reg, name, components, signer = vendor.signer) {
  const sbomText = JSON.stringify({ ...JSON.parse(components), metadata: { component: { type: 'application', name } } });
  const sha256 = await sha256Hex(`content of ${name}`);
  const sbom = { fileName: `${name}.cdx.json`, sha256: await sha256Hex(sbomText), ...describeSbom(sbomText) };
  const data = buildReleaseRecord({
    profileId: 'urn:releaseproof:profile:software-release:v2', fileName: name, sha256, sizeBytes: 10,
    product: 'PayrollApp', version: name, publisher: signer.publisher, publisherDomain: signer.domain, sbom,
  });
  const tar = await reg.create(await signRecord(data, signer));
  return { sha256, tar, sbomFile: { fileName: sbom.fileName, bytes: new TextEncoder().encode(sbomText) } };
}

const find = (reg, sboms, spec) => findAffected({ reg, rpc, sboms, spec, resolvePublisher });

// ---------------------------------------------------------------- component names and versions

test('a component is named with an optional version or range', () => {
  assert.deepEqual(parseComponentSpec('log4j-core').conditions, []);
  assert.deepEqual(parseComponentSpec('log4j-core@2.14.1').conditions, [{ op: '=', version: '2.14.1' }]);
  assert.deepEqual(parseComponentSpec('log4j-core@>=2.0-beta9,<2.15.0').conditions, [{ op: '>=', version: '2.0-beta9' }, { op: '<', version: '2.15.0' }]);
  assert.equal(parseComponentSpec('@babel/core@7.0.0').name, '@babel/core', 'an npm scope is part of the name');
  assert.equal(parseComponentSpec('org.apache.logging.log4j:log4j-core@<2.17.1').name, 'org.apache.logging.log4j:log4j-core');
  assert.throws(() => parseComponentSpec(''), /Give a component/);
  assert.throws(() => parseComponentSpec('log4j-core@<<2'), /Cannot read the version range/);
});

test('versions compare part by part, with a pre-release before its release', () => {
  assert.equal(compareVersions('2.14.1', '2.15.0'), -1);
  assert.equal(compareVersions('2.10.0', '2.9.9'), 1, 'numbers, not text');
  assert.equal(compareVersions('2.0-beta9', '2.0'), -1);
  assert.equal(compareVersions('2.0', '2.0.0'), 0);
  assert.equal(compareVersions('v1.2.3', '1.2.3'), 0);
  // Log4Shell (CVE-2021-44228): 2.0-beta9 up to, not including, 2.15.0.
  const log4shell = parseComponentSpec('log4j-core@>=2.0-beta9,<2.15.0').conditions;
  assert.equal(versionMatches('2.14.1', log4shell), true);
  assert.equal(versionMatches('2.0-beta9', log4shell), true);
  assert.equal(versionMatches('2.15.0', log4shell), false);
  assert.equal(versionMatches('1.2.17', log4shell), false);
  assert.equal(versionMatches(undefined, log4shell), false, 'a component without a version does not match a range');
});

test('CycloneDX components are read with their nested components, SPDX packages with their purl', () => {
  const nested = JSON.parse(cdx([{ ...lib('app-core', '1.0.0'), components: [log4j('2.14.1')] }]));
  assert.deepEqual(sbomComponents(nested).map((c) => c.name), ['app-core', 'log4j-core']);
  const spdx = { spdxVersion: 'SPDX-2.3', packages: [{ name: 'log4j-core', versionInfo: '2.14.1', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' }] }] };
  assert.equal(sbomComponents(spdx)[0].version, '2.14.1');
  assert.equal(sbomComponents({ hello: 1 }), null, 'not an SBOM');
});

// ---------------------------------------------------------------- finding the affected releases

test('the releases whose anchored SBOM holds the component are found, whatever name form is used', async () => {
  const reg = new MemoryRegistry();
  const a = await release(reg, 'payroll-2.4.0.zip', cdx([log4j('2.14.1'), lib('pg', '8.13.1')]));
  const b = await release(reg, 'payroll-2.5.0.zip', cdx([log4j('2.17.1'), lib('pg', '8.13.1')]));
  for (const spec of ['log4j-core@<2.17.1', 'org.apache.logging.log4j:log4j-core@<2.17.1']) {
    const r = await find(reg, [a.sbomFile, b.sbomFile], spec);
    assert.deepEqual(r.map((x) => x.status), [AFFECTED.ACTIVE, AFFECTED.NOT_AFFECTED], spec);
    assert.equal(r[0].release.sha256, a.sha256, 'the release file is named, not only its SBOM');
    assert.equal(r[0].matches[0].version, '2.14.1');
  }
  const all = await find(reg, [a.sbomFile, b.sbomFile], 'log4j-core');
  assert.equal(all.filter((x) => x.status === AFFECTED.ACTIVE).length, 2, 'no range: every version');
});

test('an edited SBOM proves nothing: it can neither hide a component nor invent one', async () => {
  const reg = new MemoryRegistry();
  const a = await release(reg, 'payroll-2.4.0.zip', cdx([log4j('2.14.1')]));
  const original = JSON.parse(new TextDecoder().decode(a.sbomFile.bytes));
  const hidden = { fileName: a.sbomFile.fileName, bytes: new TextEncoder().encode(JSON.stringify({ ...original, components: [] })) };
  const [r] = await find(reg, [hidden], 'log4j-core@<2.17.1');
  assert.equal(r.status, AFFECTED.SKIPPED);
  assert.equal(r.verdict, VERDICT.TAMPERED_FILE);
  const invented = { fileName: 'other.cdx.json', bytes: new TextEncoder().encode(cdx([log4j('2.14.1')])) };
  assert.equal((await find(reg, [invented], 'log4j-core'))[0].status, AFFECTED.SKIPPED);
});

test('an SBOM registered under the publisher\'s name with an attacker\'s key is skipped', async () => {
  const reg = new MemoryRegistry();
  const attacker = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
  const a = await release(reg, 'payroll-9.9.9.zip', cdx([log4j('2.14.1')]), attacker.signer);
  const [r] = await find(reg, [a.sbomFile], 'log4j-core');
  assert.equal(r.status, AFFECTED.SKIPPED);
  assert.equal(r.verdict, VERDICT.UNTRUSTED_PUBLISHER);
});

test('a release that is already revoked is reported as revoked, and files that are not SBOMs are ignored', async () => {
  const reg = new MemoryRegistry();
  const a = await release(reg, 'payroll-2.4.0.zip', cdx([log4j('2.14.1')]));
  await reg.update(a.tar.id, await signRecord({ ...a.tar.data, status: 'revoked', revokedReason: 'CVE-2021-44228' }, vendor.signer));
  const notSbom = { fileName: 'package.json', bytes: new TextEncoder().encode('{"name":"x"}') };
  const r = await find(reg, [a.sbomFile, notSbom], 'log4j-core');
  assert.equal(r.length, 1);
  assert.equal(r[0].status, AFFECTED.REVOKED);
  assert.equal(r[0].release.revokedReason, 'CVE-2021-44228');
});

// ---------------------------------------------------------------- revoking them in one run

test('every affected release of the signer\'s domain is revoked in one run; other publishers\' are left to them', async () => {
  const reg = new MemoryRegistry();
  const a = await release(reg, 'payroll-2.3.0.zip', cdx([log4j('2.12.0')]));
  const b = await release(reg, 'payroll-2.4.0.zip', cdx([log4j('2.14.1')]));
  const c = await release(reg, 'payroll-2.5.0.zip', cdx([log4j('2.17.1')]));
  const theirs = await release(reg, 'erp-1.0.0.zip', cdx([log4j('2.14.1')]), other.signer);
  const results = await find(reg, [a, b, c, theirs].map((x) => x.sbomFile), 'log4j-core@<2.17.1');
  const done = await revokeAffected({ reg, results, reason: 'CVE-2021-44228, upgrade to 2.5.0', signer: vendor.signer });

  assert.deepEqual(done.filter((d) => d.revoked).map((d) => d.release.fileName), ['payroll-2.3.0.zip', 'payroll-2.4.0.zip']);
  assert.match(done.find((d) => !d.revoked).reason, /published by example-it\.example/);
  for (const x of [a, b]) {
    const v = await verifyRelease({ reg, rpc, sha256: x.sha256, resolvePublisher });
    assert.equal(v.verdict, VERDICT.REVOKED, 'a signed revocation, anchored as a new version');
    assert.match(v.message, /CVE-2021-44228/);
  }
  assert.equal((await verifyRelease({ reg, rpc, sha256: c.sha256, resolvePublisher })).verdict, VERDICT.VERIFIED);
  assert.equal((await verifyRelease({ reg, rpc, sha256: theirs.sha256, resolvePublisher })).verdict, VERDICT.VERIFIED);

  const again = await find(reg, [a, b, c].map((x) => x.sbomFile), 'log4j-core@<2.17.1');
  assert.deepEqual(again.map((x) => x.status), [AFFECTED.REVOKED, AFFECTED.REVOKED, AFFECTED.NOT_AFFECTED]);
  assert.deepEqual(await revokeAffected({ reg, results: again, reason: 'x', signer: vendor.signer }), [], 'nothing is revoked twice');
});
