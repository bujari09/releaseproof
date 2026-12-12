// Verifier logic against an in-memory Registry and a fake blockchain (JSON-RPC).
// No Docker needed: each test sets up exactly the attack it checks.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  VERDICT, sha256Hex, buildReleaseRecord, verifyRelease, generatePublisherKey, signRecord,
  checkPublisher, publisherDocUrl, approveRelease, approveRecord, addRevocations, listedRevocation,
} from '../src/core.js';
import { startChain, chain, MemoryRegistry } from './fakes.js';

let rpc, closeChain;
before(async () => { ({ rpc, close: closeChain } = await startChain()); });
after(() => closeChain());

// ---------------------------------------------------------------- helpers

const publisher = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
const other = await generatePublisherKey({ publisher: 'Example IT LLC', domain: 'example-it.example' });
const docs = { 'demo.example': publisher.publicDoc, 'example-it.example': other.publicDoc };
const resolvePublisher = async (domain) => {
  if (!docs[domain]) throw new Error(`no site at ${domain}`);
  return docs[domain];
};

async function release(reg, name, signer = publisher.signer, extra = {}) {
  const sha256 = await sha256Hex(`content of ${name}`);
  const data = buildReleaseRecord({
    profileId: 'urn:releaseproof:profile:software-release:v2', fileName: name, sha256, sizeBytes: 10,
    product: 'PayrollApp', version: name, publisher: signer?.publisher ?? 'Demo Software LLC',
    publisherDomain: signer?.domain, ...extra,
  });
  const tar = await reg.create(signer ? await signRecord(data, signer) : data);
  return { sha256, tar, data: tar.data };
}

const revoke = async (reg, tar, signer = publisher.signer) =>
  reg.update(tar.id, await signRecord({ ...tar.data, status: 'revoked', revokedReason: 'CVE-2026-0001' }, signer));

const verify = (reg, sha256, opts = {}) => verifyRelease({ reg, rpc, sha256, resolvePublisher, ...opts });

// ---------------------------------------------------------------- verdicts

test('VERIFIED: record, Registry checksum and on-chain checksum agree, signed by the publisher', async () => {
  const reg = new MemoryRegistry();
  const { sha256 } = await release(reg, 'a.zip');
  const r = await verify(reg, sha256, { fileName: 'a.zip' });
  assert.equal(r.verdict, VERDICT.VERIFIED);
  assert.ok(r.integrity.checks.every((c) => c.ok));
  assert.ok(r.publisher.checks.every((c) => c.ok));
});

test('UNKNOWN: no release has this SHA-256 or file name', async () => {
  const reg = new MemoryRegistry();
  await release(reg, 'a.zip');
  assert.equal((await verify(reg, await sha256Hex('something else'), { fileName: 'b.zip' })).verdict, VERDICT.UNKNOWN);
  assert.equal((await verify(reg, await sha256Hex('something else'))).verdict, VERDICT.UNKNOWN);
});

test('TAMPERED_FILE: the file name is registered with another SHA-256', async () => {
  const reg = new MemoryRegistry();
  await release(reg, 'a.zip');
  assert.equal((await verify(reg, await sha256Hex('one byte changed'), { fileName: 'a.zip' })).verdict, VERDICT.TAMPERED_FILE);
});

test('TAMPERED_RECORD: an insider edits the stored record to hide a revocation', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  reg.tamper(tar.id, (d) => { d.status = 'active'; delete d.revokedReason; });
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.TAMPERED_RECORD);
  assert.equal(r.integrity.checks.find((c) => c.label.includes('stored on-chain')).ok, false);
});

test('TAMPERED_RECORD: the Registry serves an older version while the chain holds a newer one', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  // A Registry operator rolls back to version 1 (active) instead of the revoked version 2.
  reg.get = async (id) => reg.getVersion(id, 1);
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.TAMPERED_RECORD);
  assert.match(r.integrity.checks.find((c) => !c.ok).label, /a newer version is being hidden/);
});

test('TAMPERED_RECORD: the RPC answers for another chain than the one in the TAR id', async () => {
  const reg = new MemoryRegistry();
  const { sha256 } = await release(reg, 'a.zip');
  chain.id = 1;
  try {
    assert.equal((await verify(reg, sha256)).verdict, VERDICT.TAMPERED_RECORD);
  } finally {
    chain.id = 31337;
  }
});

test('UNTRUSTED_PUBLISHER: the record is not signed', async () => {
  const reg = new MemoryRegistry();
  const { sha256 } = await release(reg, 'a.zip', null);
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.UNTRUSTED_PUBLISHER);
});

test('UNTRUSTED_PUBLISHER: signed by a key the named domain does not publish', async () => {
  const reg = new MemoryRegistry();
  const attacker = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
  const { sha256 } = await release(reg, 'hotfix.zip', attacker.signer);
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.UNTRUSTED_PUBLISHER);
  assert.ok(r.integrity.ok, 'the record itself is anchored correctly: only the publisher check fails');
});

test('UNTRUSTED_PUBLISHER: --expect pins the publisher domain', async () => {
  const reg = new MemoryRegistry();
  const { sha256 } = await release(reg, 'a.zip', other.signer);
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.VERIFIED);
  assert.equal((await verify(reg, sha256, { expectDomain: 'demo.example' })).verdict, VERDICT.UNTRUSTED_PUBLISHER);
  assert.equal((await verify(reg, sha256, { expectDomain: 'example-it.example' })).verdict, VERDICT.VERIFIED);
});

test('REVOKED: the reason is shown, and the original record stays readable', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.REVOKED);
  assert.match(r.message, /CVE-2026-0001/);
  assert.equal((await reg.getVersion(tar.id, 1)).data.status, 'active');
});

test('a signed revocation is final: a later active version of the same TAR does not undo it', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  await reg.update(tar.id, (await reg.getVersion(tar.id, 1)).data); // version 3: the signed, active record of version 1
  const r = await verify(reg, sha256);
  assert.equal(r.tar.version, 3);
  assert.equal(r.verdict, VERDICT.REVOKED);
  assert.match(r.message, /revoked it in version 2: CVE-2026-0001/);
});

test('REVOKED: a release its publisher lists as revoked stays revoked, even when its record is deleted and registered again as active', async () => {
  const listing = await generatePublisherKey({ publisher: 'Listing Software LLC', domain: 'listing.example' });
  docs['listing.example'] = listing.publicDoc;
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'listed.zip', listing.signer);
  const revoked = await revoke(reg, tar, listing.signer);
  docs['listing.example'] = addRevocations(listing.publicDoc, [revoked.data]);
  // A Registry insider deletes the TAR from storage and registers the signed, active version 1 as a new TAR.
  const v1 = (await reg.getVersion(tar.id, 1)).data;
  reg.tars.delete(tar.id);
  const replayed = await reg.create(v1);
  const r = await verify(reg, sha256);
  assert.equal(r.tar.id, replayed.id);
  assert.equal(r.tar.data.status, 'active');
  assert.equal(r.verdict, VERDICT.REVOKED);
  assert.match(r.message, /lists it as revoked: CVE-2026-0001/);
  assert.ok(r.publisher.checks.some((c) => c.ok && /listing\.example lists this release as revoked/.test(c.label)));
});

test('the revocation list: each release is listed once, and a new key keeps the list', async () => {
  const data = { sha256: 'AB'.repeat(32), product: 'PayrollApp', version: '1.0', revokedReason: 'CVE-2026-0002', revokedAt: '2026-12-12T10:00:00Z' };
  const doc = addRevocations(addRevocations(publisher.publicDoc, [data]), [data]);
  assert.equal(doc.revoked.length, 1);
  assert.equal(listedRevocation(doc, 'ab'.repeat(32)).reason, 'CVE-2026-0002');
  assert.equal(listedRevocation(publisher.publicDoc, 'ab'.repeat(32)), null);
  const approver = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example', role: 'approver', existingDoc: doc });
  assert.deepEqual(approver.publicDoc.revoked, doc.revoked);
});

test('a revocation written by someone else is not accepted as a revocation', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip');
  const attacker = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
  await revoke(reg, tar, attacker.signer);
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.UNTRUSTED_PUBLISHER);
});

test('a look-alike domain with its own key file is named in the verdict, and --expect rejects it', async () => {
  const reg = new MemoryRegistry();
  const lookalike = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'dem0-software.example' });
  docs['dem0-software.example'] = lookalike.publicDoc;
  const { sha256 } = await release(reg, 'a.zip', lookalike.signer);
  const r = await verify(reg, sha256);
  assert.match(r.message, /dem0-software\.example/);
  assert.equal((await verify(reg, sha256, { expectDomain: 'demo.example' })).verdict, VERDICT.UNTRUSTED_PUBLISHER);
});

test('only a revocation signed by the publisher counts as final', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip');
  const attacker = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
  await revoke(reg, tar, attacker.signer); // version 2: a "revocation" the publisher did not sign
  await reg.update(tar.id, (await reg.getVersion(tar.id, 1)).data);
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.VERIFIED);
});

// ---------------------------------------------------------------- several records for one file

test('a second record from an attacker cannot hide a signed revocation', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  const attacker = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
  await reg.create(await signRecord({ ...tar.data, status: 'active' }, attacker.signer)); // same SHA-256, "active"
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.REVOKED);
});

test('a revocation wins even over a second, validly signed active record of the same file', async () => {
  // For example a pipeline that registered the same build twice: revoking one must not leave the other "verified".
  const reg = new MemoryRegistry();
  const { sha256, tar, data } = await release(reg, 'a.zip');
  await reg.create(await signRecord({ ...data, notes: 'registered twice' }, publisher.signer));
  await revoke(reg, tar);
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.REVOKED);
});

test('the publisher\'s own record wins over an unsigned duplicate', async () => {
  const reg = new MemoryRegistry();
  const { sha256, data } = await release(reg, 'a.zip');
  const { signature, ...unsignedCopy } = data;
  await reg.create({ ...unsignedCopy, publisher: 'Someone Else' });
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.VERIFIED);
  assert.equal(r.tar.data.publisherDomain, 'demo.example');
});

// ---------------------------------------------------------------- SBOM

test('SBOM: verified as the SBOM of its release, also through the Registry\'s nested-field match', async () => {
  const reg = new MemoryRegistry();
  const sbomSha = await sha256Hex('sbom bytes');
  const sbom = { fileName: 'a.cdx.json', sha256: sbomSha, format: 'CycloneDX 1.5', components: 3 };
  await release(reg, 'a.zip', publisher.signer, { sbom });
  const r = await verify(reg, sbomSha, { fileName: 'a.cdx.json' });
  assert.equal(r.verdict, VERDICT.VERIFIED);
  assert.equal(r.subject, 'sbom', 'an SBOM hash must not be taken for the release file');
  assert.match(r.message, /Original SBOM of PayrollApp a\.zip \(CycloneDX 1\.5, 3 components\)/);
  assert.equal((await verify(reg, await sha256Hex('edited sbom'), { fileName: 'a.cdx.json' })).verdict, VERDICT.TAMPERED_FILE);
});

test('SBOM of a revoked release is reported as revoked', async () => {
  const reg = new MemoryRegistry();
  const sbomSha = await sha256Hex('sbom of b');
  const { tar } = await release(reg, 'b.zip', publisher.signer, { sbom: { fileName: 'b.cdx.json', sha256: sbomSha, format: 'SPDX-2.3', components: 1 } });
  await revoke(reg, tar);
  const r = await verify(reg, sbomSha);
  assert.equal(r.verdict, VERDICT.REVOKED);
  assert.match(r.message, /original SBOM/);
});

// ---------------------------------------------------------------- publisher keys

test('the public key file never contains the private key', async () => {
  const { publicDoc, signer } = await generatePublisherKey({ publisher: 'X', domain: 'x.example' });
  assert.equal(publicDoc.keys[0].jwk.d, undefined);
  assert.ok(signer.jwk.d, 'the signer keeps the private part');
  assert.equal(publicDoc.keys[0].kid, signer.kid);
  await assert.rejects(generatePublisherKey({ publisher: 'X', domain: 'https://x.example' }), /Not a domain/);
});

test('publisherDocUrl: lower-cases, keeps ports, http only for loopback', () => {
  assert.equal(publisherDocUrl('Demo.Example'), 'https://demo.example/.well-known/releaseproof.json');
  assert.equal(publisherDocUrl('demo.example:8443'), 'https://demo.example:8443/.well-known/releaseproof.json');
  assert.equal(publisherDocUrl('127.0.0.1:4001'), 'http://127.0.0.1:4001/.well-known/releaseproof.json');
  assert.equal(publisherDocUrl('localhost.evil.example'), 'https://localhost.evil.example/.well-known/releaseproof.json');
  for (const bad of ['', '-demo.example', 'demo..example', 'demo.example:', 'demo.example/x?y', 'demo example']) {
    assert.throws(() => publisherDocUrl(bad), /Not a domain/, bad);
  }
});

test('a malformed or swapped signature fails the check instead of throwing', async () => {
  const record = buildReleaseRecord({ profileId: 'p', sha256: 'ab', product: 'A', version: '1', publisher: 'Demo Software LLC', publisherDomain: 'demo.example' });
  const signed = await signRecord(record, publisher.signer);
  const garbage = { ...signed, signature: { ...signed.signature, value: 'not-base64-!!' } };
  assert.equal((await checkPublisher(garbage, resolvePublisher)).ok, false);
  const fromOther = await signRecord({ ...record, sha256: 'cd' }, publisher.signer);
  assert.equal((await checkPublisher({ ...signed, signature: fromOther.signature }, resolvePublisher)).ok, false, 'signature of another record');
});

// ---------------------------------------------------------------- two-person release

const build = await generatePublisherKey({ publisher: 'Ledger Systems LLC', domain: 'ledger.example' });
const manager = await generatePublisherKey({ publisher: 'Ledger Systems LLC', domain: 'ledger.example', role: 'approver', existingDoc: build.publicDoc });
docs['ledger.example'] = manager.publicDoc;

test('two-person release: the approver key turns the rule on in the domain\'s key file', () => {
  assert.equal(manager.publicDoc.policy.approval, 'required');
  assert.deepEqual(manager.publicDoc.keys.map((k) => k.role), [undefined, 'approver']);
  assert.equal(manager.signer.role, 'approver');
  assert.equal(build.publicDoc.policy, undefined, 'the build key alone does not turn it on');
});

test('two-person release: signed by the pipeline and approved by a second key → VERIFIED', async () => {
  const reg = new MemoryRegistry();
  const { sha256 } = await release(reg, 'ledger.zip', build.signer);
  const tar = await approveRelease({ reg, rpc, sha256, approver: manager.signer, resolvePublisher });
  assert.equal(tar.version, 2);
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.VERIFIED);
  assert.ok(r.publisher.checks.some((c) => c.ok && /Approved by a second person/.test(c.label)));
});

test('two-person release: a compromised build pipeline alone cannot publish a release', async () => {
  const reg = new MemoryRegistry();
  const { sha256 } = await release(reg, 'backdoored.zip', build.signer); // valid pipeline signature, no approval
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.UNTRUSTED_PUBLISHER);
  assert.match(r.message, /requires a second signature by an approver/);
  assert.equal(r.publisher.signed, true, 'the build signature itself is valid');
});

test('two-person release: the build key cannot approve its own build', async () => {
  const reg = new MemoryRegistry();
  const { tar, sha256 } = await release(reg, 'a.zip', build.signer);
  await assert.rejects(approveRelease({ reg, rpc, sha256, approver: build.signer, resolvePublisher }), /not an approver key/);
  // Forged directly in the record: an "approval" made with the build key does not count either.
  await reg.update(tar.id, await approveRecord(tar.data, { ...build.signer, role: 'approver' }));
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.UNTRUSTED_PUBLISHER);
  // One person with the approver key signing both the build and the approval is still one person.
  const { tar: t2, sha256: s2 } = await release(reg, 'b.zip', manager.signer);
  await assert.rejects(approveRelease({ reg, rpc, sha256: s2, approver: manager.signer, resolvePublisher }), /a second person must approve it/);
  await reg.update(t2.id, await approveRecord(t2.data, manager.signer));
  assert.equal((await verify(reg, s2)).verdict, VERDICT.UNTRUSTED_PUBLISHER);
  // An approval counts only from a key the domain lists as an approver, not from another published key.
  const { tar: t3, sha256: s3 } = await release(reg, 'c.zip', manager.signer);
  await reg.update(t3.id, await approveRecord(t3.data, build.signer));
  assert.equal((await verify(reg, s3)).verdict, VERDICT.UNTRUSTED_PUBLISHER);
});

test('two-person release: an approval copied from another release, or by a key the domain does not list, does not count', async () => {
  const reg = new MemoryRegistry();
  const { sha256: good } = await release(reg, 'good.zip', build.signer);
  const approved = await approveRelease({ reg, rpc, sha256: good, approver: manager.signer, resolvePublisher });
  const { tar, sha256 } = await release(reg, 'backdoored.zip', build.signer);
  await reg.update(tar.id, { ...tar.data, approvals: approved.data.approvals });
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.UNTRUSTED_PUBLISHER, 'copied approval');

  const stranger = await generatePublisherKey({ publisher: 'Ledger Systems LLC', domain: 'ledger.example', role: 'approver' });
  const { tar: t2, sha256: s2 } = await release(reg, 'other.zip', build.signer);
  await reg.update(t2.id, await approveRecord(t2.data, stranger.signer));
  assert.equal((await verify(reg, s2)).verdict, VERDICT.UNTRUSTED_PUBLISHER, 'approver key not published');
});

test('two-person release: a new build signed after the approval loses the approval', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip', build.signer);
  const approved = await approveRelease({ reg, rpc, sha256, approver: manager.signer, resolvePublisher });
  // The pipeline re-signs the record with other content (here other notes) and keeps the old approvals.
  const changed = await signRecord({ ...approved.data, notes: 'changed after approval' }, build.signer);
  await reg.update(tar.id, { ...changed, approvals: approved.data.approvals });
  assert.equal((await verify(reg, sha256)).verdict, VERDICT.UNTRUSTED_PUBLISHER);
});

test('two-person release: a revocation needs no approval, and a revoked release cannot be approved', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip', build.signer);
  const approved = await approveRelease({ reg, rpc, sha256, approver: manager.signer, resolvePublisher });
  await reg.update(tar.id, await signRecord({ ...approved.data, status: 'revoked', revokedReason: 'CVE-2026-0002' }, build.signer));
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.REVOKED);
  assert.equal((await reg.get(tar.id)).data.approvals, undefined, 'the revocation does not carry the old approval');
  await assert.rejects(approveRelease({ reg, rpc, sha256, approver: manager.signer, resolvePublisher }), /is revoked/);
});

test('two-person release: approve refuses a record that does not match the chain, and a second approval with the same key', async () => {
  const reg = new MemoryRegistry();
  const { sha256, tar } = await release(reg, 'a.zip', build.signer);
  reg.tamper(tar.id, (d) => { d.version = '9.9.9'; });
  await assert.rejects(approveRelease({ reg, rpc, sha256, approver: manager.signer, resolvePublisher }), /does not match the chain/);

  const reg2 = new MemoryRegistry();
  const { sha256: s2 } = await release(reg2, 'b.zip', build.signer);
  await approveRelease({ reg: reg2, rpc, sha256: s2, approver: manager.signer, resolvePublisher });
  await assert.rejects(approveRelease({ reg: reg2, rpc, sha256: s2, approver: manager.signer, resolvePublisher }), /already approved/);
});

test('two-person release: publishers without the rule are unchanged', async () => {
  const reg = new MemoryRegistry();
  const { sha256 } = await release(reg, 'a.zip'); // Demo Software LLC: one signature, no policy
  const r = await verify(reg, sha256);
  assert.equal(r.verdict, VERDICT.VERIFIED);
  assert.ok(!r.publisher.checks.some((c) => /approv/i.test(c.label)));
});
