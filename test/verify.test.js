// Verifier logic against an in-memory Registry and a fake blockchain (JSON-RPC).
// No Docker needed: each test sets up exactly the attack it checks.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import {
  VERDICT, canonicalize, sha256Hex, buildReleaseRecord, verifyRelease, generatePublisherKey, signRecord,
  checkPublisher, publisherDocUrl,
} from '../src/core.js';

// ---------------------------------------------------------------- fake chain

const chains = new Map(); // contract address -> list of anchored checksums (version 1 first)
let chainId = 31337;
let rpc;
let server;

before(async () => {
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const { id, method, params } = JSON.parse(body);
      const word = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
      let result;
      if (method === 'eth_chainId') result = '0x' + chainId.toString(16);
      else if (method === 'eth_call') {
        const { to, data } = params[0];
        const versions = chains.get(to.toLowerCase()) ?? [];
        if (data === '0x0644f83a') result = word(versions.length); // totalVersions()
        else if (data.startsWith('0x4c9c2757')) result = '0x' + versions[Number(BigInt('0x' + data.slice(10)))]; // getChecksum(i)
      }
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  rpc = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

// ---------------------------------------------------------------- in-memory Registry

let nextAddress = 1;

// Behaves like the Registry API, including its find quirk: a filter on "data.x" also matches
// nested fields named "x" (for example data.sbom.sha256 for data.sha256).
class MemoryRegistry {
  constructor() { this.tars = new Map(); }

  async create(data) {
    const address = '0x' + (nextAddress++).toString(16).padStart(40, '0');
    const id = `urn:tar:eip155.31337:${address}`;
    this.tars.set(id, []);
    return this.update(id, data);
  }

  async update(id, data) {
    const versions = this.tars.get(id);
    const checksum = await sha256Hex(canonicalize(data));
    versions.push({ id, version: versions.length + 1, checksum: '0x' + checksum.toUpperCase(), data: structuredClone(data) });
    const address = id.split(':').pop();
    chains.set(address, [...(chains.get(address) ?? []), checksum]);
    return this.get(id);
  }

  async get(id) { const v = this.tars.get(id); return v ? structuredClone(v.at(-1)) : null; }
  async getVersion(id, n) { return structuredClone(this.tars.get(id)?.[n - 1] ?? null); }

  async find(filter) {
    const [[path, value]] = Object.entries(filter);
    const field = path.split('.').pop();
    const has = (o) => o && typeof o === 'object' && Object.entries(o).some(([k, v]) => (k === field && v === value) || has(v));
    return [...this.tars.values()].map((v) => structuredClone(v.at(-1))).filter((t) => has(t.data));
  }

  // Insider access to the database: change the latest stored record without anchoring it.
  tamper(id, change) { const latest = this.tars.get(id).at(-1); change(latest.data); }
}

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
  chainId = 1;
  try {
    assert.equal((await verify(reg, sha256)).verdict, VERDICT.TAMPERED_RECORD);
  } finally {
    chainId = 31337;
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
