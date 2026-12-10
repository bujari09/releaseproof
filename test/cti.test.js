// Sharing revocations as STIX indicators through BCBCTI, and reading them back.
// A fake BCBCTI (TAXII 2.1) registers each object on an in-memory Registry the way the real one does:
// a stixBundle TAR holding the object's SHA-256, anchored over the exact bytes it sends.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { VERDICT, canonicalize, sha256Hex, buildReleaseRecord, generatePublisherKey, signRecord } from '../src/core.js';
import { Taxii, CTI_STATUS, shareRevocation, readFeed, revocationIndicator, patternSha256, hashPattern, dotnetJson } from '../src/cti.js';
import { startChain, chain, MemoryRegistry } from './fakes.js';

const b64 = (hex) => Buffer.from(hex, 'hex').toString('base64');

// ---------------------------------------------------------------- fake BCBCTI

class FakeBcbcti {
  constructor(reg, pageSize = 100) {
    this.reg = reg;
    this.pageSize = pageSize;
    this.objects = []; // { object, entry, dateAdded }
    this.statuses = new Map();
    this.clock = Date.parse('2026-12-01T00:00:00Z');
  }

  async register(object) {
    const sha = b64(await sha256Hex(canonicalize(object)));
    const data = {
      '@context': 'urn:tar:...', '@type': 'stixBundle', version: '2.1',
      bundle: {
        objects: [{ url: `http://bcbcti.test/files/objects/${sha}.json`, hashes: { 'SHA-256': sha }, mime_type: 'application/stix+json;version=2.1', type: 'artifact', id: `artifact--${crypto.randomUUID()}` }],
        type: 'bundle', id: `bundle--${crypto.randomUUID()}`,
      },
    };
    const tar = await this.reg.create(data, dotnetJson(data));
    const dateAdded = new Date(this.clock += 1000).toISOString();
    this.objects.push({
      object: structuredClone(object), dateAdded,
      entry: { id: object.id, date_added: dateAdded, version: object.modified, x_bcbcti_registry_tar_id: tar.id, x_bcbcti_registry_version_id: tar.version },
    });
  }

  async handle(req, body) {
    const url = new URL(req.url, 'http://x');
    if (req.method === 'POST' && url.pathname === '/api/collections/default/objects/') {
      const { objects } = JSON.parse(body);
      const id = crypto.randomUUID();
      this.statuses.set(id, { objects, polls: 0 });
      return { id, status: 'pending', total_count: objects.length, success_count: 0, failure_count: 0, pending_count: objects.length };
    }
    const status = /^\/api\/status\/([^/]+)\/$/.exec(url.pathname);
    if (status) {
      const s = this.statuses.get(status[1]);
      if (s.polls++ === 0) for (const o of s.objects) await this.register(o); // registered after the first poll
      return { id: status[1], status: s.polls > 1 ? 'complete' : 'pending', failure_count: 0 };
    }
    const list = /^\/api\/collections\/default\/(objects|manifest)\/$/.exec(url.pathname);
    if (list) {
      const after = url.searchParams.get('added_after');
      const limit = Math.min(Number(url.searchParams.get('limit') ?? 100), this.pageSize);
      const rest = this.objects.filter((o) => !after || o.dateAdded > after);
      const page = rest.slice(0, limit);
      return {
        json: { more: rest.length > page.length, objects: page.map((o) => (list[1] === 'objects' ? o.object : o.entry)) },
        last: page.at(-1)?.dateAdded,
      };
    }
    return null;
  }
}

let rpc, closeChain, server, bcbcti;
before(async () => {
  ({ rpc, close: closeChain } = await startChain());
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', async () => {
      assert.equal(req.headers.accept, 'application/taxii+json;version=2.1');
      const out = await bcbcti.handle(req, body);
      if (!out) { res.statusCode = 404; return res.end(); }
      const { json = out, last } = out.json ? out : { json: out };
      res.setHeader('Content-Type', 'application/taxii+json;version=2.1');
      if (last) res.setHeader('X-TAXII-Date-Added-Last', last);
      res.statusCode = req.method === 'POST' ? 202 : 200;
      res.end(JSON.stringify(json));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
});
after(() => { server.close(); closeChain(); });

// ---------------------------------------------------------------- helpers

const publisher = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
const resolvePublisher = async (domain) => {
  if (domain !== 'demo.example') throw new Error(`no site at ${domain}`);
  return publisher.publicDoc;
};

function setup(pageSize) {
  const reg = new MemoryRegistry();
  bcbcti = new FakeBcbcti(reg, pageSize);
  const taxii = new Taxii(`http://127.0.0.1:${server.address().port}/api`);
  const share = (sha256) => shareRevocation({ reg, rpc, taxii, sha256, resolvePublisher, pollMs: 1 });
  const feed = () => readFeed({ reg, rpc, taxii, resolvePublisher });
  return { reg, taxii, share, feed };
}

async function release(reg, name, extra = {}) {
  const sha256 = await sha256Hex(`content of ${name}`);
  const data = buildReleaseRecord({
    profileId: 'urn:releaseproof:profile:software-release:v2', fileName: name, sha256, sizeBytes: 10,
    product: 'PayrollApp', version: name, publisher: 'Demo Software LLC', publisherDomain: 'demo.example', ...extra,
  });
  const tar = await reg.create(await signRecord(data, publisher.signer));
  return { sha256, tar };
}

const revoke = async (reg, tar) => reg.update(tar.id, await signRecord(
  { ...tar.data, status: 'revoked', revokedAt: '2026-12-10T10:00:00.000Z', revokedReason: 'CVE-2026-0001' }, publisher.signer));

// ---------------------------------------------------------------- sharing

test('a signed revocation is shared as a STIX indicator, and the feed confirms it', async () => {
  const { reg, share, feed } = setup();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  const s = await share(sha256);
  assert.equal(s.indicator.pattern, `[file:hashes.'SHA-256' = '${sha256}']`);
  assert.deepEqual(s.indicator.indicator_types, ['compromised']);
  assert.equal(s.indicator.valid_from, '2026-12-10T10:00:00.000Z');
  assert.match(s.indicator.description, /CVE-2026-0001/);
  assert.equal(s.indicator.external_references[0].external_id, tar.id);
  assert.equal(s.release.version, 2);
  assert.match(s.ctiTarId, /^urn:tar:eip155\.31337:0x/);

  const [r] = await feed();
  assert.equal(r.status, CTI_STATUS.CONFIRMED);
  assert.equal(r.sha256, sha256);
  assert.ok(r.anchor.checks.every((c) => c.ok));
  assert.match(r.message, /revoked it: CVE-2026-0001/);
});

test('only a revoked release can be shared: a verified, unknown or unsigned one is refused', async () => {
  const { reg, share } = setup();
  const { sha256 } = await release(reg, 'a.zip');
  await assert.rejects(share(sha256), /This file is VERIFIED/);
  await assert.rejects(share(await sha256Hex('never released')), /This file is UNKNOWN/);
  const attacker = await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'demo.example' });
  const { tar } = await release(reg, 'b.zip');
  await reg.update(tar.id, await signRecord({ ...tar.data, status: 'revoked', revokedReason: 'fake' }, attacker.signer));
  await assert.rejects(share(tar.data.sha256), /UNTRUSTED_PUBLISHER/);
  assert.equal(bcbcti.objects.length, 0, 'nothing was sent to BCBCTI');
});

test('the SBOM of a revoked release is not shared in place of the release file', async () => {
  const { reg, share } = setup();
  const sbomSha = await sha256Hex('sbom');
  const { tar } = await release(reg, 'a.zip', { sbom: { fileName: 'a.cdx.json', sha256: sbomSha, format: 'CycloneDX 1.5', components: 1 } });
  await revoke(reg, tar);
  await assert.rejects(share(sbomSha), /not its SBOM/);
});

test('sharing the same revocation twice sends one indicator', async () => {
  const { reg, share } = setup();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  const first = await share(sha256);
  const second = await share(sha256);
  assert.equal(second.alreadyShared, true);
  assert.equal(second.indicator.id, first.indicator.id);
  assert.equal(bcbcti.objects.length, 1);
});

test('after a later active version, the indicator still points to the signed revocation', async () => {
  const { reg, share, feed } = setup();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  await reg.update(tar.id, (await reg.getVersion(tar.id, 1)).data); // version 3, active again
  const s = await share(sha256);
  assert.equal(s.release.version, 2);
  assert.equal((await feed())[0].status, CTI_STATUS.CONFIRMED);
});

// ---------------------------------------------------------------- reading the feed

test('a forged indicator against a genuine release is anchored but not confirmed', async () => {
  // BCBCTI has no authentication: anyone who reaches it can submit an indicator.
  const { reg, taxii, feed } = setup();
  const { sha256, tar } = await release(reg, 'good.zip');
  const forged = revocationIndicator({ ...tar, data: { ...tar.data, status: 'revoked', revokedReason: 'backdoor' } });
  await taxii.submit([forged]);
  await taxii.status([...bcbcti.statuses.keys()][0]);
  const [r] = await feed();
  assert.equal(r.status, CTI_STATUS.UNCONFIRMED);
  assert.equal(r.anchor.ok, true, 'anchoring proves who registered the object, not that the claim is true');
  assert.equal(r.release.verdict, VERDICT.VERIFIED);
  assert.equal(r.sha256, sha256);
});

test('an indicator that names another TAR than the signed revocation is not confirmed', async () => {
  const { reg, taxii, feed } = setup();
  const { tar } = await release(reg, 'a.zip');
  const revoked = await revoke(reg, tar);
  const indicator = revocationIndicator(revoked);
  indicator.external_references[0].external_id = 'urn:tar:eip155.31337:0x00000000000000000000000000000000000000ff';
  await taxii.submit([indicator]);
  await taxii.status([...bcbcti.statuses.keys()][0]);
  const [r] = await feed();
  assert.equal(r.anchor.ok, true);
  assert.equal(r.status, CTI_STATUS.UNCONFIRMED);
});

test('an object changed in the TAXII store after registration is not anchored', async () => {
  const { reg, share, feed } = setup();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  await share(sha256);
  const { sha256: good } = await release(reg, 'good.zip');
  bcbcti.objects[0].object.pattern = hashPattern(good); // retarget the indicator at a genuine file
  const [r] = await feed();
  assert.equal(r.status, CTI_STATUS.NOT_ANCHORED);
  assert.equal(r.anchor.checks.find((c) => c.label.includes("STIX bundle")).ok, false);
});

test('a CTI record edited in the Registry without anchoring is not anchored', async () => {
  const { reg, share, feed } = setup();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  const s = await share(sha256);
  reg.tamper(s.ctiTarId, (d) => { d.bundle.objects[0].url = 'http://evil.test/x.json'; });
  const [r] = await feed();
  assert.equal(r.status, CTI_STATUS.NOT_ANCHORED);
  assert.equal(r.anchor.checks.find((c) => c.label.includes('on-chain')).ok, false);
});

test('an RPC that answers for another chain than the CTI TAR names is not trusted', async () => {
  const { reg, share, feed } = setup();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  await share(sha256);
  chain.id = 1;
  try {
    const [r] = await feed();
    assert.equal(r.status, CTI_STATUS.NOT_ANCHORED);
    assert.equal(r.anchor.checks.find((c) => c.label.includes('chain 31337')).ok, false);
  } finally {
    chain.id = 31337;
  }
});

test('an indicator with no TAR in the manifest is not anchored', async () => {
  const { reg, share, feed } = setup();
  const { sha256, tar } = await release(reg, 'a.zip');
  await revoke(reg, tar);
  await share(sha256);
  delete bcbcti.objects[0].entry.x_bcbcti_registry_tar_id;
  assert.equal((await feed())[0].status, CTI_STATUS.NOT_ANCHORED);
});

test('other threat intelligence in the collection is listed as anchored and left out of the blocklist', async () => {
  const { taxii, feed } = setup();
  const now = '2026-12-10T10:00:00.000Z';
  await taxii.submit([{ type: 'indicator', spec_version: '2.1', id: `indicator--${crypto.randomUUID()}`, created: now, modified: now, name: 'C2 server', pattern: "[ipv4-addr:value = '198.51.100.7']", pattern_type: 'stix', valid_from: now }]);
  await taxii.status([...bcbcti.statuses.keys()][0]);
  const [r] = await feed();
  assert.equal(r.status, CTI_STATUS.ANCHORED);
  assert.equal(r.sha256, null);
});

test('the feed reads every page of the collection', async () => {
  const { reg, share, feed } = setup(2);
  for (const name of ['a.zip', 'b.zip', 'c.zip', 'd.zip', 'e.zip']) {
    const { sha256, tar } = await release(reg, name);
    await revoke(reg, tar);
    await share(sha256);
  }
  const results = await feed();
  assert.equal(results.length, 5);
  assert.ok(results.every((r) => r.status === CTI_STATUS.CONFIRMED));
});

// ---------------------------------------------------------------- formats

test('dotnetJson writes what System.Text.Json sends, so its checksum can be recomputed', () => {
  assert.equal(dotnetJson({ m: 'application/stix+json', b: 1 }), '{"m":"application/stix\\u002Bjson","b":1}');
  assert.equal(dotnetJson({ s: "<a&'b>" }), '{"s":"\\u003Ca\\u0026\\u0027b\\u003E"}');
  assert.equal(dotnetJson({ s: 'Prishtinë 😀' }), '{"s":"Prishtin\\u00EB \\uD83D\\uDE00"}');
});

test('patternSha256 reads only a single file-hash pattern', () => {
  const h = 'ab'.repeat(32);
  assert.equal(patternSha256(hashPattern(h)), h);
  assert.equal(patternSha256(`${hashPattern(h)} OR [file:name = 'x']`), null);
  assert.equal(patternSha256("[file:hashes.'SHA-256' = 'AB']"), null);
  assert.equal(patternSha256(undefined), null);
});
