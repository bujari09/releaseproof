// ReleaseProof and cyber threat intelligence (CTI).
// A publisher's signed revocation is shared as a STIX 2.1 indicator through Compellio's BCBCTI, a TAXII 2.1 server
// that registers every STIX object it receives as a TAR on the Registry API. Security teams read the feed with
// "releaseproof cti-feed", which accepts an indicator only when it is anchored on-chain and the publisher's own
// signed record confirms the revocation, so a forged indicator cannot get a genuine release blocked.
import { VERDICT, canonicalize, sha256Hex, readChain, verifyRelease, fetchPublisherDoc } from './core.js';

export const TAXII_DEFAULT = 'http://localhost:8080/api';
const TAXII_TYPE = 'application/taxii+json;version=2.1';
export const CTI_SOURCE = 'releaseproof';

export const CTI_STATUS = {
  CONFIRMED: 'CONFIRMED', // anchored, and a publisher-signed revocation in the Registry backs it
  ANCHORED: 'ANCHORED', // anchored, but not a ReleaseProof revocation (other intelligence in the collection)
  UNCONFIRMED: 'UNCONFIRMED', // anchored, but no publisher-signed revocation backs what it claims
  NOT_ANCHORED: 'NOT_ANCHORED', // no TAR, or the TAR does not match the object or the chain
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const b64 = (hex) => btoa(String.fromCharCode(...hex.match(/../g).map((h) => parseInt(h, 16))));

// ---------------------------------------------------------------- TAXII client (BCBCTI)

export class Taxii {
  constructor(base = TAXII_DEFAULT, collection = 'default') {
    this.base = base.replace(/\/+$/, '');
    this.collection = collection;
  }

  async request(method, path, body) {
    let res;
    try {
      res = await fetch(this.base + path, {
        method,
        headers: body === undefined ? { Accept: TAXII_TYPE } : { Accept: TAXII_TYPE, 'Content-Type': TAXII_TYPE },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (err) {
      throw new Error(`Cannot reach the TAXII server (BCBCTI) at ${this.base} (${err.message})`);
    }
    const text = await res.text();
    if (!res.ok) throw new Error(`TAXII ${method} ${path} failed with ${res.status}: ${text.slice(0, 300)}`);
    return { json: text ? JSON.parse(text) : {}, last: res.headers.get('X-TAXII-Date-Added-Last') };
  }

  async submit(objects) {
    return (await this.request('POST', `/collections/${this.collection}/objects/`, { objects })).json;
  }

  async status(id) {
    return (await this.request('GET', `/status/${id}/`)).json;
  }

  // Reads every page of a collection endpoint (pagination with ?added_after, as BCBCTI supports).
  async list(endpoint, limit = 100) {
    const all = [];
    let after;
    for (;;) {
      const q = new URLSearchParams({ limit: String(limit), ...(after ? { added_after: after } : {}) });
      const { json, last } = await this.request('GET', `/collections/${this.collection}/${endpoint}/?${q}`);
      const page = json.objects ?? [];
      all.push(...page);
      if (!json.more || !page.length || !last || last === after) return all;
      after = last;
    }
  }

  objects() { return this.list('objects'); }
  manifest() { return this.list('manifest'); }
}

// ---------------------------------------------------------------- revocation → STIX indicator

export const hashPattern = (sha256) => `[file:hashes.'SHA-256' = '${sha256}']`;

export function patternSha256(pattern) {
  const m = /^\[file:hashes\.'SHA-256' = '([0-9a-f]{64})'\]$/.exec(String(pattern ?? ''));
  return m ? m[1] : null;
}

// A STIX 2.1 indicator for a revoked release, pointing back to the signed revocation in the Registry.
export function revocationIndicator(tar, revocationVersion = tar.version) {
  const d = tar.data;
  if (d.status !== 'revoked') throw new Error(`${tar.id} version ${revocationVersion} is not a revocation`);
  const when = new Date(d.revokedAt ?? Date.now()).toISOString();
  return {
    type: 'indicator',
    spec_version: '2.1',
    id: `indicator--${crypto.randomUUID()}`,
    created: when,
    modified: when,
    name: `Revoked release: ${d.product} ${d.version} (${d.fileName})`,
    description: `${d.publisher} (${d.publisherDomain}) revoked this release: ${d.revokedReason}. Do not install or run a file with this SHA-256.`,
    indicator_types: ['compromised'],
    pattern: hashPattern(d.sha256),
    pattern_type: 'stix',
    valid_from: when,
    labels: ['software-release', 'revoked'],
    external_references: [{
      source_name: CTI_SOURCE,
      external_id: tar.id,
      description: `Signed revocation: version ${revocationVersion} of this TAR on the Compellio Registry API`,
    }],
  };
}

// Shares a revoked release as an indicator. Refuses unless the full verifier says REVOKED,
// so only publisher-signed revocations that are anchored on-chain are ever shared.
export async function shareRevocation({ reg, rpc, taxii, sha256, resolvePublisher = fetchPublisherDoc, timeoutMs = 120000, pollMs = 2000 }) {
  const v = await verifyRelease({ reg, rpc, sha256, resolvePublisher });
  if (v.verdict !== VERDICT.REVOKED) throw new Error(`Only a revoked release can be shared as an indicator. This file is ${v.verdict}: ${v.message}`);
  if (v.subject !== 'release') throw new Error('Share the release file itself, not its SBOM');
  const revocation = v.tar.data.status === 'revoked' ? v.tar : await lastRevocation(reg, v.tar);
  const shared = (await taxii.objects()).find((o) => o.type === 'indicator' && patternSha256(o.pattern) === sha256
    && (o.external_references ?? []).some((r) => r.source_name === CTI_SOURCE && r.external_id === revocation.id));
  if (shared) {
    const entry = (await taxii.manifest()).find((m) => m.id === shared.id);
    return { indicator: shared, alreadyShared: true, release: revocation, ctiTarId: entry?.x_bcbcti_registry_tar_id, ctiVersion: entry?.x_bcbcti_registry_version_id };
  }
  const indicator = revocationIndicator(revocation);
  const submitted = await taxii.submit([indicator]);
  const deadline = Date.now() + timeoutMs;
  let status = submitted;
  while (status.status !== 'complete' && Date.now() < deadline) {
    await sleep(pollMs);
    status = await taxii.status(submitted.id);
  }
  if (status.failure_count) throw new Error(`BCBCTI did not register the indicator: ${JSON.stringify(status.failures ?? status)}`);
  if (status.status !== 'complete') throw new Error(`BCBCTI accepted the indicator but has not registered it yet (status ${submitted.id})`);
  const entry = (await taxii.manifest()).find((m) => m.id === indicator.id);
  return { indicator, statusId: submitted.id, release: revocation, ctiTarId: entry?.x_bcbcti_registry_tar_id, ctiVersion: entry?.x_bcbcti_registry_version_id };
}

async function lastRevocation(reg, tar) {
  for (let n = tar.version - 1; n >= 1; n--) {
    const old = await reg.getVersion(tar.id, n);
    if (old?.data?.status === 'revoked') return old;
  }
  throw new Error(`No revocation found in the history of ${tar.id}`);
}

// ---------------------------------------------------------------- reading the feed

// The bytes BCBCTI sends to the Registry are System.Text.Json output: compact, in property order,
// with HTML-sensitive and non-ASCII characters escaped. The Registry hashes those exact bytes.
export function dotnetJson(value) {
  return JSON.stringify(value).replace(/[+<>&'`\u007f-￿]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0'));
}

// Checks that a STIX object from the feed is the one its TAR anchors on-chain.
export async function checkAnchor({ reg, rpc, object, entry }) {
  const checks = [];
  const done = (tar) => ({ ok: checks.length > 0 && checks.every((c) => c.ok), checks, tar });
  if (!entry?.x_bcbcti_registry_tar_id) {
    checks.push({ ok: false, label: 'The object has no TAR in the collection manifest' });
    return done();
  }
  const tarId = entry.x_bcbcti_registry_tar_id;
  const version = entry.x_bcbcti_registry_version_id;
  const tar = await reg.getVersion(tarId, version);
  if (!tar) {
    checks.push({ ok: false, label: `The Registry has no ${tarId} version ${version}` });
    return done();
  }
  const objectHash = b64(await sha256Hex(canonicalize(object)));
  const artefacts = tar.data?.bundle?.objects ?? [];
  checks.push({
    ok: artefacts.some((a) => a.hashes?.['SHA-256'] === objectHash),
    label: `The TAR's STIX bundle holds this object's SHA-256 (${objectHash.slice(0, 12)}…)`,
  });
  let chain;
  try {
    chain = await readChain(rpc, tarId, version);
  } catch (err) {
    checks.push({ ok: false, label: `Cannot read ${tarId} on-chain: ${err.message}` });
    return done(tar);
  }
  const candidates = [await sha256Hex(dotnetJson(tar.data)), await sha256Hex(canonicalize(tar.data))];
  checks.push({ ok: chain.chainId === chain.expectedChainId, label: `Blockchain is chain ${chain.expectedChainId}, as named in the TAR id` });
  checks.push({ ok: candidates.includes(chain.checksum), label: `The TAR data equals the checksum stored on-chain for version ${version}` });
  return done(tar);
}

// Reads every indicator in the collection and decides which ones a security team can act on.
export async function readFeed({ reg, rpc, taxii, resolvePublisher = fetchPublisherDoc }) {
  const [objects, manifest] = await Promise.all([taxii.objects(), taxii.manifest()]);
  const results = [];
  for (const object of objects.filter((o) => o.type === 'indicator')) {
    const entry = manifest.find((m) => m.id === object.id && m.version === object.modified) ?? manifest.find((m) => m.id === object.id);
    const anchor = await checkAnchor({ reg, rpc, object, entry });
    const ref = (object.external_references ?? []).find((r) => r.source_name === CTI_SOURCE);
    const sha256 = patternSha256(object.pattern);
    const r = { id: object.id, name: object.name, sha256, anchor, ctiTarId: entry?.x_bcbcti_registry_tar_id ?? null, release: null, status: null, message: '' };
    if (!anchor.ok) {
      r.status = CTI_STATUS.NOT_ANCHORED;
      r.message = 'Not what the Registry anchored on-chain. Ignore it.';
    } else if (!ref) {
      r.status = CTI_STATUS.ANCHORED;
      r.message = 'Anchored on-chain. Not a ReleaseProof revocation.';
    } else {
      const v = sha256 ? await verifyRelease({ reg, rpc, sha256, resolvePublisher }) : null;
      r.release = v && { verdict: v.verdict, tarId: v.tar?.id ?? null, message: v.message };
      if (v?.verdict === VERDICT.REVOKED && v.subject === 'release' && v.tar.id === ref.external_id) {
        r.status = CTI_STATUS.CONFIRMED;
        r.message = v.message;
      } else {
        r.status = CTI_STATUS.UNCONFIRMED;
        r.message = v
          ? `The indicator says this release is revoked, but the Registry says ${v.verdict}. Do not block on it.`
          : 'The indicator has no single SHA-256 pattern. Do not block on it.';
      }
    }
    results.push(r);
  }
  return results;
}
