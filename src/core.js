// ReleaseProof core.
// Runs unchanged in Node.js (>= 20) and in the browser: it only uses fetch and Web Crypto.

export const DEFAULTS = {
  api: 'http://localhost:6060/api/v1/TAR',
  rpc: 'http://localhost:8545',
  explorer: 'http://localhost:5100',
};

// Root asset schema from the Compellio DCAP.Web README ("Data initialization").
export const ROOT_SCHEMA_ID = 'https://gateway.satp.ietf.org/asset_schema/';
export const ROOT_SCHEMA = {
  '@context': {
    '@version': 1.1,
    foaf: 'http://xmlns.com/foaf/0.1/',
    schema: 'http://schema.org/',
    skos: 'http://www.w3.org/2004/02/skos/core#',
    xsd: 'http://www.w3.org/2001/XMLSchema#',
    rdf: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#',
    organization_key: {
      '@id': 'https://gateway.satp.ietf.org/asset_schema_org_key',
      '@context': {
        public_key: { '@id': 'https://gateway.satp.ietf.org/asset_schema_pub_key', '@type': 'schema:string' },
        issued: { '@id': 'https://gateway.satp.ietf.org/asset_schema_key_issued', '@type': 'schema:string' },
      },
    },
    qualities: { '@id': 'https://gateway.satp.ietf.org/asset_schema_qualities' },
  },
  '@id': ROOT_SCHEMA_ID,
};

export const PROFILE_ID = 'urn:releaseproof:profile:software-release:v2';
export const RECORD_TYPE = 'SoftwareRelease';

const RECORD_FIELDS = [
  'type', 'product', 'version', 'fileName', 'sha256', 'sizeBytes', 'publisher', 'publisherDomain',
  'releasedAt', 'status', 'commit', 'notes', 'revokedAt', 'revokedReason', 'signature', 'sbom',
];

// Function selectors of the TAR smart contract (ITAR interface).
const SELECTORS = {
  getChecksum: '0x4c9c2757', // getChecksum(uint256) returns (bytes32)
  totalVersions: '0x0644f83a', // totalVersions() returns (uint256)
};

export const VERDICT = {
  VERIFIED: 'VERIFIED',
  REVOKED: 'REVOKED',
  TAMPERED_FILE: 'TAMPERED_FILE',
  UNKNOWN: 'UNKNOWN',
  TAMPERED_RECORD: 'TAMPERED_RECORD',
  UNTRUSTED_PUBLISHER: 'UNTRUSTED_PUBLISHER',
};

// ---------------------------------------------------------------- hashing

// JSON Canonicalization Scheme (RFC 8785) for the value types ReleaseProof uses:
// objects with keys sorted by UTF-16 code units, arrays, strings, integers, booleans, null.
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('Cannot canonicalize a non-finite number');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}

export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const normHex = (h) => String(h ?? '').replace(/^0x/i, '').toLowerCase();

// ---------------------------------------------------------------- publisher identity
// Each publisher holds an ECDSA P-256 key (ES256) and signs every version of its release records.
// The public key is published on the publisher's own domain:
//   https://<publisherDomain>/.well-known/releaseproof.json
//   { "publisher": "Demo Software LLC", "domain": "...", "keys": [{ "kid": "...", "alg": "ES256", "jwk": {...} }] }
// The signature is part of the TAR data, so the blockchain anchors it together with the record.

export const PUBLISHER_DOC_PATH = '/.well-known/releaseproof.json';
const ES256 = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s) => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

// A host name with an optional port. Plain http is only used for localhost (local demo).
export function publisherDocUrl(domain) {
  const d = String(domain ?? '').toLowerCase();
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:\d{1,5})?$/.test(d)) throw new Error(`Not a domain: ${domain}`);
  const local = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(d);
  return `${local ? 'http' : 'https'}://${d}${PUBLISHER_DOC_PATH}`;
}

const publicPart = ({ kty, crv, x, y }) => ({ kty, crv, x, y });

// Key id: SHA-256 of the canonical public key (in the spirit of the RFC 7638 thumbprint), first 16 hex digits.
export async function keyId(jwk) {
  return (await sha256Hex(canonicalize(publicPart(jwk)))).slice(0, 16);
}

// New signing key, and the public file the publisher puts on its website.
export async function generatePublisherKey({ publisher, domain }) {
  publisherDocUrl(domain);
  const pair = await crypto.subtle.generateKey(ES256, true, ['sign', 'verify']);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const kid = await keyId(privateJwk);
  return {
    signer: { kid, publisher, domain, jwk: privateJwk },
    publicDoc: { publisher, domain, keys: [{ kid, alg: 'ES256', jwk: publicPart(privateJwk) }] },
  };
}

const unsigned = (data) => { const { signature, ...rest } = data; return rest; };

// Signs a release record (every field except "signature").
export async function signRecord(data, signer) {
  const key = await crypto.subtle.importKey('jwk', signer.jwk, ES256, false, ['sign']);
  const bytes = new TextEncoder().encode(canonicalize(unsigned(data)));
  const value = b64url(await crypto.subtle.sign(ES256, key, bytes));
  return { ...unsigned(data), signature: { alg: 'ES256', kid: signer.kid, value } };
}

export async function fetchPublisherDoc(domain) {
  const url = publisherDocUrl(domain);
  let res;
  try {
    res = await fetch(url, { headers: { Accept: 'application/json' } });
  } catch (err) {
    throw new Error(`cannot reach ${url} (${err.message})`);
  }
  if (!res.ok) throw new Error(`${url} answered ${res.status}`);
  return res.json();
}

// Checks that a record was signed by the publisher it names, with a key published on the publisher's domain.
export async function checkPublisher(data, resolvePublisher = fetchPublisherDoc) {
  const domain = data.publisherDomain;
  const sig = data.signature;
  const checks = [];
  const done = () => ({ ok: checks.every((c) => c.ok), checks, domain });

  if (!domain || !sig?.value) {
    checks.push({ ok: false, label: 'Record is not signed by a publisher key' });
    return done();
  }
  let url, doc;
  try {
    url = publisherDocUrl(domain);
    doc = await resolvePublisher(domain);
  } catch (err) {
    checks.push({ ok: false, label: `Publisher key file not found: ${err.message}` });
    return done();
  }
  const entry = (doc?.keys ?? []).find((k) => k.kid === sig.kid && k.alg === 'ES256');
  checks.push({ ok: !!entry, label: entry ? `Signing key ${sig.kid} is published at ${url}` : `Signing key ${sig.kid} is not published at ${url}` });
  if (entry) {
    let valid = false;
    try {
      const key = await crypto.subtle.importKey('jwk', publicPart(entry.jwk), ES256, false, ['verify']);
      valid = await crypto.subtle.verify(ES256, key, unb64url(sig.value), new TextEncoder().encode(canonicalize(unsigned(data))));
    } catch { /* malformed key or signature */ }
    checks.push({ ok: valid, label: valid ? 'Publisher signature is valid for this record' : 'Publisher signature does not match this record' });
  }
  const sameName = doc?.publisher === data.publisher;
  checks.push({
    ok: sameName,
    label: sameName ? `${domain} belongs to "${data.publisher}"` : `Record says "${data.publisher}", but ${domain} belongs to "${doc?.publisher}"`,
  });
  return done();
}

// ---------------------------------------------------------------- Registry API

export class Registry {
  constructor(base = DEFAULTS.api) {
    this.base = base.replace(/\/+$/, '');
  }

  async request(method, path, body) {
    let res;
    try {
      res = await fetch(this.base + path, {
        method,
        headers: body === undefined ? { Accept: 'application/json' } : { 'Content-Type': 'application/json', Accept: 'application/json' },
        // Payloads are always sent canonicalized, so SHA-256(JCS(payload)) equals the Registry checksum.
        body: body === undefined ? undefined : canonicalize(body),
      });
    } catch (err) {
      throw new Error(`Cannot reach the Registry API at ${this.base} (${err.message}). Is "docker compose up -d" running?`);
    }
    const text = await res.text();
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`Registry ${method} ${path || '/'} failed with ${res.status}: ${text.slice(0, 300)}`);
    return text ? JSON.parse(text) : null;
  }

  create(data) { return this.request('POST', '', data); }
  update(id, data) { return this.request('PUT', `/${id}`, data); }
  get(id) { return this.request('GET', `/${id}`); }
  getVersion(id, version) { return this.request('GET', `/version/${id}:${version}`); }
  async find(filter) { return (await this.request('POST', '/find', filter)) ?? []; }
}

// ---------------------------------------------------------------- blockchain (JSON-RPC, no library)

async function rpcCall(rpc, method, params) {
  let res;
  try {
    res = await fetch(rpc, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
  } catch (err) {
    throw new Error(`Cannot reach the blockchain node at ${rpc} (${err.message})`);
  }
  const json = await res.json();
  if (json.error) throw new Error(`${method} failed: ${json.error.message}`);
  return json.result;
}

export function parseTarId(id) {
  const m = /^urn:tar:eip155\.(\d+):(0x[0-9a-fA-F]{40})$/.exec(id ?? '');
  if (!m) throw new Error(`Not a TAR id: ${id}`);
  return { chainId: Number(m[1]), address: m[2].toLowerCase() };
}

// Reads what the TAR's smart contract holds. API versions start at 1, contract versions at 0.
export async function readChain(rpc, tarId, version) {
  const { chainId, address } = parseTarId(tarId);
  const actualChainId = Number(BigInt(await rpcCall(rpc, 'eth_chainId', [])));
  const call = (data) => rpcCall(rpc, 'eth_call', [{ to: address, data }, 'latest']);
  const totalVersions = Number(BigInt(await call(SELECTORS.totalVersions)));
  let checksum = null;
  if (version >= 1 && version <= totalVersions) {
    checksum = normHex(await call(SELECTORS.getChecksum + (version - 1).toString(16).padStart(64, '0')));
  }
  return { chainId: actualChainId, expectedChainId: chainId, address, totalVersions, checksum };
}

// ---------------------------------------------------------------- profiles

async function findFirst(reg, filter) {
  const hits = await reg.find(filter);
  return hits.length ? hits[0] : null;
}

export function profilePayload(rootId) {
  const terms = Object.fromEntries(RECORD_FIELDS.map((f) => [f, { '@id': `rp:${f}` }]));
  return {
    '@context': [rootId, { '@version': 1.1, rp: 'urn:releaseproof:ns#', schema: 'http://schema.org/', ...terms }],
    '@id': PROFILE_ID,
    'schema:title': 'ReleaseProof - Software Release profile',
    'schema:description':
      'A tamper-evident record of one software release artefact: its SHA-256, size, product, version, publisher, SBOM and status (active or revoked), signed by the publisher.',
  };
}

// Registers the root schema and the SoftwareRelease profile once; reuses them afterwards.
export async function ensureProfile(reg) {
  const root = (await findFirst(reg, { 'data.@id': ROOT_SCHEMA_ID })) ?? (await reg.create(ROOT_SCHEMA));
  const profile = (await findFirst(reg, { 'data.@id': PROFILE_ID })) ?? (await reg.create(profilePayload(root.id)));
  return { rootId: root.id, profileId: profile.id };
}

// ---------------------------------------------------------------- SBOM
// The Software Bill of Materials the EU Cyber Resilience Act asks manufacturers to keep.
// ReleaseProof anchors its SHA-256 in the signed release record, so a client can check the SBOM it was given.

export function describeSbom(bytes) {
  let doc;
  try {
    doc = JSON.parse(typeof bytes === 'string' ? bytes : new TextDecoder().decode(bytes));
  } catch {
    throw new Error('The SBOM must be a CycloneDX or SPDX JSON file');
  }
  if (doc?.bomFormat === 'CycloneDX') return { format: `CycloneDX ${doc.specVersion ?? ''}`.trim(), components: (doc.components ?? []).length };
  if (typeof doc?.spdxVersion === 'string') return { format: doc.spdxVersion, components: (doc.packages ?? []).length };
  throw new Error('The SBOM must be a CycloneDX or SPDX JSON file');
}

// ---------------------------------------------------------------- releases

export function buildReleaseRecord({ profileId, fileName, sha256, sizeBytes, product, version, publisher, publisherDomain, commit, notes, releasedAt, sbom }) {
  if (!product || !version || !publisher) throw new Error('product, version and publisher are required');
  return {
    '@context': profileId,
    type: RECORD_TYPE,
    product,
    version,
    fileName,
    sha256,
    sizeBytes,
    publisher,
    publisherDomain: publisherDomain || undefined,
    releasedAt: releasedAt ?? new Date().toISOString(),
    status: 'active',
    commit: commit || undefined,
    notes: notes || undefined,
    sbom: sbom ? { fileName: sbom.fileName, sha256: sbom.sha256, format: sbom.format, components: sbom.components } : undefined,
  };
}

// The Registry's find also matches nested fields with the same name, so hits are filtered on the exact field.
const uniqueIds = (hits, match = () => true) =>
  [...new Set(hits.filter((t) => t?.data?.type === RECORD_TYPE && match(t.data)).map((t) => t.id))];

export async function findReleaseIdsByHash(reg, sha256) {
  return uniqueIds(await reg.find({ 'data.sha256': sha256 }), (d) => d.sha256 === sha256);
}

// With a signer, the record is signed with the publisher's key (publisher and domain come from the signer).
export async function registerRelease(reg, info, signer) {
  const existing = await findReleaseIdsByHash(reg, info.sha256);
  if (existing.length) {
    const err = new Error(`This file is already registered as ${existing[0]}`);
    err.tarId = existing[0];
    throw err;
  }
  const { profileId } = await ensureProfile(reg);
  if (!signer) return reg.create(buildReleaseRecord({ ...info, profileId }));
  const record = buildReleaseRecord({ ...info, publisher: signer.publisher, publisherDomain: signer.domain, profileId });
  return reg.create(await signRecord(record, signer));
}

export async function revokeRelease(reg, sha256, reason, signer) {
  const [id] = await findReleaseIdsByHash(reg, sha256);
  if (!id) throw new Error('No registered release has this SHA-256');
  const latest = await reg.get(id);
  if (latest.data.status === 'revoked') throw new Error(`Release ${id} is already revoked`);
  const revoked = {
    ...unsigned(latest.data),
    status: 'revoked',
    revokedAt: new Date().toISOString(),
    revokedReason: reason || 'Revoked by publisher',
  };
  await reg.update(id, signer ? await signRecord(revoked, signer) : revoked);
  return reg.get(id);
}

export async function releaseHistory(reg, id) {
  const latest = await reg.get(id);
  if (!latest) return [];
  const versions = [];
  for (let v = 1; v <= latest.version; v++) versions.push(await reg.getVersion(id, v));
  return versions;
}

// Checks that a Registry record is exactly what the blockchain anchored.
export async function checkRecordIntegrity(rpc, tar) {
  const local = await sha256Hex(canonicalize(tar.data));
  const api = normHex(tar.checksum);
  const chain = await readChain(rpc, tar.id, tar.version);
  const checks = [
    { ok: chain.chainId === chain.expectedChainId, label: `Blockchain is chain ${chain.expectedChainId}, as named in the TAR id` },
    { ok: local === api, label: 'Record data hashes to the checksum the Registry reports' },
    { ok: chain.checksum === local, label: `Record hash equals the checksum stored on-chain for version ${tar.version}` },
    {
      ok: chain.totalVersions === tar.version,
      label: chain.totalVersions === tar.version
        ? `Registry shows the latest version (${tar.version} of ${chain.totalVersions} on-chain)`
        : `Registry shows version ${tar.version}, but the chain holds ${chain.totalVersions} versions: a newer version is being hidden`,
    },
  ];
  return { ok: checks.every((c) => c.ok), checks, local, api, chain };
}

// The most recent earlier version of a TAR that is a revocation anchored on-chain and signed by the publisher.
async function earlierRevocation(reg, rpc, tar, resolvePublisher) {
  for (let v = tar.version - 1; v >= 1; v--) {
    const old = await reg.getVersion(tar.id, v);
    if (old?.data?.status !== 'revoked') continue;
    const chain = await readChain(rpc, tar.id, v);
    if (chain.checksum !== await sha256Hex(canonicalize(old.data))) continue;
    if ((await checkPublisher(old.data, resolvePublisher)).ok && old.data.publisherDomain === tar.data.publisherDomain) return old;
  }
  return null;
}

// Verdict for one candidate record.
async function judge(reg, rpc, id, resolvePublisher, subject) {
  const tar = await reg.get(id);
  const integrity = await checkRecordIntegrity(rpc, tar);
  const publisher = await checkPublisher(tar.data, resolvePublisher);
  const d = tar.data;
  let verdict, message, revocation;
  if (!integrity.ok) {
    verdict = VERDICT.TAMPERED_RECORD;
    message = 'The Registry record does not match what the blockchain anchored. The record itself has been altered. Do not trust it.';
  } else if (!publisher.ok) {
    verdict = VERDICT.UNTRUSTED_PUBLISHER;
    message = `This file is registered as ${d.product} ${d.version} by "${d.publisher}", but the record is not signed with a key that ${d.publisherDomain ?? 'the publisher'} publishes. Anyone can type a company name. Do not install it.`;
  } else if (d.status === 'revoked') {
    verdict = VERDICT.REVOKED;
    message = subject === 'sbom'
      ? `This is the original SBOM of ${d.product} ${d.version}, but ${d.publisher} (${d.publisherDomain}) revoked that release: ${d.revokedReason}`
      : `This is the original ${d.product} ${d.version}, but ${d.publisher} (${d.publisherDomain}) revoked it: ${d.revokedReason}`;
  } else if ((revocation = await earlierRevocation(reg, rpc, tar, resolvePublisher))) {
    // A signed revocation is final: a later active version of the same TAR does not undo it.
    const r = revocation.data;
    verdict = VERDICT.REVOKED;
    integrity.checks.push({ ok: true, label: `Version ${revocation.version} on-chain is a revocation signed by ${r.publisherDomain}: a revocation is final` });
    message = subject === 'sbom'
      ? `This is the original SBOM of ${d.product} ${d.version}, but ${r.publisher} (${r.publisherDomain}) revoked that release in version ${revocation.version}: ${r.revokedReason}`
      : `This is the original ${d.product} ${d.version}, but ${r.publisher} (${r.publisherDomain}) revoked it in version ${revocation.version}: ${r.revokedReason}`;
  } else {
    verdict = VERDICT.VERIFIED;
    message = subject === 'sbom'
      ? `Original SBOM of ${d.product} ${d.version} (${d.sbom.format}, ${d.sbom.components} components), signed by ${d.publisher} (${d.publisherDomain}).`
      : `Original release: ${d.product} ${d.version}, signed by ${d.publisher} (${d.publisherDomain}).`;
  }
  return { verdict, message, tar, integrity, publisher };
}

// Full verification of a file, given its SHA-256 (and optionally its file name).
// expectDomain: optional, the publisher domain the user expects (e.g. from the vendor contract).
export async function verifyRelease({ reg, rpc, sha256, fileName, resolvePublisher = fetchPublisherDoc, expectDomain }) {
  const result = { sha256, fileName, subject: 'release', verdict: null, tar: null, integrity: null, publisher: null, message: '' };

  let ids = await findReleaseIdsByHash(reg, sha256);
  if (!ids.length) {
    // The file may be the SBOM of a release.
    ids = uniqueIds(await reg.find({ 'data.sbom.sha256': sha256 }), (d) => d.sbom?.sha256 === sha256);
    if (ids.length) result.subject = 'sbom';
  }
  if (!ids.length) {
    // Same file name registered with another hash: the file was modified.
    const byName = fileName
      ? uniqueIds([...await reg.find({ 'data.fileName': fileName }), ...await reg.find({ 'data.sbom.fileName': fileName })],
        (d) => d.fileName === fileName || d.sbom?.fileName === fileName)
      : [];
    if (byName.length) {
      result.tar = await reg.get(byName[0]);
      result.verdict = VERDICT.TAMPERED_FILE;
      result.message = `A release named "${fileName}" is registered, but this file's SHA-256 is different. The file has been modified. Do not use it.`;
    } else {
      result.verdict = VERDICT.UNKNOWN;
      result.message = 'No registered release has this SHA-256. The file is unknown or has been modified.';
    }
    return result;
  }

  // Anyone with Registry access can add records for the same hash: judge each and prefer one the publisher signed.
  ids = ids.slice(0, 10);
  const judged = [];
  for (const id of ids) {
    const j = await judge(reg, rpc, id, resolvePublisher, result.subject);
    if (expectDomain && j.publisher.ok && j.tar.data.publisherDomain !== expectDomain) {
      j.publisher.ok = false;
      j.publisher.checks.push({ ok: false, label: `Expected publisher ${expectDomain}, but the record is signed by ${j.tar.data.publisherDomain}` });
      j.verdict = VERDICT.UNTRUSTED_PUBLISHER;
      j.message = `This release is signed by ${j.tar.data.publisherDomain}, not by ${expectDomain}. Do not install it.`;
    }
    judged.push(j);
  }
  // A signed revocation wins, so a second record cannot hide it.
  const rank = { REVOKED: 0, VERIFIED: 1, TAMPERED_RECORD: 2, UNTRUSTED_PUBLISHER: 3 };
  const best = judged.sort((a, b) => rank[a.verdict] - rank[b.verdict])[0];
  return { ...result, ...best };
}
