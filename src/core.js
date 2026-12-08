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

export const PROFILE_ID = 'urn:releaseproof:profile:software-release:v1';
export const RECORD_TYPE = 'SoftwareRelease';

const RECORD_FIELDS = [
  'type', 'product', 'version', 'fileName', 'sha256', 'sizeBytes', 'publisher',
  'releasedAt', 'status', 'commit', 'notes', 'revokedAt', 'revokedReason',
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
      'A tamper-evident record of one software release artefact: its SHA-256, size, product, version, publisher and status (active or revoked).',
  };
}

// Registers the root schema and the SoftwareRelease profile once; reuses them afterwards.
export async function ensureProfile(reg) {
  const root = (await findFirst(reg, { 'data.@id': ROOT_SCHEMA_ID })) ?? (await reg.create(ROOT_SCHEMA));
  const profile = (await findFirst(reg, { 'data.@id': PROFILE_ID })) ?? (await reg.create(profilePayload(root.id)));
  return { rootId: root.id, profileId: profile.id };
}

// ---------------------------------------------------------------- releases

export function buildReleaseRecord({ profileId, fileName, sha256, sizeBytes, product, version, publisher, commit, notes, releasedAt }) {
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
    releasedAt: releasedAt ?? new Date().toISOString(),
    status: 'active',
    commit: commit || undefined,
    notes: notes || undefined,
  };
}

const uniqueIds = (hits) => [...new Set(hits.filter((t) => t?.data?.type === RECORD_TYPE).map((t) => t.id))];

export async function findReleaseIdsByHash(reg, sha256) {
  return uniqueIds(await reg.find({ 'data.sha256': sha256 }));
}

export async function registerRelease(reg, info) {
  const existing = await findReleaseIdsByHash(reg, info.sha256);
  if (existing.length) {
    const err = new Error(`This file is already registered as ${existing[0]}`);
    err.tarId = existing[0];
    throw err;
  }
  const { profileId } = await ensureProfile(reg);
  return reg.create(buildReleaseRecord({ ...info, profileId }));
}

export async function revokeRelease(reg, sha256, reason) {
  const [id] = await findReleaseIdsByHash(reg, sha256);
  if (!id) throw new Error('No registered release has this SHA-256');
  const latest = await reg.get(id);
  if (latest.data.status === 'revoked') throw new Error(`Release ${id} is already revoked`);
  await reg.update(id, {
    ...latest.data,
    status: 'revoked',
    revokedAt: new Date().toISOString(),
    revokedReason: reason || 'Revoked by publisher',
  });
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

// Full verification of a file, given its SHA-256 (and optionally its file name).
export async function verifyRelease({ reg, rpc, sha256, fileName }) {
  const result = { sha256, fileName, verdict: null, tar: null, integrity: null, message: '' };

  const ids = await findReleaseIdsByHash(reg, sha256);
  if (!ids.length) {
    // Same file name registered with another hash: the file was modified.
    const byName = fileName ? uniqueIds(await reg.find({ 'data.fileName': fileName })) : [];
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

  const tar = await reg.get(ids[0]);
  result.tar = tar;
  result.integrity = await checkRecordIntegrity(rpc, tar);

  if (!result.integrity.ok) {
    result.verdict = VERDICT.TAMPERED_RECORD;
    result.message = 'The Registry record does not match what the blockchain anchored. The record itself has been altered. Do not trust it.';
  } else if (tar.data.status === 'revoked') {
    result.verdict = VERDICT.REVOKED;
    result.message = `This is the original ${tar.data.product} ${tar.data.version}, but ${tar.data.publisher} revoked it: ${tar.data.revokedReason}`;
  } else {
    result.verdict = VERDICT.VERIFIED;
    result.message = `Original release: ${tar.data.product} ${tar.data.version}, published by ${tar.data.publisher}.`;
  }
  return result;
}
