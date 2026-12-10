// Test doubles: a fake blockchain (JSON-RPC) and an in-memory Registry API. No Docker needed.
import { createServer } from 'node:http';
import { canonicalize, sha256Hex } from '../src/core.js';

export const chains = new Map(); // contract address -> list of anchored checksums (version 1 first)
export const chain = { id: 31337 };

// Starts a JSON-RPC server that answers eth_chainId and the two TAR contract calls.
export async function startChain() {
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const { id, method, params } = JSON.parse(body);
      const word = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
      let result;
      if (method === 'eth_chainId') result = '0x' + chain.id.toString(16);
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
  return { rpc: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}

let nextAddress = 1;

// Behaves like the Registry API, including its find quirk: a filter on "data.x" also matches
// nested fields named "x" (for example data.sbom.sha256 for data.sha256).
// Like the real Registry it anchors the SHA-256 of the request body; ReleaseProof sends canonical JSON,
// other clients (BCBCTI) pass their own serialization as "body".
export class MemoryRegistry {
  constructor() { this.tars = new Map(); }

  async create(data, body) {
    const address = '0x' + (nextAddress++).toString(16).padStart(40, '0');
    const id = `urn:tar:eip155.31337:${address}`;
    this.tars.set(id, []);
    return this.update(id, data, body);
  }

  async update(id, data, body = canonicalize(data)) {
    const versions = this.tars.get(id);
    const checksum = await sha256Hex(body);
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

  // Insider access to the database: change a stored record without anchoring it.
  tamper(id, change, version) {
    const versions = this.tars.get(id);
    change((version ? versions[version - 1] : versions.at(-1)).data);
  }
}
