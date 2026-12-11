#!/usr/bin/env node
// Checks the ReleaseProof records registered on Etherlink Shadownet (public testnet) against the chain itself.
// Needs only Node.js 20+ and internet: no Docker, no Registry, no account.
//   node demo/check-shadownet.js
// For every record in docs/shadownet/records.json it recomputes the record's SHA-256 and compares it with the
// checksum the TAR contract stores for that version (getChecksum), and reads how many versions the contract holds.
// For release records it also checks the publisher signature against the public key files in
// docs/shadownet/publishers/ (copies of what each demo publisher serves at /.well-known/releaseproof.json).
// Edit any field of a record in records.json and run it again: that record fails.
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalize, sha256Hex, readChain, checkPublisher } from '../src/core.js';
import { dotnetJson } from '../src/cti.js';

const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'docs', 'shadownet');
const { rpc, explorer, records } = JSON.parse(await readFile(join(dir, 'records.json'), 'utf8'));
const publisherDoc = async (domain) => JSON.parse(await readFile(join(dir, 'publishers', `${domain.replace(/[^a-z0-9.-]/gi, '_')}.json`), 'utf8'));

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const mark = (ok) => (ok ? (color ? '\x1b[32m✔\x1b[0m' : '✔') : (color ? '\x1b[31m✘\x1b[0m' : '✘'));
const label = (d) => (d.type === 'SoftwareRelease' ? `${d.fileName}  ${d.product} ${d.version}, ${d.status}` : d['@type'] ? 'BCBCTI STIX bundle (revocation shared as threat intelligence)' : d['@id'] ?? 'record');

console.log(`ReleaseProof records on Etherlink Shadownet, read from ${rpc}\n`);
let failed = 0;
for (const r of records) {
  const chain = await readChain(rpc, r.id, r.version);
  // ReleaseProof sends JCS (RFC 8785); BCBCTI sends System.Text.Json output. The Registry hashes the bytes it receives.
  const candidates = [await sha256Hex(canonicalize(r.data)), await sha256Hex(dotnetJson(r.data))];
  const local = candidates.includes(chain.checksum) ? chain.checksum : candidates[0];
  const anchored = chain.checksum === local && chain.chainId === chain.expectedChainId;
  let line = `${mark(anchored)} ${r.id} v${r.version} of ${chain.totalVersions}  ${label(r.data)}`;
  let ok = anchored;
  if (r.data.type === 'SoftwareRelease') {
    const p = await checkPublisher(r.data, publisherDoc);
    // A record a publisher did not sign is expected here (payroll-2.5.1.zip is registered by an impersonator,
    // ledger-3.0.1.zip has no approval): the check shows it, the verify command turns it into UNTRUSTED PUBLISHER.
    line += `\n    publisher ${r.data.publisherDomain}: ${p.checks.filter((c) => !c.ok).map((c) => c.label).join('; ') || 'signature valid'}`;
  }
  if (!anchored) line += `\n    record hash ${local}, on-chain ${chain.checksum ?? 'none'}`;
  console.log(line + `\n    ${explorer}/address/${chain.address}`);
  if (!ok) failed++;
}
console.log(`\n${records.length - failed} of ${records.length} records match the checksum anchored on-chain.`);
process.exit(failed ? 1 : 0);
