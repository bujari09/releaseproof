#!/usr/bin/env node
// Puts the local Registry in a known demo state for the verify page:
//   payroll-2.5.0.zip      Demo Software LLC, signed, with SBOM          → VERIFIED
//   payroll-2.5.1.zip      registered by an attacker as Demo Software LLC → UNTRUSTED PUBLISHER
//   exampleapp-1.2.0.zip   Example IT LLC, revoked for a CVE              → REVOKED
//   exampleapp-1.2.1.zip   Example IT LLC, the fixed release              → VERIFIED
//   ledger-3.0.0.zip       Ledger Systems LLC, signed by the pipeline and approved by the release manager → VERIFIED
//   ledger-3.0.1.zip       Ledger Systems LLC, pushed by the pipeline alone (two-person rule)              → UNTRUSTED PUBLISHER
// When BCBCTI is running, the revocation of exampleapp-1.2.0.zip is also shared as a STIX indicator.
// Files and SBOMs are written to demo/files/ (created when missing). Run with the Registry up:
//   node demo/seed.js            add the demo releases
//   node demo/seed.js --reset    start from an empty local chain first
import { execFileSync } from 'node:child_process';
import { mkdir, readFile, writeFile, access } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Registry, DEFAULTS, sha256Hex, describeSbom, registerRelease, revokeRelease, approveRelease, generatePublisherKey, findReleaseIdsByHash } from '../src/core.js';
import { Taxii, TAXII_DEFAULT, shareRevocation } from '../src/cti.js';
import { ensureKeys, keyFile, approverKeyFile, localPublisherDoc, listRevoked, clearRevoked } from './publishers.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const files = join(root, 'demo', 'files');
const reg = new Registry(process.env.RP_API ?? DEFAULTS.api);

if (process.argv.includes('--reset')) {
  const compose = join(root, 'registry', 'docker-compose.yml');
  execFileSync('docker', ['compose', '-f', compose, 'down', '-v'], { stdio: 'inherit' });
  execFileSync('docker', ['compose', '-f', compose, 'up', '-d'], { stdio: 'inherit' });
  process.stdout.write('Waiting for the Registry');
  for (;;) {
    try { await reg.find({ 'data.type': '__ping__' }); break; } catch { /* not up yet */ }
    process.stdout.write('.');
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.log();
}

await mkdir(files, { recursive: true });
await ensureKeys();
if (process.argv.includes('--reset')) await clearRevoked();
const signerOf = async (domain) => JSON.parse(await readFile(keyFile(domain), 'utf8'));
const demoSoftware = await signerOf('localhost:4001');
const exampleIT = await signerOf('localhost:4002');

async function artefact(name, size) {
  const path = join(files, name);
  if (!(await access(path).then(() => true, () => false))) await writeFile(path, randomBytes(size));
  const bytes = await readFile(path);
  return { fileName: name, sha256: await sha256Hex(bytes), sizeBytes: bytes.length };
}

async function sbomFor(name, product, version, supplier, components) {
  const text = JSON.stringify({
    bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
    metadata: { component: { type: 'application', name: product, version }, supplier: { name: supplier } },
    components: components.map(([n, v]) => ({ type: 'library', name: n, version: v, purl: `pkg:npm/${n}@${v}` })),
  }, null, 2);
  await writeFile(join(files, name), text);
  return { fileName: name, sha256: await sha256Hex(text), ...describeSbom(text) };
}

async function register(file, info, signer) {
  if ((await findReleaseIdsByHash(reg, file.sha256)).length) {
    console.log(`  = ${file.fileName} is already registered`);
    return;
  }
  const tar = await registerRelease(reg, { ...file, ...info }, signer);
  console.log(`  ✔ ${file.fileName}  ${tar.data.publisher} (${tar.data.publisherDomain})  ${tar.id}`);
}

console.log('Registering demo releases');
const payrollDeps = [['express', '4.21.2'], ['pg', '8.13.1'], ['jsonwebtoken', '9.0.2'], ['pdfkit', '0.15.1'], ['dayjs', '1.11.13']];
const exampleDeps = [['fastify', '5.2.1'], ['mysql2', '3.12.0'], ['zod', '3.24.1']];

const app120 = await artefact('exampleapp-1.2.0.zip', 4600);
await register(app120, { product: 'ExampleApp', version: '1.2.0', sbom: await sbomFor('exampleapp-1.2.0.cdx.json', 'ExampleApp', '1.2.0', 'Example IT LLC', exampleDeps) }, exampleIT);
try {
  await revokeRelease(reg, app120.sha256, 'Critical vulnerability CVE-2026-0001, upgrade to 1.2.1', exampleIT);
  console.log('  ⛔ exampleapp-1.2.0.zip revoked');
} catch (err) {
  if (!/already revoked/.test(err.message)) throw err;
}
// Example IT also lists the revocation on its own domain.
await listRevoked('localhost:4002', [(await reg.get((await findReleaseIdsByHash(reg, app120.sha256))[0])).data]);

const app121 = await artefact('exampleapp-1.2.1.zip', 4600);
await register(app121, { product: 'ExampleApp', version: '1.2.1', sbom: await sbomFor('exampleapp-1.2.1.cdx.json', 'ExampleApp', '1.2.1', 'Example IT LLC', exampleDeps) }, exampleIT);

const payroll = await artefact('payroll-2.5.0.zip', 200_000);
await register(payroll, { product: 'PayrollApp', version: '2.5.0', commit: '4f2c9a1', sbom: await sbomFor('payroll-2.5.0.cdx.json', 'PayrollApp', '2.5.0', 'Demo Software LLC', payrollDeps) }, demoSoftware);

// The attacker can call the Registry API, names the real publisher and domain, but signs with a key of their own.
const attacker = (await generatePublisherKey({ publisher: 'Demo Software LLC', domain: 'localhost:4001' })).signer;
const fake = await artefact('payroll-2.5.1.zip', 200_000);
await register(fake, { product: 'PayrollApp', version: '2.5.1', notes: 'Urgent hotfix' }, attacker);

// Two-person release at Ledger Systems LLC: the pipeline signs, the release manager approves the file they tested.
const ledgerDeps = [['decimal.js', '10.4.3'], ['pg', '8.13.1'], ['pino', '9.6.0']];
const ledgerBuild = await signerOf('localhost:4003');
const ledgerManager = JSON.parse(await readFile(approverKeyFile('localhost:4003'), 'utf8'));
const ledger = await artefact('ledger-3.0.0.zip', 6000);
await register(ledger, { product: 'LedgerApp', version: '3.0.0', commit: '9b1e7d2', sbom: await sbomFor('ledger-3.0.0.cdx.json', 'LedgerApp', '3.0.0', 'Ledger Systems LLC', ledgerDeps) }, ledgerBuild);
try {
  await approveRelease({ reg, rpc: process.env.RP_RPC ?? DEFAULTS.rpc, sha256: ledger.sha256, approver: ledgerManager, resolvePublisher: localPublisherDoc });
  console.log('  ✔ ledger-3.0.0.zip approved by the release manager (second signature)');
} catch (err) {
  if (!/already approved/.test(err.message)) throw err;
}
// A build pushed by a compromised pipeline: valid pipeline signature, but nobody approved it.
const ledgerHotfix = await artefact('ledger-3.0.1.zip', 6000);
await register(ledgerHotfix, { product: 'LedgerApp', version: '3.0.1', notes: 'Urgent hotfix' }, ledgerBuild);

// The publisher shares its revocation as threat intelligence through Compellio BCBCTI.
const taxii = new Taxii(process.env.RP_TAXII ?? TAXII_DEFAULT);
if (await taxii.request('GET', '/').then(() => true, () => false)) {
  const s = await shareRevocation({ reg, rpc: process.env.RP_RPC ?? DEFAULTS.rpc, taxii, sha256: app120.sha256, resolvePublisher: localPublisherDoc });
  console.log(`  ${s.alreadyShared ? '=' : '✔'} exampleapp-1.2.0.zip revocation ${s.alreadyShared ? 'already shared' : 'shared'} through BCBCTI  ${s.ctiTarId}`);
} else {
  console.log(`  · BCBCTI is not running at ${taxii.base}: revocation not shared`);
}

console.log(`\nDemo files: ${files}\nVerify page: npm run web → http://localhost:3000`);
