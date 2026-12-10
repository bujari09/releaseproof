#!/usr/bin/env node
// ReleaseProof demo: the scenarios from the report, one keypress at a time.
// Run from the repository root with the Registry running:  node demo/run-demo.js
//   --reset     start from an empty local chain (deletes all local TARs)
//   --no-pause  run every step without waiting for Enter
import { execFileSync, spawn } from 'node:child_process';
import { mkdir, rm, writeFile, appendFile, copyFile, readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256Hex, publisherDocUrl } from '../src/core.js';
import { keyFile } from './publishers.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const args = new Set(process.argv.slice(2));
const pause = !args.has('--no-pause');
const container = process.env.REGISTRY_CONTAINER ?? 'dcap-web-example-registry-api-1';
const compose = join(root, 'registry', 'docker-compose.yml');
const out = join(root, 'demo', 'out');
const version = process.env.DEMO_VERSION ?? `2.4.${Date.now() % 1000}`;
const file = `payroll-${version}.zip`;

const rl = createInterface({ input: process.stdin, output: process.stdout });
const run = (cmd, argv, opts = {}) => execFileSync(cmd, argv, { cwd: root, encoding: 'utf8', ...opts });
// The CLI exits non-zero for anything but VERIFIED; the demo shows its output either way.
const cli = (...argv) => {
  try { run(process.execPath, ['src/cli.js', ...argv], { stdio: 'inherit', env: { ...process.env, FORCE_COLOR: '1' } }); } catch { /* verdict shown */ }
};
const dockerSh = (script) => run('docker', ['exec', container, 'sh', '-c', script]).trim();

async function step(title) {
  console.log(`\n\x1b[1;34m── ${title}\x1b[0m`);
  if (pause) await rl.question('   (Enter to run) ');
}

if (args.has('--reset')) {
  run('docker', ['compose', '-f', compose, 'down', '-v'], { stdio: 'inherit' });
  run('docker', ['compose', '-f', compose, 'up', '-d'], { stdio: 'inherit' });
  process.stdout.write('Waiting for the Registry');
  for (;;) {
    try { if ((await fetch('http://127.0.0.1:6060/swagger/index.html')).ok) break; } catch { /* not up yet */ }
    process.stdout.write('.');
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.log();
}

// The publisher's key file must be online (npm run web serves it too; otherwise start it here).
const pubDomain = 'localhost:4001';
const publisherKey = keyFile(pubDomain);
let sites = null;
const sitesUp = () => fetch(publisherDocUrl(pubDomain)).then((r) => r.ok, () => false);
if (!(await sitesUp())) {
  sites = spawn(process.execPath, ['demo/publishers.js'], { cwd: root, stdio: 'ignore' });
  while (!(await sitesUp())) await new Promise((r) => setTimeout(r, 200));
}

await rm(out, { recursive: true, force: true });
await mkdir(join(out, 'download'), { recursive: true });
const original = join(out, file);
const download = join(out, 'download', file);
await writeFile(original, randomBytes(200_000));
// CycloneDX SBOM of the release: what the EU Cyber Resilience Act asks the manufacturer to keep.
const sbomFile = join(out, `payroll-${version}.cdx.json`);
await writeFile(sbomFile, JSON.stringify({
  bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
  metadata: { component: { type: 'application', name: 'PayrollApp', version }, supplier: { name: 'Demo Software LLC' } },
  components: [
    ['express', '4.21.2'], ['pg', '8.13.1'], ['jsonwebtoken', '9.0.2'], ['pdfkit', '0.15.1'], ['dayjs', '1.11.13'],
  ].map(([name, v]) => ({ type: 'library', name, version: v, purl: `pkg:npm/${name}@${v}` })),
}, null, 2));

await step(`1. The publisher registers release ${version} (one TAR, anchored on-chain)`);
run(process.execPath, ['src/cli.js', 'init']);
cli('register', original, '--key', publisherKey, '--sbom', sbomFile, '--product', 'PayrollApp', '--version', version, '--commit', randomBytes(4).toString('hex'));

await step('2. A client downloads the original and its SBOM, and verifies both');
await copyFile(original, download);
cli('verify', download);
cli('verify', sbomFile);

await step('3. Supply-chain attack: someone changes one byte of the download');
await appendFile(download, 'X');
cli('verify', download);

await step('4. Impersonation: an attacker with Registry access registers a backdoored build as "Demo Software LLC"');
const fake = join(out, `payroll-${version}-hotfix.zip`);
await writeFile(fake, randomBytes(200_000));
const attackerKeys = join(out, 'attacker');
run(process.execPath, ['src/cli.js', 'keygen', '--publisher', 'Demo Software LLC', '--domain', pubDomain, '--out', attackerKeys]);
cli('register', fake, '--key', join(attackerKeys, `${pubDomain.replace(':', '_')}.key.json`), '--product', 'PayrollApp', '--version', `${version}-hotfix`);
cli('verify', fake);

await step('5. The publisher finds a vulnerability and revokes the release (new, signed TAR version)');
cli('revoke', original, '--key', publisherKey, '--reason', 'Critical vulnerability found, upgrade to the next release');
cli('verify', original);

await step('6. Insider attack: someone edits the Registry database to hide the revocation');
const sha = await sha256Hex(await readFile(original));
const record = dockerSh(`grep -l '"sha256":"${sha}"' /data/*.json | xargs grep -l '"status":"revoked"'`);
dockerSh(`cp ${record} /tmp/rp-backup.json && sed -i 's/"status":"revoked"/"status":"active"/' ${record}`);
console.log(`   Edited ${record}: status revoked → active`);
cli('verify', original);

await step('7. Restore the Registry file (end of demo)');
dockerSh(`cp /tmp/rp-backup.json ${record}`);
cli('history', original);
console.log(`\nVerify page: http://localhost:3000/?sha256=${sha}&name=${file}`);
rl.close();
sites?.kill();
