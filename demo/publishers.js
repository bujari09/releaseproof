#!/usr/bin/env node
// Local stand-ins for the publishers' websites. Each serves its public key at
// http://localhost:<port>/.well-known/releaseproof.json, as a real publisher would on https://<its domain>.
// Signing keys are created on first run in demo/keys/ (git-ignored).
import { createServer } from 'node:http';
import { mkdir, readFile, writeFile, access } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generatePublisherKey, addRevocations, PUBLISHER_DOC_PATH } from '../src/core.js';

const here = dirname(fileURLToPath(import.meta.url));
export const KEYS_DIR = join(here, 'keys');

export const PUBLISHERS = [
  { publisher: 'Demo Software LLC', domain: 'localhost:4001' },
  { publisher: 'Example IT LLC', domain: 'localhost:4002' },
  // Two-person release: the build pipeline signs, a release manager approves with a second key.
  { publisher: 'Ledger Systems LLC', domain: 'localhost:4003', twoPerson: true },
];

const slug = (domain) => domain.replace(/[^a-z0-9.-]/gi, '_');
export const keyFile = (domain) => join(KEYS_DIR, `${slug(domain)}.key.json`);
export const approverKeyFile = (domain) => join(KEYS_DIR, `${slug(domain)}.approver.key.json`);
const docFile = (domain) => join(KEYS_DIR, `${slug(domain)}.releaseproof.json`);

// The public key file of a demo publisher, read from disk (for scripts that run without the sites).
export async function localPublisherDoc(domain) {
  return JSON.parse(await readFile(docFile(domain), 'utf8'));
}

// The demo publisher lists its revoked releases in its key file, as a real publisher does on its domain.
export async function listRevoked(domain, records) {
  await writeFile(docFile(domain), JSON.stringify(addRevocations(await localPublisherDoc(domain), records), null, 2) + '\n');
}

// A fresh demo state: the publishers list no revoked releases yet.
export async function clearRevoked() {
  for (const p of PUBLISHERS) {
    const doc = await localPublisherDoc(p.domain).catch(() => null);
    if (!doc?.revoked) continue;
    delete doc.revoked;
    await writeFile(docFile(p.domain), JSON.stringify(doc, null, 2) + '\n');
  }
}

export async function ensureKeys() {
  await mkdir(KEYS_DIR, { recursive: true });
  for (const p of PUBLISHERS) {
    const exists = await access(keyFile(p.domain)).then(() => true, () => false);
    if (exists) continue;
    const { signer, publicDoc } = await generatePublisherKey(p);
    let doc = publicDoc;
    if (p.twoPerson) {
      const approver = await generatePublisherKey({ ...p, role: 'approver', existingDoc: publicDoc });
      await writeFile(approverKeyFile(p.domain), JSON.stringify(approver.signer, null, 2) + '\n', { mode: 0o600 });
      doc = approver.publicDoc;
    }
    await writeFile(keyFile(p.domain), JSON.stringify(signer, null, 2) + '\n', { mode: 0o600 });
    await writeFile(docFile(p.domain), JSON.stringify(doc, null, 2) + '\n');
  }
}

export async function startPublisherSites({ quiet = false } = {}) {
  await ensureKeys();
  const servers = [];
  for (const p of PUBLISHERS) {
    const port = Number(p.domain.split(':')[1]);
    const server = createServer(async (req, res) => {
      if (new URL(req.url, 'http://x').pathname !== PUBLISHER_DOC_PATH) {
        res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
        return;
      }
      // The verify page runs in the browser on another origin, so the key file allows cross-origin reads.
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' })
        .end(await readFile(docFile(p.domain)));
    });
    await new Promise((resolve, reject) => server.once('error', reject).listen(port, resolve));
    servers.push(server);
    if (!quiet) console.log(`${p.publisher}: http://${p.domain}${PUBLISHER_DOC_PATH}`);
  }
  return servers;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await startPublisherSites();
