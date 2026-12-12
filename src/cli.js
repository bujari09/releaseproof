#!/usr/bin/env node
// ReleaseProof CLI: register, verify and revoke software releases on the Compellio Registry API.
import { readFile, readdir, stat, writeFile, mkdir } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { parseArgs } from 'node:util';
import {
  DEFAULTS, Registry, VERDICT, ensureProfile, registerRelease, revokeRelease, verifyRelease,
  findReleaseIdsByHash, releaseHistory, approveRelease, sha256Hex, parseTarId, generatePublisherKey, describeSbom, publisherDocUrl, PUBLISHER_DOC_PATH, addRevocations,
} from './core.js';
import { Taxii, TAXII_DEFAULT, CTI_STATUS, shareRevocation, readFeed } from './cti.js';
import { AFFECTED, parseComponentSpec, findAffected, revokeAffected } from './sbom.js';

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const green = paint('32'), red = paint('31'), yellow = paint('33'), dim = paint('2'), bold = paint('1');

const HELP = `
${bold('ReleaseProof')}: tamper-evident software releases on the Compellio Registry API

Usage
  releaseproof keygen   --publisher <org> --domain <domain> [--role approver] [--out <dir>]
  releaseproof init
  releaseproof register <file> --key <key file> --product <name> --version <x.y.z> [--sbom <file>] [--commit <sha>] [--notes <text>]
  releaseproof approve  <file> --key <approver key file>
  releaseproof verify   <file or its SBOM> [--expect <domain>] [--json]
  releaseproof revoke   <file> --key <key file> --reason <text> [--doc <releaseproof.json>] [--share-cti]
  releaseproof share-cti <revoked file>
  releaseproof cti-feed [--blocklist <file>] [--json]
  releaseproof history  <file>
  releaseproof affected <component>[@<version or range>] [<SBOM files or folders>] [--expect <domain>] [--json]
                        [--revoke --key <key file> --reason <text> [--share-cti]]

Options
  --key <file>    Publisher signing key from keygen (env RP_KEY). Keep it secret.
  --api <url>     Registry API base   (default ${DEFAULTS.api}, env RP_API)
  --rpc <url>     Blockchain RPC URL  (default ${DEFAULTS.rpc}, env RP_RPC)
  --taxii <url>   BCBCTI TAXII API root (default ${TAXII_DEFAULT}, env RP_TAXII)

share-cti (or revoke --share-cti) publishes a signed revocation as a STIX 2.1 indicator through BCBCTI.
cti-feed reads the indicators and keeps only those anchored on-chain and backed by the publisher's signed
revocation; --blocklist writes their SHA-256 values, one per line, for a SOC or EDR tool.

affected answers "which of our releases ship this component?" when a vulnerability is published. It reads the
SBOM files (CycloneDX or SPDX JSON), counts only those whose SHA-256 is anchored in a release record the publisher
signed, and lists every release whose SBOM holds the component in the version range, for example
log4j-core@<2.17.1 or log4j-core@>=2.0.0,<2.15.0. With --revoke it revokes every affected release of the key's
domain that is still active, in one run. Exit code: 2 if an affected release is still active, 3 if an SBOM
is not the anchored one of a signed release (it proves nothing), 0 otherwise.

Two-person release: "keygen --role approver" adds an approver key to releaseproof.json and turns the rule on.
From then on a release is verified only when an approver ran "approve" on the file they tested.

keygen writes a private key file and releaseproof.json. Publish releaseproof.json at
https://<domain>${PUBLISHER_DOC_PATH}: verifiers fetch the publisher's public key from there.
revoke (and affected --revoke) also lists the release as revoked in releaseproof.json, next to the key file
or given with --doc. Publish it again: a release your domain lists as revoked is never verified.

Exit codes for verify: 0 verified, 2 revoked, 3 modified or unknown file, 4 tampered record, 5 untrusted publisher.
`;

const { values: opt, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    product: { type: 'string' }, version: { type: 'string' }, publisher: { type: 'string' },
    commit: { type: 'string' }, notes: { type: 'string' }, reason: { type: 'string' },
    key: { type: 'string' }, sbom: { type: 'string' }, domain: { type: 'string' }, out: { type: 'string' }, expect: { type: 'string' },
    api: { type: 'string' }, rpc: { type: 'string' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
    taxii: { type: 'string' }, role: { type: 'string' }, 'share-cti': { type: 'boolean' }, blocklist: { type: 'string' },
    revoke: { type: 'boolean' }, doc: { type: 'string' },
  },
});

const [command, file] = positionals;
const reg = new Registry(opt.api ?? process.env.RP_API ?? DEFAULTS.api);
const rpc = opt.rpc ?? process.env.RP_RPC ?? DEFAULTS.rpc;
const explorer = process.env.RP_EXPLORER ?? DEFAULTS.explorer;
const taxii = new Taxii(opt.taxii ?? process.env.RP_TAXII ?? TAXII_DEFAULT);

async function hashFile(path) {
  if (!path) throw new Error('Give a file path');
  const [bytes, info] = await Promise.all([readFile(path), stat(path)]);
  return { fileName: basename(path), sha256: await sha256Hex(bytes), sizeBytes: info.size };
}

async function loadSigner() {
  const path = opt.key ?? process.env.RP_KEY;
  if (!path) throw new Error('Give the publisher signing key: --key <file> (create one with "releaseproof keygen")');
  const signer = JSON.parse(await readFile(path, 'utf8'));
  if (!signer.jwk?.d || !signer.kid || !signer.publisher || !signer.domain) throw new Error(`${path} is not a ReleaseProof signing key`);
  return signer;
}

// Lists revoked releases in the publisher's releaseproof.json: --doc, or the file next to the key file.
async function listRevocations(signer, records) {
  const keyPath = opt.key ?? process.env.RP_KEY;
  const candidates = [opt.doc, keyPath?.replace(/\.key\.json$/i, '.releaseproof.json'), keyPath && join(dirname(keyPath), 'releaseproof.json')];
  for (const path of candidates.filter(Boolean)) {
    const doc = await readFile(path, 'utf8').then(JSON.parse, () => null);
    if (doc?.domain !== signer.domain) continue;
    await writeFile(path, JSON.stringify(addRevocations(doc, records), null, 2) + '\n');
    return path;
  }
  return null;
}
const listedRow = (path, domain) => (path
  ? `${path}  → publish at ${publisherDocUrl(domain)}`
  : yellow(`no releaseproof.json of ${domain} found: give it with --doc, then publish it at ${publisherDocUrl(domain)}`));

const row = (label, value) => console.log(`  ${dim(label.padEnd(10))} ${value}`);
const contractLink = (id) => `${explorer}/address/${parseTarId(id).address}`;

const commands = {
  async keygen() {
    if (!opt.publisher || !opt.domain) throw new Error('Give --publisher "<organisation>" and --domain <domain>');
    const dir = opt.out ?? 'keys';
    const docPath = join(dir, 'releaseproof.json');
    // An existing public file of the same domain gets the new key added (for example an approver key).
    const existing = await readFile(docPath, 'utf8').then(JSON.parse, () => null);
    const existingDoc = existing?.domain === opt.domain ? existing : undefined;
    const { signer, publicDoc } = await generatePublisherKey({ publisher: opt.publisher, domain: opt.domain, role: opt.role, existingDoc });
    await mkdir(dir, { recursive: true });
    const keyFile = join(dir, `${opt.domain.replace(/[^a-z0-9.-]/gi, '_')}${opt.role ? `.${opt.role}` : ''}.key.json`);
    await writeFile(keyFile, JSON.stringify(signer, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    await writeFile(docPath, JSON.stringify(publicDoc, null, 2) + '\n');
    console.log(bold(`\n${green('✔')} ${opt.role === 'approver' ? 'Approver key created' : 'Publisher key created'}`));
    row('Publisher', `${opt.publisher} · ${opt.domain}`);
    row('Key id', signer.kid);
    if (opt.role === 'approver') row('Policy', 'two-person release: every new release needs this approval (releaseproof approve)');
    row('Private', `${keyFile}  (keep it secret, never commit it)`);
    row('Public', `${join(dir, 'releaseproof.json')}  → publish at ${publisherDocUrl(opt.domain)}`);
  },

  async approve() {
    const approver = await loadSigner();
    const f = await hashFile(file);
    const tar = await approveRelease({ reg, rpc, sha256: f.sha256, approver });
    const d = tar.data;
    console.log(bold(`\n${green('✔')} Release approved (second signature)`));
    row('File', `${f.fileName} · ${f.sha256}`);
    row('Release', `${d.product} ${d.version} · ${d.publisher} (${d.publisherDomain})`);
    if (d.commit) row('Commit', d.commit);
    row('Build', `signed by key ${d.signature.kid}`);
    row('Approved', `by key ${approver.kid}`);
    row('TAR id', `${tar.id} (version ${tar.version})`);
  },

  async init() {
    const { rootId, profileId } = await ensureProfile(reg);
    console.log(bold('\nReleaseProof profile ready'));
    row('Root', rootId);
    row('Profile', profileId);
  },

  async register() {
    const signer = await loadSigner();
    const f = await hashFile(file);
    let sbom;
    if (opt.sbom) sbom = { ...(await hashFile(opt.sbom)), ...describeSbom(await readFile(opt.sbom)) };
    const tar = await registerRelease(reg, { ...f, sbom, product: opt.product, version: opt.version, commit: opt.commit, notes: opt.notes }, signer);
    console.log(bold(`\n${green('✔')} Release registered and signed`));
    row('File', f.fileName);
    row('SHA-256', f.sha256);
    row('Release', `${tar.data.product} ${tar.data.version} · ${tar.data.publisher} (${tar.data.publisherDomain})`);
    if (sbom) row('SBOM', `${sbom.fileName} · ${sbom.format} · ${sbom.components} components · ${sbom.sha256.slice(0, 16)}…`);
    row('Signed', `key ${signer.kid}`);
    row('TAR id', tar.id);
    row('Checksum', tar.checksum);
    row('Contract', contractLink(tar.id));
  },

  async verify() {
    const f = await hashFile(file);
    const r = await verifyRelease({ reg, rpc, sha256: f.sha256, fileName: f.fileName, expectDomain: opt.expect });
    if (opt.json) {
      console.log(JSON.stringify(r, null, 2));
    } else {
      console.log(bold('\nReleaseProof · verify'));
      row('File', f.fileName);
      row('SHA-256', f.sha256);
      if (r.subject === 'sbom') row('Is SBOM of', `${r.tar.data.product} ${r.tar.data.version} (${r.tar.data.fileName})`);
      if (r.tar) row('TAR id', `${r.tar.id} (version ${r.tar.version})`);
      if (r.integrity) {
        console.log();
        for (const c of [...r.integrity.checks, ...r.publisher.checks]) console.log(`  ${c.ok ? green('✔') : red('✘')} ${c.label}`);
        console.log(`  ${r.tar.data.status === 'revoked' ? yellow('⚠') : green('✔')} Status: ${r.tar.data.status}`);
      }
      const banner = {
        [VERDICT.VERIFIED]: green(bold('✔ VERIFIED')),
        [VERDICT.REVOKED]: yellow(bold('⛔ REVOKED')),
        [VERDICT.TAMPERED_FILE]: red(bold('✘ MODIFIED FILE')),
        [VERDICT.UNKNOWN]: red(bold('✘ UNKNOWN FILE')),
        [VERDICT.TAMPERED_RECORD]: red(bold('✘ TAMPERED RECORD')),
        [VERDICT.UNTRUSTED_PUBLISHER]: red(bold('✘ UNTRUSTED PUBLISHER')),
      }[r.verdict];
      console.log(`\n  ${banner}  ${r.message}\n`);
    }
    process.exitCode = { VERIFIED: 0, REVOKED: 2, TAMPERED_FILE: 3, UNKNOWN: 3, TAMPERED_RECORD: 4, UNTRUSTED_PUBLISHER: 5 }[r.verdict];
  },

  async revoke() {
    if (!opt.reason) throw new Error('Give --reason "<why this release is revoked>"');
    const signer = await loadSigner();
    const f = await hashFile(file);
    const tar = await revokeRelease(reg, f.sha256, opt.reason, signer);
    console.log(bold(`\n${yellow('⛔')} Release revoked`));
    row('Release', `${tar.data.product} ${tar.data.version}`);
    row('TAR id', tar.id);
    row('Version', `${tar.version} (earlier versions stay readable), signed with key ${signer.kid}`);
    row('Reason', tar.data.revokedReason);
    row('Listed', listedRow(await listRevocations(signer, [tar.data]), signer.domain));
    if (opt['share-cti']) await commands['share-cti']();
  },

  async 'share-cti'() {
    const f = await hashFile(file);
    console.log(dim('\n  Sharing the revocation through BCBCTI (TAXII 2.1)…'));
    const s = await shareRevocation({ reg, rpc, taxii, sha256: f.sha256 });
    console.log(bold(`\n${green('✔')} ${s.alreadyShared ? 'Revocation was already shared' : 'Revocation shared as threat intelligence'}`));
    row('Indicator', s.indicator.id);
    row('Pattern', s.indicator.pattern);
    row('Release', `${s.release.id} (revocation, version ${s.release.version})`);
    row('CTI TAR', s.ctiTarId ? `${s.ctiTarId} (version ${s.ctiVersion})` : 'not in the manifest yet');
    row('Feed', `${taxii.base}/collections/${taxii.collection}/objects/`);
  },

  async 'cti-feed'() {
    const results = await readFeed({ reg, rpc, taxii });
    const confirmed = results.filter((r) => r.status === CTI_STATUS.CONFIRMED);
    if (opt.blocklist) {
      await writeFile(opt.blocklist, [...new Set(confirmed.map((r) => r.sha256))].map((h) => h + '\n').join(''));
    }
    if (opt.json) {
      console.log(JSON.stringify(results, null, 2));
      return;
    }
    console.log(bold(`\nReleaseProof · CTI feed  ${dim(taxii.base)}`));
    const mark = {
      [CTI_STATUS.CONFIRMED]: yellow(bold('⛔ CONFIRMED  ')),
      [CTI_STATUS.ANCHORED]: dim('·  ANCHORED   '),
      [CTI_STATUS.UNCONFIRMED]: red(bold('✘ UNCONFIRMED')),
      [CTI_STATUS.NOT_ANCHORED]: red(bold('✘ NOT ANCHORED')),
    };
    for (const r of results) {
      console.log(`\n  ${mark[r.status]} ${r.name ?? r.id}`);
      if (r.sha256) row('SHA-256', r.sha256);
      for (const c of r.anchor.checks) console.log(`  ${c.ok ? green('✔') : red('✘')} ${c.label}`);
      console.log(`  ${dim(r.message)}`);
    }
    const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
    console.log(`\n  ${plural(results.length, 'indicator')}, ${bold(plural(confirmed.length, 'confirmed revocation'))}` +
      (opt.blocklist ? ` → ${opt.blocklist}` : '') + '\n');
  },

  async affected() {
    const spec = parseComponentSpec(file);
    if (opt.revoke && !opt.reason) throw new Error('Give --reason "<why these releases are revoked>", for example the CVE');
    const signer = opt.revoke ? await loadSigner() : null;
    const sboms = [];
    for (const path of positionals.slice(2).length ? positionals.slice(2) : ['.']) {
      const paths = (await stat(path)).isDirectory()
        ? (await readdir(path)).filter((n) => n.toLowerCase().endsWith('.json')).sort().map((n) => join(path, n))
        : [path];
      for (const p of paths) sboms.push({ fileName: basename(p), bytes: await readFile(p) });
    }
    const results = await findAffected({ reg, rpc, sboms, spec, expectDomain: opt.expect });
    const active = results.filter((r) => r.status === AFFECTED.ACTIVE);
    const revoked = results.filter((r) => r.status === AFFECTED.REVOKED);
    const skipped = results.filter((r) => r.status === AFFECTED.SKIPPED);
    const done = signer ? await revokeAffected({ reg, results, reason: opt.reason, signer }) : [];
    const revokedNow = done.filter((d) => d.revoked);
    const listedPath = revokedNow.length
      ? await listRevocations(signer, revokedNow.map((d) => ({ ...d.release, revokedReason: opt.reason, revokedAt: new Date().toISOString() })))
      : null;
    const stillActive = active.filter((r) => !done.some((d) => d.revoked && d.release.sha256 === r.release.sha256));
    // An SBOM that is not the anchored one proves nothing, so the run cannot vouch that its release is clean.
    process.exitCode = stillActive.length ? 2 : skipped.length ? 3 : 0;
    if (opt.json) {
      console.log(JSON.stringify({ component: spec.text, results, revoked: done }, null, 2));
      return;
    }
    const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
    console.log(bold(`\nReleaseProof · affected  ${spec.text}`));
    console.log(dim(`  ${plural(results.length, 'SBOM')} read, ${results.length - skipped.length} of them anchored and signed by their publisher`));
    const line = (r) => `${r.release.product} ${r.release.version} (${r.release.fileName}) · ${r.release.publisher} (${r.release.publisherDomain})`;
    const found = (r) => r.matches.map((m) => `${m.group ? `${m.group}:` : ''}${m.name} ${m.version ?? '(no version)'}`).join(', ');
    for (const r of active) {
      console.log(`\n  ${red(bold('⛔ AFFECTED'))}  ${line(r)}`);
      console.log(`     ${found(r)} in ${r.fileName}, anchored in ${r.tarId} (version ${r.tarVersion})`);
    }
    for (const r of revoked) {
      console.log(`\n  ${yellow('·  REVOKED ')}  ${line(r)}`);
      console.log(`     ${found(r)} in ${r.fileName}; already revoked: ${r.release.revokedReason}`);
    }
    for (const r of skipped) {
      console.log(`\n  ${dim('✘  SKIPPED ')}  ${r.fileName}: not the anchored SBOM of a signed release (${r.verdict}), so it proves nothing`);
    }
    for (const d of done) {
      console.log(d.revoked
        ? `\n  ${yellow(bold('⛔ REVOKED NOW'))} ${d.release.product} ${d.release.version}: ${d.tarId} (version ${d.version}), signed with key ${signer.kid}`
        : `\n  ${dim('·  LEFT     ')} ${d.release.product} ${d.release.version}: ${d.reason}`);
    }
    if (revokedNow.length) console.log(`\n  ${dim('Listed    ')} ${listedRow(listedPath, signer.domain)}`);
    const n = new Set([...active, ...revoked].map((r) => r.release.sha256)).size;
    console.log(`\n  ${bold(plural(n, 'release'))} ${n === 1 ? 'ships' : 'ship'} ${spec.text}: ${stillActive.length} still active, ` +
      `${revoked.length + done.filter((d) => d.revoked).length} revoked\n`);
    if (stillActive.length && !signer) {
      console.log(dim(`  To revoke them in one run: releaseproof affected "${file}" ${positionals.slice(2).join(' ')} --revoke --key <key file> --reason "<CVE>"\n`));
    }
    if (opt['share-cti']) {
      for (const d of done.filter((x) => x.revoked)) {
        const s = await shareRevocation({ reg, rpc, taxii, sha256: d.release.sha256 });
        console.log(`  ${green('✔')} ${d.release.fileName} shared through BCBCTI: ${s.indicator.id}${s.ctiTarId ? ` · ${s.ctiTarId}` : ''}`);
      }
      console.log();
    }
  },

  async history() {
    const f = await hashFile(file);
    const [id] = await findReleaseIdsByHash(reg, f.sha256);
    if (!id) throw new Error('No registered release has this SHA-256');
    console.log(bold(`\nHistory of ${id}`));
    for (const t of await releaseHistory(reg, id)) {
      console.log(`  v${t.version}  ${t.data.status.padEnd(8)} ${dim(t.checksum)}  ${t.data.revokedReason ?? (t.data.approvals?.length ? 'approved by a second person' : '')}`);
    }
  },
};

if (opt.help || !command || !commands[command]) {
  console.log(HELP);
  process.exitCode = command && !opt.help ? 1 : 0;
} else {
  try {
    await commands[command]();
  } catch (err) {
    console.error(red(`\n✘ ${err.message}\n`));
    process.exitCode = 1;
  }
}
