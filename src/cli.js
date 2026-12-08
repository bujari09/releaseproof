#!/usr/bin/env node
// ReleaseProof CLI: register, verify and revoke software releases on the Compellio Registry API.
import { readFile, stat } from 'node:fs/promises';
import { basename } from 'node:path';
import { parseArgs } from 'node:util';
import {
  DEFAULTS, Registry, VERDICT, ensureProfile, registerRelease, revokeRelease, verifyRelease,
  findReleaseIdsByHash, releaseHistory, sha256Hex, parseTarId,
} from './core.js';

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const green = paint('32'), red = paint('31'), yellow = paint('33'), dim = paint('2'), bold = paint('1');

const HELP = `
${bold('ReleaseProof')}: tamper-evident software releases on the Compellio Registry API

Usage
  releaseproof init
  releaseproof register <file> --product <name> --version <x.y.z> --publisher <org> [--commit <sha>] [--notes <text>]
  releaseproof verify   <file> [--json]
  releaseproof revoke   <file> --reason <text>
  releaseproof history  <file>

Options
  --api <url>   Registry API base   (default ${DEFAULTS.api}, env RP_API)
  --rpc <url>   Blockchain RPC URL  (default ${DEFAULTS.rpc}, env RP_RPC)

Exit codes for verify: 0 verified, 2 revoked, 3 modified or unknown file, 4 tampered record.
`;

const { values: opt, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    product: { type: 'string' }, version: { type: 'string' }, publisher: { type: 'string' },
    commit: { type: 'string' }, notes: { type: 'string' }, reason: { type: 'string' },
    api: { type: 'string' }, rpc: { type: 'string' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
  },
});

const [command, file] = positionals;
const reg = new Registry(opt.api ?? process.env.RP_API ?? DEFAULTS.api);
const rpc = opt.rpc ?? process.env.RP_RPC ?? DEFAULTS.rpc;
const explorer = process.env.RP_EXPLORER ?? DEFAULTS.explorer;

async function hashFile(path) {
  if (!path) throw new Error('Give a file path');
  const [bytes, info] = await Promise.all([readFile(path), stat(path)]);
  return { fileName: basename(path), sha256: await sha256Hex(bytes), sizeBytes: info.size };
}

const row = (label, value) => console.log(`  ${dim(label.padEnd(10))} ${value}`);
const contractLink = (id) => `${explorer}/address/${parseTarId(id).address}`;

const commands = {
  async init() {
    const { rootId, profileId } = await ensureProfile(reg);
    console.log(bold('\nReleaseProof profile ready'));
    row('Root', rootId);
    row('Profile', profileId);
  },

  async register() {
    const f = await hashFile(file);
    const tar = await registerRelease(reg, { ...f, product: opt.product, version: opt.version, publisher: opt.publisher, commit: opt.commit, notes: opt.notes });
    console.log(bold(`\n${green('✔')} Release registered`));
    row('File', f.fileName);
    row('SHA-256', f.sha256);
    row('Release', `${tar.data.product} ${tar.data.version} · ${tar.data.publisher}`);
    row('TAR id', tar.id);
    row('Checksum', tar.checksum);
    row('Contract', contractLink(tar.id));
  },

  async verify() {
    const f = await hashFile(file);
    const r = await verifyRelease({ reg, rpc, sha256: f.sha256, fileName: f.fileName });
    if (opt.json) {
      console.log(JSON.stringify(r, null, 2));
    } else {
      console.log(bold('\nReleaseProof · verify'));
      row('File', f.fileName);
      row('SHA-256', f.sha256);
      if (r.tar) row('TAR id', `${r.tar.id} (version ${r.tar.version})`);
      if (r.integrity) {
        console.log();
        for (const c of r.integrity.checks) console.log(`  ${c.ok ? green('✔') : red('✘')} ${c.label}`);
        console.log(`  ${r.tar.data.status === 'revoked' ? yellow('⚠') : green('✔')} Status: ${r.tar.data.status}`);
      }
      const banner = {
        [VERDICT.VERIFIED]: green(bold('✔ VERIFIED')),
        [VERDICT.REVOKED]: yellow(bold('⛔ REVOKED')),
        [VERDICT.TAMPERED_FILE]: red(bold('✘ MODIFIED FILE')),
        [VERDICT.UNKNOWN]: red(bold('✘ UNKNOWN FILE')),
        [VERDICT.TAMPERED_RECORD]: red(bold('✘ TAMPERED RECORD')),
      }[r.verdict];
      console.log(`\n  ${banner}  ${r.message}\n`);
    }
    process.exitCode = { VERIFIED: 0, REVOKED: 2, TAMPERED_FILE: 3, UNKNOWN: 3, TAMPERED_RECORD: 4 }[r.verdict];
  },

  async revoke() {
    if (!opt.reason) throw new Error('Give --reason "<why this release is revoked>"');
    const f = await hashFile(file);
    const tar = await revokeRelease(reg, f.sha256, opt.reason);
    console.log(bold(`\n${yellow('⛔')} Release revoked`));
    row('Release', `${tar.data.product} ${tar.data.version}`);
    row('TAR id', tar.id);
    row('Version', `${tar.version} (earlier versions stay readable)`);
    row('Reason', tar.data.revokedReason);
  },

  async history() {
    const f = await hashFile(file);
    const [id] = await findReleaseIdsByHash(reg, f.sha256);
    if (!id) throw new Error('No registered release has this SHA-256');
    console.log(bold(`\nHistory of ${id}`));
    for (const t of await releaseHistory(reg, id)) {
      console.log(`  v${t.version}  ${t.data.status.padEnd(8)} ${dim(t.checksum)}  ${t.data.revokedReason ?? ''}`);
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
