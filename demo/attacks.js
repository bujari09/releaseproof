#!/usr/bin/env node
// ReleaseProof attack matrix: runs the test suite and reports, for each of the 18 attacks in
// docs/threat-model.md, whether every test that stages it passed.
// Run from the repository root:  npm run attacks
// Without Docker the in-memory tests run; with `npm run registry:up` the end-to-end tests against
// the real Registry API, chain and BCBCTI run too, and are shown in the last column.
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const model = readFileSync(join(root, 'docs', 'threat-model.md'), 'utf8');

// Table rows "| n | ... |" under a heading, as arrays of trimmed cells.
const rows = (heading) => {
  const start = model.indexOf(heading);
  if (start < 0) throw new Error(`docs/threat-model.md has no section "${heading}"`);
  const lines = model.slice(start).split('\n').slice(1);
  const out = [];
  for (const line of lines) {
    if (line.startsWith('## ')) break;
    const m = line.match(/^\|\s*(\d+)\s*\|(.*)\|\s*$/);
    if (m) out.push([m[1], ...m[2].split('|').map((c) => c.trim())]);
  }
  return out;
};
const plain = (s) => s.replace(/`/g, '').replace(/\s*\(.*?\)/g, '').replace(/\*/g, '').split(',')[0].trim();

// Verdict from the first table, attack name and tests from the second.
const verdicts = new Map(rows('## Attacks and the check that catches them').map((r) => [r[0], plain(r[4])]));
const attacks = rows('## The test for each attack').map(([n, attack, tests]) => {
  const names = [];
  let file = '';
  for (const m of tests.matchAll(/`(\w+)`|\*([^*]+)\*/g)) {
    if (m[1]) file = m[1];
    else names.push({ name: m[2], e2e: file === 'e2e' });
  }
  return { n, attack, verdict: verdicts.get(n) ?? '', names };
});

// Run the suite once, TAP output: "ok 12 - name", "not ok 12 - name", "# SKIP ...".
const testFiles = readdirSync(join(root, 'test')).filter((f) => f.endsWith('.test.js')).map((f) => join('test', f));
const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...testFiles], { cwd: root, encoding: 'utf8' });
const results = new Map();
for (const line of (run.stdout ?? '').split('\n')) {
  const m = line.match(/^(ok|not ok) \d+ - (.*?)(\s+# SKIP.*)?$/);
  if (m) results.set(m[2], m[3] ? 'skip' : m[1] === 'ok' ? 'pass' : 'fail');
}
// Count named tests only: Node 20 also reports helper files in test/ (test/fakes.js) as passing tests.
const total = [...results.keys()].filter((name) => !/[\\/][^\\/]+\.m?js$/.test(name)).length;

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const pad = (s, w) => (s.length > w ? s.slice(0, w - 1) + '…' : s.padEnd(w));

console.log(`\nReleaseProof: ${attacks.length} attacks from docs/threat-model.md, each checked by the tests that stage it\n`);
console.log(`${'#'.padStart(2)}  ${pad('Attack', 58)}  ${pad('Verdict', 22)}  ${pad('Result', 7)}  End-to-end`);
console.log('-'.repeat(110));

let caught = 0;
let failed = false;
for (const a of attacks) {
  const unit = a.names.filter((t) => !t.e2e).map((t) => results.get(t.name) ?? 'missing');
  const e2e = a.names.filter((t) => t.e2e).map((t) => results.get(t.name) ?? 'missing');
  const ok = unit.length > 0 && unit.every((r) => r === 'pass') && e2e.every((r) => r === 'pass' || r === 'skip');
  if (ok) caught++;
  else failed = true;
  const live = !e2e.length ? '' : e2e.every((r) => r === 'pass') ? paint(32, 'pass') : e2e.includes('skip') && !e2e.some((r) => r === 'fail' || r === 'missing') ? paint(90, 'skipped: Registry not running') : paint(31, 'FAIL');
  const result = ok ? paint(32, 'PASS'.padEnd(7)) : paint(31, 'FAIL'.padEnd(7));
  console.log(`${a.n.padStart(2)}  ${pad(a.attack, 58)}  ${pad(a.verdict, 22)}  ${result}  ${live}`);
  for (const t of a.names) {
    const r = results.get(t.name) ?? 'missing';
    if (r === 'fail' || r === 'missing') console.log(`      ${paint(31, r)}: ${t.name}`);
  }
}

console.log('-'.repeat(110));
console.log(`${caught}/${attacks.length} attacks caught · ${total} tests in the suite · details: docs/threat-model.md`);
if (run.status !== 0 && !failed) console.log(paint(31, 'The test suite failed outside the attack tests: run npm test.'));
process.exit(failed || run.status !== 0 ? 1 : 0);
