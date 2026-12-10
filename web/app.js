import { DEFAULTS, Registry, RECORD_TYPE, VERDICT, verifyRelease, releaseHistory, sha256Hex, parseTarId } from '/core.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Settings, remembered per browser when storage is available.
const store = {
  get(k, d) { try { return localStorage.getItem(`rp.${k}`) || d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(`rp.${k}`, v); } catch { /* storage unavailable */ } },
};
for (const k of ['api', 'rpc', 'explorer']) {
  $(k).value = store.get(k, DEFAULTS[k]);
  $(k).addEventListener('change', () => { store.set(k, $(k).value.trim()); loadRecent(); });
}
const reg = () => new Registry($('api').value.trim());
const contractUrl = (id) => `${$('explorer').value.trim().replace(/\/+$/, '')}/address/${parseTarId(id).address}`;

const LABELS = {
  [VERDICT.VERIFIED]: '✔ Verified original',
  [VERDICT.REVOKED]: '⛔ Revoked by the publisher',
  [VERDICT.TAMPERED_FILE]: '✘ Modified file',
  [VERDICT.UNKNOWN]: '✘ Unknown file',
  [VERDICT.TAMPERED_RECORD]: '✘ Tampered record',
  [VERDICT.UNTRUSTED_PUBLISHER]: '✘ Untrusted publisher',
  ERROR: '✘ Could not verify',
};

const rows = (pairs) => pairs.filter(([, v]) => v !== undefined && v !== null && v !== '')
  .map(([k, v, raw]) => `<tr><th>${esc(k)}</th><td class="${raw ? '' : 'mono'}">${raw ? v : esc(v)}</td></tr>`).join('');

function showVerdict(kind, message) {
  const box = $('verdict');
  box.className = `show ${kind}`;
  $('verdict-label').textContent = LABELS[kind];
  $('verdict-message').textContent = message;
}

async function verifyFile(file) {
  const sha256 = await sha256Hex(await file.arrayBuffer());
  await verifyHash(sha256, file.name, file.size);
}

// Also reachable as /?sha256=<hex>&name=<file name>, e.g. from a link in release notes.
async function verifyHash(sha256, fileName, size) {
  showVerdict(VERDICT.UNKNOWN, 'Checking…');
  $('verdict-label').textContent = 'Checking…';
  $('details').classList.remove('hidden');
  for (const b of ['checks-block', 'record-block', 'history-block']) $(b).classList.add('hidden');
  $('file-rows').innerHTML = rows([['Name', fileName], ['Size', size !== undefined ? `${size.toLocaleString()} bytes` : ''], ['SHA-256', sha256]]);

  let r;
  try {
    r = await verifyRelease({ reg: reg(), rpc: $('rpc').value.trim(), sha256, fileName });
  } catch (err) {
    showVerdict('ERROR', err.message);
    return;
  }
  showVerdict(r.verdict, r.message);

  if (r.integrity) {
    const status = r.tar.data.status === 'revoked'
      ? `<li><span class="w">⚠</span> Status: revoked</li>`
      : `<li><span class="y">✔</span> Status: active</li>`;
    $('checks').innerHTML = [...r.integrity.checks, ...r.publisher.checks]
      .map((c) => `<li><span class="${c.ok ? 'y' : 'n'}">${c.ok ? '✔' : '✘'}</span> ${esc(c.label)}</li>`).join('') + status;
    $('checks-block').classList.remove('hidden');
  }

  if (r.tar) {
    const d = r.tar.data;
    if (r.subject === 'sbom') $('file-rows').innerHTML += rows([['Is SBOM of', `${d.product} ${d.version} (${d.fileName})`]]);
    $('record-rows').innerHTML = rows([
      ['Product', `${d.product} ${d.version}`],
      ['Publisher', d.publisherDomain ? `${d.publisher} (${d.publisherDomain})` : d.publisher],
      ['Signed with', d.signature && `key ${d.signature.kid} (${d.signature.alg})`],
      ['Release file', d.fileName],
      ['SBOM', d.sbom && `${d.sbom.fileName} · ${d.sbom.format} · ${d.sbom.components} components
SHA-256 ${d.sbom.sha256}`],
      ['Registered SHA-256', d.sha256],
      ['Released', d.releasedAt],
      ['Commit', d.commit],
      ['Status', d.status],
      ['Revoked', d.revokedAt && `${d.revokedAt}: ${d.revokedReason}`],
      ['TAR id', r.tar.id],
      ['Smart contract', `<a href="${esc(contractUrl(r.tar.id))}" target="_blank" rel="noopener">${esc(parseTarId(r.tar.id).address)}</a>`, true],
    ]);
    $('record-block').classList.remove('hidden');

    const history = await releaseHistory(reg(), r.tar.id);
    $('history-rows').innerHTML = history
      .map((t) => `<tr><th>Version ${t.version}</th><td>${esc(t.data.status)}${t.data.approvals?.length ? ' · approved' : ''}<br><span class="mono">${esc(t.checksum)}</span></td></tr>`).join('');
    $('history-block').classList.remove('hidden');
  }
}

async function loadRecent() {
  try {
    const hits = await reg().find({ 'data.type': RECORD_TYPE });
    const latest = new Map();
    for (const t of hits) if (!latest.has(t.id) || latest.get(t.id).version < t.version) latest.set(t.id, t);
    const list = [...latest.values()].sort((a, b) => String(b.data.releasedAt).localeCompare(String(a.data.releasedAt)));
    $('recent').innerHTML = list.length
      ? list.map((t) => `<tr><th>${esc(t.data.product)} ${esc(t.data.version)}</th><td>${esc(t.data.fileName)} · ${esc(t.data.publisher)} · <strong>${esc(t.data.status)}</strong></td></tr>`).join('')
      : '<tr><td>No releases registered yet.</td></tr>';
  } catch (err) {
    $('recent').innerHTML = `<tr><td>${esc(err.message)}</td></tr>`;
  }
}

const drop = $('drop');
$('file').addEventListener('change', (e) => e.target.files[0] && verifyFile(e.target.files[0]));
drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  drop.classList.remove('over');
  if (e.dataTransfer.files[0]) verifyFile(e.dataTransfer.files[0]);
});

loadRecent();

const params = new URLSearchParams(location.search);
const linked = (params.get('sha256') ?? '').toLowerCase();
if (/^[0-9a-f]{64}$/.test(linked)) verifyHash(linked, params.get('name') ?? undefined);
