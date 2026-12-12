// Which releases ship a vulnerable component? Reads SBOM files, keeps only those that are the anchored,
// publisher-signed SBOM of a registered release, and matches their components against a name and version range.
import { VERDICT, sha256Hex, verifyRelease, revokeRelease, fetchPublisherDoc } from './core.js';

// "log4j-core", "log4j-core@2.14.1", "log4j-core@<2.17.1", "log4j-core@>=2.0.0,<2.15.0",
// "@babel/core@7.0.0", "org.apache.logging.log4j:log4j-core@<2.17.1".
export function parseComponentSpec(spec) {
  const text = String(spec ?? '').trim();
  const at = text.indexOf('@', 1);
  const name = (at === -1 ? text : text.slice(0, at)).trim();
  const range = at === -1 ? '' : text.slice(at + 1).trim();
  if (!name) throw new Error('Give a component: <name>[@<version or range>], for example log4j-core@<2.17.1');
  const conditions = range
    ? range.split(',').map((part) => {
      const m = /^\s*(<=|>=|<|>|=)?\s*([^\s<>=,]+)\s*$/.exec(part);
      if (!m) throw new Error(`Cannot read the version range "${range}"`);
      return { op: m[1] ?? '=', version: m[2] };
    })
    : [];
  return { name, range, conditions, text: range ? `${name} ${range}` : name };
}

// Compares dotted versions part by part: numbers as numbers, words as text, and "2.0-beta9" before "2.0".
export function compareVersions(a, b) {
  const parts = (v) => String(v).replace(/^v/i, '').split(/[.\-+_]/).filter(Boolean);
  const x = parts(a), y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i], q = y[i];
    if (p === undefined) return /^\d+$/.test(q) ? (Number(q) === 0 ? 0 : -1) : 1;
    if (q === undefined) return /^\d+$/.test(p) ? (Number(p) === 0 ? 0 : 1) : -1;
    const pn = /^\d+$/.test(p), qn = /^\d+$/.test(q);
    if (pn && qn) {
      if (Number(p) !== Number(q)) return Number(p) < Number(q) ? -1 : 1;
    } else if (pn !== qn) {
      return pn ? 1 : -1;
    } else if (p !== q) {
      return p < q ? -1 : 1;
    }
  }
  return 0;
}

export function versionMatches(version, conditions) {
  if (!conditions.length) return true;
  if (version === undefined || version === null || version === '') return false;
  return conditions.every(({ op, version: v }) => {
    const c = compareVersions(version, v);
    return { '=': c === 0, '<': c < 0, '<=': c <= 0, '>': c > 0, '>=': c >= 0 }[op];
  });
}

// Every component of a CycloneDX or SPDX JSON SBOM, nested components included.
export function sbomComponents(doc) {
  const out = [];
  if (doc?.bomFormat === 'CycloneDX') {
    const walk = (list) => {
      for (const c of list ?? []) {
        out.push({ name: c.name, group: c.group, version: c.version, purl: c.purl });
        walk(c.components);
      }
    };
    walk(doc.components);
  } else if (typeof doc?.spdxVersion === 'string') {
    for (const p of doc.packages ?? []) {
      const purl = (p.externalRefs ?? []).find((r) => r.referenceType === 'purl')?.referenceLocator;
      out.push({ name: p.name, version: p.versionInfo, purl });
    }
  } else {
    return null;
  }
  return out;
}

// The name a component is known by: its own name, group:name (Maven style), or the name in its purl.
function componentNames(c) {
  const names = new Set();
  if (c.name) names.add(String(c.name).toLowerCase());
  if (c.group && c.name) names.add(`${c.group}:${c.name}`.toLowerCase());
  const purl = /^pkg:[^/]+\/(?:(.+)\/)?([^@?#/]+)/.exec(c.purl ?? '');
  if (purl) {
    const ns = purl[1] ? decodeURIComponent(purl[1]) : '';
    const n = decodeURIComponent(purl[2]);
    names.add(n.toLowerCase());
    if (ns) {
      names.add(`${ns}:${n}`.toLowerCase());
      names.add(`${ns}/${n}`.toLowerCase());
    }
  }
  return names;
}

export function matchComponents(components, spec) {
  const want = spec.name.toLowerCase();
  return components.filter((c) => componentNames(c).has(want) && versionMatches(c.version, spec.conditions));
}

export const AFFECTED = {
  ACTIVE: 'ACTIVE', // the release is verified and still active: it must be fixed or revoked
  REVOKED: 'REVOKED', // the release is already revoked by its publisher
  NOT_AFFECTED: 'NOT_AFFECTED', // anchored SBOM, component not in it
  SKIPPED: 'SKIPPED', // not the anchored, publisher-signed SBOM of a release: it proves nothing
};

// sboms: [{ fileName, bytes }]. Each SBOM is verified like any file: only an SBOM whose SHA-256 is anchored in a
// release record that the publisher signed counts, so an edited SBOM cannot hide a component or invent one.
export async function findAffected({ reg, rpc, sboms, spec, resolvePublisher = fetchPublisherDoc, expectDomain }) {
  const parsed = typeof spec === 'string' ? parseComponentSpec(spec) : spec;
  const results = [];
  for (const { fileName, bytes } of sboms) {
    let doc = null;
    try { doc = JSON.parse(typeof bytes === 'string' ? bytes : new TextDecoder().decode(bytes)); } catch { /* not JSON */ }
    const components = sbomComponents(doc);
    if (!components) continue; // not an SBOM
    const sha256 = await sha256Hex(bytes);
    const v = await verifyRelease({ reg, rpc, sha256, fileName, resolvePublisher, expectDomain });
    const base = { fileName, sha256, verdict: v.verdict, tarId: v.tar?.id ?? null, tarVersion: v.tar?.version ?? null };
    if (v.subject !== 'sbom' || (v.verdict !== VERDICT.VERIFIED && v.verdict !== VERDICT.REVOKED)) {
      results.push({ ...base, status: AFFECTED.SKIPPED, message: v.message });
      continue;
    }
    const d = v.tar.data;
    const release = {
      product: d.product, version: d.version, fileName: d.fileName, sha256: d.sha256,
      publisher: d.publisher, publisherDomain: d.publisherDomain, revokedReason: d.revokedReason ?? v.publisher?.listed?.reason,
    };
    const matches = matchComponents(components, parsed);
    const status = !matches.length ? AFFECTED.NOT_AFFECTED : v.verdict === VERDICT.REVOKED ? AFFECTED.REVOKED : AFFECTED.ACTIVE;
    results.push({ ...base, status, release, matches, components: components.length });
  }
  return results;
}

// Revokes every affected release that is still active and belongs to the signer's domain, in one run.
// A revocation needs no approval, even for publishers with two-person release.
export async function revokeAffected({ reg, results, reason, signer }) {
  const done = [];
  const seen = new Set();
  for (const r of results) {
    if (r.status !== AFFECTED.ACTIVE || seen.has(r.release.sha256)) continue;
    seen.add(r.release.sha256);
    if (r.release.publisherDomain !== signer.domain) {
      done.push({ release: r.release, revoked: false, reason: `published by ${r.release.publisherDomain}, not by ${signer.domain}` });
      continue;
    }
    const tar = await revokeRelease(reg, r.release.sha256, reason, signer);
    done.push({ release: r.release, revoked: true, tarId: tar.id, version: tar.version });
  }
  return done;
}
