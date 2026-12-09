/**
 * deps.js — dependency checks against the OSV database (https://osv.dev, run by Google/OpenSSF).
 * OSV includes the OpenSSF "malicious-packages" feed: IDs starting with "MAL-" are confirmed
 * malware published to npm / PyPI / pub / crates.io / Go.
 *
 * Privacy: only package names + versions are sent to api.osv.dev. Use --offline to skip.
 */

import { requestJson } from './net.js';

export function parseLockfile(file, text) {
  const base = file.toLowerCase().split('/').pop();
  const out = [];
  const push = (ecosystem, name, version) => {
    if (name && version && /^[\w.+~-]+$/.test(version)) out.push({ ecosystem, name, version, file });
  };

  try {
    if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
      const json = JSON.parse(text);
      if (json.packages) {
        for (const [key, info] of Object.entries(json.packages)) {
          if (!key || info.link) continue;
          const name = info.name || key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
          push('npm', name, info.version);
        }
      } else if (json.dependencies) {
        const walk = (deps) => {
          for (const [name, info] of Object.entries(deps)) {
            push('npm', name, info.version);
            if (info.dependencies) walk(info.dependencies);
          }
        };
        walk(json.dependencies);
      }
    } else if (base === 'yarn.lock') {
      let names = [];
      for (const line of text.split('\n')) {
        if (/^\S.*:\s*$/.test(line) && !line.startsWith('#') && !line.startsWith('__metadata')) {
          names = line.replace(/:\s*$/, '').split(',').map((s) => {
            const spec = s.trim().replace(/^"|"$/g, '');
            const at = spec.indexOf('@', 1);
            return at > 0 ? spec.slice(0, at) : spec;
          });
        } else {
          const v = line.match(/^\s+version:?\s+"?([^"\s]+)"?/);
          if (v && names.length) {
            for (const n of new Set(names)) push('npm', n, v[1]);
            names = [];
          }
        }
      }
    } else if (base === 'pnpm-lock.yaml') {
      const re = /^\s{2}['"]?\/?((?:@[^/\s]+\/)?[^@\s/'"]+)@(\d[^:(\s'"]*)/gm;
      let m;
      while ((m = re.exec(text))) push('npm', m[1], m[2]);
    } else if (base === 'pubspec.lock') {
      const re = /^ {2}([a-z0-9_]+):\n(?:^ {4}.*\n)*?^ {4}source:\s*hosted\n^ {4}version:\s*"([^"]+)"/gm;
      let m;
      while ((m = re.exec(text))) push('Pub', m[1], m[2]);
    } else if (/^requirements.*\.txt$/.test(base)) {
      for (const line of text.split('\n')) {
        const m = line.match(/^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)/);
        if (m) push('PyPI', m[1], m[2]);
      }
    } else if (base === 'poetry.lock' || base === 'cargo.lock' || base === 'uv.lock') {
      const eco = base === 'cargo.lock' ? 'crates.io' : 'PyPI';
      const re = /\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"/g;
      let m;
      while ((m = re.exec(text))) push(eco, m[1], m[2]);
    } else if (base === 'go.sum') {
      for (const line of text.split('\n')) {
        const m = line.match(/^(\S+)\s+(v[^\s/]+)\s+h1:/);
        if (m) push('Go', m[1], m[2]);
      }
    }
  } catch {
    // unparsable lockfile — ignore (it is still content-scanned)
  }
  return out;
}

export const LOCKFILE_NAMES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'pubspec.lock',
  'poetry.lock', 'cargo.lock', 'uv.lock', 'go.sum',
]);
export const isLockfile = (file) => {
  const base = file.toLowerCase().split('/').pop();
  return LOCKFILE_NAMES.has(base) || /^requirements.*\.txt$/.test(base);
};

/**
 * @returns {Promise<{malicious: Array, vulnerable: number, checked: number, error?: string}>}
 */
export async function checkOsv(packages) {
  const seen = new Map();
  for (const p of packages) seen.set(`${p.ecosystem}|${p.name}|${p.version}`, p);
  const unique = [...seen.values()].slice(0, 30000);
  const malicious = [];
  let vulnerable = 0;
  try {
    for (let i = 0; i < unique.length; i += 1000) {
      const batch = unique.slice(i, i + 1000);
      const res = await requestJson('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        body: { queries: batch.map((p) => ({ package: { ecosystem: p.ecosystem, name: p.name }, version: p.version })) },
        timeout: 30000,
      });
      (res.results || []).forEach((r, idx) => {
        const ids = (r.vulns || []).map((v) => v.id);
        const mal = ids.filter((id) => id.startsWith('MAL-'));
        if (mal.length) malicious.push({ ...batch[idx], ids: mal });
        else if (ids.length) vulnerable++;
      });
    }
    return { malicious, vulnerable, checked: unique.length };
  } catch (error) {
    return { malicious, vulnerable, checked: 0, error: error.message };
  }
}
