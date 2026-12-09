/**
 * report.js — human-readable and JSON reports, with step-by-step removal instructions.
 */

import { color, sanitize, isBlocking, formatBytes, SEVERITIES } from './util.js';

const ICON = { critical: '✖', high: '✖', medium: '⚠', low: '•', info: 'ℹ' };
const PAINT = { critical: color.redBold, high: color.red, medium: color.yellow, low: color.gray, info: color.cyan };

/** Turn a remote URL into a web URL for a file at a commit (GitHub, GitLab, Bitbucket). */
export function webLink(remoteUrl, commit, file, line) {
  if (!remoteUrl || !commit || !file) return null;
  const m = remoteUrl.match(/^(?:https:\/\/(?:[^@/]+@)?|git@|ssh:\/\/git@)(github\.com|gitlab\.com|bitbucket\.org)[:/]([^/]+\/[^/]+?)(?:\.git)?\/?$/i);
  if (!m) return null;
  const encoded = file.split('/').map(encodeURIComponent).join('/');
  const host = m[1].toLowerCase();
  if (host === 'bitbucket.org') return `https://bitbucket.org/${m[2]}/src/${commit}/${encoded}${line ? `#lines-${line}` : ''}`;
  const blob = host === 'gitlab.com' ? '-/blob' : 'blob';
  return `https://${host}/${m[2]}/${blob}/${commit}/${encoded}${line ? `#L${line}` : ''}`;
}

export function summarize(findings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) counts[f.severity]++;
  const blocking = findings.filter((f) => isBlocking(f.severity));
  const warnings = findings.filter((f) => f.severity === 'medium');
  return { counts, blocking, warnings, verdict: blocking.length ? 'blocked' : warnings.length ? 'warning' : 'clean' };
}

export function printReport({ target, findings, stats, notes, remoteUrl, commit }) {
  const { counts, verdict } = summarize(findings);
  const out = [];
  out.push('');
  out.push(color.bold(`  🛡  repo-shield report — ${sanitize(target, 100)}`));
  out.push(color.gray(`     ${stats.files} files scanned (${formatBytes(stats.bytes)})`));
  for (const n of notes || []) out.push(color.gray(`     • ${sanitize(n, 200)}`));
  out.push('');

  for (const sev of SEVERITIES) {
    const list = findings.filter((f) => f.severity === sev);
    if (!list.length) continue;
    out.push(PAINT[sev](`  ${sev.toUpperCase()} (${list.length})`));
    for (const f of list) {
      out.push(`  ${PAINT[sev](ICON[sev])} ${sanitize(f.title, 200)}`);
      out.push(color.gray(`     📄 ${sanitize(f.file, 200)}${f.line ? `:${f.line}` : ''}`));
      if (f.snippet) out.push(color.gray(`     > ${sanitize(f.snippet, 140)}`));
      const link = webLink(remoteUrl, f.commit || commit, f.file, f.line);
      if (link) out.push(color.cyan(`     🔗 ${link}`));
      if (f.advice) out.push(color.gray(`     ➜ ${sanitize(f.advice, 240)}`));
    }
    out.push('');
  }

  const line = '  ─────────────────────────────────────────────────────────────';
  out.push(color.gray(line));
  const tally = SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(', ') || 'no findings';
  if (verdict === 'blocked') out.push(color.redBold(`  ✖ DANGEROUS — ${tally}`));
  else if (verdict === 'warning') out.push(color.yellowBold(`  ⚠ NEEDS REVIEW — ${tally}`));
  else out.push(color.greenBold(`  ✔ CLEAN — ${tally}`));
  out.push(color.gray(line));
  console.log(out.join('\n'));
  return verdict;
}

export function printRemovalSteps({ findings, remoteUrl, commit, mode }) {
  const files = [...new Set(findings.filter((f) => isBlocking(f.severity)).map((f) => f.file))];
  const out = [''];
  out.push(color.bold('  🧹 How to clean this repository (safely, from the browser):'));
  out.push('');
  if (mode === 'clone') {
    out.push(color.green('  ✔ Nothing was checked out on your computer. The quarantine copy has been deleted.'));
    out.push('');
  }
  out.push('  1. Open each link below in your browser. Viewing code on GitHub is safe —');
  out.push('     do NOT download, clone, or run anything from this repo yet.');
  for (const file of files) {
    const f = findings.find((x) => x.file === file && x.line) || findings.find((x) => x.file === file);
    const link = webLink(remoteUrl, f.commit || commit, file, f.line);
    out.push(color.cyan(`       • ${sanitize(file, 160)}${link ? `\n         ${link}` : ''}`));
  }
  out.push('  2. If it is YOUR repo: click the file → "…" menu → "Delete file" (or the ✏️ pencil');
  out.push('     to remove only the bad lines) → "Commit changes".');
  out.push('  3. Malicious code in your own repo means someone had write access:');
  out.push('       • change your GitHub password and enable 2-factor authentication');
  out.push('       • Settings → Collaborators / Deploy keys / Personal access tokens: remove unknown ones');
  out.push('       • check .github/workflows for unknown workflows');
  out.push('  4. If it is NOT your repo: do not use it. Report it via the repo page → "Report repository".');
  out.push('  5. When cleaned, run repo-shield again — it must report CLEAN before you clone.');
  console.log(out.join('\n'));
}

export function jsonReport({ target, findings, stats, notes, remoteUrl, commit }) {
  const { counts, verdict } = summarize(findings);
  return JSON.stringify({
    target, verdict, counts, stats, notes,
    findings: findings.map((f) => ({ ...f, link: webLink(remoteUrl, f.commit || commit, f.file, f.line) || undefined })),
  }, null, 2);
}
