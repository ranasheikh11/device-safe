/**
 * scan — inspect a folder (or single file) that is already on disk, e.g. an extracted ZIP.
 * Reads files only; never follows symlinks; also inspects a shipped .git/config and .git/hooks.
 */

import fs from 'node:fs';
import path from 'node:path';
import { FsSource } from '../sources.js';
import { scanSource, checkGitDir } from '../scanner.js';
import { findClamscan } from '../clamav.js';
import { printReport, printRemovalSteps, jsonReport, summarize } from '../report.js';
import { makeQuarantineDir, forceRemove, ask, color, severityRank } from '../util.js';

function originUrl(root) {
  try {
    const text = fs.readFileSync(path.join(root, '.git', 'config'), 'utf8');
    return text.match(/\[remote "origin"\][^[]*?\burl\s*=\s*(\S+)/)?.[1] || null;
  } catch {
    return null;
  }
}

export async function scanCommand(positional, flags) {
  const target = path.resolve(positional[0] || '.');
  if (!fs.existsSync(target)) throw new Error(`Not found: ${target}`);

  const isDir = fs.lstatSync(target).isDirectory();
  const clamscan = flags.noClamav ? null : findClamscan();
  const staging = clamscan ? makeQuarantineDir('scan') : null;
  try {
    const source = new FsSource(target, { includeDeps: flags.includeDeps });
    const result = await scanSource(source, {
      mode: 'scan', offline: flags.offline, clamscan, stagingDir: staging && path.join(staging, 'av.noindex'),
    });
    if (isDir) {
      result.findings.push(...checkGitDir(target));
      result.findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
    }
    if (source.skipped.length) {
      result.notes.push(`Skipped ${source.skipped.length} dependency/build folder(s) (${source.skipped.slice(0, 3).join(', ')}${source.skipped.length > 3 ? ', …' : ''}). Use --include-deps to scan them.`);
    }
    if (!clamscan && !flags.noClamav) result.notes.push('ClamAV not installed — antivirus signatures were not checked (optional: brew install clamav)');

    const report = { target, ...result };
    const { verdict } = summarize(result.findings);
    if (flags.json) console.log(jsonReport(report));
    else printReport(report);

    if (verdict === 'blocked' && !flags.json) {
      printRemovalSteps({ findings: result.findings, remoteUrl: isDir ? originUrl(target) : null, mode: 'scan' });
      if (flags.delete) {
        const answer = await ask(color.redBold(`\n  Type DELETE to permanently delete ${target}: `));
        if (answer === 'DELETE') {
          forceRemove(target);
          console.log(color.green(`  ✔ Deleted ${target}`));
        } else {
          console.log(color.yellow('  Not deleted.'));
        }
      } else {
        console.log(color.yellow('\n  Do NOT open this folder in an editor or run anything in it.'));
        console.log(color.gray(`  To delete it: repo-shield scan "${target}" --delete`));
      }
    }
    return verdict === 'blocked' ? 2 : verdict === 'warning' ? 3 : 0;
  } finally {
    if (staging) forceRemove(staging);
  }
}
