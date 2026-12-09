/**
 * clone — download into a private quarantine as a BARE repo (no files are checked out),
 * scan every file straight from git's object database, and only then check out.
 * If anything dangerous is found, the quarantine is deleted and nothing reaches your project folder.
 */

import fs from 'node:fs';
import path from 'node:path';
import { runGit, hardenedConfig } from '../git.js';
import { GitTreeSource } from '../sources.js';
import { scanSource } from '../scanner.js';
import { findClamscan } from '../clamav.js';
import { printReport, printRemovalSteps, jsonReport, summarize } from '../report.js';
import { makeQuarantineDir, forceRemove, ask, color } from '../util.js';

export function validateUrl(url, flags = {}) {
  if (!url) throw new Error('Missing repository URL. Usage: repo-shield clone <url> [folder]');
  if (url.startsWith('-')) throw new Error('Repository URL must not start with "-"');
  if (/[\s\0]/.test(url)) throw new Error('Repository URL must not contain spaces or control characters');
  if (/^ext::/i.test(url) || (/^[a-z0-9+.-]+::/i.test(url))) throw new Error('git transport-helper URLs (xxx::) are not allowed');
  if (/^https:\/\//i.test(url)) return 'https';
  if (/^ssh:\/\//i.test(url) || /^[\w.-]+@[\w.-]+:[^/]/.test(url)) return 'ssh';
  if (/^(?:http|git):\/\//i.test(url)) {
    if (!flags.allowInsecure) throw new Error('Unencrypted http:// or git:// URLs can be tampered with in transit. Use https:// (or pass --allow-insecure).');
    return 'insecure';
  }
  if (/^file:\/\//i.test(url) || fs.existsSync(url)) {
    if (!flags.allowLocal) throw new Error('Local paths are disabled by default (pass --allow-local).');
    return 'local';
  }
  throw new Error(`Unsupported repository URL: ${url}`);
}

export function folderNameFromUrl(url) {
  const last = url.replace(/[\\/]+$/, '').split(/[\\/:]/).pop() || '';
  const name = last.replace(/\.git$/i, '').replace(/[^\w.-]/g, '-');
  if (!name || name === '.' || name === '..' || name.startsWith('-')) throw new Error('Could not derive a folder name from the URL; pass one explicitly.');
  return name;
}

export async function cloneCommand(positional, flags) {
  const [url, dir] = positional;
  validateUrl(url, flags);
  const dest = path.resolve(dir || folderNameFromUrl(url));
  if (fs.existsSync(dest) && fs.readdirSync(dest).length > 0) {
    throw new Error(`Destination already exists and is not empty: ${dest}`);
  }

  const quarantine = makeQuarantineDir('clone');
  const bare = path.join(quarantine, 'repo.git');
  const onSignal = () => { forceRemove(quarantine); process.exit(130); };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  try {
    if (!flags.json) {
      console.log(color.bold('\n  🛡  repo-shield safe clone'));
      console.log(color.gray(`     Downloading into quarantine (nothing is checked out yet)…\n`));
    }
    const cloneArgs = ['clone', '--bare', '--no-recurse-submodules'];
    if (flags.branch) cloneArgs.push('--branch', flags.branch);
    if (flags.depth) cloneArgs.push('--depth', String(flags.depth));
    if (flags.singleBranch) cloneArgs.push('--single-branch');
    if (flags.json) cloneArgs.push('--quiet');
    await runGit([...hardenedConfig(), ...cloneArgs, '--', url, bare], { interactive: !flags.json });

    const commit = (await runGit(['--git-dir', bare, 'rev-parse', 'HEAD^{commit}'])).toString().trim();
    const clamscan = flags.noClamav ? null : findClamscan();
    if (!flags.json) console.log(color.gray(`\n     Scanning ${commit.slice(0, 12)}${clamscan ? ' (with ClamAV antivirus)' : ''}…`));

    const result = await scanSource(new GitTreeSource(bare, 'HEAD'), {
      mode: 'clone',
      offline: flags.offline,
      clamscan,
      stagingDir: path.join(quarantine, 'av.noindex'),
    });
    if (!clamscan && !flags.noClamav) result.notes.push('ClamAV not installed — antivirus signatures were not checked (optional: brew install clamav)');

    const report = { target: url, ...result, remoteUrl: url, commit };
    const { verdict } = summarize(result.findings);
    if (flags.json) console.log(jsonReport(report));
    else printReport(report);

    if (verdict === 'blocked') {
      if (!flags.force) {
        if (!flags.json) {
          printRemovalSteps({ findings: result.findings, remoteUrl: url, commit, mode: 'clone' });
          console.log(color.redBold('\n  ✖ Clone BLOCKED. Nothing was written to ' + dest + '\n'));
        }
        return 2;
      }
      const answer = await ask(color.redBold('\n  Type exactly "I ACCEPT THE RISK" to check out anyway: '));
      if (answer !== 'I ACCEPT THE RISK') {
        console.log(color.green('  Cancelled — nothing was checked out.'));
        return 2;
      }
    } else if (verdict === 'warning' && !flags.yes) {
      const answer = await ask(color.yellow('\n  Review the warnings above. Check out the code? [y/N] '));
      if (answer === null) {
        if (!flags.json) console.log(color.yellow('  Non-interactive session: re-run with --yes to accept warnings. Nothing was checked out.'));
        return 3;
      }
      if (!/^y(es)?$/i.test(answer)) {
        console.log(color.green('  Cancelled — nothing was checked out.'));
        return 3;
      }
    }

    // ── Check out exactly the commit that was scanned ──
    const checkoutArgs = ['clone', '--no-hardlinks', '--no-recurse-submodules', '--quiet'];
    if (flags.branch) checkoutArgs.push('--branch', flags.branch);
    await runGit([...hardenedConfig(), '-c', 'protocol.file.allow=always', ...checkoutArgs, '--', bare, dest]);
    const checkedOut = (await runGit(['-C', dest, 'rev-parse', 'HEAD'])).toString().trim();
    if (checkedOut !== commit) {
      forceRemove(dest);
      throw new Error('Checked-out commit differs from the scanned commit — aborted and removed.');
    }
    await runGit(['-C', dest, 'remote', 'set-url', 'origin', url]);

    if (!flags.json) {
      console.log(color.greenBold(`\n  ✔ Cloned safely into ${dest}`));
      console.log(color.gray('    Only this branch/commit was scanned. Before switching branches or pulling new commits,'));
      console.log(color.gray('    run `repo-shield scan .` again.'));
      if (result.findings.some((f) => f.rule === 'submodule')) {
        console.log(color.yellow('  ⚠ This repo has submodules. Scan each submodule URL with repo-shield before `git submodule update --init`.'));
      }
      console.log(color.gray('    Tip: run `npm install --ignore-scripts` / review build scripts before building unfamiliar projects.\n'));
    }
    return 0;
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    forceRemove(quarantine);
  }
}
