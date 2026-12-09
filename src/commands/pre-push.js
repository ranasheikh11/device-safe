/**
 * pre-push — called by the git pre-push hook. Scans EVERY file version in the commits being
 * pushed (not just the final state), so a secret added and later deleted is still caught.
 * Blocks the push on critical/high findings (leaked keys, malware, keystores, .env files).
 */

import { runGit } from '../git.js';
import { GitBlobListSource } from '../sources.js';
import { scanSource } from '../scanner.js';
import { printReport, summarize } from '../report.js';
import { color } from '../util.js';

const ZERO = /^0+$/;

function readStdin() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) { resolve(''); return; }
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (d) => { data += d; });
    process.stdin.on('end', () => resolve(data));
  });
}

async function exists(sha) {
  try { await runGit(['cat-file', '-e', `${sha}^{commit}`]); return true; } catch { return false; }
}

function parseDiffTree(buf, commit, blobs) {
  const parts = buf.toString('utf8').split('\0');
  for (let i = 0; i < parts.length; i++) {
    const meta = parts[i];
    if (!meta.startsWith(':')) continue;
    const [, newMode, , newSha, status] = meta.slice(1).split(' ');
    const isRenameOrCopy = /^[RC]/.test(status);
    const file = isRenameOrCopy ? parts[i + 2] : parts[i + 1];
    i += isRenameOrCopy ? 2 : 1;
    if (!file || ZERO.test(newSha) || status.startsWith('D')) continue;
    if (!blobs.has(newSha)) blobs.set(newSha, { path: file, sha: newSha, mode: newMode, commit });
  }
}

export async function prePushCommand(positional, flags) {
  const [remoteName = 'origin'] = positional;
  const input = await readStdin();
  const blobs = new Map();

  for (const line of input.split(/\r?\n/)) {
    const [, localSha, , remoteSha] = line.trim().split(/\s+/);
    if (!localSha || ZERO.test(localSha)) continue; // branch deletion
    const range = !ZERO.test(remoteSha || '0') && await exists(remoteSha)
      ? [`${remoteSha}..${localSha}`]
      : [localSha, '--not', `--remotes=${remoteName}`];
    const commits = (await runGit(['rev-list', '--max-count=2000', ...range])).toString().split('\n').filter(Boolean);
    for (const commit of commits) {
      const out = await runGit(['diff-tree', '-r', '--root', '--no-commit-id', '-z', '--diff-filter=ACMRT', commit]);
      parseDiffTree(out, commit, blobs);
    }
  }

  if (blobs.size === 0) return 0;
  const result = await scanSource(new GitBlobListSource([...blobs.values()], process.cwd()), { mode: 'push', offline: flags.offline });
  const { verdict } = summarize(result.findings);
  if (verdict === 'clean') {
    console.error(color.green(`  🛡  repo-shield: ${blobs.size} changed file(s) scanned — clean`));
    return 0;
  }

  // Report on stderr-like output (git shows hook output to the user)
  printReport({ target: `push to ${remoteName}`, ...result });
  if (verdict === 'blocked') {
    console.log(color.redBold('\n  ✖ Push BLOCKED by repo-shield.'));
    console.log('  How to fix:');
    console.log('   1. Remove the file/secret, then rewrite the commit that added it');
    console.log('      (e.g. `git reset --soft origin/<branch>` and commit again, or `git commit --amend`).');
    console.log('   2. Add secret files to .gitignore.');
    console.log('   3. If a real key was ever pushed anywhere, REVOKE/ROTATE it — deleting is not enough.');
    console.log(color.gray('   (Emergency bypass, not recommended: git push --no-verify)\n'));
    return 1;
  }
  console.log(color.yellow('  ⚠ Push allowed with warnings — please review them.\n'));
  return 0;
}
