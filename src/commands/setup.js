/**
 * setup / teardown — opt-in integration:
 *   1. Global git hooks: every `git push` is scanned (secrets + malware) first.
 *   2. Shell integration: `git clone …` in zsh/bash/PowerShell goes through `repo-shield clone`.
 * Everything is reversible with `repo-shield teardown`.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runGit } from '../git.js';
import { homeDir, ensurePrivateDir, ask, color, forceRemove } from '../util.js';

const START = '# >>> repo-shield >>>';
const END = '# <<< repo-shield <<<';

const HOOK_NAMES = [
  'applypatch-msg', 'pre-applypatch', 'post-applypatch', 'pre-commit', 'pre-merge-commit',
  'prepare-commit-msg', 'commit-msg', 'post-commit', 'pre-rebase', 'post-checkout', 'post-merge',
  'pre-push', 'pre-receive', 'update', 'proc-receive', 'post-receive', 'post-update',
  'reference-transaction', 'push-to-checkout', 'pre-auto-gc', 'post-rewrite', 'sendemail-validate',
  'fsmonitor-watchman', 'post-index-change',
];

const binPath = () => fileURLToPath(new URL('../../bin/repo-shield.js', import.meta.url));
const slash = (p) => p.split(path.sep).join('/');
const shQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
const psQuote = (s) => `'${String(s).replace(/'/g, "''")}'`;
const hooksDir = () => path.join(homeDir(), 'hooks');

function hookScript() {
  return `#!/bin/sh
# Managed by repo-shield (https://github.com/ranasheikh11/device-safe). Remove with: repo-shield teardown
NODE=${shQuote(slash(process.execPath))}
SHIELD=${shQuote(slash(binPath()))}
hook_name=$(basename "$0")

run_shield() {
  if [ -f "$SHIELD" ] && [ -f "$NODE" ]; then "$NODE" "$SHIELD" "$@"; return $?; fi
  if command -v repo-shield >/dev/null 2>&1; then repo-shield "$@"; return $?; fi
  echo "repo-shield: not found. Reinstall it (npm i -g github:ranasheikh11/device-safe) or run: repo-shield teardown" >&2
  return 1
}

git_dir=$(git rev-parse --git-common-dir 2>/dev/null || git rev-parse --git-dir 2>/dev/null)
local_hook="$git_dir/hooks/$hook_name"

if [ "$hook_name" = "pre-push" ]; then
  input=$(cat)
  if [ -n "$input" ]; then printf '%s\\n' "$input"; fi | run_shield pre-push "$@" || exit 1
  if [ -x "$local_hook" ]; then
    if [ -n "$input" ]; then printf '%s\\n' "$input"; fi | "$local_hook" "$@"
    exit $?
  fi
  exit 0
fi

if [ -x "$local_hook" ]; then exec "$local_hook" "$@"; fi
exit 0
`;
}

function shellBlock() {
  return `${START}
# Routes "git clone" through repo-shield (scan before checkout). Bypass once: REPO_SHIELD_BYPASS=1 git clone …
git() {
  if [ "$1" = "clone" ] && [ -z "\${REPO_SHIELD_BYPASS:-}" ]; then
    shift
    if [ -f ${shQuote(slash(binPath()))} ] && [ -f ${shQuote(slash(process.execPath))} ]; then
      ${shQuote(slash(process.execPath))} ${shQuote(slash(binPath()))} clone "$@"
    else
      command repo-shield clone "$@"
    fi
  else
    command git "$@"
  fi
}
${END}`;
}

function powershellBlock() {
  return `${START}
# Routes "git clone" through repo-shield (scan before checkout). Bypass once: $env:REPO_SHIELD_BYPASS=1
function git {
  if ($args.Count -gt 0 -and $args[0] -eq 'clone' -and -not $env:REPO_SHIELD_BYPASS) {
    $rest = @($args | Select-Object -Skip 1)
    if (Test-Path -LiteralPath ${psQuote(binPath())}) { & ${psQuote(process.execPath)} ${psQuote(binPath())} clone @rest }
    else { repo-shield clone @rest }
  } else {
    $realGit = Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1
    & $realGit.Source @args
  }
}
${END}`;
}

function replaceBlock(file, block) {
  const existing = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  const escaped = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`\\r?\\n?${escaped(START)}[\\s\\S]*?${escaped(END)}\\r?\\n?`, 'g');
  const cleaned = existing.replace(re, '\n').replace(/\n{3,}$/, '\n');
  const next = block ? `${cleaned.replace(/\s*$/, '')}\n\n${block}\n` : cleaned;
  if (next !== existing) {
    if (existing) fs.copyFileSync(file, `${file}.repo-shield-backup`);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, next);
    return true;
  }
  return false;
}

function shellProfiles() {
  const home = os.homedir();
  const files = [];
  if (process.platform === 'win32') {
    const docs = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '[Environment]::GetFolderPath("MyDocuments")'], { encoding: 'utf8', windowsHide: true }).stdout?.trim()
      || path.join(home, 'Documents');
    files.push({ file: path.join(docs, 'WindowsPowerShell', 'Microsoft.PowerShell_profile.ps1'), kind: 'ps' });
    files.push({ file: path.join(docs, 'PowerShell', 'Microsoft.PowerShell_profile.ps1'), kind: 'ps' });
    files.push({ file: path.join(home, '.bashrc'), kind: 'sh' }); // Git Bash
  } else {
    const shell = path.basename(process.env.SHELL || '');
    const zshrc = path.join(home, '.zshrc');
    const bashrc = path.join(home, process.platform === 'darwin' ? '.bash_profile' : '.bashrc');
    if (shell === 'zsh' || process.platform === 'darwin' || fs.existsSync(zshrc)) files.push({ file: zshrc, kind: 'sh' });
    if (shell === 'bash' || fs.existsSync(bashrc)) files.push({ file: bashrc, kind: 'sh' });
  }
  return files;
}

async function currentGlobalHooksPath() {
  try { return (await runGit(['config', '--global', '--get', 'core.hooksPath'])).toString().trim(); } catch { return ''; }
}

async function confirm(question, flags) {
  if (flags.yes) return true;
  const answer = await ask(question);
  return answer !== null && /^y(es)?$/i.test(answer);
}

export async function setupCommand(positional, flags) {
  const both = !flags.hooks && !flags.shell;
  console.log(color.bold('\n  🛡  repo-shield setup\n'));

  if (flags.hooks || both) {
    if (await confirm('  Install a global git pre-push hook (scans every push for secrets & malware)? [y/N] ', flags)) {
      const dir = hooksDir();
      const existing = await currentGlobalHooksPath();
      if (existing && path.resolve(existing.replace(/^~(?=$|[\\/])/, os.homedir())) !== path.resolve(dir)) {
        console.log(color.yellow(`  ⚠ git already uses a global hooks folder (${existing}). Skipping hooks to avoid breaking it.`));
      } else {
        ensurePrivateDir(dir);
        const script = hookScript();
        for (const name of HOOK_NAMES) {
          const file = path.join(dir, name);
          fs.writeFileSync(file, script, { mode: 0o755 });
          fs.chmodSync(file, 0o755);
        }
        await runGit(['config', '--global', 'core.hooksPath', slash(dir)]);
        console.log(color.green(`  ✔ Global hooks installed (${dir}). Repo-local hooks still run after the scan.`));
        console.log(color.gray('    Note: projects that set their own core.hooksPath (e.g. husky) skip global hooks — run `repo-shield scan` there.'));
      }
    }
  }

  if (flags.shell || both) {
    if (await confirm('  Make `git clone` scan repositories automatically (shell integration)? [y/N] ', flags)) {
      for (const { file, kind } of shellProfiles()) {
        replaceBlock(file, kind === 'ps' ? powershellBlock() : shellBlock());
        console.log(color.green(`  ✔ Updated ${file}`));
      }
      if (process.platform === 'win32') {
        console.log(color.gray('    PowerShell must be allowed to load your profile. If `git clone` is not intercepted, run once:'));
        console.log(color.gray('      Set-ExecutionPolicy -Scope CurrentUser RemoteSigned'));
      }
      console.log(color.yellow('  ↻ Open a NEW terminal window for this to take effect.'));
    }
  }
  console.log('');
  return 0;
}

export async function teardownCommand() {
  const dir = hooksDir();
  const existing = await currentGlobalHooksPath();
  if (existing && path.resolve(existing) === path.resolve(dir)) {
    await runGit(['config', '--global', '--unset', 'core.hooksPath']);
    console.log(color.green('  ✔ Removed global hooks setting'));
  }
  forceRemove(dir);
  for (const { file } of shellProfiles()) {
    if (fs.existsSync(file) && replaceBlock(file, null)) console.log(color.green(`  ✔ Cleaned ${file}`));
  }
  console.log(color.gray('  repo-shield integration removed. Open a new terminal.'));
  return 0;
}

export async function statusCommand() {
  const { findClamscan } = await import('../clamav.js');
  const { VERSION } = await import('../util.js');
  const ok = (t) => console.log(color.green(`  ✔ ${t}`));
  const no = (t, fix) => console.log(color.yellow(`  ✖ ${t}`) + (fix ? color.gray(`  → ${fix}`) : ''));
  console.log(color.bold(`\n  🛡  repo-shield ${VERSION} status\n`));

  let gitVersion = '';
  try { gitVersion = (await runGit(['--version'])).toString().trim(); } catch {}
  gitVersion ? ok(gitVersion) : no('git not found', 'install Git first');
  ok(`Node.js ${process.versions.node}`);

  const hooks = await currentGlobalHooksPath();
  if (hooks && path.resolve(hooks) === path.resolve(hooksDir()) && fs.existsSync(path.join(hooksDir(), 'pre-push'))) {
    ok('Push protection ACTIVE (every git push is scanned)');
  } else no('Push protection not active', 'repo-shield setup');

  const profiles = shellProfiles().filter(({ file }) => fs.existsSync(file) && fs.readFileSync(file, 'utf8').includes(START));
  if (profiles.length) ok(`Clone protection ACTIVE in: ${profiles.map((p) => p.file).join(', ')}`);
  else no('Clone protection not active (plain git clone is not scanned)', 'repo-shield setup');
  if (profiles.length && !process.env.REPO_SHIELD_SHELL_CHECK) {
    console.log(color.gray('    (open a NEW terminal after setup for it to take effect)'));
  }

  const clam = findClamscan();
  clam ? ok(`ClamAV antivirus found (${clam})`) : no('ClamAV antivirus not installed (optional)', process.platform === 'darwin' ? 'brew install clamav && freshclam' : 'https://www.clamav.net/downloads');
  console.log('');
  return 0;
}
