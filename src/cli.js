/**
 * cli.js — argument parsing (no dependencies).
 */

import { VERSION, color } from './util.js';

const HELP = `
  🛡  repo-shield ${VERSION} — scan Git repositories for malware BEFORE they touch your machine

  Usage
    repo-shield clone <url> [folder]   Download to quarantine, scan, then check out only if safe
    repo-shield scan  [path]           Scan a folder/file already on disk (e.g. extracted ZIP)
    repo-shield setup                  Scan every push + make \`git clone\` safe automatically
    repo-shield status                 Show whether protection is active
    repo-shield teardown               Undo setup

  Clone options (same as git clone)
    -b, --branch <name>     Branch or tag to check out
        --depth <n>         Shallow clone
        --single-branch     Fetch only one branch

  Options
    -y, --yes               Accept medium-severity warnings without asking
        --force             Allow checkout despite DANGEROUS findings (asks you to type a confirmation)
        --offline           Skip online malware-database and Gradle checksum lookups
        --no-clamav         Do not use ClamAV even if installed
        --json              Machine-readable output
        --delete            (scan) Offer to delete the folder if it is dangerous
        --include-deps      (scan) Also scan node_modules, Pods, .gradle, …
        --allow-local       Allow cloning from a local path
        --allow-insecure    Allow http:// and git:// URLs
    -h, --help  |  -v, --version

  Exit codes: 0 clean/cloned · 1 error · 2 dangerous (blocked) · 3 warnings not accepted
`;

const BOOL = {
  '-y': 'yes', '--yes': 'yes', '--force': 'force', '--offline': 'offline', '--no-clamav': 'noClamav',
  '--json': 'json', '--delete': 'delete', '--include-deps': 'includeDeps', '--allow-local': 'allowLocal',
  '--allow-insecure': 'allowInsecure', '--single-branch': 'singleBranch', '--hooks': 'hooks', '--shell': 'shell',
  '-q': 'quiet', '--quiet': 'quiet', '--no-recurse-submodules': 'noop', '--progress': 'noop',
};
const VALUE = { '-b': 'branch', '--branch': 'branch', '--depth': 'depth' };
const REFUSED = {
  '--recursive': 'Submodules are not scanned; clone without them and scan each submodule separately.',
  '--recurse-submodules': 'Submodules are not scanned; clone without them and scan each submodule separately.',
  '--template': 'Custom templates can install hooks; not allowed.',
  '-u': 'Custom upload-pack commands are not allowed.',
  '--upload-pack': 'Custom upload-pack commands are not allowed.',
  '--config': 'Custom git config during clone is not allowed.',
  '-c': 'Custom git config during clone is not allowed.',
};

export function parseArgs(argv) {
  const flags = {};
  const positional = [];
  let command = null;
  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    let inline;
    if (arg.startsWith('--') && arg.includes('=')) [arg, inline] = [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)];
    if (arg === '--') { positional.push(...argv.slice(i + 1)); break; }
    if (arg === '-h' || arg === '--help') { flags.help = true; continue; }
    if (arg === '-v' || arg === '--version') { flags.version = true; continue; }
    if (REFUSED[arg]) throw new Error(`${arg} is not supported: ${REFUSED[arg]}`);
    if (BOOL[arg]) { flags[BOOL[arg]] = true; continue; }
    if (VALUE[arg]) {
      const value = inline ?? argv[++i];
      if (value === undefined || value.startsWith('-')) throw new Error(`${arg} needs a value`);
      flags[VALUE[arg]] = value;
      continue;
    }
    if (arg.startsWith('-') && arg !== '-') {
      throw new Error(`Unknown option ${arg}. (To bypass repo-shield for a plain git command use: REPO_SHIELD_BYPASS=1 git …)`);
    }
    if (!command) command = arg;
    else positional.push(arg);
  }
  if (flags.depth && !/^[1-9]\d{0,6}$/.test(flags.depth)) throw new Error('--depth must be a positive number');
  return { command, positional, flags };
}

export async function main(argv) {
  let parsed;
  try {
    parsed = parseArgs(argv);
  } catch (error) {
    console.error(color.red(`  ✖ ${error.message}`));
    return 1;
  }
  const { command, positional, flags } = parsed;
  if (flags.version) { console.log(VERSION); return 0; }
  if (flags.help || !command || command === 'help') { console.log(HELP); return 0; }

  try {
    switch (command) {
      case 'clone': return await (await import('./commands/clone.js')).cloneCommand(positional, flags);
      case 'scan': return await (await import('./commands/scan.js')).scanCommand(positional, flags);
      case 'pre-push': return await (await import('./commands/pre-push.js')).prePushCommand(positional, flags);
      case 'setup': return await (await import('./commands/setup.js')).setupCommand(positional, flags);
      case 'status': return await (await import('./commands/setup.js')).statusCommand(positional, flags);
      case 'teardown': return await (await import('./commands/setup.js')).teardownCommand(positional, flags);
      default:
        console.error(color.red(`  ✖ Unknown command "${command}"`));
        console.log(HELP);
        return 1;
    }
  } catch (error) {
    console.error(color.red(`  ✖ ${error.message}`));
    return 1;
  }
}
