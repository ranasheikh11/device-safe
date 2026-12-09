# 🛡 repo-shield

**Scan a Git repository for malware, backdoors and leaked secrets _before_ a single file lands on your Mac, Windows or Linux machine.**

```bash
repo-shield clone https://github.com/someone/project
```

- Downloads the repo into a **private quarantine** as raw git objects. **Nothing is checked out**, nothing is executed.
- Scans every file **straight from git's object database**.
- **Clean** → checks out exactly the commit that was scanned.
  **Dangerous** → deletes the quarantine, writes nothing to your folder, and prints the exact files/lines (with GitHub links) so you can remove them from the browser.
- Optional `setup` makes plain `git clone` do this automatically and scans **every `git push`** for secrets and malware.

> **Zero dependencies.** repo-shield uses only Node.js built-ins — no `node_modules`, no install scripts — so the tool itself cannot pull in a compromised package. Every line is in `src/` for you to read.

---

## Install

Requirements: **Node.js 18.17+** and **Git**.

```bash
# from GitHub (pin to a release tag for reproducibility)
npm install -g github:ranasheikh11/repo-shield#v1.0.0

# then (recommended) turn on automatic protection
repo-shield setup
```

Open a **new terminal** afterwards.

<details>
<summary>Without npm</summary>

Download the release ZIP from GitHub, extract it, and run `node bin/repo-shield.js …`.
</details>

## Usage

| Command | What it does |
|---|---|
| `repo-shield clone <url> [folder]` | Quarantine → scan → check out only if safe. Supports `-b/--branch`, `--depth`, `--single-branch`. |
| `repo-shield scan [path]` | Scan a folder/file already on disk (e.g. an extracted ZIP). Add `--delete` to remove it if dangerous. |
| `repo-shield setup` | Global pre-push scanning + `git clone` interception (zsh, bash, Git Bash, PowerShell). |
| `repo-shield teardown` | Undo `setup` completely. |

Options: `--yes` (accept medium warnings), `--force` (check out despite danger — requires typing a confirmation), `--offline`, `--no-clamav`, `--json`, `--include-deps`, `--allow-local`, `--allow-insecure`.

Exit codes: `0` clean · `1` error · `2` dangerous/blocked · `3` warnings not accepted.

Bypass the shell integration for one command: `REPO_SHIELD_BYPASS=1 git clone …` (PowerShell: `$env:REPO_SHIELD_BYPASS=1`).

## What it detects

**Things that run automatically** (the #1 way repos infect developers):
- npm `preinstall`/`install`/`postinstall`/`prepare` scripts, `.npmrc` `script-shell`/`node-options`, `yarnPath`
- VS Code tasks with `"runOn": "folderOpen"` (used in fake job-interview repos), executable-path settings
- devcontainer `initializeCommand` (runs on the host), `.envrc`, husky hooks
- `setup.py` install hooks, Gradle `exec`/downloads, **non-official Gradle distribution URLs**
- **`gradle-wrapper.jar` verified against Gradle's official checksums** (Flutter/Android builds run it)
- `.gitmodules` injection (`-`/`ext::` URLs, `update = !cmd`, path escapes)
- A shipped `.git/config` with `core.fsmonitor`, filters, hooks, aliases… and active `.git/hooks` (in `scan`)

**Malicious code patterns**: download-and-execute (PowerShell `IEX`, `certutil`, `mshta`, `curl | sh`…), reverse shells, crypto miners, Keychain/browser-password/Discord-token/crypto-wallet theft, macOS fake password prompts, Gatekeeper/Defender tampering, LaunchAgents/Run-key persistence, `eval(atob(…))`-style obfuscation, `_0x…` obfuscator output, **code hidden after hundreds of spaces**, **Trojan Source** bidi characters, exfiltration endpoints (Discord/Telegram webhooks, ngrok, paste sites) combined with sensitive-data access.

**Dangerous files**: real executables detected by **magic bytes** (Mach-O, ELF, PE — even when renamed to `.png`), `.lnk`, `.scr`, `.hta`, macro Office files, password-protected ZIPs, double extensions (`invoice.pdf.exe`), symlinks escaping the repo or into `.git`, `.git` path tricks, case collisions, reserved Windows names.

**Known-malware dependencies**: lockfiles (npm, yarn, pnpm, pub/Flutter, PyPI, Cargo, Go) are checked against [osv.dev](https://osv.dev)'s OpenSSF malicious-packages feed (`MAL-…` IDs). Only package names + versions are sent; use `--offline` to skip.

**Antivirus (optional)**: if [ClamAV](https://www.clamav.net) is installed (`brew install clamav && freshclam`), every file is also scanned with its virus signatures.

**On `git push`** (after `setup`): every file version in the outgoing commits is checked for private keys, AWS/GitHub/Stripe/OpenAI/Anthropic/Slack tokens, Google service-account keys, `.env`, Android `key.properties` / `.jks` keystores, Apple signing keys — plus the malware rules above.

## Severity

| Level | Effect |
|---|---|
| **critical / high** | Clone **blocked**, push **blocked** |
| **medium** | Clone asks you to confirm (`--yes` to accept) · push allowed with warning |
| low / info | Shown only |

## How the clone stays safe

```
git clone --bare --no-recurse-submodules   ← into ~/.repo-shield/quarantine.noindex/<random> (owner-only)
   -c core.hooksPath=<empty dir>           ← no hooks can run
   -c core.fsmonitor=false                 ← no fsmonitor command
   -c protocol.ext.allow=never             ← no ext:: transport tricks
   -c transfer.fsckObjects=true            ← malformed objects rejected
   -c core.protectNTFS/protectHFS=true     ← .git spoofing rejected
   GIT_LFS_SKIP_SMUDGE=1                   ← no unscanned LFS downloads
scan: git ls-tree + git cat-file --batch   ← bytes are read, never executed
clean? → git clone <quarantine> <folder>   ← same commit, verified by hash
always → quarantine deleted
```

## ⚠ Honest limits — read this

No scanner can promise 100 % protection. repo-shield is a strong **extra layer**, not a replacement for good habits:

- Detection is **static**: brand-new or heavily disguised malware can evade patterns. ClamAV + the OSV feed add signature coverage but still only catch *known* threats.
- Only the **checked-out commit** is scanned. Other branches and future `git pull`s are not — run `repo-shield scan .` after switching/pulling.
- **Submodules** and **Git LFS** files are not downloaded or scanned (you are told when they exist).
- Dependencies are only checked if a **lockfile** is committed. `npm install` / `pub get` still download code — prefer `npm install --ignore-scripts` for unfamiliar projects.
- It protects the clone/push step. It cannot protect you from running a binary, installer or script you download elsewhere.
- Projects that set their own `core.hooksPath` (e.g. husky) bypass the global pre-push hook; run `repo-shield scan` there.

Keep your OS updated, keep **macOS XProtect / Windows Defender** on, and never run code from a stranger's repo (especially "take-home tests") without reading it.

## Development

```bash
npm test            # node:test, no dependencies
node bin/repo-shield.js scan .   # repo-shield must scan itself as clean
```

Rule authors: write literal keywords with a one-letter character class (`xm[r]ig`) so `src/rules.js` never matches itself.

## License

MIT © ranasheikh11
