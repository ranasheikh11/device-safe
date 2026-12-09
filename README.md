# 🛡 device-safe (`repo-shield`)

**Protect your Mac, Windows or Linux computer from malicious GitHub repositories.**
Every repository is downloaded into a locked quarantine and scanned for malware, backdoors and hidden auto-run tricks **before a single file reaches your computer**. Every `git push` is checked so you never leak passwords or keys.

> 🇧🇩 **বাংলা গাইড নিচে আছে** → [বাংলায় পড়ুন](#-বাংলা-গাইড)

```
$ git clone https://github.com/someone/project

  🛡  repo-shield safe clone
     Downloading into quarantine (nothing is checked out yet)…
     Scanning 9e27506…

  CRITICAL (1)
  ✖ VS Code task runs AUTOMATICALLY when the folder is opened
     📄 .vscode/tasks.json:7
     🔗 https://github.com/someone/project/blob/9e27506/.vscode/tasks.json#L7

  ✖ Clone BLOCKED. Nothing was written to your computer.
```

---

## Contents

1. [Install (5 minutes)](#1-install-5-minutes)
2. [Turn protection ON](#2-turn-protection-on)
3. [Check that you are protected](#3-check-that-you-are-protected)
4. [Everyday use](#4-everyday-use)
5. [When something is found](#5-when-something-is-found)
6. [Update / turn off / uninstall](#6-update--turn-off--uninstall)
7. [What it detects](#7-what-it-detects)
8. [Honest limits](#8-honest-limits--read-this)
9. [FAQ](#9-faq)

---

## 1. Install (5 minutes)

You need **Git** and **Node.js 18 or newer**. Nothing else.

### 🍎 macOS

1. Open **Terminal** (press `⌘ Space`, type *Terminal*, press Enter).
2. Install Git (Apple's official tools). A window appears, click **Install**:
   ```bash
   xcode-select --install
   ```
3. Install Node.js: download the **LTS** installer from <https://nodejs.org> and open it.
4. Install device-safe:
   ```bash
   npm install -g github:ranasheikh11/device-safe#v1.0.0
   ```
   If you see `EACCES: permission denied`, run the same line with `sudo ` in front and type your Mac password.

### 🪟 Windows

1. Install **Git for Windows** from <https://git-scm.com/download/win> (keep the default options).
2. Install **Node.js LTS** from <https://nodejs.org>.
3. Open **PowerShell** (Start menu → type *PowerShell*) and run:
   ```powershell
   npm install -g github:ranasheikh11/device-safe#v1.0.0
   ```

### 🐧 Linux (Ubuntu/Debian)

```bash
sudo apt update && sudo apt install -y git nodejs npm
sudo npm install -g github:ranasheikh11/device-safe#v1.0.0
```

> **Is installing this safe?** device-safe has **zero dependencies** and **no install scripts**. `npm install` only copies the files in this repository. You can read every line in [`src/`](src/) before installing.

---

## 2. Turn protection ON

Run **once**:

```bash
repo-shield setup
```

Answer **y** to both questions:

| Question | What it enables |
|---|---|
| *Install a global git pre-push hook?* | **Push protection.** Every `git push` is scanned. Leaked passwords, API keys, `.env` files, signing keys and malware are **blocked**. |
| *Make `git clone` scan repositories automatically?* | **Clone protection.** Your normal `git clone` command now goes through the quarantine scan first. |

Then **close the terminal and open a new one**.

🪟 **Windows only:** if `git clone` is not being scanned in PowerShell, allow your profile to load (one time):
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

---

## 3. Check that you are protected

```bash
repo-shield status
```

```
  ✔ git version 2.50.1
  ✔ Node.js 22.11.0
  ✔ Push protection ACTIVE (every git push is scanned)
  ✔ Clone protection ACTIVE in: ~/.zshrc
  ✖ ClamAV antivirus not installed (optional)  → brew install clamav && freshclam
```

**Optional extra layer: ClamAV antivirus.** When installed, every file is also checked against known virus signatures.

| OS | Command |
|---|---|
| macOS | `brew install clamav && freshclam` |
| Ubuntu | `sudo apt install -y clamav && sudo freshclam` |
| Windows | Installer from <https://www.clamav.net/downloads> |

---

## 4. Everyday use

You keep working exactly as before.

| You do | device-safe does |
|---|---|
| `git clone <url>` | Quarantine → scan → checks out only if safe |
| `git push` | Scans every file in the commits you are pushing |
| Download a ZIP from the internet | Run `repo-shield scan <folder>` **before** opening it in VS Code |
| Switch branch / `git pull` on an unfamiliar project | Run `repo-shield scan .` again |

**Results:**

| Result | Meaning | What happens |
|---|---|---|
| ✔ **CLEAN** | Nothing suspicious | Code is checked out |
| ⚠ **NEEDS REVIEW** | Something that *can* run code (e.g. an npm `postinstall` script) | You are asked **y/N**, default is No |
| ✖ **DANGEROUS** | Malware pattern / auto-run trick / leaked secret | **Blocked.** Nothing is written to your computer |

**Useful commands**

```bash
repo-shield clone <url> [folder]     # same as git clone, with scanning
repo-shield clone <url> --depth 1    # shallow clone (also -b <branch>, --single-branch)
repo-shield scan <folder>            # scan a folder already on disk (e.g. extracted ZIP)
repo-shield scan <folder> --delete   # …and offer to delete it if dangerous
repo-shield status                   # is protection active?
repo-shield --help                   # all options
```

Skip scanning for one trusted command (not recommended):
```bash
REPO_SHIELD_BYPASS=1 git clone <url>          # macOS / Linux
$env:REPO_SHIELD_BYPASS=1; git clone <url>    # Windows PowerShell
```

---

## 5. When something is found

### A clone was blocked

1. **Relax.** Nothing was written to your computer and the quarantine has been deleted.
2. The report lists each dangerous **file and line** with a **GitHub link**. Opening the link in a browser is safe.
3. **If it is your repository:**
   - On GitHub, open the file, then use **⋯ → Delete file**, or the ✏️ pencil to remove the bad lines. Click **Commit changes**.
   - Someone had write access to your repo. **Change your GitHub password**, turn on **2-factor authentication**, and remove unknown **Collaborators / Deploy keys / Tokens** (repo **Settings**). Also check **`.github/workflows`**.
   - Run `git clone` again. It must say **CLEAN**.
4. **If it is someone else's repository:** don't use it. Report it on GitHub via **⋯ → Report repository**. Be extra careful with "take-home coding tests" from recruiters you don't know, because this is a common attack.

### A push was blocked

```
✖ AWS access key          📄 config.js:12
✖ Android signing config (key.properties) is being pushed
✖ Push BLOCKED by repo-shield.
```

1. Remove the secret from the file, or stop tracking it: `git rm --cached key.properties`.
2. Add it to `.gitignore`.
3. Rewrite the commit that contained it: `git commit --amend`, or `git reset --soft origin/main` and commit again.
4. **If the key was ever pushed anywhere before, revoke/rotate it.** Deleting is not enough.
5. Push again.

Emergency bypass (not recommended): `git push --no-verify`.

---

## 6. Update / turn off / uninstall

```bash
# Update to a newer release
npm install -g github:ranasheikh11/device-safe#v1.0.0      # use the newest tag

# Turn protection OFF (restores your shell and git settings)
repo-shield teardown

# Uninstall completely
repo-shield teardown
npm uninstall -g device-safe
```

---

## 7. What it detects

**Things that run automatically** (the most common way repos infect developers):
- npm `preinstall`/`install`/`postinstall`/`prepare` scripts, `.npmrc` `script-shell`/`node-options`, `yarnPath`
- VS Code tasks with `"runOn": "folderOpen"` (used in fake job-interview repos) and executable-path settings
- devcontainer `initializeCommand` (runs on your host), `.envrc`, husky hooks
- `setup.py` install hooks, Gradle `exec`/downloads, **non-official Gradle distribution URLs**
- **`gradle-wrapper.jar` verified against Gradle's official checksums** (Flutter/Android builds run it)
- `.gitmodules` injection, and a poisoned `.git/config` or active `.git/hooks` inside downloaded folders

**Malicious code**: download-and-execute (PowerShell `IEX`, `certutil`, `mshta`, `curl | sh`), reverse shells, crypto miners, theft of Keychain / browser passwords / Discord tokens / crypto wallets, fake macOS password prompts, Gatekeeper/Defender tampering, LaunchAgent/Run-key persistence, `eval(atob(…))` obfuscation, code **hidden after hundreds of spaces**, **Trojan Source** Unicode tricks, data sent to Discord/Telegram webhooks or ngrok.

**Dangerous files**: real executables detected by their **bytes** (Mach-O, ELF, PE, even when renamed to `.png`), `.lnk`, `.scr`, `.hta`, macro Office documents, password-protected ZIPs, `invoice.pdf.exe`-style double extensions, symlinks escaping the repo or into `.git`, `.git` path tricks.

**Known-malware dependencies**: lockfiles (npm, yarn, pnpm, Flutter `pubspec.lock`, PyPI, Cargo, Go) are checked against [osv.dev](https://osv.dev)'s OpenSSF malicious-packages database. Only package names and versions are sent. Use `--offline` to skip.

**On push**: private keys, AWS / GitHub / Stripe / OpenAI / Anthropic / Slack tokens, Google service-account keys, `.env`, Android `key.properties` / `.jks`, Apple `.p8` / `.mobileprovision`.

### How the clone stays safe

```
git clone --bare --no-recurse-submodules     → private ~/.repo-shield/quarantine.noindex/<random>
  -c core.hooksPath=<empty>                  → no hooks can run
  -c core.fsmonitor=false                    → no fsmonitor command
  -c protocol.ext.allow=never                → no ext:: transport tricks
  -c transfer.fsckObjects=true               → malformed objects rejected
  -c core.protectNTFS/protectHFS=true        → .git spoofing rejected
  GIT_LFS_SKIP_SMUDGE=1                      → no unscanned LFS downloads
scan: git ls-tree + git cat-file --batch     → bytes are read, never executed
clean → git clone <quarantine> <folder>      → same commit, verified by hash
always → quarantine deleted
```

Severity: **critical / high** block clone and push · **medium** needs your confirmation on clone (push is allowed with a warning) · low / info are shown only.
Exit codes: `0` clean · `1` error · `2` dangerous · `3` warnings not accepted.

---

## 8. Honest limits — read this

**No scanner can promise 100 % protection.** device-safe is a strong extra layer, not a replacement for care:

- Detection is **static**. Brand-new or heavily disguised malware can evade patterns. ClamAV and the OSV database only catch *known* threats.
- Only the **checked-out commit** is scanned. Other branches and later `git pull`s are not, so run `repo-shield scan .` after switching or pulling.
- **Submodules** and **Git LFS** files are not downloaded or scanned (you are told when they exist).
- Dependencies are only checked if a **lockfile** is committed. `npm install` / `flutter pub get` still download code, so use `npm install --ignore-scripts` for unfamiliar projects.
- It protects `git clone` and `git push`. It cannot protect you from apps, installers or scripts downloaded elsewhere.
- Projects that set their own `core.hooksPath` (e.g. husky) skip the global push hook. Run `repo-shield scan .` there.

Keep your OS updated, keep **macOS XProtect / Windows Defender** on, and never run code from a stranger's repository without reading it.

---

## 9. FAQ

**Does it send my code anywhere?** No. Only dependency names and versions go to osv.dev, and the Gradle checksum list is downloaded from services.gradle.org. `--offline` disables both.

**It flagged something I trust.** Medium findings just ask for confirmation (`--yes` accepts them). For a dangerous finding you trust, use `repo-shield clone <url> --force`, which asks you to type *I ACCEPT THE RISK*.

**Does it slow down git?** Clone adds a few seconds. Push scanning only looks at files that changed.

**Private repositories?** Yes. Your normal git login (credential manager / SSH key) is used.

**`git clone` is not being scanned.** Run `repo-shield status`, then open a **new** terminal. On Windows, check the `Set-ExecutionPolicy` step above.

---

## 🇧🇩 বাংলা গাইড

**device-safe** আপনার Mac / Windows / Linux-কে ক্ষতিকর GitHub repository থেকে রক্ষা করে। যেকোনো repo প্রথমে একটা তালাবদ্ধ quarantine-এ নামানো হয় এবং scan করা হয়। **নিরাপদ হলে তবেই** আপনার কম্পিউটারে আসে।

### ধাপ ১: Install

**Mac:**
1. Terminal খুলুন (`⌘ Space` → *Terminal*)।
2. `xcode-select --install` চালান, তারপর **Install** চাপুন। এতে Git আসবে।
3. <https://nodejs.org> থেকে **LTS** version নামিয়ে install করুন।
4. চালান:
   ```bash
   npm install -g github:ranasheikh11/device-safe#v1.0.0
   ```
   `permission denied` এলে লাইনের শুরুতে `sudo ` দিয়ে আবার চালান।

**Windows:**
1. <https://git-scm.com/download/win> থেকে Git install করুন।
2. <https://nodejs.org> থেকে Node.js LTS install করুন।
3. PowerShell খুলে চালান:
   ```powershell
   npm install -g github:ranasheikh11/device-safe#v1.0.0
   ```

### ধাপ ২: Protection চালু করুন (একবারই)

```bash
repo-shield setup
```

দুটো প্রশ্নেই **y** দিন। তারপর **terminal বন্ধ করে নতুন terminal খুলুন**।

- **Push protection:** প্রতিটা `git push`-এর আগে password, API key, `.env`, keystore বা malware আছে কি না দেখবে। পেলে push আটকে দেবে।
- **Clone protection:** আপনার সাধারণ `git clone` নিজে থেকেই আগে scan করবে।

Windows-এ PowerShell-এ `git clone` scan না হলে একবার চালান: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

### ধাপ ৩: চালু আছে কি না দেখুন

```bash
repo-shield status
```

দুটো লাইনে **✔ ACTIVE** দেখালে আপনি সুরক্ষিত।

### প্রতিদিনের ব্যবহার

আগের মতোই কাজ করবেন: `git clone`, `git push`। আলাদা কিছু করতে হবে না।

- ✔ **CLEAN:** কোনো সমস্যা নেই, code নামানো হবে।
- ⚠ **NEEDS REVIEW:** এমন কিছু আছে যা code চালাতে পারে (যেমন npm script)। আপনাকে জিজ্ঞেস করবে, default উত্তর "না"।
- ✖ **DANGEROUS:** আটকে দেবে। আপনার কম্পিউটারে কিছুই আসবে না।

ইন্টারনেট থেকে ZIP নামালে VS Code-এ খোলার **আগে**:
```bash
repo-shield scan <folder>
```

### কিছু ধরা পড়লে

1. ভয় পাবেন না। আপনার কম্পিউটারে কিছুই আসেনি, quarantine মুছে ফেলা হয়েছে।
2. Report-এ কোন file-এর কোন line-এ সমস্যা, তার GitHub link থাকবে। Browser-এ link খোলা নিরাপদ।
3. **Repo আপনার নিজের হলে:**
   - GitHub-এ file খুলে **⋯ → Delete file** দিন (বা ✏️ দিয়ে শুধু খারাপ লাইনগুলো মুছুন), তারপর **Commit changes**।
   - GitHub password বদলান, 2FA চালু করুন, অচেনা Collaborator বা Token মুছে দিন।
   - তারপর আবার `git clone` করুন। এবার **CLEAN** আসতে হবে।
4. **অন্যের repo হলে:** ব্যবহার করবেন না, GitHub-এ **Report repository** করুন।

### বন্ধ করা / মুছে ফেলা

```bash
repo-shield teardown              # protection বন্ধ
npm uninstall -g device-safe      # পুরোপুরি মুছে ফেলা
```

> ⚠ **সত্যি কথা:** কোনো scanner ১০০% গ্যারান্টি দিতে পারে না। একেবারে নতুন বা খুব ভালোভাবে লুকানো malware ধরা না-ও পড়তে পারে। তাই OS update রাখুন, macOS XProtect / Windows Defender চালু রাখুন, আর অচেনা কারো repo-র code পড়ে না দেখে চালাবেন না।

---

## Development

```bash
npm test                          # node:test, no dependencies
node bin/repo-shield.js scan .    # the tool must scan itself as CLEAN
```

Rule authors: write literal keywords with a one-letter character class (`xm[r]ig`) so `src/rules.js` never matches itself. Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## License

MIT © ranasheikh11
