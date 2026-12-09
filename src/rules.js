/**
 * rules.js — static detection rules.
 *
 * IMPORTANT for contributors: literal keywords are written with a one-letter character
 * class (e.g. "xm[r]ig") so that this file never matches its own rules when repo-shield
 * scans its own repository. Keep that convention when adding rules.
 *
 * Severity meaning:
 *   critical / high → clone/push is BLOCKED
 *   medium          → user must explicitly confirm
 *   low / info      → shown only
 */

// ─── Which files get content rules ────────────────────────────────────────────
export const CODE_EXTENSIONS = new Set([
  'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'vue', 'svelte',
  'py', 'pyw', 'rb', 'php', 'pl', 'pm', 'lua', 'r',
  'sh', 'bash', 'zsh', 'fish', 'ksh', 'command', 'tool',
  'ps1', 'psm1', 'psd1', 'bat', 'cmd', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'applescript', 'jxa',
  'swift', 'kt', 'kts', 'java', 'groovy', 'gradle', 'scala', 'dart', 'go', 'rs',
  'c', 'cc', 'cpp', 'cxx', 'h', 'hpp', 'm', 'mm', 'cs', 'fs', 'vb',
  'html', 'htm', 'xhtml', 'svg', 'plist', 'desktop', 'service', 'xml',
]);

export const CODE_FILENAMES = new Set([
  'podfile', 'gemfile', 'rakefile', 'fastfile', 'appfile', 'brewfile', 'vagrantfile',
  'makefile', 'gnumakefile', 'justfile', '.envrc', '.bashrc', '.zshrc',
  '.profile', '.bash_profile', '.zprofile', 'setup.py', 'conftest.py',
]);

// ─── Content rules (regex on text) ────────────────────────────────────────────
export const CONTENT_RULES = [
  // ── Download & execute ─────────────────────────────────────────────────────
  {
    id: 'ps-download-exec', severity: 'critical',
    title: 'PowerShell downloads and executes remote code',
    re: /\b(?:I[E]X|Invoke-Expressi[o]n)\b[^\n]{0,300}(?:DownloadStr[i]ng|DownloadD[a]ta|Invoke-WebReq[u]est|Invoke-RestMeth[o]d|Net\.WebCli[e]nt|\bi[w]r\s|\bi[r]m\s)|(?:DownloadStr[i]ng|Invoke-WebReq[u]est|Invoke-RestMeth[o]d|\bi[w]r\s|\bi[r]m\s)[^\n]{0,300}\|\s*(?:I[E]X|Invoke-Expressi[o]n)\b/i,
  },
  { id: 'certutil-download', severity: 'critical', title: 'certutil used to download a file (classic Windows malware trick)', re: /certut[i]l(?:\.exe)?\s[^\n]*-urlcac[h]e/i },
  { id: 'mshta-remote', severity: 'critical', title: 'mshta runs remote/inline script', re: /msh[t]a(?:\.exe)?\s+["']?(?:https?|vbscri[p]t|javascri[p]t):/i },
  { id: 'regsvr32-remote', severity: 'critical', title: 'regsvr32 loads a remote scriptlet', re: /regsv[r]32[^\n]*\/i:\s*https?:/i },
  { id: 'rundll32-script', severity: 'critical', title: 'rundll32 runs inline script', re: /rundl[l]32[^\n]*javascri[p]t:/i },
  { id: 'powershell-encoded', severity: 'high', title: 'PowerShell runs a hidden base64-encoded command', re: /power[s]hell(?:\.exe)?[^\n]{0,120}\s-(?:e|en|enc|enco|encodedcomm[a]nd)\s+[A-Za-z0-9+/=]{40,}/i },
  { id: 'bitsadmin-download', severity: 'high', title: 'bitsadmin used to download a file', re: /bitsadm[i]n[^\n]*\/transf[e]r/i },
  {
    id: 'download-tmp-exec', severity: 'high',
    title: 'Downloads a file to a temp folder and executes it',
    re: /(?:cu[r]l|wg[e]t|Invoke-WebReq[u]est)\b[^\n]{0,200}(?:\/tmp\/|\$TMPDIR|%TEMP%|\$env:TEMP)[^\n]{0,200}(?:chmod\s+\+x|Start-Proc[e]ss|&&\s*(?:\.\/|\/tmp\/))/i,
  },
  { id: 'curl-pipe-shell', severity: 'medium', title: 'Pipes a downloaded script straight into a shell', re: /\b(?:cu[r]l|wg[e]t)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?s[h]\b/ },

  // ── Security tampering ─────────────────────────────────────────────────────
  { id: 'defender-tamper', severity: 'critical', title: 'Disables Windows Defender or adds an exclusion', re: /(?:Set|Add)-MpPrefere[n]ce[^\n]*(?:Disab[l]e|Exclusi[o]n)/i },
  { id: 'shadow-delete', severity: 'critical', title: 'Deletes backups / shadow copies (ransomware behaviour)', re: /vssad[m]in[^\n]*delete\s+shado[w]s|shadowc[o]py\s+delete|bcded[i]t[^\n]*recoveryenab[l]ed\s+no/i },
  { id: 'gatekeeper-off', severity: 'critical', title: 'Disables macOS Gatekeeper / System Integrity Protection', re: /sp[c]tl\s+--master-disab[l]e|csru[t]il\s+disab[l]e/i },
  { id: 'quarantine-strip', severity: 'high', title: 'Removes the macOS quarantine flag (bypasses Gatekeeper)', re: /xatt[r][^\n]*com\.apple\.quaran[t]ine/ },
  { id: 'firewall-off', severity: 'high', title: 'Turns off the firewall', re: /netsh[^\n]*advfirew[a]ll[^\n]*state\s+off|socketfilterf[w]\s+--setglobalstate\s+off/i },

  // ── Credential / data theft ────────────────────────────────────────────────
  { id: 'keychain-dump', severity: 'critical', title: 'Reads passwords from the macOS Keychain', re: /\bsecuri[t]y\s+(?:dump-keych[a]in|find-generic-passw[o]rd|find-internet-passw[o]rd)/ },
  { id: 'mac-password-phish', severity: 'critical', title: 'Fake macOS password prompt (info-stealer technique)', re: /osascr[i]pt[\s\S]{0,300}hidden ans[w]er|dscl\s+\.\s+-auth[o]nly/i },
  {
    id: 'browser-cred-theft', severity: 'critical',
    title: 'Accesses saved browser passwords / cookies',
    re: /(?:Google[\\/]+Chr[o]me|BraveSoftw[a]re|Microsoft[\\/]+Ed[g]e|Chromi[u]m|Opera Softw[a]re)[^\n]{0,200}(?:Login D[a]ta|Local St[a]te|Web D[a]ta|\bCook[i]es\b)|logins\.js[o]n[\s\S]{0,300}key4\.d[b]|key4\.d[b][\s\S]{0,300}logins\.js[o]n/i,
  },
  { id: 'browser-db-literal', severity: 'high', title: 'References a browser password database file', re: /['"`]Login D[a]ta['"`]|['"`]Local St[a]te['"`]/ },
  { id: 'discord-token', severity: 'critical', title: 'Steals Discord login tokens', re: /disc[o]rd[^\n]{0,80}Local St[o]rage[^\n]{0,40}level[d]b/i },
  { id: 'env-dump', severity: 'high', title: 'Serialises ALL environment variables (secret exfiltration pattern)', re: /JSON\.stringify\(\s*process\.e[n]v\s*\)/ },
  { id: 'ssh-key-access', severity: 'medium', title: 'Reads SSH private keys', re: /\.ss[h][\\/]+id_(?:rs[a]|ed2551[9]|ecd[s]a|ds[a])\b/ },
  { id: 'cloud-cred-access', severity: 'medium', title: 'Reads cloud credential files', re: /\.aw[s][\\/]+credenti[a]ls|\.config[\\/]+gclo[u]d|\.kube[\\/]+conf[i]g|\.dock[e]r[\\/]+config\.json/ },

  // ── Remote access ──────────────────────────────────────────────────────────
  {
    id: 'reverse-shell', severity: 'critical',
    title: 'Reverse shell (gives an attacker remote control)',
    re: /\/dev\/t[c]p\/[\w.-]+\/\d{2,5}|\b(?:nc|ncat|netc[a]t)\b[^\n]{0,80}\s-[ec]\s+\/bin\/(?:ba|z)?s[h]|\bbash\s+-i\s*>&|os\.du[p]2\(\s*\w+\.fileno\(\)/,
  },

  // ── Crypto mining ──────────────────────────────────────────────────────────
  { id: 'crypto-miner', severity: 'critical', title: 'Cryptocurrency miner', re: /stratum\+(?:tc[p]|ss[l]):\/\/|\bxm[r]ig\b|\bcoinh[i]ve\b|\bcryptonig[h]t\b/i },

  // ── Persistence ────────────────────────────────────────────────────────────
  { id: 'mac-persistence', severity: 'high', title: 'Installs a macOS LaunchAgent/LaunchDaemon (runs at every login)', re: /Library\/Launch(?:Agen[t]s|Daem[o]ns)\/|launchc[t]l\s+(?:load|bootstr[a]p)/ },
  { id: 'win-persistence', severity: 'high', title: 'Adds a Windows startup entry / scheduled task', re: /CurrentVersi[o]n\\{1,2}Ru[n]\b|schtas[k]s(?:\.exe)?\s+\/create/i },
  { id: 'cron-persistence', severity: 'medium', title: 'Modifies crontab', re: /\bcronta[b]\s+-(?:\s|$)|\(cronta[b]\s+-l/ },
  { id: 'sudoers-edit', severity: 'high', title: 'Modifies sudoers', re: /\/etc\/sudoe[r]s/ },

  // ── Obfuscated execution ───────────────────────────────────────────────────
  { id: 'js-eval-decode', severity: 'high', title: 'eval() of decoded/obfuscated data', re: /\beva[l]\s*\(\s*(?:at[o]b|Buffer\.fr[o]m|unesca[p]e|decodeURICompon[e]nt|String\.fromCharC[o]de|require\(\s*['"]zl[i]b)/ },
  { id: 'js-function-decode', severity: 'high', title: 'new Function() built from decoded data', re: /\bFuncti[o]n\s*\([^)]{0,200}(?:at[o]b|Buffer\.fr[o]m|String\.fromCharC[o]de)\s*\(/ },
  { id: 'py-exec-decode', severity: 'high', title: 'exec() of decoded/compressed Python code', re: /\b(?:exe[c]|eva[l])\s*\(\s*(?:base64|b64dec[o]de|zl[i]b|mars[h]al|codecs\.deco[d]e|bytes\.fromh[e]x|__import__\(\s*['"](?:base64|zl[i]b|mars[h]al))/ },
  { id: 'child-process-shell', severity: 'medium', title: 'Node code spawns a shell/downloader', re: /require\(\s*['"](?:node:)?child_proc[e]ss['"]\s*\)[\s\S]{0,400}(?:cu[r]l\s|wg[e]t\s|power[s]hell|\/bin\/(?:ba)?s[h]\b|cmd(?:\.exe)?\s+\/c)/ },
  { id: 'hex-payload', severity: 'medium', title: 'Large hex-escaped payload', re: /(?:\\x[0-9a-fA-F]{2}){60,}/ },

  // ── Exfiltration endpoints ─────────────────────────────────────────────────
  {
    id: 'exfil-endpoint', severity: 'medium',
    title: 'Sends data to a common exfiltration endpoint',
    re: /disc[o]rd(?:app)?\.com\/api\/webho[o]ks\/|api\.telegr[a]m\.org\/bo[t]|pasteb[i]n\.com\/ra[w]|\.ngr[o]k(?:-free)?\.(?:io|app)|transfer\.s[h]\/|webhook\.si[t]e|requestbi[n]\.|pipedre[a]m\.net|interacts[h]\.|burpcollabor[a]tor/i,
  },
  { id: 'raw-ip-url', severity: 'medium', title: 'Contacts a hard-coded IP address', re: /\bhttps?:\/\/(?!127\.|10\.|192\.168\.|0\.0\.0\.0|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/|['"`])/ },

  // ── Misc ───────────────────────────────────────────────────────────────────
  { id: 'powershell-hidden', severity: 'medium', title: 'Starts a hidden PowerShell window', re: /power[s]hell[^\n]{0,120}-w(?:indowstyle)?\s+hid[d]en/i },
];

// Gradle build files run code on every `flutter build` / Android build.
export const GRADLE_RULES = [
  { id: 'gradle-exec', severity: 'medium', title: 'Gradle build runs external commands', re: /\bexe[c]\s*\{|\bcommandLi[n]e\s*[(\s]|Runtime\.getRuntime\(\)\.exe[c]|ProcessBuild[e]r\s*\(/ },
  { id: 'gradle-download', severity: 'medium', title: 'Gradle build downloads from a URL', re: /new\s+URL\s*\(\s*['"]https?:[^)]*\)\.(?:openStre[a]m|text|bytes)/ },
];

// ─── Secret rules (used by pre-push scanning) ─────────────────────────────────
export const SECRET_RULES = [
  { id: 'private-key', severity: 'critical', title: 'Private key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KE[Y]-----/ },
  { id: 'gcp-service-account', severity: 'critical', title: 'Google service-account key', re: /"type"\s*:\s*"service_acco[u]nt"[\s\S]{0,2000}"private_k[e]y"/ },
  { id: 'aws-key', severity: 'critical', title: 'AWS access key', re: /\b(?:AK[I]A|AS[I]A)[0-9A-Z]{16}\b/ },
  { id: 'github-token', severity: 'critical', title: 'GitHub token', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_p[a]t_[A-Za-z0-9_]{60,}\b/ },
  { id: 'slack-token', severity: 'high', title: 'Slack token', re: /\bxo[x][baprs]-[A-Za-z0-9-]{10,}/ },
  { id: 'stripe-live', severity: 'critical', title: 'Stripe live secret key', re: /\b(?:sk|rk)_li[v]e_[A-Za-z0-9]{20,}/ },
  { id: 'openai-key', severity: 'critical', title: 'OpenAI API key', re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}\b/ },
  { id: 'anthropic-key', severity: 'critical', title: 'Anthropic API key', re: /\bsk-an[t]-[A-Za-z0-9_-]{40,}/ },
  { id: 'sendgrid-key', severity: 'high', title: 'SendGrid API key', re: /\bS[G]\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/ },
  { id: 'twilio-key', severity: 'high', title: 'Twilio API key', re: /\bS[K][0-9a-f]{32}\b/ },
  { id: 'google-api-key', severity: 'medium', title: 'Google API key', re: /\bAI[z]a[0-9A-Za-z_-]{35}\b/ },
  { id: 'generic-password', severity: 'medium', title: 'Hard-coded password', re: /\b(?:passw[o]rd|passwd|secret|api_?key|access_?token)\s*[:=]\s*['"][^'"\s]{8,}['"]/i },
];

// Files that should almost never be pushed.
export const SENSITIVE_FILES = [
  { re: /(?:^|\/)\.env(?:\.(?!example|sample|template|dist)[\w.-]+)?$/i, severity: 'high', title: '.env file with secrets' },
  { re: /(?:^|\/)key\.properti[e]s$/i, severity: 'high', title: 'Android signing config (key.properties)' },
  { re: /\.(?:jks|keystore|p12|pfx)$/i, severity: 'high', title: 'Signing keystore / certificate' },
  { re: /\.(?:pem|key)$/i, severity: 'medium', title: 'Key / certificate file' },
  { re: /(?:^|\/)id_(?:rsa|ed25519|ecdsa|dsa)$/i, severity: 'critical', title: 'SSH private key' },
  { re: /\.mobileprovision$|AuthKey_[A-Z0-9]+\.p8$/i, severity: 'high', title: 'Apple signing credential' },
];

// ─── Detector helpers (non-regex heuristics) ──────────────────────────────────

// Crypto-wallet browser-extension IDs targeted by info-stealers. Stored reversed so this
// file does not contain them literally (see note at the top).
const WALLET_IDS_REVERSED = [
  'nnkgpgfebdoknfelheoaeagoebfhibkn', // MetaMask
  'apjlokkphhpojnjgmplhmiemomleanfb', // Phantom
  'daandknfnhmnjicgddbfoefconknafnh', // Coinbase Wallet
  'cefohioeoknmlkbeplncpkmmjfdjenbi', // TronLink
  'hpdgppeebndbcbdnocdhcilgpbjdijge', // Trust Wallet
  'pjdodnpancgncdlbbjphobleamihobhf', // Binance Wallet
  'ondcldijgmbjkhimohfjgjlaidfploha', // Exodus Web3
].map((id) => [...id].reverse().join(''));

const BIDI_RE = /[\u202a-\u202e\u2066-\u2069]/;
const OBFUSCATOR_ID_RE = /_0x[0-9a-f]{4,6}\b/g;
const HIDDEN_WS_RE = /\S[ \t]{150,}\S/;
const SENSITIVE_ACCESS_RE = /os\.homed[i]r\(\)|process\.e[n]v|\.ss[h][\\/]|keych[a]in|Login D[a]ta|wall[e]t|Cook[i]es|expanduser\(/i;
const EXFIL_RE = CONTENT_RULES.find((r) => r.id === 'exfil-endpoint').re;

/**
 * @returns {Array<{id, severity, title, index}>}
 */
export function runDetectors(text, file) {
  const hits = [];
  const minified = /\.min\.(?:js|css)$|[-.]bundle\.js$/i.test(file);

  const bidi = text.search(BIDI_RE);
  if (bidi >= 0) {
    hits.push({ id: 'trojan-source', severity: 'high', title: 'Hidden Unicode direction characters ("Trojan Source" — code is not what it looks like)', index: bidi });
  }

  const hidden = text.search(HIDDEN_WS_RE);
  if (hidden >= 0) {
    hits.push({ id: 'hidden-code', severity: 'high', title: 'Code hidden far to the right after 150+ spaces', index: hidden });
  }

  const obf = text.match(OBFUSCATOR_ID_RE);
  if (obf && obf.length >= 20 && !minified) {
    hits.push({ id: 'js-obfuscator', severity: 'high', title: `Obfuscated JavaScript (${obf.length} "_0x…" identifiers)`, index: text.search(OBFUSCATOR_ID_RE) });
  }

  const wallets = WALLET_IDS_REVERSED.filter((id) => text.includes(id));
  if (wallets.length > 0) {
    hits.push({
      id: 'wallet-theft',
      severity: wallets.length >= 2 ? 'critical' : 'high',
      title: `References ${wallets.length} crypto-wallet browser extension(s) (info-stealer pattern)`,
      index: text.indexOf(wallets[0]),
    });
  }

  if (EXFIL_RE.test(text) && SENSITIVE_ACCESS_RE.test(text)) {
    hits.push({ id: 'exfil-combo', severity: 'critical', title: 'Reads sensitive local data AND sends to an exfiltration endpoint', index: text.search(EXFIL_RE) });
  }

  if (!minified) {
    // Plain loop instead of a regex: a huge single-line blob would overflow the regex engine.
    const blob = findBase64Run(text, 2000);
    if (blob) {
      hits.push({ id: 'base64-blob', severity: 'medium', title: `Large embedded base64 blob (${blob.length} chars) — could hide a payload`, index: blob.index });
    }

    let offset = 0;
    for (const line of text.split('\n')) {
      if (line.length > 3000) {
        const spaces = (line.match(/\s/g) || []).length;
        if (spaces / line.length < 0.02) {
          hits.push({ id: 'long-line', severity: 'medium', title: `Very long dense line (${line.length} chars) — possibly obfuscated code`, index: offset });
          break;
        }
      }
      offset += line.length + 1;
    }
  }

  return hits;
}

function isB64(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || code === 43 || code === 47;
}

function findBase64Run(text, min) {
  let start = -1;
  for (let i = 0; i <= text.length; i++) {
    if (i < text.length && isB64(text.charCodeAt(i))) {
      if (start < 0) start = i;
      continue;
    }
    if (start >= 0 && i - start >= min) {
      const before = text.slice(Math.max(0, start - 40), start);
      if (!/data:(?:image|font|audio|video|application\/(?:font|x-font|wasm))/i.test(before)) return { index: start, length: i - start };
    }
    start = -1;
  }
  return null;
}
