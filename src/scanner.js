/**
 * scanner.js — runs every check over a source and returns findings.
 * The scanner only READS bytes. It never imports, requires, evaluates or executes repo content.
 */

import fs from 'node:fs';
import path from 'node:path';
import { CONTENT_RULES, GRADLE_RULES, SECRET_RULES, SENSITIVE_FILES, CODE_EXTENSIONS, CODE_FILENAMES, runDetectors } from './rules.js';
import { checkSpecialFile } from './special-files.js';
import { isBinary, detectType, EXTENSION_RULES } from './binary.js';
import { parseLockfile, isLockfile, checkOsv } from './deps.js';
import { verifyWrapperSha } from './gradle.js';
import { ClamStaging } from './clamav.js';
import { lineOf, lineText, sha256, severityRank } from './util.js';

const CONTENT_MAX = 10 * 1024 * 1024;   // content rules on files up to 10 MB
const HEAD_BYTES = 64 * 1024;           // magic-number check for bigger files
const CLAM_MAX = 50 * 1024 * 1024;

/**
 * @param {object} source  one of the classes in sources.js
 * @param {{mode?: 'clone'|'scan'|'push', offline?: boolean, clamscan?: string|null, stagingDir?: string}} options
 */
export async function scanSource(source, options = {}) {
  const ctx = {
    options,
    findings: [],
    lockPackages: [],
    gradleJars: [],
    gradleJarSha: new Map(),
    caseMap: new Map(),
    stats: { files: 0, bytes: 0, notScanned: 0 },
    notes: [],
    clam: options.clamscan && options.stagingDir ? new ClamStaging(options.stagingDir) : null,
  };
  const add = (f) => ctx.findings.push({
    severity: 'medium', advice: undefined, ...f,
    ...(f.snippet ? { snippet: String(f.snippet).slice(0, 300) } : {}),
  });

  for await (const entry of source.entries()) {
    try {
      await scanEntry(entry, ctx, add);
    } catch (error) {
      // Fail closed: a file crafted to crash the scanner must not slip through.
      add({ severity: 'high', rule: 'scan-error', title: `Could not fully scan this file (${error.message}) — treated as dangerous`, file: entry.path });
    }
  }

  // Gradle wrapper jars
  for (const file of ctx.gradleJars) {
    const sha = ctx.gradleJarSha.get(file);
    if (!sha) continue;
    const verdict = await verifyWrapperSha(sha, { offline: options.offline });
    if (verdict === 'invalid') {
      add({ severity: 'critical', rule: 'gradle-wrapper-tampered', title: 'gradle-wrapper.jar does NOT match any official Gradle release (possible backdoor)', file,
        advice: 'Replace it by running `gradle wrapper` with an official Gradle install, or delete it.' });
    } else if (verdict === 'valid') {
      ctx.notes.push(`${file} matches an official Gradle release checksum`);
    } else if (verdict === 'unknown') {
      add({ severity: 'medium', rule: 'gradle-wrapper-unverified', title: 'gradle-wrapper.jar could not be verified (offline)', file });
    }
  }

  // Known-malicious dependencies (OSV / OpenSSF)
  if (ctx.lockPackages.length && !options.offline) {
    const osv = await checkOsv(ctx.lockPackages);
    for (const m of osv.malicious) {
      add({ severity: 'critical', rule: 'malicious-dependency', title: `Dependency ${m.name}@${m.version} (${m.ecosystem}) is KNOWN MALWARE (${m.ids.join(', ')})`, file: m.file,
        advice: `Remove/upgrade it. Details: https://osv.dev/vulnerability/${m.ids[0]}` });
    }
    if (osv.error) ctx.notes.push(`Malware database (osv.dev) could not be checked: ${osv.error}`);
    else ctx.notes.push(`Checked ${osv.checked} dependencies against the osv.dev malware database` +
      (osv.vulnerable ? ` (${osv.vulnerable} have ordinary security advisories — run your package manager's audit)` : ''));
  } else if (ctx.lockPackages.length) {
    ctx.notes.push('Offline mode: dependencies were NOT checked against the malware database');
  }

  // Antivirus
  if (ctx.clam) {
    const res = await ctx.clam.scan(options.clamscan);
    for (const hit of res.infected) {
      add({ severity: 'critical', rule: 'antivirus', title: `ClamAV antivirus detected: ${hit.signature}`, file: hit.file });
    }
    ctx.notes.push(res.error ? `ClamAV error: ${res.error}` : `ClamAV antivirus scanned ${ctx.clam.count} files`);
  }

  ctx.findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || String(a.file).localeCompare(String(b.file)));
  return { findings: dedupe(ctx.findings), stats: ctx.stats, notes: ctx.notes };
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const key = `${f.rule}|${f.file}|${f.line}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

async function scanEntry(entry, ctx, add) {
  const file = entry.path;
  ctx.stats.files++;
  checkPath(file, add);

  const key = file.normalize('NFC').toLowerCase();
  const other = ctx.caseMap.get(key);
  if (other && other !== file) {
    add({ severity: 'high', rule: 'case-collision', title: `Path differs from "${other}" only by letter case (on macOS/Windows one silently replaces the other)`, file });
  } else ctx.caseMap.set(key, file);

  if (entry.kind === 'submodule') {
    add({ severity: 'medium', rule: 'submodule', title: 'Git submodule — its code is NOT downloaded or scanned', file,
      advice: 'Scan the submodule repository separately with repo-shield before running `git submodule update`.' });
    return;
  }

  if (entry.kind === 'symlink') {
    checkSymlink(file, entry.linkTarget, add);
    return;
  }

  // ── Read content ──
  const size = entry.size;
  let buf;
  let partial = false;
  if (size > CONTENT_MAX) {
    buf = await entry.readHead(HEAD_BYTES);
    partial = true;
  } else {
    buf = await entry.read();
    if (buf.length > CONTENT_MAX) { buf = buf.subarray(0, CONTENT_MAX); partial = true; }
  }
  ctx.stats.bytes += size >= 0 ? size : buf.length;
  if (partial) {
    ctx.stats.notScanned++;
    add({ severity: 'low', rule: 'large-file', title: `Large file (${Math.round((size > 0 ? size : buf.length) / 1048576)} MB) — only the header was inspected`, file });
  }

  const mode = ctx.options.mode || 'clone';
  const lower = file.toLowerCase();
  const base = lower.split('/').pop();

  if (mode === 'push') checkSensitiveFile(file, add);

  // ── Binary / file type ──
  const type = detectType(buf);
  if (type?.kind === 'exec') {
    add({ severity: 'high', rule: 'executable-binary', title: `${type.label} committed to the repo`, file,
      advice: 'Source repos should not contain compiled programs. Only keep it if you know exactly where it came from.' });
  } else if (type?.kind === 'lnk') {
    add({ severity: 'high', rule: 'windows-shortcut', title: 'Windows shortcut (.lnk) — often used to launch hidden commands', file });
  } else if (type?.kind === 'zip' && type.encrypted) {
    add({ severity: 'high', rule: 'encrypted-archive', title: 'Password-protected ZIP (antivirus cannot look inside — common malware delivery)', file });
  } else if (type?.kind === 'zip' && !lower.endsWith('gradle/wrapper/gradle-wrapper.jar') && !/\.(?:jar|aar|apk|docx|xlsx|pptx|odt|ods|epub|whl|nupkg|vsix|xpi|ipa|sketch|fig)$/.test(lower)) {
    add({ severity: 'medium', rule: 'archive', title: 'ZIP archive (contents not scanned)', file });
  } else if (type?.kind === 'installer') {
    add({ severity: 'medium', rule: 'installer', title: `${type.label} committed to the repo`, file });
  }
  for (const rule of EXTENSION_RULES) {
    if (rule.re.test(lower)) add({ severity: rule.severity, rule: 'file-type', title: rule.title, file });
  }

  if (ctx.clam && buf.length <= CLAM_MAX && !partial) ctx.clam.add(file, buf);

  if (lower.endsWith('gradle/wrapper/gradle-wrapper.jar') && !partial) {
    ctx.gradleJarSha.set(file, sha256(buf));
  }

  if (isBinary(buf)) {
    if (lower.endsWith('gradle/wrapper/gradle-wrapper.jar')) checkSpecialFile(file, '', ctx, add);
    return;
  }

  // ── Text checks ──
  const text = buf.toString('utf8');
  if (text.startsWith('version https://git-lfs.github.com/spec/')) {
    add({ severity: 'info', rule: 'lfs-pointer', title: 'Git LFS file — real content is not downloaded or scanned', file });
    return;
  }

  checkSpecialFile(file, text, ctx, add);
  if (isLockfile(file)) ctx.lockPackages.push(...parseLockfile(file, text));

  const ext = base.includes('.') ? base.split('.').pop() : '';
  const isCode = CODE_EXTENSIONS.has(ext) || CODE_FILENAMES.has(base) || text.startsWith('#!') || base.endsWith('.json') && /(^|\/)\.vscode\//.test(lower);
  if (isCode) {
    for (const rule of CONTENT_RULES) applyRule(rule, text, file, add);
    if (ext === 'gradle' || ext === 'kts') for (const rule of GRADLE_RULES) applyRule(rule, text, file, add);
    let hits;
    try {
      hits = runDetectors(text, file);
    } catch (error) {
      hits = [{ id: 'scan-error', severity: 'high', title: `Heuristics could not run (${error.message}) — treated as dangerous`, index: 0 }];
    }
    for (const hit of hits) {
      add({ severity: hit.severity, rule: hit.id, title: hit.title, file, line: lineOf(text, hit.index), snippet: lineText(text, hit.index) });
    }
  }

  if (mode === 'push') {
    const firebaseConfig = /google-services\.json$|googleservice-info\.plist$|firebase_options\.dart$/i.test(lower);
    for (const rule of SECRET_RULES) {
      if (firebaseConfig && rule.id === 'google-api-key') continue; // Firebase client keys are public by design
      if (/\.(?:md|txt|rst)$/.test(lower) && rule.id === 'generic-password') continue;
      applyRule(rule, text, file, add);
    }
  }
}

function applyRule(rule, text, file, add) {
  let m;
  try {
    m = rule.re.exec(text);
  } catch (error) {
    add({ severity: 'high', rule: 'scan-error', title: `Rule "${rule.id}" could not run (${error.message}) — treated as dangerous`, file });
    return;
  }
  if (!m) return;
  add({ severity: rule.severity, rule: rule.id, title: rule.title, file, line: lineOf(text, m.index), snippet: lineText(text, m.index), advice: rule.advice });
}

// ─── Path tricks ──────────────────────────────────────────────────────────────
function checkPath(file, add) {
  if (file.startsWith('/') || /^[a-zA-Z]:/.test(file)) {
    add({ severity: 'critical', rule: 'absolute-path', title: 'Absolute file path in repo', file });
  }
  if (file.includes('\\')) {
    add({ severity: 'high', rule: 'backslash-path', title: 'Backslash in file name (becomes a directory separator on Windows)', file });
  }
  for (const part of file.split(/[\\/]/)) {
    const normalized = part.toLowerCase().replace(/[. ]+$/, '');
    if (normalized === '.git' || /^git~\d+$/.test(normalized)) {
      add({ severity: 'critical', rule: 'git-dir-path', title: 'Path contains a ".git" component (git-directory overwrite exploit)', file });
    }
    if (part === '..') add({ severity: 'critical', rule: 'dotdot-path', title: 'Path escapes the repository ("..")', file });
    if (/[\u0000-\u001f\u007f]/.test(part)) add({ severity: 'high', rule: 'control-char-name', title: 'Control characters in file name', file });
    if (/[\u202a-\u202e\u2066-\u2069]/.test(part)) {
      add({ severity: 'high', rule: 'bidi-name', title: 'Hidden direction characters in file name (fake extension trick, e.g. "photo\u202egpj.exe")', file });
    }
    if (/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?$/i.test(part)) add({ severity: 'medium', rule: 'reserved-name', title: 'Reserved Windows device name', file });
    if (/[ .]$/.test(part) && part !== '.' && part !== '..') add({ severity: 'medium', rule: 'trailing-dot', title: 'File name ends with dot/space (behaves differently on Windows)', file });
  }
  if (/\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp4|mp3|zip)\s*\.(?:exe|scr|bat|cmd|com|pif|vbs|vbe|js|jse|wsf|ps1|lnk|hta|app|command)$/i.test(file)) {
    add({ severity: 'high', rule: 'double-extension', title: 'Double file extension (program disguised as a document/image)', file });
  }
}

function checkSymlink(file, target, add) {
  if (!target) return;
  if (/^(?:[a-zA-Z]:|[\\/])/.test(target)) {
    add({ severity: 'high', rule: 'symlink-absolute', title: `Symlink points outside the repo to "${target}"`, file, snippet: target });
    return;
  }
  const stack = file.split('/').slice(0, -1);
  for (const seg of target.split(/[\\/]+/)) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (stack.length === 0) {
        add({ severity: 'high', rule: 'symlink-escape', title: `Symlink escapes the repository ("${target}")`, file, snippet: target });
        return;
      }
      stack.pop();
    } else stack.push(seg);
  }
  if (stack.some((s) => s.toLowerCase().replace(/[. ]+$/, '') === '.git')) {
    add({ severity: 'critical', rule: 'symlink-gitdir', title: 'Symlink points into .git (hook-injection exploit)', file, snippet: target });
  }
}

function checkSensitiveFile(file, add) {
  for (const rule of SENSITIVE_FILES) {
    if (rule.re.test(file)) {
      add({ severity: rule.severity, rule: 'sensitive-file', title: `${rule.title} is being pushed`, file,
        advice: 'Remove it from the commit (`git rm --cached <file>`), add it to .gitignore, and rotate the secret if it was ever pushed.' });
      return;
    }
  }
}

// ─── .git directory of an existing folder (downloaded ZIPs can ship a poisoned .git) ──
export function checkGitDir(root) {
  const findings = [];
  const gitDir = path.join(root, '.git');
  let st;
  try { st = fs.lstatSync(gitDir); } catch { return findings; }
  if (!st.isDirectory()) {
    findings.push({ severity: 'medium', rule: 'gitdir-file', title: '.git is a file (points git at another directory)', file: '.git' });
    return findings;
  }

  const configFile = path.join(gitDir, 'config');
  if (fs.existsSync(configFile)) {
    const text = fs.readFileSync(configFile, 'utf8');
    let section = '';
    text.split(/\r?\n/).forEach((raw, i) => {
      const line = raw.trim();
      const sec = line.match(/^\[([^\]\s"]+)(?:\s+"[^"]*")?\]/);
      if (sec) { section = sec[1].toLowerCase(); return; }
      const kv = line.match(/^([\w.-]+)\s*=\s*(.*)$/);
      if (!kv) return;
      const k = kv[1].toLowerCase();
      const v = kv[2];
      const hit = (severity, title) => findings.push({ severity, rule: 'gitdir-config', title, file: '.git/config', line: i + 1, snippet: raw });
      if (section === 'core' && k === 'fsmonitor' && !/^(false|true|0|1|no|yes)$/i.test(v)) hit('critical', 'core.fsmonitor runs a program on EVERY git command');
      else if (section === 'core' && ['hookspath', 'sshcommand', 'pager', 'editor', 'askpass', 'gitproxy'].includes(k)) hit('high', `core.${k} makes git run a custom program`);
      else if (section === 'filter' && ['clean', 'smudge', 'process'].includes(k)) hit('critical', `git filter "${k}" runs a program on checkout/commit`);
      else if (section === 'diff' && k === 'textconv') hit('high', 'diff.textconv runs a program on git diff');
      else if (section === 'alias' && v.trim().startsWith('!')) hit('high', 'git alias runs a shell command');
      else if (section === 'credential' && k === 'helper' && v.trim().startsWith('!')) hit('high', 'credential helper runs a shell command');
      else if ((section === 'include' || section === 'includeif') && k === 'path') hit('high', 'git config includes another config file');
      else if (section === 'uploadpack' || section === 'receive') {
        if (/packobjectshook|procreceive/.test(k)) hit('high', `${section}.${k} runs a program`);
      }
    });
  }

  const hooksDir = path.join(gitDir, 'hooks');
  if (fs.existsSync(hooksDir)) {
    for (const name of fs.readdirSync(hooksDir)) {
      if (!name.endsWith('.sample')) {
        findings.push({ severity: 'high', rule: 'gitdir-hook', title: `Active git hook "${name}" (runs automatically on git commands)`, file: `.git/hooks/${name}` });
      }
    }
  }
  return findings;
}
