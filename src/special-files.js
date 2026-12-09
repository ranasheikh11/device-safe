/**
 * special-files.js — checks for files that tools EXECUTE AUTOMATICALLY
 * (npm install scripts, VS Code tasks, devcontainer commands, git hooks, Gradle wrapper…).
 * These are the most common real-world ways a "harmless" repo infects a developer machine.
 */

import { CONTENT_RULES } from './rules.js';
import { lineOf } from './util.js';

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'prepack', 'postpack', 'dependencies'];
const DANGEROUS_SCRIPT = /\bnode\s+-e\b|\bnode\s+--eval\b|cu[r]l\s|wg[e]t\s|https?:\/\/|base64|power[s]hell|\|\s*(?:ba|z)?sh\b|\beval\b|\bnc\s|bash\s+-c|python[23]?\s+-c|osascr[i]pt|\.(?:exe|dll|scr|vbs|bat|ps1)\b/i;

function findLine(text, needle) {
  const i = text.indexOf(needle);
  return i >= 0 ? lineOf(text, i) : undefined;
}

export function checkSpecialFile(file, text, ctx, add) {
  const lower = file.toLowerCase();
  const base = lower.split('/').pop();

  // ── npm: package.json lifecycle scripts run automatically on `npm install` ──
  if (base === 'package.json') {
    let pkg;
    try { pkg = JSON.parse(text); } catch { return; }
    const scripts = pkg && typeof pkg.scripts === 'object' ? pkg.scripts : {};
    for (const name of LIFECYCLE) {
      const cmd = scripts[name];
      if (typeof cmd !== 'string') continue;
      const ruleHit = CONTENT_RULES.find((r) => (r.severity === 'critical' || r.severity === 'high') && r.re.test(cmd));
      const dangerous = ruleHit || DANGEROUS_SCRIPT.test(cmd);
      add({
        severity: ruleHit ? 'critical' : dangerous ? 'high' : 'medium',
        rule: 'npm-lifecycle-script',
        title: dangerous
          ? `"${name}" script runs a suspicious command automatically on npm install`
          : `"${name}" script runs automatically on npm install`,
        file, line: findLine(text, `"${name}"`), snippet: cmd,
        advice: 'Read what this script does before running npm install. Use `npm install --ignore-scripts` if unsure.',
      });
    }
    for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      for (const [dep, spec] of Object.entries(pkg?.[field] || {})) {
        if (typeof spec !== 'string') continue;
        if (/^https?:\/\//i.test(spec) && !/^https:\/\/(?:registry\.npmjs\.org|github\.com|codeload\.github\.com)\//i.test(spec)) {
          add({ severity: 'medium', rule: 'npm-url-dependency', title: `Dependency "${dep}" is downloaded from a raw URL`, file, line: findLine(text, `"${dep}"`), snippet: spec });
        }
      }
    }
    return;
  }

  // ── .npmrc can change which shell / registry npm uses ──
  if (base === '.npmrc') {
    const m = text.match(/^\s*(script-shell|node-options|onload-script)\s*=.*$/im);
    if (m) add({ severity: 'high', rule: 'npmrc-exec', title: `.npmrc sets "${m[1]}" (can run arbitrary code during npm commands)`, file, line: lineOf(text, m.index), snippet: m[0] });
    const reg = text.match(/^\s*(?:@[\w-]+:)?registry\s*=\s*(\S+)/im);
    if (reg && !/registry\.(?:npmjs\.org|yarnpkg\.com)/i.test(reg[1])) {
      add({ severity: 'medium', rule: 'npmrc-registry', title: 'Uses a non-default npm registry', file, line: lineOf(text, reg.index), snippet: reg[0] });
    }
    return;
  }

  if (base === '.yarnrc.yml' && /^\s*yarnPath\s*:/m.test(text)) {
    add({ severity: 'medium', rule: 'yarn-path', title: 'yarnPath: running yarn executes a JavaScript file committed in this repo', file, line: findLine(text, 'yarnPath') });
  }

  // ── VS Code: tasks that run when the folder is opened ──
  if (lower.endsWith('.vscode/tasks.json')) {
    const m = text.match(/"runOn"\s*:\s*"folderOpen"/);
    if (m) {
      add({
        severity: 'critical', rule: 'vscode-autorun',
        title: 'VS Code task runs AUTOMATICALLY when the folder is opened',
        file, line: lineOf(text, m.index), snippet: m[0],
        advice: 'This is a known attack used in fake job-interview repos. Never open this folder in VS Code until removed.',
      });
    }
    return;
  }
  if (lower.endsWith('.vscode/settings.json')) {
    const re = /"((?:[\w.]+\.)?(?:path|executablePath|interpreterPath|defaultInterpreterPath|serverPath|shell(?:\.\w+)?|shellArgs(?:\.\w+)?|profiles\.\w+|env\.\w+))"\s*:/gi;
    let m;
    while ((m = re.exec(text))) {
      add({ severity: 'medium', rule: 'vscode-exec-setting', title: `VS Code setting "${m[1]}" points to a program to run`, file, line: lineOf(text, m.index), snippet: m[0] });
    }
    return;
  }

  // ── Dev containers: initializeCommand runs on YOUR machine, not in the container ──
  if (/(^|\/)\.?devcontainer(\.json|\/devcontainer\.json)$/.test(lower)) {
    const m = text.match(/"initializeCommand"\s*:/);
    if (m) add({ severity: 'high', rule: 'devcontainer-host-cmd', title: 'devcontainer "initializeCommand" runs on the host machine', file, line: lineOf(text, m.index) });
    return;
  }

  // ── direnv runs .envrc whenever you cd into the folder ──
  if (base === '.envrc') {
    add({ severity: 'medium', rule: 'direnv', title: '.envrc runs automatically if you use direnv', file });
    return;
  }

  // ── Husky / committed hooks (installed by npm "prepare") ──
  if (/(^|\/)\.husky\/[^/_][^/]*$/.test(lower)) {
    add({ severity: 'medium', rule: 'husky-hook', title: 'Git hook that npm install will activate', file });
    return;
  }

  // ── Submodules ──
  if (base === '.gitmodules') {
    const pathRe = /^\s*path\s*=\s*(.+)$/gim;
    let p;
    while ((p = pathRe.exec(text))) {
      if (/(^|[\\/])\.\.([\\/]|$)|^[\\/]|(^|[\\/])\.git([\\/]|$)/i.test(p[1].trim())) {
        add({ severity: 'critical', rule: 'submodule-path', title: 'Submodule path escapes the repo or targets .git', file, line: lineOf(text, p.index), snippet: p[1].trim() });
      }
    }
    const urlRe = /^\s*url\s*=\s*(.+)$/gim;
    let m;
    while ((m = urlRe.exec(text))) {
      const url = m[1].trim();
      // Relative URLs like "../other.git" are normal; leading "-" / ext:: / file: are injection tricks.
      const bad = /^-|ext::|^file:/i.test(url);
      add({
        severity: bad ? 'critical' : 'medium', rule: 'submodule',
        title: bad ? 'Submodule URL with an injection/escape pattern' : 'Submodule (NOT downloaded or scanned — scan it separately)',
        file, line: lineOf(text, m.index), snippet: url,
      });
    }
    const upd = text.match(/^\s*update\s*=\s*!.*$/im);
    if (upd) add({ severity: 'critical', rule: 'submodule-command', title: 'Submodule "update = !command" runs a shell command', file, line: lineOf(text, upd.index), snippet: upd[0] });
    return;
  }

  if (base === '.gitattributes') {
    const m = text.match(/\b(?:filter|diff|merge)=(?!lfs\b)[\w-]+/);
    if (m) add({ severity: 'info', rule: 'git-attributes-driver', title: 'Custom git filter/diff driver (inert unless you configure it)', file, line: lineOf(text, m.index), snippet: m[0] });
    return;
  }

  // ── Gradle wrapper: Flutter/Android builds run this ──
  if (lower.endsWith('gradle/wrapper/gradle-wrapper.properties')) {
    const m = text.match(/^\s*distributionUrl\s*=\s*(\S+)/m);
    if (m) {
      const url = m[1].replace(/\\:/g, ':');
      if (!/^https:\/\/services\.gradle\.org\/distributions\//.test(url)) {
        add({ severity: 'high', rule: 'gradle-distribution', title: 'Gradle is downloaded from a NON-official server', file, line: lineOf(text, m.index), snippet: url,
          advice: 'distributionUrl must point to https://services.gradle.org/distributions/' });
      }
    }
    return;
  }
  if (lower.endsWith('gradle/wrapper/gradle-wrapper.jar')) {
    ctx.gradleJars.push(file); // verified against official checksums later
    return;
  }

  // ── Python packaging: setup.py runs on pip install ──
  if (base === 'setup.py') {
    const net = /\burllib|requests\.|socket\.|subprocess|os\.system|os\.popen|http\.client/.test(text);
    const hook = /cmdclass\s*=/.test(text);
    if (net) {
      add({ severity: hook ? 'high' : 'medium', rule: 'setup-py-exec', title: hook ? 'setup.py overrides install AND runs commands/network calls' : 'setup.py runs commands or network calls during install', file });
    }
    return;
  }

  // ── macOS LaunchAgent plist shipped in a repo ──
  if (lower.endsWith('.plist') && /<key>ProgramArguments<\/key>/.test(text) && /<key>RunAtLoad<\/key>\s*<true\/>/.test(text)) {
    add({ severity: 'high', rule: 'launch-plist', title: 'macOS launch plist that runs a program at login', file });
  }

  // ── Dart / Flutter dependencies from non pub.dev sources ──
  if (base === 'pubspec.lock') {
    const re = /^\s+url:\s*"?(https?:\/\/[^"\s]+)"?/gm;
    let m;
    while ((m = re.exec(text))) {
      if (!/^https:\/\/pub\.(?:dev|dartlang\.org)\/?$/.test(m[1])) {
        add({ severity: 'medium', rule: 'pub-registry', title: 'Dart package from a non pub.dev server', file, line: lineOf(text, m.index), snippet: m[1] });
      }
    }
  }
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
    const re = /"resolved"\s*:\s*"(https?:\/\/[^"]+)"/g;
    const hosts = new Set();
    let m;
    while ((m = re.exec(text))) {
      try {
        const host = new URL(m[1]).host;
        if (!/^registry\.(?:npmjs\.org|yarnpkg\.com)$/.test(host) && !hosts.has(host)) {
          hosts.add(host);
          add({ severity: 'medium', rule: 'npm-lock-host', title: `Lockfile downloads packages from ${host}`, file, line: lineOf(text, m.index), snippet: m[1] });
        }
      } catch {}
    }
  }
}
