/**
 * util.js — shared helpers (Node built-ins only; repo-shield has ZERO dependencies on purpose)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';

export const VERSION = '1.0.0';

export function homeDir() {
  return process.env.REPO_SHIELD_HOME || path.join(os.homedir(), '.repo-shield');
}

export function ensurePrivateDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(dir, 0o700); } catch {}
  return dir;
}

/** A fresh owner-only directory inside ~/.repo-shield/quarantine.noindex
 *  (".noindex" stops macOS Spotlight/QuickLook from opening anything inside it). */
export function makeQuarantineDir(prefix) {
  const root = ensurePrivateDir(path.join(homeDir(), 'quarantine.noindex'));
  const dir = path.join(root, `${prefix}-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`);
  return ensurePrivateDir(dir);
}

// ─── Colours ──────────────────────────────────────────────────────────────────
const colorOn = () => Boolean(process.stdout.isTTY) && !('NO_COLOR' in process.env);
const wrap = (code) => (text) => (colorOn() ? `\x1b[${code}m${text}\x1b[0m` : String(text));
export const color = {
  red: wrap('31'), green: wrap('32'), yellow: wrap('33'), blue: wrap('34'),
  magenta: wrap('35'), cyan: wrap('36'), gray: wrap('90'), bold: wrap('1'),
  redBold: wrap('1;31'), greenBold: wrap('1;32'), yellowBold: wrap('1;33'),
};

// ─── Severity ─────────────────────────────────────────────────────────────────
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const severityRank = (s) => SEVERITIES.indexOf(s);
export const isBlocking = (s) => s === 'critical' || s === 'high';

/**
 * Make untrusted text safe to print: removes ANSI escapes, control characters and
 * Unicode bidi/zero-width characters (a malicious file must not be able to hijack the terminal).
 */
export function sanitize(text, max = 160) {
  let s = String(text ?? '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/[\t\r\n]+/g, ' ')
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '␣')
    .trim();
  if (s.length > max) s = `${s.slice(0, max - 1)}…`;
  return s;
}

export function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

/** Remove a directory tree even when git made files read-only (Windows). */
export function forceRemove(target) {
  if (!target || !fs.existsSync(target)) return;
  try {
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  } catch {
    makeWritable(target);
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

function makeWritable(p) {
  let st;
  try { st = fs.lstatSync(p); } catch { return; }
  if (st.isSymbolicLink()) return;
  try { fs.chmodSync(p, st.isDirectory() ? 0o700 : 0o600); } catch {}
  if (st.isDirectory()) {
    for (const name of fs.readdirSync(p)) makeWritable(path.join(p, name));
  }
}

/** Ask a question on the terminal. Returns null when there is no interactive terminal. */
export function ask(question) {
  if (!process.stdin.isTTY) return Promise.resolve(null);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
}

/** 1-based line number of a character index. */
export function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/** The line containing `index`, cut to a window of at most `max` characters around it. */
export function lineText(text, index, max = 240) {
  let start = text.lastIndexOf('\n', index - 1) + 1;
  let end = text.indexOf('\n', index);
  if (end < 0) end = text.length;
  if (end - start > max) {
    start = Math.max(start, index - Math.floor(max / 3));
    end = Math.min(end, start + max);
  }
  return text.slice(start, end);
}
