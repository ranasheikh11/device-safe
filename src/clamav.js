/**
 * clamav.js — optional antivirus pass with ClamAV (free, open source) when it is installed.
 *   macOS:   brew install clamav   (then run `freshclam` once)
 *   Windows: https://www.clamav.net/downloads
 *   Linux:   sudo apt install clamav && sudo freshclam
 *
 * Files are written into the private quarantine folder (owner-only, never executable,
 * names replaced by numbers) only for the duration of the scan.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { ensurePrivateDir } from './util.js';

export function findClamscan() {
  const finder = process.platform === 'win32' ? 'where' : 'which';
  const res = spawnSync(finder, ['clamscan'], { encoding: 'utf8', windowsHide: true });
  if (res.status === 0) return res.stdout.split(/\r?\n/)[0].trim() || null;
  const candidates = process.platform === 'win32'
    ? ['C:\\Program Files\\ClamAV\\clamscan.exe']
    : ['/opt/homebrew/bin/clamscan', '/usr/local/bin/clamscan', '/usr/bin/clamscan'];
  return candidates.find((p) => fs.existsSync(p)) || null;
}

export class ClamStaging {
  constructor(dir) {
    this.dir = ensurePrivateDir(dir);
    this.map = new Map();
    this.count = 0;
  }

  add(file, buffer) {
    const name = `${this.count++}.bin`;
    fs.writeFileSync(path.join(this.dir, name), buffer, { mode: 0o600 });
    this.map.set(name, file);
  }

  /** @returns {Promise<{infected: Array<{file, signature}>, error?: string}>} */
  scan(clamscan) {
    if (this.count === 0) return Promise.resolve({ infected: [] });
    return new Promise((resolve) => {
      const child = spawn(clamscan, ['--no-summary', '--infected', '--recursive', this.dir], { windowsHide: true });
      let out = '';
      let err = '';
      child.stdout.on('data', (d) => { out += d; });
      child.stderr.on('data', (d) => { err += d; });
      child.on('error', (e) => resolve({ infected: [], error: e.message }));
      child.on('close', (code) => {
        const infected = [];
        for (const line of out.split(/\r?\n/)) {
          const m = line.match(/^(.*):\s+(.+)\s+FOUND$/);
          if (m) infected.push({ file: this.map.get(path.basename(m[1])) || m[1], signature: m[2] });
        }
        resolve(code === 2 && infected.length === 0 ? { infected, error: err.trim() || 'clamscan failed (is the virus database installed? run freshclam)' } : { infected });
      });
    });
  }
}
