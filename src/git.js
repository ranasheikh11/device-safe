/**
 * git.js — hardened git helpers.
 *
 * Every git call is made with spawn() + an argument array (never a shell string), and the
 * clone runs with protections that stop a malicious repository from executing anything:
 *   - core.hooksPath → empty directory (no hooks can run)
 *   - core.fsmonitor=false (fsmonitor is a known code-execution vector)
 *   - protocol.ext.allow=never, protocol.file.allow=user (no ext:: transport tricks)
 *   - fsck of every received object (rejects malformed objects used by git CVEs)
 *   - core.protectNTFS/protectHFS (rejects ".git" path spoofing on Windows/macOS)
 *   - no submodules are fetched, Git LFS downloads are skipped
 */

import { spawn } from 'node:child_process';
import path from 'node:path';
import { homeDir, ensurePrivateDir } from './util.js';

export function emptyHooksDir() {
  return ensurePrivateDir(path.join(homeDir(), 'empty-hooks'));
}

export function hardenedConfig() {
  return [
    '-c', `core.hooksPath=${emptyHooksDir()}`,
    '-c', 'core.fsmonitor=false',
    '-c', 'core.protectNTFS=true',
    '-c', 'core.protectHFS=true',
    '-c', 'protocol.ext.allow=never',
    '-c', 'protocol.file.allow=user',
    '-c', 'transfer.fsckObjects=true',
    '-c', 'fetch.fsckObjects=true',
    '-c', 'submodule.recurse=false',
    '-c', 'filter.lfs.required=false',
  ];
}

const GIT_ENV = {
  GIT_LFS_SKIP_SMUDGE: '1', // never auto-download LFS content that was not scanned
};

/**
 * Run git and resolve with stdout (Buffer).
 * @param {string[]} args
 * @param {{cwd?: string, input?: string|Buffer, interactive?: boolean}} opts
 */
export function runGit(args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn('git', args, {
      cwd: opts.cwd,
      env: { ...process.env, ...GIT_ENV },
      stdio: [
        opts.input !== undefined ? 'pipe' : opts.interactive ? 'inherit' : 'ignore',
        'pipe',
        opts.interactive ? 'inherit' : 'pipe',
      ],
      windowsHide: true,
      shell: false,
    });
    const out = [];
    const err = [];
    child.stdout.on('data', (d) => out.push(d));
    child.stderr?.on('data', (d) => err.push(d));
    child.on('error', (e) => reject(e.code === 'ENOENT' ? new Error('git is not installed or not on PATH') : e));
    child.on('close', (code) => {
      if (code === 0) resolve(Buffer.concat(out));
      else {
        const sub = args.find((a) => !a.startsWith('-') && !a.includes('=')) || '';
        reject(new Error(`git ${sub} failed (exit ${code})${err.length ? `: ${Buffer.concat(err).toString().trim()}` : ''}`));
      }
    });
    if (opts.input !== undefined) child.stdin.end(opts.input);
  });
}

/** List every file in a tree without checking anything out. */
export async function listTree(gitArgs, ref, cwd) {
  const out = await runGit([...gitArgs, 'ls-tree', '-r', '-l', '-z', '--full-tree', ref], { cwd });
  const entries = [];
  for (const record of out.toString('utf8').split('\0')) {
    if (!record) continue;
    const tab = record.indexOf('\t');
    const [mode, type, sha, size] = record.slice(0, tab).trim().split(/\s+/);
    entries.push({ mode, type, sha, size: size === '-' ? 0 : Number(size), path: record.slice(tab + 1) });
  }
  return entries;
}

/** Streams blob contents out of the object database with one long-lived `git cat-file --batch`. */
export class BlobReader {
  constructor(gitArgs, cwd) {
    this.child = spawn('git', [...gitArgs, 'cat-file', '--batch'], {
      cwd, env: { ...process.env, ...GIT_ENV }, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,
    });
    this.chunks = [];
    this.length = 0;
    this.queue = [];
    this.header = null;
    this.closed = false;
    this.child.stdout.on('data', (d) => { this.chunks.push(d); this.length += d.length; this.drain(); });
    this.child.on('error', (e) => this.failAll(e));
    this.child.on('close', () => { this.closed = true; this.failAll(new Error('git cat-file exited')); });
    this.child.stdin.on('error', () => {});
  }

  read(sha) {
    if (this.closed) return Promise.reject(new Error('git cat-file is not running'));
    return new Promise((resolve, reject) => {
      this.queue.push({ resolve, reject });
      this.child.stdin.write(`${sha}\n`);
    });
  }

  drain() {
    while (this.queue.length) {
      if (!this.header) {
        const buf = this.flatten();
        const nl = buf.indexOf(0x0a);
        if (nl < 0) return;
        const parts = buf.subarray(0, nl).toString().split(' ');
        this.header = { skip: nl + 1, missing: parts[1] === 'missing', size: Number(parts[2]) || 0, sha: parts[0] };
      }
      const { skip, missing, size, sha } = this.header;
      if (missing) {
        this.consume(skip);
        this.header = null;
        this.queue.shift().reject(new Error(`missing object ${sha}`));
        continue;
      }
      const need = skip + size + 1; // header + content + trailing newline
      if (this.length < need) return; // wait for more data without copying
      const buf = this.flatten();
      const data = Buffer.from(buf.subarray(skip, skip + size));
      this.consume(need);
      this.header = null;
      this.queue.shift().resolve(data);
    }
  }

  flatten() {
    if (this.chunks.length > 1) this.chunks = [Buffer.concat(this.chunks, this.length)];
    return this.chunks[0] || Buffer.alloc(0);
  }

  consume(n) {
    const rest = this.flatten().subarray(n);
    this.chunks = rest.length ? [rest] : [];
    this.length = rest.length;
  }

  failAll(error) {
    while (this.queue.length) this.queue.shift().reject(error);
  }

  close() {
    try { this.child.stdin.end(); } catch {}
  }
}

/** Read only the first `limit` bytes of a (huge) blob. */
export function readBlobHead(gitArgs, sha, limit, cwd) {
  return new Promise((resolve) => {
    const child = spawn('git', [...gitArgs, 'cat-file', 'blob', sha], {
      cwd, env: { ...process.env, ...GIT_ENV }, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true,
    });
    const parts = [];
    let got = 0;
    child.stdout.on('data', (d) => {
      parts.push(d);
      got += d.length;
      if (got >= limit) child.kill();
    });
    child.on('close', () => resolve(Buffer.concat(parts).subarray(0, limit)));
    child.on('error', () => resolve(Buffer.alloc(0)));
  });
}
