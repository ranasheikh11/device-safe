/**
 * sources.js — things the scanner can read files from. None of them execute anything.
 *
 * Entry shape:
 *   { path, kind: 'file'|'symlink'|'submodule', executable, size, sha?,
 *     read(): Promise<Buffer>, readHead(n): Promise<Buffer>, linkTarget?: string }
 */

import fs from 'node:fs';
import path from 'node:path';
import { listTree, BlobReader, readBlobHead } from './git.js';

// ─── Git object database (used for clone quarantine; nothing is checked out) ──
export class GitTreeSource {
  constructor(gitDir, ref = 'HEAD') {
    this.gitArgs = ['--git-dir', gitDir];
    this.ref = ref;
    this.describe = `git tree ${ref}`;
  }

  async *entries() {
    const tree = await listTree(this.gitArgs, this.ref);
    const reader = new BlobReader(this.gitArgs);
    try {
      for (const e of tree) yield* gitEntry(e, reader, this.gitArgs);
    } finally {
      reader.close();
    }
  }
}

// ─── Specific blobs (used for pre-push: every file version in outgoing commits) ─
export class GitBlobListSource {
  /** @param {Array<{path, sha, mode, commit}>} blobs */
  constructor(blobs, cwd) {
    this.blobs = blobs;
    this.cwd = cwd;
    this.gitArgs = [];
    this.describe = 'outgoing commits';
  }

  async *entries() {
    const reader = new BlobReader(this.gitArgs, this.cwd);
    try {
      for (const b of this.blobs) {
        // size is unknown here; read() fetches the blob, the scanner applies limits after.
        yield* gitEntry({ ...b, type: b.mode === '160000' ? 'commit' : 'blob', size: -1 }, reader, this.gitArgs, this.cwd);
      }
    } finally {
      reader.close();
    }
  }
}

async function* gitEntry(e, reader, gitArgs, cwd) {
  if (e.type === 'commit' || e.mode === '160000') {
    yield { path: e.path, kind: 'submodule', size: 0, sha: e.sha, commit: e.commit };
    return;
  }
  if (e.type !== 'blob') return;
  const read = () => reader.read(e.sha);
  if (e.mode === '120000') {
    const target = (await read()).toString('utf8');
    yield { path: e.path, kind: 'symlink', size: e.size, sha: e.sha, linkTarget: target, commit: e.commit };
    return;
  }
  yield {
    path: e.path,
    kind: 'file',
    executable: e.mode === '100755',
    size: e.size,
    sha: e.sha,
    commit: e.commit,
    read,
    readHead: (n) => readBlobHead(gitArgs, e.sha, n, cwd),
  };
}

// ─── Folder on disk (e.g. a downloaded ZIP you already extracted) ─────────────
export const DEFAULT_SKIP_DIRS = new Set([
  'node_modules', '.dart_tool', '.gradle', 'Pods', '.pub-cache', '.venv', 'venv',
  '__pycache__', 'DerivedData', '.next', '.nuxt', '.turbo', '.cache',
]);

export class FsSource {
  constructor(root, { includeDeps = false } = {}) {
    this.root = path.resolve(root);
    this.includeDeps = includeDeps;
    this.skipped = [];
    this.describe = this.root;
  }

  async *entries() {
    const st = fs.lstatSync(this.root);
    if (st.isFile()) {
      yield fileEntry(this.root, path.basename(this.root), st);
      return;
    }
    const stack = [''];
    while (stack.length) {
      const rel = stack.pop();
      const abs = path.join(this.root, rel);
      let names;
      try { names = fs.readdirSync(abs); } catch { continue; }
      for (const name of names) {
        const childRel = rel ? `${rel}/${name}` : name;
        const childAbs = path.join(abs, name);
        let cst;
        try { cst = fs.lstatSync(childAbs); } catch { continue; }
        if (cst.isSymbolicLink()) {
          let target = '';
          try { target = fs.readlinkSync(childAbs); } catch {}
          yield { path: childRel, kind: 'symlink', size: 0, linkTarget: target };
        } else if (cst.isDirectory()) {
          if (name === '.git' && rel === '') continue; // inspected separately (gitdir checks)
          if (!this.includeDeps && DEFAULT_SKIP_DIRS.has(name)) {
            this.skipped.push(childRel);
            continue;
          }
          stack.push(childRel);
        } else if (cst.isFile()) {
          yield fileEntry(childAbs, childRel, cst);
        }
      }
    }
  }
}

function fileEntry(abs, rel, st) {
  return {
    path: rel.split(path.sep).join('/'),
    kind: 'file',
    executable: process.platform !== 'win32' && (st.mode & 0o111) !== 0,
    size: st.size,
    absPath: abs,
    read: () => fs.promises.readFile(abs),
    readHead: async (n) => {
      const fh = await fs.promises.open(abs, 'r');
      try {
        const buf = Buffer.alloc(Math.min(n, st.size));
        await fh.read(buf, 0, buf.length, 0);
        return buf;
      } finally {
        await fh.close();
      }
    },
  };
}
