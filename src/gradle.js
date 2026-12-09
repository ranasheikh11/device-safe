/**
 * gradle.js — verify gradle-wrapper.jar against the official checksums published by Gradle.
 * A tampered wrapper jar runs on every `flutter build apk` / `./gradlew` — a real supply-chain
 * attack vector (this is what the official "gradle/wrapper-validation" GitHub Action checks).
 */

import fs from 'node:fs';
import path from 'node:path';
import { homeDir, ensurePrivateDir } from './util.js';
import { request, requestJson } from './net.js';

function cachePath() {
  return path.join(ensurePrivateDir(homeDir()), 'gradle-wrapper-sha256.json');
}

function loadCache() {
  try {
    const data = JSON.parse(fs.readFileSync(cachePath(), 'utf8'));
    return { sums: new Set(data.sums || []), versions: new Set(data.versions || []) };
  } catch {
    return { sums: new Set(), versions: new Set() };
  }
}

function saveCache(cache) {
  fs.writeFileSync(cachePath(), JSON.stringify({ sums: [...cache.sums], versions: [...cache.versions] }), { mode: 0o600 });
}

async function refresh(cache) {
  const versions = await requestJson('https://services.gradle.org/versions/all', { timeout: 30000 });
  const todo = versions.filter((v) => v.wrapperChecksumUrl && !v.snapshot && !v.nightly && !cache.versions.has(v.version));
  let i = 0;
  const worker = async () => {
    while (i < todo.length) {
      const v = todo[i++];
      try {
        const url = v.wrapperChecksumUrl;
        if (!url.startsWith('https://services.gradle.org/')) continue;
        const sum = (await request(url, { timeout: 20000, maxBytes: 1000 })).trim();
        if (/^[a-f0-9]{64}$/.test(sum)) {
          cache.sums.add(sum);
          cache.versions.add(v.version);
        }
      } catch {}
    }
  };
  await Promise.all(Array.from({ length: 16 }, worker));
  saveCache(cache);
}

/** @returns {Promise<'valid'|'invalid'|'unknown'>} */
export async function verifyWrapperSha(sha, { offline } = {}) {
  const cache = loadCache();
  if (cache.sums.has(sha)) return 'valid';
  if (offline) return 'unknown';
  try {
    await refresh(cache);
  } catch {
    return 'unknown';
  }
  return cache.sums.has(sha) ? 'valid' : 'invalid';
}
