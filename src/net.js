/**
 * net.js — minimal HTTPS client (HTTPS only, timeouts, size cap).
 */

import https from 'node:https';
import { VERSION } from './util.js';

export function request(url, { method = 'GET', body, timeout = 20000, maxBytes = 50_000_000, redirects = 3 } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    if (target.protocol !== 'https:') {
      reject(new Error('Only HTTPS requests are allowed'));
      return;
    }
    const payload = body === undefined ? undefined : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const req = https.request(target, {
      method,
      timeout,
      headers: {
        'User-Agent': `repo-shield/${VERSION}`,
        Accept: 'application/json, text/plain, */*',
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}),
      },
    }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirects > 0) {
        res.resume();
        request(new URL(res.headers.location, target).toString(), { method, body, timeout, maxBytes, redirects: redirects - 1 })
          .then(resolve, reject);
        return;
      }
      if (res.statusCode < 200 || res.statusCode >= 300) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode} from ${target.host}`));
        return;
      }
      const chunks = [];
      let size = 0;
      res.on('data', (d) => {
        size += d.length;
        if (size > maxBytes) req.destroy(new Error('Response too large'));
        else chunks.push(d);
      });
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error(`Request to ${target.host} timed out`)));
    req.on('error', reject);
    req.end(payload);
  });
}

export async function requestJson(url, opts) {
  return JSON.parse(await request(url, opts));
}
