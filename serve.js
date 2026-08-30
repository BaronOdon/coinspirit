/**
 * Minimal static server for the Coinspirit pages.
 *
 * Exists because MetaMask does not inject into `file://` pages by default, so
 * renounce.html cannot reach a wallet when opened straight off disk. Binds to
 * 127.0.0.1 only: this page signs an irreversible transaction and has no
 * business being reachable from anywhere but this machine.
 *
 *   node serve.js [port]
 */

import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { join, normalize, extname, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), 'web');
const PORT = Number(process.argv[2] ?? 9300);

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

createServer((req, res) => {
  const path = decodeURIComponent((req.url || '/').split('?')[0]);
  const rel = normalize(path === '/' ? '/renounce.html' : path).replace(/^([/\\])+/, '');
  const file = join(ROOT, rel);

  // Traversal guard: resolve, then refuse anything that escaped the web root.
  if (!file.startsWith(ROOT) || !existsSync(file)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('not found');
  }
  res.writeHead(200, { 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream' });
  res.end(readFileSync(file));
}).listen(PORT, '127.0.0.1', () => {
  console.log(`Coinspirit pages on http://127.0.0.1:${PORT}/renounce.html`);
});
