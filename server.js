// Local dev server: adapts Node http to the shared Web handler in core.mjs.
import http from 'http';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { handle, runScheduled } from './core.mjs';

const dir = path.dirname(fileURLToPath(import.meta.url));
const mem = {};
const versions = {};
const store = {
  get: async (kind, id) => structuredClone(mem[kind + '/' + id] ?? null),
  put: async (kind, id, v) => { const key = kind + '/' + id; mem[key] = structuredClone(v); versions[key] = (versions[key] || 0) + 1; },
  getVersion: async (kind, id) => { const key = kind + '/' + id; return mem[key] ? { value: structuredClone(mem[key]), version: versions[key] } : null; },
  putIfVersion: async (kind, id, value, version) => { const key = kind + '/' + id; if (!mem[key] || versions[key] !== version) return false; mem[key] = structuredClone(value); versions[key]++; return true; },
  del: async (kind, id) => { delete mem[kind + '/' + id]; },
  list: async (kind, n) => Object.keys(mem).filter(k => k.startsWith(kind + '/')).sort().reverse().slice(0, n).map(k => structuredClone(mem[k]))
};
setInterval(() => runScheduled(store).catch(console.error), 60000);
const types = { '.html': 'text/html', '.json': 'application/json', '.js': 'text/javascript', '.svg': 'image/svg+xml' };

http.createServer(async (req, res) => {
  const { pathname } = new URL(req.url, 'http://x');
  if (pathname.startsWith('/api/') || pathname.startsWith('/webhook/')) {
    const chunks = []; for await (const c of req) chunks.push(c);
    const r = await handle(new Request(`http://${req.headers.host}${req.url}`, {
      method: req.method, headers: req.headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(chunks)
    }), store);
    res.writeHead(r.status, Object.fromEntries(r.headers));
    return res.end(await r.text());
  }
  const root = path.join(dir, 'public');
  const file = path.join(root, pathname === '/' ? 'index.html' : pathname);
  if (!file.startsWith(root) || !fs.existsSync(file)) { res.writeHead(404); return res.end('Not found'); }
  res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' });
  fs.createReadStream(file).pipe(res);
}).listen(process.env.PORT || 3000, () => console.log('Social Hub on http://localhost:' + (process.env.PORT || 3000)));
