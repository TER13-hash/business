import test from 'node:test';
import assert from 'node:assert/strict';
import { createPost, handle, retryPost, runScheduled } from '../core.mjs';

function memoryStore() {
  const data = new Map(), versions = new Map();
  const key = (kind, id) => `${kind}/${id}`;
  return {
    async get(kind, id) { return structuredClone(data.get(key(kind, id)) ?? null); },
    async put(kind, id, value) { const k = key(kind, id); data.set(k, structuredClone(value)); versions.set(k, (versions.get(k) || 0) + 1); },
    async getVersion(kind, id) { const k = key(kind, id); return data.has(k) ? { value: structuredClone(data.get(k)), version: versions.get(k) } : null; },
    async putIfVersion(kind, id, value, version) {
      const k = key(kind, id);
      if (!data.has(k) || versions.get(k) !== version) return false;
      data.set(k, structuredClone(value)); versions.set(k, version + 1); return true;
    },
    async del(kind, id) { data.delete(key(kind, id)); },
    async list(kind, limit) { return [...data.entries()].filter(([k]) => k.startsWith(kind + '/')).slice(0, limit).map(([, v]) => structuredClone(v)); }
  };
}

test('unconfigured destinations fail instead of reporting demo success', async () => {
  const previous = process.env.TG_BOT_TOKEN;
  delete process.env.TG_BOT_TOKEN;
  try {
    const p = await createPost(memoryStore(), { text: 'Hello', networks: ['telegram'] });
    assert.equal(p.status, 'needs attention');
    assert.deepEqual(p.results, [{ network: 'telegram', ok: false, error: 'Not configured' }]);
  } finally { if (previous !== undefined) process.env.TG_BOT_TOKEN = previous; }
});

test('scheduled edits, cancellation and overlapping scheduler runs', async () => {
  const store = memoryStore(), oldFetch = globalThis.fetch, oldNow = Date.now;
  const env = { ...process.env };
  process.env.APP_PASSWORD = 'password'; process.env.SESSION_SECRET = 'secret';
  process.env.TG_BOT_TOKEN = 'token'; process.env.TG_CHAT_ID = 'chat';
  let now = oldNow(), calls = 0, sentText;
  Date.now = () => now;
  globalThis.fetch = async (_url, options) => { calls++; sentText = JSON.parse(options.body).text; await new Promise(resolve => setTimeout(resolve, 5)); return Response.json({ ok: true, result: { message_id: 7 } }); };
  const request = (path, method, value, cookie) => new Request('http://localhost' + path, { method, headers: { 'Content-Type': 'application/json', ...(cookie ? { cookie } : {}) }, ...(value ? { body: JSON.stringify(value) } : {}) });
  try {
    const login = await handle(request('/api/login', 'POST', { password: 'password' }), store);
    const cookie = login.headers.get('set-cookie').split(';')[0];
    const invalid = await handle(request('/api/posts', 'POST', { text: 'Hello', networks: ['wechat'] }, cookie), store);
    assert.equal(invalid.status, 400);
    const created = await handle(request('/api/posts', 'POST', { text: 'Original', networks: ['telegram'], scheduledAt: now + 60000 }, cookie), store);
    const post = await created.json();
    const updated = await handle(request('/api/posts/' + post.id, 'PUT', { text: 'Updated', networks: ['telegram'], scheduledAt: now + 120000 }, cookie), store);
    assert.equal(updated.status, 200);
    now += 60000;
    assert.equal(await runScheduled(store), 0);
    now += 60000;
    await Promise.all([runScheduled(store), runScheduled(store)]);
    const saved = await store.get('post', post.id);
    assert.equal(calls, 1);
    assert.equal(sentText, 'Updated');
    assert.equal(saved.text, 'Updated');
    assert.equal(saved.status, 'published');
    assert.equal((await handle(request('/api/posts/' + post.id, 'DELETE', null, cookie), store)).status, 409);

    const next = await createPost(store, { text: 'Cancel me', networks: ['telegram'], scheduledAt: now + 60000 });
    assert.equal((await handle(request('/api/posts/' + next.id, 'DELETE', null, cookie), store)).status, 200);
    now += 60000;
    await runScheduled(store);
    assert.equal(calls, 1);
    assert.equal((await store.get('post', next.id)).status, 'cancelled');
  } finally {
    globalThis.fetch = oldFetch; Date.now = oldNow;
    for (const name of ['APP_PASSWORD', 'SESSION_SECRET', 'TG_BOT_TOKEN', 'TG_CHAT_ID']) {
      if (env[name] === undefined) delete process.env[name]; else process.env[name] = env[name];
    }
  }
});

test('retry targets failed destinations only', async () => {
  const store = memoryStore(), oldFetch = globalThis.fetch, env = { ...process.env };
  process.env.TG_BOT_TOKEN = 'token'; process.env.TG_CHAT_ID = 'chat'; process.env.X_BEARER_TOKEN = 'token';
  const calls = [];
  globalThis.fetch = async url => {
    calls.push(url);
    if (url.includes('telegram')) return Response.json({ ok: true, result: { message_id: 7 } });
    return calls.filter(x => x.includes('twitter')).length === 1
      ? Response.json({ detail: 'Temporary failure' }, { status: 503 })
      : Response.json({ data: { id: 'tweet' } });
  };
  try {
    const p = await createPost(store, { text: 'Hello', networks: ['telegram', 'x'] });
    assert.equal(p.status, 'needs attention');
    const retried = await retryPost(store, p.id);
    assert.equal(retried.status, 'published');
    assert.equal(calls.filter(x => x.includes('telegram')).length, 1);
    assert.equal(calls.filter(x => x.includes('twitter')).length, 2);
  } finally {
    globalThis.fetch = oldFetch;
    for (const name of ['TG_BOT_TOKEN', 'TG_CHAT_ID', 'X_BEARER_TOKEN']) {
      if (env[name] === undefined) delete process.env[name]; else process.env[name] = env[name];
    }
  }
});

test('TikTok submission is not labeled as published', async () => {
  const oldFetch = globalThis.fetch, token = process.env.TIKTOK_TOKEN;
  process.env.TIKTOK_TOKEN = 'token';
  globalThis.fetch = async () => Response.json({ data: { publish_id: 'ticket' }, error: { code: 'ok' } });
  try {
    const p = await createPost(memoryStore(), { text: 'Hello', networks: ['tiktok'], mediaUrl: 'https://example.com/video.mp4' });
    assert.equal(p.status, 'submitted');
    assert.equal(p.results[0].submitted, true);
  } finally {
    globalThis.fetch = oldFetch;
    if (token === undefined) delete process.env.TIKTOK_TOKEN; else process.env.TIKTOK_TOKEN = token;
  }
});
