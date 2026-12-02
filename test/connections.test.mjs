import test from 'node:test';
import assert from 'node:assert/strict';
import { createPost, handle, runScheduled } from '../core.mjs';

function memoryStore() {
  const data = new Map(), versions = new Map(), key = (kind, id) => `${kind}/${id}`;
  return {
    async get(kind, id) { return structuredClone(data.get(key(kind, id)) ?? null); },
    async put(kind, id, value) { const k = key(kind, id); data.set(k, structuredClone(value)); versions.set(k, (versions.get(k) || 0) + 1); },
    async getVersion(kind, id) { const k = key(kind, id); return data.has(k) ? { value: structuredClone(data.get(k)), version: versions.get(k) } : null; },
    async putIfVersion(kind, id, value, version) { const k = key(kind, id); if (!data.has(k) || versions.get(k) !== version) return false; data.set(k, structuredClone(value)); versions.set(k, version + 1); return true; },
    async del(kind, id) { data.delete(key(kind, id)); },
    async list(kind, limit) { return [...data.entries()].filter(([k]) => k.startsWith(kind + '/')).slice(0, limit).map(([, v]) => structuredClone(v)); }
  };
}
const request = (path, method = 'GET', cookie = '', body, origin = 'https://hub.example') =>
  new Request('https://hub.example' + path, { method, headers: { cookie, origin, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });

test('Facebook authorization requires the original session, protects tokens and publishes to the selected Page', async () => {
  const names = ['APP_PASSWORD', 'SESSION_SECRET', 'APP_ORIGIN', 'CONNECTION_KEY', 'META_APP_ID', 'META_APP_SECRET', 'FB_PAGE_ID', 'FB_PAGE_TOKEN'];
  const previous = Object.fromEntries(names.map(name => [name, process.env[name]])), oldFetch = globalThis.fetch;
  Object.assign(process.env, { APP_PASSWORD: 'password', SESSION_SECRET: 'secret', APP_ORIGIN: 'https://hub.example', CONNECTION_KEY: Buffer.alloc(32, 7).toString('base64'), META_APP_ID: 'app-id', META_APP_SECRET: 'app-secret' });
  delete process.env.FB_PAGE_ID; delete process.env.FB_PAGE_TOKEN;
  const store = memoryStore();
  let published;
  globalThis.fetch = async (input, options) => {
    const url = new URL(input);
    if (url.pathname.endsWith('/oauth/access_token')) {
      return Response.json({ access_token: url.searchParams.has('fb_exchange_token') ? 'long-user-token' : 'short-user-token' });
    }
    if (url.pathname.endsWith('/me/accounts')) return Response.json({ data: [{ id: '123', name: 'My Page', access_token: 'private-page-token', tasks: ['CREATE_CONTENT'] }] });
    if (url.pathname.endsWith('/123/feed')) { published = JSON.parse(options.body); return Response.json({ id: 'post-id' }); }
    throw new Error('Unexpected request');
  };
  try {
    assert.equal((await handle(request('/api/connections/facebook/start', 'POST'), store)).status, 401);
    const login = await handle(request('/api/login', 'POST', '', { password: 'password' }), store);
    assert.match(login.headers.get('set-cookie'), /SameSite=Lax/);
    const cookie = login.headers.get('set-cookie').split(';')[0];
    assert.equal((await handle(request('/api/connections/facebook/start', 'POST', cookie, null, 'https://evil.example'), store)).status, 403);
    const started = await handle(request('/api/connections/facebook/start', 'POST', cookie), store);
    const authorization = new URL((await started.json()).url);
    assert.equal(authorization.hostname, 'www.facebook.com');
    assert.equal(authorization.searchParams.get('redirect_uri'), 'https://hub.example/api/connections/facebook/callback');
    const state = authorization.searchParams.get('state');
    const otherLogin = await handle(request('/api/login', 'POST', '', { password: 'password' }), store);
    const otherCookie = otherLogin.headers.get('set-cookie').split(';')[0];
    assert.equal((await handle(request('/api/connections/facebook/callback?state=' + state + '&code=code', 'GET', otherCookie), store)).status, 400);
    const callback = await handle(request('/api/connections/facebook/callback?state=' + state + '&code=code', 'GET', cookie), store);
    assert.equal(callback.headers.get('location'), 'https://hub.example/?connection=choose');
    assert.equal((await handle(request('/api/connections/facebook/callback?state=' + state + '&code=code', 'GET', cookie), store)).status, 400);
    const pages = await (await handle(request('/api/connections/facebook/pages', 'GET', cookie), store)).json();
    assert.deepEqual(pages, { pages: [{ id: '123', name: 'My Page' }] });
    const selected = await handle(request('/api/connections/facebook/select', 'POST', cookie, { id: '123' }), store);
    assert.equal(selected.status, 200);
    assert.equal(JSON.stringify(await store.get('connection', 'facebook')).includes('private-page-token'), false);
    assert.equal((await handle(request('/api/connections/facebook/select', 'POST', cookie, { id: '123' }), store)).status, 404);
    const networks = await (await handle(request('/api/networks', 'GET', cookie), store)).json();
    assert.equal(networks.find(n => n.name === 'facebook').connected, true);
    const post = await createPost(store, { text: 'Hello', networks: ['facebook'] });
    assert.equal(post.status, 'published');
    assert.equal(published.access_token, 'private-page-token');
    assert.equal((await handle(request('/api/connections/facebook/disconnect', 'POST', cookie), store)).status, 200);
    assert.equal(await store.get('connection', 'facebook'), null);
    await handle(request('/api/logout', 'POST', cookie), store);
    assert.equal((await handle(request('/api/networks', 'GET', cookie), store)).status, 401);
  } finally {
    globalThis.fetch = oldFetch;
    for (const name of names) { if (previous[name] === undefined) delete process.env[name]; else process.env[name] = previous[name]; }
  }
});

test('Facebook connection stays disabled without encryption and origin configuration', async () => {
  const names = ['APP_PASSWORD', 'SESSION_SECRET', 'APP_ORIGIN', 'CONNECTION_KEY', 'META_APP_ID', 'META_APP_SECRET'];
  const previous = Object.fromEntries(names.map(name => [name, process.env[name]]));
  Object.assign(process.env, { APP_PASSWORD: 'password', SESSION_SECRET: 'secret', META_APP_ID: 'app', META_APP_SECRET: 'secret' });
  delete process.env.APP_ORIGIN; delete process.env.CONNECTION_KEY;
  const store = memoryStore();
  try {
    const login = await handle(request('/api/login', 'POST', '', { password: 'password' }), store);
    const cookie = login.headers.get('set-cookie').split(';')[0];
    const response = await handle(request('/api/connections/facebook/start', 'POST', cookie), store);
    assert.equal(response.status, 503);
    assert.match((await response.json()).error, /APP_ORIGIN/);
  } finally {
    for (const name of names) { if (previous[name] === undefined) delete process.env[name]; else process.env[name] = previous[name]; }
  }
});

test('expired pending Page credentials are removed by scheduler', async () => {
  const store = memoryStore();
  await store.put('oauth-pages', 'session', { id: 'session', expires: Date.now() - 1, sealed: { data: 'secret' } });
  await runScheduled(store);
  assert.deepEqual(await store.get('oauth-pages', 'session'), { id: 'session', expires: 0 });
});
