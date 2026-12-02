// Shared logic for local server and Netlify Function. Web-standard Request/Response.
import { createHmac, createHash, timingSafeEqual, randomUUID, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
const env = process.env;

const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };
const hmac = (secret, data) => createHmac('sha256', secret).update(data).digest('hex');
const WEEK = 7 * 24 * 3600;
const sessionToken = () => { const exp = Math.floor(Date.now() / 1000) + WEEK, nonce = randomBytes(24).toString('base64url'), data = `${exp}.${nonce}`; return { token: `${data}.${hmac(env.SESSION_SECRET, data)}`, id: createHash('sha256').update(nonce).digest('hex'), exp }; };
const sessionCookie = req => /(?:^|;\s*)hub=([^;]+)/.exec(req.headers.get('cookie') || '')?.[1] || '';
async function isAuthed(req, store) {
  if (!env.SESSION_SECRET) return false;
  const [exp, nonce, sig] = sessionCookie(req).split('.');
  if (!nonce || !sig || Number(exp) <= Date.now() / 1000 || !safeEq(sig, hmac(env.SESSION_SECRET, `${exp}.${nonce}`))) return false;
  const session = await store.get('session', createHash('sha256').update(nonce).digest('hex'));
  return !!session && session.exp === Number(exp);
}
const sessionKey = req => createHash('sha256').update(sessionCookie(req)).digest('hex');
function connectionKey() {
  const value = env.CONNECTION_KEY || '';
  if (!/^[A-Za-z0-9+/]{43}=$/.test(value)) throw new Error('CONNECTION_KEY must be a base64-encoded 32-byte key');
  return Buffer.from(value, 'base64');
}
function seal(value) {
  const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', connectionKey(), iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return { iv: iv.toString('base64'), data: data.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
}
function unseal(value) {
  const decipher = createDecipheriv('aes-256-gcm', connectionKey(), Buffer.from(value.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(value.tag, 'base64'));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(value.data, 'base64')), decipher.final()]).toString('utf8'));
}
function oauthConfig() {
  if (!env.META_APP_ID || !env.META_APP_SECRET || !env.APP_ORIGIN) throw new Error('Set META_APP_ID, META_APP_SECRET, APP_ORIGIN and CONNECTION_KEY to enable Facebook connection');
  connectionKey();
  let origin;
  try { origin = new URL(env.APP_ORIGIN); } catch { throw new Error('APP_ORIGIN must be the public HTTPS origin'); }
  if (origin.origin !== env.APP_ORIGIN || (origin.protocol !== 'https:' && !(origin.protocol === 'http:' && origin.hostname === 'localhost'))) throw new Error('APP_ORIGIN must be a bare HTTPS origin (http://localhost is allowed for development)');
  return { redirect: `${origin.origin}/api/connections/facebook/callback`, origin: origin.origin };
}
async function facebookConnection(store) {
  const saved = await store.get('connection', 'facebook');
  return saved ? unseal(saved) : null;
}
const META_API = 'https://graph.facebook.com/v26.0';
async function metaGet(path, params) {
  const url = new URL(META_API + path);
  for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
  const response = await fetch(url);
  const result = await response.json();
  if (!response.ok || result.error) throw new Error(result.error?.message || 'Facebook authorization failed');
  return result;
}
// Meta signs the raw body: X-Hub-Signature-256 = sha256=HMAC(app secret, body)
const metaSigOk = (req, raw) => env.META_APP_SECRET && safeEq(req.headers.get('x-hub-signature-256') || '', 'sha256=' + hmac(env.META_APP_SECRET, raw));
// WeChat: signature = sha1(sorted [token, timestamp, nonce] joined)
const wechatSigOk = (q) => env.WECHAT_TOKEN && safeEq(q.get('signature') || '', createHash('sha1').update([env.WECHAT_TOKEN, q.get('timestamp') || '', q.get('nonce') || ''].sort().join('')).digest('hex'));
export const connectors = {
  facebook: {
    enabled: () => process.env.FB_PAGE_ID && process.env.FB_PAGE_TOKEN,
    async post(text, _mediaUrl, connection) {
      const r = await fetch(`${META_API}/${encodeURIComponent(connection?.id || process.env.FB_PAGE_ID)}/feed`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: text, access_token: connection?.token || process.env.FB_PAGE_TOKEN })
      });
      const j = await r.json();
      if (!r.ok || !j.id) throw new Error(j.error?.message || 'Facebook did not confirm the post');
      return j.id;
    }
  },
  telegram: {
    enabled: () => process.env.TG_BOT_TOKEN && process.env.TG_CHAT_ID,
    async post(text) {
      const r = await fetch(`https://api.telegram.org/bot${process.env.TG_BOT_TOKEN}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: process.env.TG_CHAT_ID, text })
      });
      const j = await r.json();
      if (!r.ok || !j.ok || !j.result?.message_id) throw new Error(j.description || 'Telegram did not confirm the message');
      return String(j.result.message_id);
    }
  },
  x: {
    enabled: () => process.env.X_BEARER_TOKEN, // needs a user-context OAuth2 token with tweet.write
    async post(text) {
      const r = await fetch('https://api.twitter.com/2/tweets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${process.env.X_BEARER_TOKEN}` },
        body: JSON.stringify({ text })
      });
      const j = await r.json();
      if (!r.ok || !j.data?.id) throw new Error(j.detail || 'X did not confirm the post');
      return j.data.id;
    }
  },
  // Instagram requires an image URL (public https). Two steps: create container, then publish.
  instagram: {
    enabled: () => process.env.IG_USER_ID && process.env.IG_TOKEN,
    async post(text, mediaUrl) {
      if (!mediaUrl) throw new Error('Instagram needs an image URL');
      const base = `https://graph.facebook.com/v19.0/${process.env.IG_USER_ID}`;
      const call = async (p, params) => {
        const r = await fetch(`${base}/${p}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...params, access_token: process.env.IG_TOKEN }) });
        const j = await r.json();
        if (!r.ok || !j.id) throw new Error(j.error?.message || 'Instagram did not confirm the request');
        return j.id;
      };
      const creation_id = await call('media', { image_url: mediaUrl, caption: text });
      return call('media_publish', { creation_id });
    }
  },
  // TikTok Content Posting API: video only, pulled from a URL on a domain verified in your TikTok app.
  tiktok: {
    enabled: () => process.env.TIKTOK_TOKEN,
    async post(text, mediaUrl) {
      if (!mediaUrl) throw new Error('TikTok needs a video URL');
      const r = await fetch('https://open.tiktokapis.com/v2/post/publish/video/init/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${process.env.TIKTOK_TOKEN}` },
        body: JSON.stringify({
          post_info: { title: text, privacy_level: process.env.TIKTOK_PRIVACY || 'SELF_ONLY' },
          source_info: { source: 'PULL_FROM_URL', video_url: mediaUrl }
        })
      });
      const j = await r.json();
      if (!r.ok || (j.error?.code && j.error.code !== 'ok') || !j.data?.publish_id) throw new Error(j.error?.message || 'TikTok did not accept the request');
      return j.data.publish_id;
    }
  },
  // WeChat Official Account has no public feed posting API; it is used for messaging (see inbox/reply).
  wechat: { enabled: () => false, async post() { throw new Error('WeChat is messaging-only'); }, messagingOnly: true }
};


let wxToken = { value: null, exp: 0 };
async function wechatToken() {
  if (wxToken.value && Date.now() < wxToken.exp) return wxToken.value;
  const r = await fetch(`https://api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid=${process.env.WECHAT_APPID}&secret=${process.env.WECHAT_SECRET}`);
  const j = await r.json();
  if (!j.access_token) throw new Error(j.errmsg || 'WeChat token error');
  wxToken = { value: j.access_token, exp: Date.now() + (j.expires_in - 60) * 1000 };
  return wxToken.value;
}
// Reply to a customer on the network the message came from. `to` is the sender's platform ID.
const repliers = {
  async wechat(to, text) { // allowed within 48h of the user's last message
    const r = await fetch(`https://api.weixin.qq.com/cgi-bin/message/custom/send?access_token=${await wechatToken()}`, {
      method: 'POST', body: JSON.stringify({ touser: to, msgtype: 'text', text: { content: text } }) });
    const j = await r.json();
    if (j.errcode) throw new Error(j.errmsg);
  },
  async facebook(to, text) { // Messenger
    const r = await fetch(`https://graph.facebook.com/v19.0/me/messages?access_token=${process.env.FB_PAGE_TOKEN}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ recipient: { id: to }, messaging_type: 'RESPONSE', message: { text } }) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error?.message || 'Messenger error');
  },
  async instagram(to, text) { return repliers.facebook(to, text); } // IG DMs use the same Send API with the page token
};

const xmlTag = (x, t) => (x.match(new RegExp(`<${t}><!\\[CDATA\\[(.*?)\\]\\]></${t}>|<${t}>(.*?)</${t}>`, 's')) || []).slice(1).find(Boolean) || '';


const rid = () => Date.now().toString().padStart(15, '0') + '-' + randomUUID();

async function publish(store, networks, text, mediaUrl) {
  return Promise.all(networks.map(async n => {
    const c = connectors[n];
    if (!c) return { network: n, ok: false, error: 'Unknown network' };
    if (c.messagingOnly) return { network: n, ok: false, error: 'messaging-only' };
    try {
      const connection = n === 'facebook' ? await facebookConnection(store) : null;
      if (!connection && !c.enabled()) return { network: n, ok: false, error: 'Not configured' };
      return { network: n, ok: true, id: await c.post(text, mediaUrl, connection), ...(n === 'tiktok' ? { submitted: true } : {}) };
    }
    catch (e) { return { network: n, ok: false, error: e.message }; }
  }));
}

function validatePost({ text, networks, mediaUrl, scheduledAt }, requireSchedule = false) {
  if (typeof text !== 'string' || !text.trim()) return 'Write a post';
  if (!Array.isArray(networks) || !networks.length || new Set(networks).size !== networks.length ||
      networks.some(n => typeof n !== 'string' || !Object.hasOwn(connectors, n) || connectors[n].messagingOnly)) return 'Choose valid publishing destinations';
  if (networks.includes('x') && text.length > 280) return 'X posts must be 280 characters or fewer';
  if (mediaUrl !== undefined && mediaUrl !== '') {
    try { if (typeof mediaUrl !== 'string' || new URL(mediaUrl).protocol !== 'https:') return 'Media URL must use HTTPS'; }
    catch { return 'Enter a valid HTTPS media URL'; }
  }
  if ((networks.includes('instagram') || networks.includes('tiktok')) && !mediaUrl) return 'Instagram and TikTok require a public HTTPS media URL';
  if ((requireSchedule || scheduledAt !== undefined) && (!Number.isFinite(scheduledAt) || scheduledAt <= Date.now() + 30000)) return 'Choose a time at least 30 seconds in the future';
  return null;
}

const finalStatus = results => results.some(r => !r.ok) ? 'needs attention' : results.some(r => r.submitted) ? 'submitted' : 'published';

export async function createPost(store, { text, networks, mediaUrl, scheduledAt }) {
  const post = { id: rid(), text, networks, mediaUrl, time: Date.now(), status: scheduledAt ? 'scheduled' : 'publishing', results: [] };
  if (scheduledAt) post.scheduledAt = scheduledAt;
  await store.put('post', post.id, post);
  if (post.status === 'scheduled') await store.put('sched', post.id, { id: post.id });
  else {
    post.results = await publish(store, networks, text, mediaUrl);
    post.status = finalStatus(post.results);
    await store.put('post', post.id, post);
  }
  return post;
}

export async function retryPost(store, id) {
  const entry = await store.getVersion('post', id);
  if (!entry) return null;
  const post = entry.value;
  if (post.status === 'scheduled' || post.status === 'publishing') throw new Error('This post cannot be retried while scheduled or publishing');
  const failed = post.results.filter(r => !r.ok && r.error !== 'messaging-only').map(r => r.network);
  if (!failed.length) throw new Error('No failed destinations to retry');
  post.status = 'publishing';
  if (!await store.putIfVersion('post', id, post, entry.version)) throw new Error('Post changed; refresh and try again');
  const redo = await publish(store, failed, post.text, post.mediaUrl);
  post.results = [...post.results.filter(r => !failed.includes(r.network)), ...redo];
  post.status = finalStatus(post.results);
  await store.put('post', post.id, post);
  return post;
}

// Called every minute by the Netlify scheduled function.
export async function runScheduled(store) {
  let n = 0;
  for (const session of await store.list('session', 1000)) if (session.id && session.exp <= Date.now() / 1000) await store.del('session', session.id);
  for (const pending of await store.list('oauth-pages', 1000)) {
    if (!pending.id || !pending.expires || pending.expires > Date.now()) continue;
    const entry = await store.getVersion('oauth-pages', pending.id);
    if (entry?.value.expires && entry.value.expires <= Date.now()) await store.putIfVersion('oauth-pages', pending.id, { id: pending.id, expires: 0 }, entry.version);
  }
  for (const { id } of await store.list('sched', 1000)) {
    const entry = await store.getVersion('post', id);
    const p = entry?.value;
    if (!p || p.status !== 'scheduled') { await store.del('sched', id); continue; }
    if (p.scheduledAt > Date.now()) continue;
    p.status = 'publishing'; p.time = Date.now();
    if (!await store.putIfVersion('post', id, p, entry.version)) continue;
    await store.del('sched', id);
    p.results = await publish(store, p.networks, p.text, p.mediaUrl);
    p.status = finalStatus(p.results);
    await store.put('post', p.id, p); n++;
  }
  return n;
}

async function addInbox(store, network, from, text, userId) {
  const m = { id: rid(), network, from, userId, text, time: Date.now() };
  await store.put('msg', m.id, m);
  return m;
}

const DAY = 86400000;
export async function analytics(store, days = 14) {
  const [posts, msgs] = await Promise.all([store.list('post', 500), store.list('msg', 500)]);
  const since = Date.now() - days * DAY, key = t => new Date(t).toISOString().slice(0, 10);
  const series = {};
  for (let i = days - 1; i >= 0; i--) series[key(Date.now() - i * DAY)] = { posts: 0, messages: 0 };
  const byNet = {}, net = n => byNet[n] ||= { posts: 0, failed: 0, messages: 0, replied: 0 };
  let replyMs = 0, replyN = 0;
  for (const p of posts) {
    if (!['published', 'submitted', 'needs attention'].includes(p.status) || p.time < since) continue;
    if (series[key(p.time)]) series[key(p.time)].posts++;
    for (const r of p.results.filter(r => r.error !== 'messaging-only')) { net(r.network).posts++; if (!r.ok) net(r.network).failed++; }
  }
  for (const m of msgs) {
    if (m.time < since) continue;
    if (series[key(m.time)]) series[key(m.time)].messages++;
    net(m.network).messages++;
    if (m.replied) { net(m.network).replied++; if (m.repliedAt) { replyMs += m.repliedAt - m.time; replyN++; } }
  }
  const inRange = msgs.filter(m => m.time >= since);
  return {
    days: Object.entries(series).map(([date, v]) => ({ date, ...v })),
    networks: Object.entries(byNet).map(([name, v]) => ({ name, ...v })),
    totals: {
      posts: posts.filter(p => p.results?.some(r => r.ok && !r.demo && !r.submitted) && p.time >= since).length,
      scheduled: posts.filter(p => p.status === 'scheduled').length,
      messages: inRange.length,
      unreplied: msgs.filter(m => !m.replied).length,
      replyRate: inRange.length ? Math.round(100 * inRange.filter(m => m.replied).length / inRange.length) : 0,
      avgReplyMin: replyN ? Math.round(replyMs / replyN / 60000) : null
    }
  };
}

const NEEDS = {
  facebook: ['FB_PAGE_ID', 'FB_PAGE_TOKEN'], instagram: ['IG_USER_ID', 'IG_TOKEN'], tiktok: ['TIKTOK_TOKEN'],
  telegram: ['TG_BOT_TOKEN', 'TG_CHAT_ID'], x: ['X_BEARER_TOKEN'], wechat: ['WECHAT_APPID', 'WECHAT_SECRET', 'WECHAT_TOKEN']
};
const json = (code, obj) => new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
const text = (code, t) => new Response(t, { status: code });
const redirect = url => new Response(null, { status: 303, headers: { Location: url, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });

export async function handle(req, store) {
  const url = new URL(req.url);
  const p = url.pathname.replace(/^\/\.netlify\/functions\/api/, '');
  const m = req.method;
  const body = async () => { try { return await req.json(); } catch { return {}; } };

  if (m === 'GET' && p === '/api/health')
    return json(200, { configured: !!(env.APP_PASSWORD && env.SESSION_SECRET), authed: await isAuthed(req, store) });
  if (m === 'POST' && p === '/api/login') {
    const { password } = await body();
    if (!env.APP_PASSWORD || !env.SESSION_SECRET) return json(500, { error: 'Setup needed: add APP_PASSWORD and SESSION_SECRET in Netlify environment variables, then redeploy.' });
    const ip = (req.headers.get('x-nf-client-connection-ip') || req.headers.get('x-forwarded-for') || 'local').split(',')[0].trim().replace(/[^\w.:-]/g, '_');
    const rl = (await store.get('rl', ip)) || { n: 0, until: 0 };
    if (rl.until > Date.now()) return json(429, { error: 'Too many attempts. Try again in a few minutes.' });
    if (!safeEq(password || '', env.APP_PASSWORD)) {
      rl.n++; if (rl.n >= 5) { rl.until = Date.now() + 15 * 60000; rl.n = 0; }
      await store.put('rl', ip, rl);
      return json(401, { error: 'Wrong password' });
    }
    if (rl.n) await store.del('rl', ip);
    const r = json(200, { ok: true });
    const session = sessionToken();
    await store.put('session', session.id, { id: session.id, exp: session.exp });
    r.headers.set('Set-Cookie', `hub=${session.token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${WEEK}`);
    return r;
  }
  if (m === 'POST' && p === '/api/logout') {
    if (await isAuthed(req, store)) {
      const nonce = sessionCookie(req).split('.')[1];
      await store.del('session', createHash('sha256').update(nonce).digest('hex'));
      await store.del('oauth-pages', sessionKey(req));
    }
    const r = json(200, { ok: true });
    r.headers.set('Set-Cookie', 'hub=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0');
    return r;
  }
  if (p.startsWith('/api/') && !await isAuthed(req, store)) return json(401, { error: 'Login required' });

  if (p.startsWith('/api/connections/facebook') && m !== 'GET') {
    let config;
    try { config = oauthConfig(); } catch (e) { return json(503, { error: e.message }); }
    if (req.headers.get('origin') !== config.origin) return json(403, { error: 'Invalid request origin' });
  }
  if (m === 'POST' && p === '/api/connections/facebook/start') {
    const config = oauthConfig(), state = randomBytes(32).toString('base64url');
    await store.del('oauth-pages', sessionKey(req));
    await store.put('oauth-state', createHash('sha256').update(state).digest('hex'), { session: sessionKey(req), expires: Date.now() + 10 * 60000, used: false });
    const login = new URL('https://www.facebook.com/v26.0/dialog/oauth');
    for (const [k, v] of Object.entries({ client_id: env.META_APP_ID, redirect_uri: config.redirect, state, response_type: 'code', scope: 'pages_show_list,pages_read_engagement,pages_manage_posts' })) login.searchParams.set(k, v);
    return json(200, { url: login.toString() });
  }
  if (m === 'GET' && p === '/api/connections/facebook/callback') {
    let config;
    try { config = oauthConfig(); } catch (e) { return json(503, { error: e.message }); }
    const state = url.searchParams.get('state') || '';
    if (!/^[A-Za-z0-9_-]{43}$/.test(state)) return json(400, { error: 'Invalid authorization state' });
    const key = createHash('sha256').update(state).digest('hex'), entry = await store.getVersion('oauth-state', key);
    if (!entry || entry.value.used || entry.value.expires < Date.now() || !safeEq(entry.value.session, sessionKey(req))) return json(400, { error: 'Authorization expired or does not match your session' });
    entry.value.used = true;
    if (!await store.putIfVersion('oauth-state', key, entry.value, entry.version)) return json(409, { error: 'Authorization already used' });
    await store.del('oauth-state', key);
    if (url.searchParams.has('error') || !url.searchParams.get('code')) return redirect(config.origin + '/?connection=cancelled');
    try {
      const short = await metaGet('/oauth/access_token', { client_id: env.META_APP_ID, client_secret: env.META_APP_SECRET, redirect_uri: config.redirect, code: url.searchParams.get('code') });
      if (!short.access_token) throw new Error('Missing user token');
      const long = await metaGet('/oauth/access_token', { grant_type: 'fb_exchange_token', client_id: env.META_APP_ID, client_secret: env.META_APP_SECRET, fb_exchange_token: short.access_token });
      if (!long.access_token) throw new Error('Missing long-lived token');
      const pages = await metaGet('/me/accounts', { fields: 'id,name,access_token,tasks', limit: '100', access_token: long.access_token });
      if (!Array.isArray(pages.data) || pages.paging?.next) throw new Error('Unable to retrieve all Pages');
      const available = pages.data.filter(page => typeof page.id === 'string' && typeof page.name === 'string' && typeof page.access_token === 'string' && Array.isArray(page.tasks) && (page.tasks.includes('CREATE_CONTENT') || page.tasks.includes('MANAGE'))).map(page => ({ id: page.id, name: page.name, token: page.access_token }));
      if (!available.length) return redirect(config.origin + '/?connection=no-pages');
      const id = sessionKey(req), expires = Date.now() + 10 * 60000;
      await store.put('oauth-pages', id, { id, expires, sealed: seal({ pages: available }) });
      return redirect(config.origin + '/?connection=choose');
    } catch (e) {
      console.error('Facebook authorization failed; check the Meta app configuration and permissions.');
      return redirect(config.origin + '/?connection=error');
    }
  }
  if (m === 'GET' && p === '/api/connections/facebook/pages') {
    const pending = await store.get('oauth-pages', sessionKey(req));
    if (!pending?.expires) return json(404, { error: 'No Facebook Pages awaiting selection' });
    if (pending.expires < Date.now()) return json(410, { error: 'Page selection expired; connect again' });
    try {
      const value = unseal(pending.sealed);
      return json(200, { pages: value.pages.map(({ id, name }) => ({ id, name })) });
    } catch { return json(500, { error: 'Cannot read connection data; check CONNECTION_KEY' }); }
  }
  if (m === 'POST' && p === '/api/connections/facebook/select') {
    const key = sessionKey(req), entry = await store.getVersion('oauth-pages', key);
    if (!entry?.value.expires) return json(404, { error: 'No Facebook Pages awaiting selection' });
    let value;
    try { value = unseal(entry.value.sealed); } catch { return json(500, { error: 'Cannot read connection data; check CONNECTION_KEY' }); }
    if (entry.value.expires < Date.now()) return json(410, { error: 'Page selection expired; connect again' });
    const { id } = await body();
    const page = value.pages.find(page => page.id === id);
    if (!page) return json(400, { error: 'Choose a listed Page' });
    if (!await store.putIfVersion('oauth-pages', key, { id: key, expires: 0 }, entry.version)) return json(409, { error: 'Page selection already used' });
    await store.put('connection', 'facebook', seal(page));
    return json(200, { name: page.name });
  }
  if (m === 'POST' && p === '/api/connections/facebook/disconnect') {
    await store.del('connection', 'facebook');
    await store.del('oauth-pages', sessionKey(req));
    return json(200, { ok: true, environmentConfigured: !!connectors.facebook.enabled() });
  }
  if (m === 'GET' && p === '/api/status') {
    let connection;
    try { connection = await facebookConnection(store); } catch { return json(500, { error: 'Cannot read Facebook connection; check CONNECTION_KEY' }); }
    let oauthReady = true;
    try { oauthConfig(); } catch { oauthReady = false; }
    const nets = Object.keys(NEEDS).map(name => ({ name, missing: name === 'facebook' && connection ? [] : NEEDS[name].filter(v => !env[v]), ...(name === 'facebook' ? { account: connection?.name, oauthReady } : {}) }));
    const sec = { meta: !!env.META_APP_SECRET && !!env.META_VERIFY_TOKEN, wechat: !!env.WECHAT_TOKEN };
    return json(200, { origin: url.origin, nets, webhooks: sec });
  }
  if (m === 'GET' && p === '/api/networks') {
    let connection;
    try { connection = await facebookConnection(store); } catch { return json(500, { error: 'Cannot read Facebook connection; check CONNECTION_KEY' }); }
    return json(200, Object.entries(connectors).map(([name, c]) => ({ name, connected: !!c.enabled() || (name === 'facebook' && !!connection), messagingOnly: !!c.messagingOnly })));
  }
  if (m === 'GET' && p === '/api/posts') return json(200, await store.list('post', 500));
  if (m === 'GET' && p === '/api/analytics') return json(200, await analytics(store, Math.max(1, Math.min(90, Math.floor(Number(url.searchParams.get('days'))) || 14))));
  if (m === 'POST' && p === '/api/retry') {
    try {
      const r = await retryPost(store, (await body()).id);
      return r ? json(200, r) : json(404, { error: 'Post not found' });
    } catch (e) { return json(409, { error: e.message }); }
  }
  if (['PUT', 'DELETE'].includes(m) && p.startsWith('/api/posts/')) {
    const pid = decodeURIComponent(p.slice(11));
    const entry = await store.getVersion('post', pid);
    if (!entry) return json(404, { error: 'Post not found' });
    const post = entry.value;
    if (post.status !== 'scheduled') return json(409, { error: 'Only scheduled posts can be edited or cancelled; published content is not changed on platforms' });
    if (m === 'PUT') {
      const data = await body();
      const error = validatePost(data, true);
      if (error) return json(400, { error });
      Object.assign(post, { text: data.text.trim(), networks: data.networks, mediaUrl: data.mediaUrl || '', scheduledAt: data.scheduledAt });
    } else post.status = 'cancelled';
    if (!await store.putIfVersion('post', pid, post, entry.version)) return json(409, { error: 'Post changed or publishing started; refresh and try again' });
    if (m === 'DELETE') await store.del('sched', pid);
    return json(200, post);
  }
  if (m === 'POST' && p === '/api/posts') {
    const { text: t, networks, mediaUrl, scheduledAt } = await body();
    const data = { text: t, networks, mediaUrl, scheduledAt };
    const error = validatePost(data);
    if (error) return json(400, { error });
    return json(200, await createPost(store, { ...data, text: t.trim() }));
  }
  if (m === 'GET' && p === '/api/inbox') return json(200, await store.list('msg', 100));
  if (m === 'POST' && p === '/api/reply') {
    const { id, text: t } = await body();
    const msg = await store.get('msg', id);
    if (!msg || !t) return json(400, { error: 'valid message id and text required' });
    if (repliers[msg.network] && msg.userId && !NEEDS[msg.network === 'instagram' ? 'facebook' : msg.network].some(v => !env[v])) {
      try { await repliers[msg.network](msg.userId, t); }
      catch (e) { return json(502, { error: e.message }); }
    }
    msg.replied = t; msg.repliedAt = Date.now();
    await store.put('msg', msg.id, msg);
    return json(200, { ok: true });
  }
  // WeChat Official Account server URL
  if (p === '/webhook/wechat') {
    if (!wechatSigOk(url.searchParams)) return text(403, 'Bad signature');
    if (m === 'GET') return text(200, url.searchParams.get('echostr') || '');
    const d = await req.text();
    if (xmlTag(d, 'MsgType') === 'text') await addInbox(store, 'wechat', xmlTag(d, 'FromUserName'), xmlTag(d, 'Content'), xmlTag(d, 'FromUserName'));
    return text(200, 'success');
  }
  // Meta webhook (Messenger + Instagram DMs)
  if (p === '/webhook/meta') {
    if (m === 'GET') {
      const ok = env.META_VERIFY_TOKEN && url.searchParams.get('hub.verify_token') === env.META_VERIFY_TOKEN;
      return text(ok ? 200 : 403, ok ? url.searchParams.get('hub.challenge') : '');
    }
    const raw = await req.text();
    if (!metaSigOk(req, raw)) return text(403, 'Bad signature');
    let b = {}; try { b = JSON.parse(raw); } catch {}
    const net = b.object === 'instagram' ? 'instagram' : 'facebook';
    for (const e of b.entry || []) for (const ev of e.messaging || [])
      if (ev.message?.text) await addInbox(store, net, ev.sender.id, ev.message.text, ev.sender.id);
    return text(200, 'ok');
  }
  return text(404, 'Not found');
}
