// Shared logic for local server and Netlify Function. Web-standard Request/Response.
import { createHmac, createHash, timingSafeEqual } from 'node:crypto';
const env = process.env;

const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };
const hmac = (secret, data) => createHmac('sha256', secret).update(data).digest('hex');
const WEEK = 7 * 24 * 3600;
const sessionToken = () => { const exp = Math.floor(Date.now() / 1000) + WEEK; return `${exp}.${hmac(env.SESSION_SECRET, String(exp))}`; };
function isAuthed(req) {
  if (!env.SESSION_SECRET) return false;
  const c = /(?:^|;\s*)hub=([^;]+)/.exec(req.headers.get('cookie') || '');
  if (!c) return false;
  const [exp, sig] = c[1].split('.');
  return Number(exp) > Date.now() / 1000 && safeEq(sig || '', hmac(env.SESSION_SECRET, exp));
}
// Meta signs the raw body: X-Hub-Signature-256 = sha256=HMAC(app secret, body)
const metaSigOk = (req, raw) => env.META_APP_SECRET && safeEq(req.headers.get('x-hub-signature-256') || '', 'sha256=' + hmac(env.META_APP_SECRET, raw));
// WeChat: signature = sha1(sorted [token, timestamp, nonce] joined)
const wechatSigOk = (q) => env.WECHAT_TOKEN && safeEq(q.get('signature') || '', createHash('sha1').update([env.WECHAT_TOKEN, q.get('timestamp') || '', q.get('nonce') || ''].sort().join('')).digest('hex'));
export const connectors = {
  facebook: {
    enabled: () => process.env.FB_PAGE_ID && process.env.FB_PAGE_TOKEN,
    async post(text) {
      const r = await fetch(`https://graph.facebook.com/v19.0/${process.env.FB_PAGE_ID}/feed`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: text, access_token: process.env.FB_PAGE_TOKEN })
      });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error?.message || 'Facebook error');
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
      if (!j.ok) throw new Error(j.description || 'Telegram error');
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
      if (!r.ok) throw new Error(j.detail || 'X error');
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
        if (!r.ok) throw new Error(j.error?.message || 'Instagram error');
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
      if (j.error?.code && j.error.code !== 'ok') throw new Error(j.error.message);
      return j.data?.publish_id;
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


const rid = () => Date.now().toString().padStart(15, '0') + '-' + Math.random().toString(36).slice(2, 6);

async function publish(networks, text, mediaUrl) {
  return Promise.all(networks.map(async n => {
    const c = connectors[n];
    if (!c) return { network: n, ok: false, error: 'Unknown network' };
    if (c.messagingOnly) return { network: n, ok: false, error: 'messaging-only' };
    if (!c.enabled()) return { network: n, ok: true, demo: true, id: 'demo-' + Date.now() };
    try { return { network: n, ok: true, id: await c.post(text, mediaUrl) }; }
    catch (e) { return { network: n, ok: false, error: e.message }; }
  }));
}

// A post is "scheduled" until runScheduled publishes it, then "published".
export async function createPost(store, { text, networks, mediaUrl, scheduledAt }) {
  const post = { id: rid(), text, networks, mediaUrl, time: Date.now(), status: 'published', results: [] };
  if (scheduledAt && scheduledAt > Date.now() + 30000) { post.status = 'scheduled'; post.scheduledAt = scheduledAt; }
  else post.results = await publish(networks, text, mediaUrl);
  await store.put('post', post.id, post);
  if (post.status === 'scheduled') await store.put('sched', post.id, { id: post.id });
  return post;
}

export async function retryPost(store, id) {
  const post = await store.get('post', id);
  if (!post) return null;
  const failed = post.results.filter(r => !r.ok && r.error !== 'messaging-only').map(r => r.network);
  const redo = await publish(failed, post.text, post.mediaUrl);
  post.results = [...post.results.filter(r => !failed.includes(r.network)), ...redo];
  await store.put('post', post.id, post);
  return post;
}

// Called every minute by the Netlify scheduled function.
export async function runScheduled(store) {
  let n = 0;
  for (const { id } of await store.list('sched', 1000)) {
    const p = await store.get('post', id);
    if (!p || p.status !== 'scheduled') { await store.del('sched', id); continue; }
    if (p.scheduledAt > Date.now()) continue;
    p.status = 'published'; p.time = Date.now();
    await store.put('post', p.id, p); // mark first so overlapping runs don't double-post
    await store.del('sched', id);
    p.results = await publish(p.networks, p.text, p.mediaUrl);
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
    if (p.status !== 'published' || p.time < since) continue;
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
      posts: posts.filter(p => p.status === 'published' && p.time >= since).length,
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
const json = (code, obj) => new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json' } });
const text = (code, t) => new Response(t, { status: code });

export async function handle(req, store) {
  const url = new URL(req.url);
  const p = url.pathname.replace(/^\/\.netlify\/functions\/api/, '');
  const m = req.method;
  const body = async () => { try { return await req.json(); } catch { return {}; } };

  if (m === 'GET' && p === '/api/health')
    return json(200, { configured: !!(env.APP_PASSWORD && env.SESSION_SECRET), authed: isAuthed(req) });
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
    r.headers.set('Set-Cookie', `hub=${sessionToken()}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${WEEK}`);
    return r;
  }
  if (m === 'POST' && p === '/api/logout') {
    const r = json(200, { ok: true });
    r.headers.set('Set-Cookie', 'hub=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0');
    return r;
  }
  if (p.startsWith('/api/') && !isAuthed(req)) return json(401, { error: 'Login required' });

  if (m === 'GET' && p === '/api/status') {
    const nets = Object.keys(NEEDS).map(name => ({ name, missing: NEEDS[name].filter(v => !env[v]) }));
    const sec = { meta: !!env.META_APP_SECRET && !!env.META_VERIFY_TOKEN, wechat: !!env.WECHAT_TOKEN };
    return json(200, { origin: url.origin, nets, webhooks: sec });
  }
  if (m === 'GET' && p === '/api/networks')
    return json(200, Object.entries(connectors).map(([name, c]) => ({ name, connected: !!c.enabled() })));
  if (m === 'GET' && p === '/api/posts') return json(200, await store.list('post', 50));
  if (m === 'GET' && p === '/api/analytics') return json(200, await analytics(store, Math.max(1, Math.min(90, Math.floor(Number(url.searchParams.get('days'))) || 14))));
  if (m === 'POST' && p === '/api/retry') {
    const r = await retryPost(store, (await body()).id);
    return r ? json(200, r) : json(404, { error: 'Post not found' });
  }
  if (m === 'DELETE' && p.startsWith('/api/posts/')) { const pid = decodeURIComponent(p.slice(11)); await store.del('post', pid); await store.del('sched', pid); return json(200, { ok: true }); }
  if (m === 'POST' && p === '/api/posts') {
    const { text: t, networks, mediaUrl, scheduledAt } = await body();
    if (!t || !Array.isArray(networks) || !networks.length) return json(400, { error: 'text and networks required' });
    return json(200, await createPost(store, { text: t, networks, mediaUrl, scheduledAt: Number(scheduledAt) || undefined }));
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
