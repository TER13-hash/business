# Social Hub

Post once to Facebook, Instagram, TikTok, Telegram and X, and answer Messenger, Instagram and WeChat messages in one inbox. Works on phones (installable PWA).

## Features
- Publish now or **schedule** (a Netlify scheduled function checks every minute), retry failed networks, cancel scheduled posts.
- Unified inbox with replies, unread badge, reply-time tracking.
- **Stats** tab: posts/messages per day, reply rate, average reply time, unanswered count, per-network breakdown and failures.
- Each post/message is stored as its own Netlify Blob, so simultaneous messages never overwrite each other.

## Deploy (Netlify)
1. Netlify → Add new site → Import from Git → this repo (settings come from `netlify.toml`).
2. Site settings → Environment variables. Required: `APP_PASSWORD`, `SESSION_SECRET` (long random string).
3. Add platform variables as needed (open the **Setup** tab in the app to see what is missing):

| Network | Variables |
|---|---|
| Facebook / Messenger | `FB_PAGE_ID`, `FB_PAGE_TOKEN`, `META_APP_SECRET`, `META_VERIFY_TOKEN` |
| Instagram | `IG_USER_ID`, `IG_TOKEN` (image URL required) |
| TikTok | `TIKTOK_TOKEN` (video URL required) |
| Telegram | `TG_BOT_TOKEN`, `TG_CHAT_ID` |
| X | `X_BEARER_TOKEN` |
| WeChat (messages only) | `WECHAT_APPID`, `WECHAT_SECRET`, `WECHAT_TOKEN` |

4. Webhooks: `https://<site>/webhook/meta` and `https://<site>/webhook/wechat`.

Networks without credentials run in demo mode (nothing is really posted).

## Run locally
`npm i && APP_PASSWORD=pw SESSION_SECRET=x node server.js` → http://localhost:3000
