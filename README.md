# Social Hub

Prepare one post for configured Facebook Pages, Instagram professional accounts, TikTok, Telegram and X destinations, and answer Messenger, Instagram and WeChat messages in one inbox. Works on phones (installable PWA). Other platforms are not integrated.

## Features
- Publish now or **schedule** from a shared calendar (a Netlify scheduled function checks every minute). Edit or cancel scheduled posts, and retry failed destinations after checking for duplicates.
- Each destination shows its own result. TikTok returns a submission ID, not confirmation of publication. A publishing status that remains stuck requires checking the platforms manually before taking further action.
- Scheduled edits apply to all selected destinations before publishing. The hub does not import, update, delete, or reconcile posts already on platforms, or automatically sync edits made there.
- Unified inbox with replies, unread badge, reply-time tracking.
- **Stats** tab: posts/messages per day, reply rate, average reply time, unanswered count, per-network breakdown and failures.
- Each post/message is stored as its own Netlify Blob, so simultaneous messages never overwrite each other.
- The dashboard uses a shared password and revocable server-side sessions; it does not provide separate users or roles. In Setup, a signed-in user can authorize a Facebook Page for publishing; other platforms still use environment credentials.

## Deploy (Netlify)
1. Netlify → Add new site → Import from Git → this repo (settings come from `netlify.toml`).
2. Site settings → Environment variables. Required: `APP_PASSWORD`, `SESSION_SECRET` (long random string).
3. Add platform variables as needed (open the **Setup** tab in the app to see what is missing):

| Network | Variables |
|---|---|
| Facebook / Messenger | `FB_PAGE_ID`, `FB_PAGE_TOKEN`, `META_APP_SECRET`, `META_VERIFY_TOKEN`; a Page and appropriate Meta app permissions |
| Instagram | `IG_USER_ID`, `IG_TOKEN`; a professional account, appropriate Meta permissions, and a public HTTPS image URL |
| TikTok | `TIKTOK_TOKEN`; Content Posting API access, appropriate permissions, and a public HTTPS video URL on a verified domain. TikTok may impose app audit and privacy restrictions |
| Telegram | `TG_BOT_TOKEN`, `TG_CHAT_ID`; the bot must have permission to post in the target chat |
| X | `X_BEARER_TOKEN`; a user-context OAuth 2 token with post-writing access and an eligible API plan |
| WeChat (messages only) | `WECHAT_APPID`, `WECHAT_SECRET`, `WECHAT_TOKEN` |

4. Webhooks: `https://<site>/webhook/meta` and `https://<site>/webhook/wechat`.

### Connect a Facebook Page in the website

1. Create a Meta app with Facebook Login and Pages API access. Enable `pages_show_list`, `pages_read_engagement`, and `pages_manage_posts`. Meta may require app review or limit development-mode use to app roles. The account must have permission to publish to the Page.
2. Set `META_APP_ID`, `META_APP_SECRET`, `APP_ORIGIN` (the bare HTTPS origin, for example `https://your-site.example`) and `CONNECTION_KEY` (a randomly generated, base64-encoded 32-byte key) as server environment variables. Generate the key securely with `node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"` and keep it secret and stable across deploys. Changing it makes existing connections unreadable.
3. In Meta's Facebook Login settings, register the exact redirect URI `https://your-site.example/api/connections/facebook/callback`, replacing the origin with `APP_ORIGIN`. Sign in to Social Hub, open **Setup**, select **Connect Facebook Page**, and choose a Page after authorizing.

The Page token is encrypted at rest using `CONNECTION_KEY`; keep the password, session secret and encryption key private. The app exchanges the user token for a long-lived token before retrieving Page tokens. Tokens can still be revoked or invalidated; reconnect if publishing fails. Disconnect removes the stored Page token, but does not revoke the Meta app's authorization; revoke it in Facebook settings if needed. If `FB_PAGE_ID` and `FB_PAGE_TOKEN` remain configured, they are used as a fallback after disconnect. Only one Facebook Page can be selected at a time. This connection is for Page publishing, not Messenger or Instagram access.

Other credentials are supplied as environment variables; OAuth for those providers and token renewal are not implemented. Configured credentials do not guarantee that the provider will accept a post. Unconfigured networks cannot be selected in the composer and are reported as failures by the API, never as successful demo posts. Old demo results remain visible and are labeled as not posted. Facebook, Telegram and X currently publish text only. Instagram and TikTok share the media URL field, so select compatible destinations for the supplied media.

Publishing can fail or return an ambiguous network error after the provider has accepted a request. Check the provider before retrying to avoid duplicate posts. Scheduled functions require Netlify's scheduler and persistent Blobs storage. Local storage is in memory and is lost when the server restarts, including scheduled posts.

## Run locally
Set `APP_PASSWORD` and `SESSION_SECRET` in your environment, then run `npm install` and `npm start` → http://localhost:3000. The local scheduler runs while the server is running.

The local server stores everything in memory, including connections, and is for development only; restart removes all data. Use HTTPS for a deployed dashboard. The session cookie is Secure and requires HTTPS (browsers generally treat localhost as a secure development context).
