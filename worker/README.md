# Anti-Bypass — Cloudflare Worker edition

Same verify flow as the Vercel app, but the final page runs on
Cloudflare's edge: `request.cf` bot signals (verified bot, Bot
Management score when available), bot user-agent block, signed
hash+nonce final link, one-time + 30 min expiry for bot links,
Turnstile + capital alphanumeric captcha, destination only after
successful server validation. The existing Vercel app is untouched;
bots keep working until their `ANTI_BYPASS_URL` is pointed here.

## Storage: D1 yes, KV no

D1 is required. One-time claim must be atomic
(`UPDATE ... WHERE used_at IS NULL`); KV is eventually consistent,
so the same link could be claimed twice. No KV binding is used.

## Deploy (one time)

```bash
cd worker
npm install
npx wrangler login
npx wrangler d1 create movie-loverz-anti-bypass
# paste the printed database_id into wrangler.toml
npx wrangler d1 execute movie-loverz-anti-bypass --remote --file=schema.sql
npx wrangler secret put TURNSTILE_SITE_KEY
npx wrangler secret put TURNSTILE_SECRET_KEY
npx wrangler secret put LINK_SECRET
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put SHORTENER_SITE
npx wrangler secret put SHORTENER_API_KEY
npx wrangler deploy
```

Important: add the Worker hostname (e.g.
`movie-loverz-anti-bypass.<account>.workers.dev`) to the Turnstile
widget's allowed hostnames in Cloudflare, or Turnstile will fail.

## Switch bots over

Set `ANTI_BYPASS_URL` in AutoFilterbot / Filterbot hosting config to
the Worker URL and redeploy the bots. API shape is identical
(`/api/getlink` with `url`, `api`, `site`, `wait`, `oneTime`,
`expireMinutes`), so no bot code change is needed. Admin links stay
unlimited with no expiry; bot verify links stay one-time.

## Tests

```bash
npm test
```
