# Anti-Bypass — Cloudflare Worker edition

Same verify flow as the Vercel app, but the final page runs on
Cloudflare's edge with layered anti-bypass defenses:
- `request.cf` bot signals (verified bot, Bot Management score, JA3 heuristic, optional `BLOCKED_ASNS`)
- Bot User-Agent, `Accept-Language`, Fetch Metadata (`Sec-Fetch-*`), and same-origin `Origin` checks
- Strict `Referer` validation (optional `ALLOWED_SHORTENER_DOMAINS` allowlist)
- Signed `hash` + `nonce` final links, one-time + capped expiry for bot links
- Signed `HttpOnly; SameSite=Strict; Secure` page-session cookie bound to `sid`, IP, and UA + minimum dwell time (`MIN_DWELL_MS`, default `3000`)
- Invisible WebCrypto SHA-256 Proof-of-Work micro-challenge (`POW_DIFFICULTY`, default `16`)
- Turnstile verification bound to `hostname`, `action: 'verify_link'`, and `cdata: sid` (optional `ENABLE_CAPTCHA=1` adds capital alphanumeric captcha)
- Atomic D1 `used_jtis` replay prevention (even on unlimited admin links) + D1 `rate_limits` + auto-burn after 5 failed attempts on one-time links
- Optional `GEN_API_KEY` protection for `/api/generate` and `/api/getlink` (raw `step2Link` omitted by default unless `INCLUDE_STEP2_LINK=1`)
- SSRF-safe shortener hostname validation, `http(s)`-only destinations, CSP & security headers

The existing Vercel app is also hardened; bots keep working without code changes.

## Storage: D1 yes, KV no

D1 is required. One-time claim must be atomic
(`UPDATE ... WHERE used_at IS NULL`); KV is eventually consistent,
so the same link could be claimed twice. No KV binding is used.
Tables (`links`, `used_jtis`, `rate_limits`) are created automatically
or via `schema.sql`.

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
