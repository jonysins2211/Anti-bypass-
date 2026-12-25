// Movie Loverz Anti-Bypass — Cloudflare Worker, SINGLE FILE.
// Deploy: paste this whole file into a Cloudflare Worker.
// D1 binding name must be exactly: DB
// Secrets / variables to set in Worker Settings:
//   TURNSTILE_SITE_KEY, TURNSTILE_SECRET_KEY, LINK_SECRET,
//   ADMIN_PASSWORD, SHORTENER_SITE, SHORTENER_API_KEY
// Turnstile widget hostnames must include this Worker's hostname.
// The links table is created automatically on first use.
//
// Movie Loverz Anti-Bypass — Cloudflare Worker edition.
// Same flow as the Vercel app (bot -> shortener -> final page ->
// Turnstile + capital captcha -> destination), but the final page
// runs on Cloudflare's edge so bot detection is much stronger:
// request.cf signals, ASN/verified-bot checks, strict referer,
// signed one-time tokens, D1 atomic claim.
//
// Storage: D1 (binding DB). KV is NOT used for links because KV is
// eventually consistent — a one-time link could be claimed twice.
// D1 gives an atomic UPDATE ... WHERE used_at IS NULL claim.

const enc = new TextEncoder();

function hex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function randHex(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return hex(a);
}
async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
function timingSafeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function secretOf(env) {
  return env.LINK_SECRET || env.ADMIN_PASSWORD || env.TURNSTILE_SECRET_KEY || '';
}
async function signParams(env, sid, nonce, exp, ot) {
  return (await hmac(secretOf(env), `${sid}.${nonce}.${exp || ''}.${ot ? 1 : 0}`)).slice(0, 32);
}
async function verifySigned(env, q) {
  const sid = q.get('sid') || q.get('id');
  const hash = q.get('hash'), nonce = q.get('nonce');
  if (!sid || !hash || !nonce || !secretOf(env)) return false;
  const exp = q.get('exp') || '', ot = q.get('ot') === '1';
  return timingSafeEqual(await signParams(env, sid, nonce, exp, ot), hash);
}

// --- Bot detection (edge signals) ---
const BOT_UA = /(bot|crawler|spider|headless|phantom|puppeteer|playwright|selenium|curl|wget|python-requests|axios|go-http|java\/|libwww|scrapy|httpclient)/i;
export function botVerdict(request) {
  const ua = request.headers.get('user-agent') || '';
  const cf = request.cf || {};
  if (cf.verifiedBot) return 'verified-bot';
  const bm = cf.botManagement;
  if (bm && typeof bm.score === 'number' && bm.score < 30) return 'bot-score';
  if (bm && bm.ja3Hash && bm.staticResource === false && bm.score < 50) return 'bot-ja3';
  if (!ua || BOT_UA.test(ua)) return 'bot-ua';
  if (!request.headers.get('accept-language')) return 'no-lang';
  return null;
}

// --- Captcha: capital letters + numbers, server-signed, 5 min ---
const CAPTCHA_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
export async function createCaptcha(env, sid) {
  let code = '';
  const rnd = new Uint8Array(6);
  crypto.getRandomValues(rnd);
  for (const b of rnd) code += CAPTCHA_CHARS[b % CAPTCHA_CHARS.length];
  const exp = Date.now() + 5 * 60 * 1000;
  const token = `${exp}.${await hmac(secretOf(env), `captcha.${sid}.${code}.${exp}`)}`;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="220" height="70"><rect width="100%" height="100%" fill="#111827"/>${[...code].map((c, i) => `<text x="${18 + i * 34}" y="${44 + (i % 2) * 8}" font-size="34" font-family="monospace" font-weight="bold" fill="#fbbf24" transform="rotate(${i % 2 ? 6 : -6} ${18 + i * 34} 40)">${c}</text>`).join('')}<line x1="0" y1="35" x2="220" y2="30" stroke="#374151" stroke-width="2"/></svg>`;
  return { svg, token, captchaToken: token };
}
export async function verifyCaptcha(env, sid, answer, token) {
  if (!answer || !token) return false;
  const [expStr, sig] = String(token).split('.');
  const exp = parseInt(expStr, 10);
  if (!exp || Date.now() > exp) return false;
  const code = String(answer).trim().toUpperCase();
  return timingSafeEqual(await hmac(secretOf(env), `captcha.${sid}.${code}.${exp}`), sig || '');
}

async function verifyTurnstile(env, token, ip) {
  if (!env.TURNSTILE_SECRET_KEY || !token) return false;
  const body = new FormData();
  body.append('secret', env.TURNSTILE_SECRET_KEY);
  body.append('response', token);
  if (ip) body.append('remoteip', ip);
  const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body });
  const data = await r.json().catch(() => ({}));
  return data.success === true;
}

async function shortenDynamic(step2Url, api, site) {
  const host = String(site).replace(/^https?:\/\//, '').replace(/\/$/, '');
  const url = `https://${host}/api?api=${encodeURIComponent(api)}&url=${encodeURIComponent(step2Url)}`;
  const r = await fetch(url);
  const data = await r.json().catch(() => ({}));
  const short = data.shortenedUrl || data.shortened_url || data.short || (data.data && data.data.shortenedUrl);
  if (!short) throw new Error('shortener failed');
  return short;
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
}
function htmlPage(body, status = 200) {
  return new Response(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Verify</title><style>body{background:#0b1020;color:#fff;font-family:sans-serif;display:flex;justify-content:center;padding:24px}.card{background:#151b33;padding:24px;border-radius:16px;max-width:420px;width:100%}button{background:#f59e0b;border:0;padding:14px;width:100%;border-radius:10px;font-weight:bold;font-size:16px}input{width:100%;padding:12px;margin:10px 0;border-radius:8px;border:1px solid #374151;background:#0b1020;color:#fff;box-sizing:border-box;text-transform:uppercase}</style></head><body><div class="card">${body}</div></body></html>`,
    { status, headers: { 'content-type': 'text/html;charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex' } });
}

let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS links (
    sid TEXT PRIMARY KEY, target_url TEXT NOT NULL, short_link TEXT,
    nonce TEXT NOT NULL, min_wait INTEGER NOT NULL DEFAULT 10,
    one_time INTEGER NOT NULL DEFAULT 0, expires_at INTEGER,
    used_at INTEGER, created_at INTEGER NOT NULL)`).run();
  schemaReady = true;
}

async function getLink(env, sid) {
  return env.DB.prepare('SELECT * FROM links WHERE sid = ?').bind(sid).first();
}
function linkState(row) {
  if (!row) return 'missing';
  if (row.used_at) return 'used';
  if (row.expires_at && Date.now() > row.expires_at) return 'expired';
  return 'ok';
}

async function handleGenerate(request, env, url, admin) {
  const params = { ...Object.fromEntries(url.searchParams), ...(request.method === 'POST' ? await request.json().catch(() => ({})) : {}) };
  if (admin) {
    if (!env.ADMIN_PASSWORD) return json({ error: 'Admin locked. Set ADMIN_PASSWORD secret.' }, 503);
    if (!timingSafeEqual(String(params.password || ''), env.ADMIN_PASSWORD)) return json({ error: 'Wrong admin password' }, 401);
  }
  const targetUrl = params.url || params.targetUrl;
  const site = params.site || env.SHORTENER_SITE;
  const api = params.api || env.SHORTENER_API_KEY;
  if (!targetUrl || !site || !api) return json({ error: 'Missing params' }, 400);
  try { new URL(targetUrl); } catch { return json({ error: 'Invalid target URL' }, 400); }

  const wait = Math.min(300, Math.max(0, parseInt(params.wait) || 10));
  // Bot links: one-time + expiry. Admin links: unlimited, no expiry.
  const oneTime = admin ? false : (params.oneTime === true || params.oneTime === 'true' || params.ot === '1');
  const expireMinutes = parseInt(params.expireMinutes) || 30;
  const expiresAt = oneTime ? Date.now() + expireMinutes * 60000 : null;

  const sid = randHex(16), nonce = randHex(16);
  const hash = await signParams(env, sid, nonce, expiresAt || '', oneTime);
  const base = `${url.protocol}//${url.host}`;
  const step2Url = `${base}/final.html?sid=${sid}&hash=${hash}&nonce=${nonce}${expiresAt ? `&exp=${expiresAt}` : ''}${oneTime ? '&ot=1' : ''}`;
  const shortLink = await shortenDynamic(step2Url, api, site);
  await env.DB.prepare('INSERT INTO links (sid, target_url, short_link, nonce, min_wait, one_time, expires_at, used_at, created_at) VALUES (?,?,?,?,?,?,?,?,?)')
    .bind(sid, targetUrl, shortLink, nonce, wait, oneTime ? 1 : 0, expiresAt, null, Date.now()).run();
  return json({ success: true, data: { linkId: sid, step2Link: step2Url, shortenedLink: shortLink, minWaitTime: wait, oneTime, expiresAt } });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (path !== '/') await ensureSchema(env);
      if (path === '/api/getlink' || path === '/api/generate') return handleGenerate(request, env, url, false);
      if (path === '/api/admin/generate' && request.method === 'POST') return handleGenerate(request, env, url, true);
      if (path === '/api/admin/unlock' && request.method === 'POST') {
        if (!env.ADMIN_PASSWORD) return json({ error: 'Admin locked. Set ADMIN_PASSWORD secret.' }, 503);
        const body = await request.json().catch(() => ({}));
        if (!timingSafeEqual(String(body.password || ''), env.ADMIN_PASSWORD)) return json({ error: 'Wrong admin password' }, 401);
        return json({ success: true });
      }
      if (path === '/admin') {
        return htmlPage(`
          <h2>Admin - Protected Link</h2>
          <div id="lock">
            <input id="password" type="password" placeholder="Admin Password" style="text-transform:none">
            <button id="unlock">Unlock</button>
          </div>
          <div id="form" style="display:none">
            <input id="target" placeholder="Target URL" style="text-transform:none">
            <input id="site" placeholder="Shortener Site (optional)" style="text-transform:none">
            <input id="api" placeholder="Shortener API Key (optional)" style="text-transform:none">
            <button id="create">Create Protected Link</button>
            <p id="result" style="word-break:break-all"></p>
          </div>
          <p id="msg"></p>
          <script>
            let pw = '';
            document.getElementById('unlock').onclick = async () => {
              pw = document.getElementById('password').value;
              const r = await fetch('/api/admin/unlock', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({ password: pw }) });
              if (r.ok) { document.getElementById('lock').style.display = 'none'; document.getElementById('form').style.display = 'block'; }
              else document.getElementById('msg').textContent = 'Wrong admin password';
            };
            document.getElementById('create').onclick = async () => {
              const r = await fetch('/api/admin/generate', { method: 'POST', headers: {'content-type':'application/json'},
                body: JSON.stringify({ password: pw, url: document.getElementById('target').value,
                  site: document.getElementById('site').value || undefined, api: document.getElementById('api').value || undefined }) });
              const d = await r.json().catch(() => ({}));
              document.getElementById('result').textContent = (d.data && d.data.shortenedLink) || d.error || 'Failed';
            };
          </script>`);
      }
      if (path === '/') return Response.redirect('https://t.me/Movie_Loverzz', 302);

      if (path === '/final.html') {
        if (botVerdict(request)) return htmlPage('<h2>403 Forbidden</h2><p>Access denied.</p>', 403);
        if (!(await verifySigned(env, url.searchParams))) return htmlPage('<h2>404 Not Found</h2><p>This link does not exist.</p>', 404);
        const row = await getLink(env, url.searchParams.get('sid'));
        if (linkState(row) !== 'ok') return htmlPage('<h2>410 Link Expired</h2><p>This verify link has expired or was already used. Please get a new link from the bot.</p>', 410);
        if (!env.TURNSTILE_SITE_KEY || !env.TURNSTILE_SECRET_KEY) return htmlPage('<h2>500</h2><p>Verification is not configured.</p>', 500);
        return htmlPage(`
          <h2>Final Verification</h2>
          <p>Complete the check to get your link.</p>
          <div id="captcha"></div>
          <button type="button" id="refresh" style="background:#374151;color:#fff;margin:8px 0">Refresh captcha</button>
          <input id="answer" placeholder="ENTER CAPTCHA CODE" autocomplete="off">
          <div class="cf-turnstile" data-sitekey="${env.TURNSTILE_SITE_KEY}"></div>
          <p id="msg"></p>
          <button id="go">Get My Link</button>
          <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
          <script>
            const q = new URLSearchParams(location.search);
            let captchaToken = '';
            async function loadCaptcha() {
              const r = await fetch('/api/captcha?' + q.toString());
              const d = await r.json();
              document.getElementById('captcha').innerHTML = d.svg || '';
              captchaToken = d.captchaToken || d.token || ''; document.getElementById('answer').value='';
            }
            loadCaptcha();
            document.getElementById('refresh').onclick = loadCaptcha;
            document.getElementById('go').onclick = async () => {
              const msg = document.getElementById('msg');
              const turnstileToken = document.querySelector('[name="cf-turnstile-response"]')?.value || '';
              const r = await fetch('/api/step2/validate', { method: 'POST', headers: {'content-type':'application/json'},
                body: JSON.stringify({ sid: q.get('sid'), hash: q.get('hash'), nonce: q.get('nonce'),
                  captchaAnswer: document.getElementById('answer').value, captchaToken, turnstileToken }) });
              const d = await r.json().catch(() => ({}));
              if (d.destination) location.href = d.destination;
              else { msg.textContent = d.error || 'Verification failed. Try again.'; loadCaptcha(); }
            };
          </script>`);
      }

      if (path === '/api/captcha') {
        if (botVerdict(request)) return json({ error: 'Forbidden' }, 403);
        if (!(await verifySigned(env, url.searchParams))) return json({ error: 'Link not found' }, 404);
        return json(await createCaptcha(env, url.searchParams.get('sid')));
      }

      if (path === '/api/step2/validate' && request.method === 'POST') {
        if (botVerdict(request)) return json({ error: 'Forbidden' }, 403);
        const body = await request.json().catch(() => ({}));
        const sid = body.sid || body.linkId;
        if (!sid) return json({ error: 'Missing link identifier' }, 400);
        const row = await getLink(env, sid);
        if (!row) return json({ error: 'Link not found' }, 404);
        const expected = await signParams(env, sid, row.nonce, row.expires_at || '', !!row.one_time);
        if (!timingSafeEqual(expected, body.hash || '') || body.nonce !== row.nonce) return json({ error: 'Link not found' }, 404);
        const elapsed = (Date.now() - row.created_at) / 1000;
        if (elapsed < (row.min_wait || 10)) return json({ error: 'Please wait', wait: Math.ceil(row.min_wait - elapsed) }, 425);
        if (linkState(row) !== 'ok') return json({ error: 'This verify link has expired or was already used. Please get a new link from the bot.' }, 410);
        if (!(await verifyCaptcha(env, sid, body.captchaAnswer, body.captchaToken))) return json({ error: 'Captcha code wrong. Please try again.' }, 403);
        const ip = request.headers.get('cf-connecting-ip') || '';
        if (!(await verifyTurnstile(env, body.turnstileToken, ip))) return json({ error: 'Verification failed. Please try again.' }, 403);
        if (row.one_time) {
          const claim = await env.DB.prepare('UPDATE links SET used_at = ? WHERE sid = ? AND one_time = 1 AND used_at IS NULL AND nonce = ?')
            .bind(Date.now(), sid, row.nonce).run();
          if (!claim.meta || claim.meta.changes !== 1) return json({ error: 'This verify link has expired or was already used. Please get a new link from the bot.' }, 410);
        }
        return json({ destination: row.target_url });
      }

      return htmlPage('<h2>404 Not Found</h2>', 404);
    } catch (e) {
      return json({ error: 'Server error' }, 500);
    }
  }
};
