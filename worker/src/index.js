// Movie Loverz Anti-Bypass — Hardened Cloudflare Worker (SINGLE FILE).
// Deploy: paste this whole file into a Cloudflare Worker.
// D1 binding name must be exactly: DB
//
// Required secrets / variables in Worker Settings:
//   TURNSTILE_SITE_KEY, TURNSTILE_SECRET_KEY, LINK_SECRET, ADMIN_PASSWORD
// Optional secrets / variables:
//   SHORTENER_SITE, SHORTENER_API_KEY
//   GEN_API_KEY              (require x-api-key / apiKey on /api/generate & /api/getlink)
//   ALLOWED_SHORTENER_DOMAINS (comma-separated allowed Referer domains for /final.html)
//   BLOCKED_ASNS             (comma-separated ASN numbers to block at the edge)
//   POW_DIFFICULTY           (leading zero bits for SHA-256 PoW, default 16, 0 to disable)
//   MIN_DWELL_MS             (min ms on /final.html before submit, default 3000)
//   ENABLE_CAPTCHA           ("1" to also require capital alphanumeric captcha on final page)
//   REQUIRE_REFERER          ("0" to disable Referer check on /final.html)
//   INCLUDE_STEP2_LINK       ("1" to include raw step2Link in generate responses)
//
// Storage: D1 (binding DB) for atomic one-time claims, replay-proof JTIs, and edge rate limiting.
// Tables are created automatically on first use.

const enc = new TextEncoder();

const PAGE_SESSION_COOKIE = 'ab_ps';
const ENTRY_COOKIE = 'ab_entry';
const PAGE_SESSION_TTL_MS = 5 * 60 * 1000;
const DEFAULT_MIN_DWELL_MS = 1500;
const DEFAULT_ENTRY_TTL_SEC = 360; // 6 min: forgiving for multi-page ads, still kills 420s bypass bots
const DEFAULT_MIN_ENTRY_SEC = 5;   // defeats instant API / cached bypasses
const DEFAULT_POW_DIFFICULTY = 14;
const MAX_FAILED_LINK_ATTEMPTS = 5;
const MAX_EXPIRE_MINUTES = 24 * 60;

const BOT_UA = /(bot|crawler|spider|headless|phantom|puppeteer|playwright|selenium|curl|wget|python-requests|python-urllib|httpx|aiohttp|axios|node-fetch|undici|go-http|java\/|okhttp|libwww|scrapy|httpclient|insomnia|postman|got\/|restsharp|bypass)/i;
const SUSPICIOUS_XRQ_RE = /(nicktrick|bypass|extractor|toolkit|httpcanary|packetcapture|charles|fiddler|proxyman)/i;
const PRIVATE_HOST_RE = /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|.*\.(local|internal|localhost))$/i;

function hex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function randHex(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return hex(a);
}
function escapeHtml(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
function base64UrlEncode(str) {
  const bytes = enc.encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64UrlDecode(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}
async function sha256Hex(msg) {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(String(msg))));
}
async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(String(msg))));
}
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function secretEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  return timingSafeEqual(await sha256Hex(a), await sha256Hex(b));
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

// --- Validation helpers ---
function isSafeHttpUrl(url) {
  if (typeof url !== 'string' || !url.trim()) return false;
  try {
    const parsed = new URL(url.trim());
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}
export function normalizeShortenerSite(site) {
  if (typeof site !== 'string') return null;
  const cleaned = site.trim().replace(/^https?:\/\//i, '').replace(/[/?#].*$/, '').toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(cleaned)) return null;
  if (PRIVATE_HOST_RE.test(cleaned)) return null;
  if (/^\d+$/.test(cleaned) || /^0x[0-9a-f]+$/i.test(cleaned)) return null;
  return cleaned;
}
function parseList(raw) {
  return String(raw || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
}
export function isAllowedReferer(referer, env = {}, requestHost = '') {
  if (!referer || typeof referer !== 'string') return false;
  let parsed;
  try { parsed = new URL(referer); } catch { return false; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  const refHost = parsed.hostname.toLowerCase();
  const reqHostname = String(requestHost || '').split(':')[0].toLowerCase();
  if (reqHostname && refHost === reqHostname && /^\/final\.html/i.test(parsed.pathname)) return false;
  const allowed = parseList(env.ALLOWED_SHORTENER_DOMAINS).map(d => d.replace(/^https?:\/\//i, '').replace(/\/.*$/, ''));
  if (allowed.length > 0) return allowed.some(d => refHost === d || refHost.endsWith('.' + d));
  return true;
}
function normalizeIp(ip) {
  const raw = String(ip || '').trim().replace(/^::ffff:/i, '');
  if (!raw) return '';
  return raw.includes(':') ? raw.split(':').slice(0, 4).join(':') : raw;
}
function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}
function hasLeadingZeroBits(hexHash, bits) {
  if (bits <= 0) return true;
  const full = Math.floor(bits / 4);
  for (let i = 0; i < full; i++) {
    if (hexHash[i] !== '0') return false;
  }
  const rem = bits % 4;
  if (rem > 0) {
    const nibble = parseInt(hexHash[full], 16);
    const mask = (0xF << (4 - rem)) & 0xF;
    if ((nibble & mask) !== 0) return false;
  }
  return true;
}
function getPowDifficulty(env) {
  const raw = parseInt(env.POW_DIFFICULTY, 10);
  if (!Number.isFinite(raw)) return DEFAULT_POW_DIFFICULTY;
  return Math.min(22, Math.max(0, raw));
}
function getMinDwellMs(env) {
  const raw = parseInt(env.MIN_DWELL_MS, 10);
  if (!Number.isFinite(raw) || raw < 0) return DEFAULT_MIN_DWELL_MS;
  return Math.min(30000, raw);
}

// --- Bot detection (edge signals + Fetch Metadata + Origin) ---
export function botVerdict(request, env = {}, options = {}) {
  const ua = request.headers.get('user-agent') || '';
  const cf = request.cf || {};
  if (cf.verifiedBot) return 'verified-bot';
  const bm = cf.botManagement;
  if (bm && typeof bm.score === 'number' && bm.score < 30) return 'bot-score';
  if (bm && bm.ja3Hash && bm.staticResource === false && bm.score < 50) return 'bot-ja3';
  const blockedAsns = parseList(env.BLOCKED_ASNS);
  if (blockedAsns.length > 0 && cf.asn && blockedAsns.includes(String(cf.asn))) return 'blocked-asn';
  if (!ua || BOT_UA.test(ua)) return 'bot-ua';
  if (!options.allowNoLang && !request.headers.get('accept-language')) return 'no-lang';
  const xrw = request.headers.get('x-requested-with') || '';
  if (xrw) {
    if (SUSPICIOUS_XRQ_RE.test(xrw)) return 'bypass-app-webview';
    if (env.BLOCK_WEBVIEW_APPS === '1' && !/telegram/i.test(xrw)) return 'webview-blocked';
  }

  if (options.isNavigation && (env.STRICT_FETCH_SITE === '1' || options.strictFetchSite)) {
    const dest = (request.headers.get('sec-fetch-dest') || '').toLowerCase();
    if (dest && dest !== 'document' && dest !== 'iframe') return 'bad-fetch-dest';
    const mode = (request.headers.get('sec-fetch-mode') || '').toLowerCase();
    if (mode && mode !== 'navigate' && mode !== 'nested-navigate') return 'bad-fetch-mode';
    const sfs = (request.headers.get('sec-fetch-site') || '').toLowerCase();
    const referer = request.headers.get('referer') || '';
    if (sfs === 'none' && referer) return 'forged-referer';
  }
  if (options.requireSameOrigin) {
    const sfs = (request.headers.get('sec-fetch-site') || '').toLowerCase();
    if (sfs && sfs !== 'same-origin') return 'cross-site-post';
    const origin = request.headers.get('origin') || '';
    if (origin && options.host) {
      try {
        if (new URL(origin).host.toLowerCase() !== String(options.host).toLowerCase()) return 'origin-mismatch';
      } catch {
        return 'bad-origin';
      }
    }
  }
  return null;
}

// --- Signed Entry Gate Cookie (/go/:slug -> shortener -> /final.html) ---
function getEntryTtlSec(env) {
  const raw = parseInt(env.ENTRY_TTL_SEC, 10);
  if (!Number.isFinite(raw) || raw < 30) return DEFAULT_ENTRY_TTL_SEC;
  return Math.min(1800, raw);
}
function getMinEntrySec(env) {
  const raw = parseInt(env.MIN_ENTRY_SEC, 10);
  if (!Number.isFinite(raw) || raw < 0) return DEFAULT_MIN_ENTRY_SEC;
  return Math.min(120, raw);
}
export async function createEntryCookie(env, { sid, slug, ip, userAgent, now = Date.now(), ttlSec }) {
  const ttl = Number.isFinite(ttlSec) ? ttlSec : getEntryTtlSec(env);
  const ejti = randHex(16);
  const payload = {
    v: 1, sid, slug: slug || '', ejti, iat: now, exp: now + ttl * 1000,
    iph: await bindHash(env, normalizeIp(ip), 'eip'),
    uah: await bindHash(env, userAgent, 'eua')
  };
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const sig = await hmac(secretOf(env), `entry:${encoded}`);
  return { token: `${encoded}.${sig}`, ejti, iat: now, exp: payload.exp, ttlSec: ttl };
}
export async function verifyEntryCookie(env, { token, sid, ip, userAgent, now = Date.now(), minEntrySec, strictIp = true }) {
  if (!token || typeof token !== 'string') return { ok: false, error: 'missing_entry_cookie' };
  const dot = token.lastIndexOf('.');
  if (dot <= 0) return { ok: false, error: 'malformed_entry_cookie' };
  const encoded = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!timingSafeEqual(sig, await hmac(secretOf(env), `entry:${encoded}`))) return { ok: false, error: 'invalid_entry_sig' };
  let payload;
  try { payload = JSON.parse(base64UrlDecode(encoded)); } catch { return { ok: false, error: 'invalid_entry_payload' }; }
  if (!payload || payload.v !== 1 || !payload.ejti || payload.sid !== sid) return { ok: false, error: 'entry_sid_mismatch' };
  if (!Number.isFinite(payload.exp) || now > payload.exp) return { ok: false, error: 'entry_expired' };
  if (strictIp && !timingSafeEqual(payload.iph || '', await bindHash(env, normalizeIp(ip), 'eip'))) return { ok: false, error: 'entry_ip_mismatch' };
  if (!timingSafeEqual(payload.uah || '', await bindHash(env, userAgent, 'eua'))) return { ok: false, error: 'entry_ua_mismatch' };
  const minSec = Number.isFinite(minEntrySec) ? minEntrySec : getMinEntrySec(env);
  const elapsedSec = (now - (payload.iat || 0)) / 1000;
  if (elapsedSec < minSec) return { ok: false, error: 'entry_too_fast', wait: Math.ceil(minSec - elapsedSec) };
  return { ok: true, ejti: payload.ejti, iat: payload.iat, exp: payload.exp, elapsedSec };
}

// --- Signed Page Session (IP + UA + sid + dwell + PoW) ---
async function bindHash(env, value, label) {
  return (await hmac(secretOf(env), `${label}:${String(value || '').trim().toLowerCase()}`)).slice(0, 24);
}
export async function createPageSession(env, { sid, ip, userAgent, now = Date.now(), powDiff }) {
  const jti = randHex(16);
  const powSalt = randHex(12);
  const diff = Number.isFinite(powDiff) ? powDiff : getPowDifficulty(env);
  const payload = {
    v: 1, sid, jti, iat: now, exp: now + PAGE_SESSION_TTL_MS,
    iph: await bindHash(env, normalizeIp(ip), 'ip'),
    uah: await bindHash(env, userAgent, 'ua'),
    ps: powSalt, pd: diff
  };
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const sig = await hmac(secretOf(env), `ps:${encoded}`);
  return { token: `${encoded}.${sig}`, jti, powSalt, powDiff: diff, iat: now, exp: payload.exp };
}
export async function verifyPageSession(env, { cookieToken, bodyToken, sid, ip, userAgent, now = Date.now(), minDwellMs, strictIp = true }) {
  if (!cookieToken || !bodyToken || !timingSafeEqual(cookieToken, bodyToken)) {
    return { ok: false, error: 'page_session_mismatch' };
  }
  const dot = bodyToken.lastIndexOf('.');
  if (dot <= 0) return { ok: false, error: 'malformed_page_session' };
  const encoded = bodyToken.slice(0, dot);
  const sig = bodyToken.slice(dot + 1);
  if (!timingSafeEqual(sig, await hmac(secretOf(env), `ps:${encoded}`))) {
    return { ok: false, error: 'invalid_page_session_sig' };
  }
  let payload;
  try { payload = JSON.parse(base64UrlDecode(encoded)); } catch { return { ok: false, error: 'invalid_page_session_payload' }; }
  if (!payload || payload.v !== 1 || !payload.jti || payload.sid !== sid) return { ok: false, error: 'page_session_sid_mismatch' };
  if (!Number.isFinite(payload.exp) || now > payload.exp) return { ok: false, error: 'page_session_expired' };
  if (strictIp && !timingSafeEqual(payload.iph || '', await bindHash(env, normalizeIp(ip), 'ip'))) return { ok: false, error: 'page_session_ip_mismatch' };
  if (!timingSafeEqual(payload.uah || '', await bindHash(env, userAgent, 'ua'))) return { ok: false, error: 'page_session_ua_mismatch' };
  const requiredDwell = Number.isFinite(minDwellMs) ? minDwellMs : getMinDwellMs(env);
  const dwell = now - (payload.iat || 0);
  if (dwell < requiredDwell) return { ok: false, error: 'too_fast', wait: Math.ceil((requiredDwell - dwell) / 1000) };
  return { ok: true, jti: payload.jti, powSalt: payload.ps, powDiff: payload.pd || 0, exp: payload.exp };
}
export async function verifyPow({ sid, jti, powSalt, powDiff, powNonce }) {
  if (!powDiff || powDiff <= 0) return true;
  if (typeof powNonce !== 'string' || !/^[0-9a-fA-F]{1,32}$/.test(powNonce)) return false;
  const digest = await sha256Hex(`${sid}:${jti}:${powSalt}:${powNonce}`);
  return hasLeadingZeroBits(digest, powDiff);
}
function validateTelemetry(tel, { strictTrustedClick = true } = {}) {
  if (!tel || typeof tel !== 'object') return false;
  if (tel.wd === true || tel.hl === true) return false;
  if (strictTrustedClick && tel.tr === false) return false;
  if (Number.isFinite(Number(tel.sw)) && Number.isFinite(Number(tel.sh)) && (Number(tel.sw) === 0 || Number(tel.sh) === 0)) return false;
  return true;
}

// --- Optional Captcha: capital letters + numbers, server-signed, 5 min ---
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

async function verifyTurnstile(env, token, ip, { expectedHostname, expectedAction = 'verify_link', expectedCdata } = {}) {
  if (!env.TURNSTILE_SECRET_KEY || !token || typeof token !== 'string') return false;
  const body = new FormData();
  body.append('secret', env.TURNSTILE_SECRET_KEY);
  body.append('response', token);
  if (ip) body.append('remoteip', ip);
  const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body });
  if (!r.ok) return false;
  const data = await r.json().catch(() => ({}));
  if (data.success !== true) return false;
  if (expectedHostname && data.hostname && String(data.hostname).toLowerCase() !== String(expectedHostname).split(':')[0].toLowerCase()) return false;
  if (expectedAction && data.action && String(data.action) !== expectedAction) return false;
  if (expectedCdata && data.cdata && String(data.cdata) !== expectedCdata) return false;
  return true;
}

async function shortenDynamic(step2Url, api, site) {
  const host = normalizeShortenerSite(site);
  if (!host) throw new Error('Invalid or disallowed shortener site');
  const url = `https://${host}/api?api=${encodeURIComponent(String(api).trim())}&url=${encodeURIComponent(step2Url)}`;
  const r = await fetch(url);
  const data = await r.json().catch(() => ({}));
  const short = data.shortenedUrl || data.shortened_url || data.short || (data.data && data.data.shortenedUrl);
  if (!short || !isSafeHttpUrl(short)) throw new Error('shortener failed');
  return short;
}

function baseHeaders(extra = {}) {
  return {
    'cache-control': 'no-store, no-cache, must-revalidate, private',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'x-robots-tag': 'noindex, nofollow',
    'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    ...extra
  };
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: baseHeaders({ 'content-type': 'application/json' })
  });
}
function htmlPage(body, status = 200, extraHeaders = {}, allowTurnstile = false) {
  const csp = allowTurnstile
    ? "default-src 'self'; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    : "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
  return new Response(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><meta name="referrer" content="no-referrer"><title>Verify</title><style>body{background:#0b1020;color:#fff;font-family:system-ui,sans-serif;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:24px;box-sizing:border-box}.card{background:#151b33;border:1px solid rgba(255,255,255,.1);padding:28px 24px;border-radius:16px;max-width:420px;width:100%;box-shadow:0 20px 60px rgba(0,0,0,.45)}button{background:#f59e0b;color:#111;border:0;padding:14px;width:100%;border-radius:10px;font-weight:bold;font-size:16px;cursor:pointer}button:disabled{opacity:.45;cursor:not-allowed}input{width:100%;padding:12px;margin:10px 0;border-radius:8px;border:1px solid #374151;background:#0b1020;color:#fff;box-sizing:border-box}.muted{color:#9ca3af;font-size:13px}.ok{color:#4ade80}.err{color:#f87171}</style></head><body><div class="card">${body}</div></body></html>`,
    {
      status,
      headers: baseHeaders({ 'content-type': 'text/html;charset=utf-8', 'content-security-policy': csp, ...extraHeaders })
    });
}

let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady || !env || !env.DB) return;
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS links (
    sid TEXT PRIMARY KEY, slug TEXT UNIQUE, target_url TEXT NOT NULL, short_link TEXT,
    nonce TEXT NOT NULL, min_wait INTEGER NOT NULL DEFAULT 10,
    entry_required INTEGER NOT NULL DEFAULT 0,
    one_time INTEGER NOT NULL DEFAULT 0, expires_at INTEGER,
    used_at INTEGER, failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_at INTEGER, created_at INTEGER NOT NULL)`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS used_jtis (
    jti TEXT PRIMARY KEY, sid TEXT NOT NULL, expires_at INTEGER NOT NULL)`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS rate_limits (
    bucket TEXT PRIMARY KEY, count INTEGER NOT NULL, reset_at INTEGER NOT NULL)`).run();
  // Safe migrations for existing D1 tables created before hardening
  await env.DB.prepare('ALTER TABLE links ADD COLUMN slug TEXT').run().catch(() => {});
  await env.DB.prepare('ALTER TABLE links ADD COLUMN entry_required INTEGER NOT NULL DEFAULT 0').run().catch(() => {});
  await env.DB.prepare('ALTER TABLE links ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0').run().catch(() => {});
  await env.DB.prepare('ALTER TABLE links ADD COLUMN locked_at INTEGER').run().catch(() => {});
  await env.DB.prepare('CREATE UNIQUE INDEX IF NOT EXISTS idx_links_slug ON links (slug)').run().catch(() => {});
  schemaReady = true;
}

async function checkRateLimit(env, bucket, max, windowMs) {
  if (!env.DB) return true;
  const now = Date.now();
  const row = await env.DB.prepare('SELECT count, reset_at FROM rate_limits WHERE bucket = ?').bind(bucket).first();
  if (!row || now > row.reset_at) {
    await env.DB.prepare('INSERT OR REPLACE INTO rate_limits (bucket, count, reset_at) VALUES (?, 1, ?)')
      .bind(bucket, now + windowMs).run();
    return true;
  }
  if (row.count >= max) return false;
  await env.DB.prepare('UPDATE rate_limits SET count = count + 1 WHERE bucket = ?').bind(bucket).run();
  return true;
}

async function consumeJti(env, jti, sid, expiresAt) {
  if (!env.DB) return true;
  const res = await env.DB.prepare('INSERT OR IGNORE INTO used_jtis (jti, sid, expires_at) VALUES (?, ?, ?)')
    .bind(jti, sid, expiresAt).run();
  return !!(res && res.meta && res.meta.changes === 1);
}

async function getLink(env, sid) {
  if (!env.DB) return null;
  return env.DB.prepare('SELECT * FROM links WHERE sid = ?').bind(sid).first();
}
async function getLinkBySlug(env, slug) {
  if (!env.DB || !slug) return null;
  return env.DB.prepare('SELECT * FROM links WHERE slug = ?').bind(slug).first();
}
function linkState(row) {
  if (!row) return 'missing';
  if (row.used_at || row.locked_at) return 'used';
  if (row.expires_at && Date.now() > row.expires_at) return 'expired';
  return 'ok';
}

async function checkGenApiKey(request, env, params) {
  const required = String(env.GEN_API_KEY || '').trim();
  if (!required) return true;
  const provided = String(request.headers.get('x-api-key') || params.apiKey || params.secret || '').trim();
  return secretEqual(provided, required);
}

async function handleGenerate(request, env, url, admin) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  if (!(await checkRateLimit(env, `${admin ? 'adm' : 'gen'}:${ip}`, admin ? 20 : 50, 10 * 60 * 1000))) {
    return json({ error: 'Too many requests, please try again later.' }, 429);
  }
  const params = { ...Object.fromEntries(url.searchParams), ...(request.method === 'POST' ? await request.json().catch(() => ({})) : {}) };
  if (admin) {
    if (!env.ADMIN_PASSWORD) return json({ error: 'Admin locked. Set ADMIN_PASSWORD secret.' }, 503);
    if (!(await secretEqual(String(params.password || ''), env.ADMIN_PASSWORD))) return json({ error: 'Wrong admin password' }, 401);
  } else {
    if (!(await checkGenApiKey(request, env, params))) return json({ error: 'Invalid or missing API key' }, 401);
  }
  const targetUrl = params.url || params.targetUrl;
  const site = normalizeShortenerSite(params.site || env.SHORTENER_SITE);
  const api = params.api || env.SHORTENER_API_KEY;
  if (!targetUrl || !site || !api) return json({ error: 'Missing or invalid params' }, 400);
  if (!isSafeHttpUrl(targetUrl)) return json({ error: 'Invalid target URL' }, 400);
  if (!secretOf(env)) return json({ error: 'Server secret not configured' }, 500);
  if (!env.DB) return json({ error: 'Database not configured' }, 500);

  const waitParsed = parseInt(params.wait, 10);
  const wait = Number.isFinite(waitParsed) ? Math.min(300, Math.max(0, waitParsed)) : 10;
  // Bot links: one-time + expiry. Admin links: unlimited, no expiry.
  const oneTime = admin ? false : (params.oneTime === true || params.oneTime === 'true' || params.ot === '1');
  const expParsed = parseInt(params.expireMinutes, 10);
  const expireMinutes = Number.isFinite(expParsed) && expParsed > 0 ? Math.min(MAX_EXPIRE_MINUTES, expParsed) : 30;
  const expiresAt = oneTime ? Date.now() + expireMinutes * 60000 : null;
  const entryRequired = admin
    ? (params.entryRequired !== false && params.entryRequired !== 'false')
    : (params.entryRequired === true || params.entryRequired === 'true' || params.entryRequired === '1' || env.REQUIRE_ENTRY_COOKIE === '1');

  const sid = randHex(16), nonce = randHex(16), slug = randHex(12);
  const hash = await signParams(env, sid, nonce, expiresAt || '', oneTime);
  const base = `${url.protocol}//${url.host}`;
  const step2Url = `${base}/final.html?sid=${sid}&hash=${hash}&nonce=${nonce}${expiresAt ? `&exp=${expiresAt}` : ''}${oneTime ? '&ot=1' : ''}`;
  const shortLink = await shortenDynamic(step2Url, api, site);
  await env.DB.prepare('INSERT INTO links (sid, slug, target_url, short_link, nonce, min_wait, entry_required, one_time, expires_at, used_at, failed_attempts, locked_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,NULL,0,NULL,?)')
    .bind(sid, slug, targetUrl.trim(), shortLink, nonce, wait, entryRequired ? 1 : 0, oneTime ? 1 : 0, expiresAt, Date.now()).run();

  const entryLink = `${base}/go/${slug}`;
  const data = { linkId: sid, entryLink, mainLink: entryRequired ? entryLink : shortLink, shortenedLink: shortLink, minWaitTime: wait, entryRequired, oneTime, expiresAt };
  if (env.INCLUDE_STEP2_LINK === '1' || env.INCLUDE_STEP2_LINK === 'true') data.step2Link = step2Url;
  return json({ success: true, data });
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const path = url.pathname;
    const ip = request.headers.get('cf-connecting-ip') || 'unknown';
    try {
      if (path === '/') return Response.redirect('https://t.me/Movie_Loverzz', 302);
      if (path === '/api/getlink' || path === '/api/generate') {
        await ensureSchema(env);
        return handleGenerate(request, env, url, false);
      }
      if (path === '/api/admin/generate' && request.method === 'POST') {
        await ensureSchema(env);
        return handleGenerate(request, env, url, true);
      }
      if (path === '/api/admin/unlock' && request.method === 'POST') {
        await ensureSchema(env);
        if (!(await checkRateLimit(env, `adm:${ip}`, 20, 10 * 60 * 1000))) return json({ error: 'Too many requests' }, 429);
        if (!env.ADMIN_PASSWORD) return json({ error: 'Admin locked. Set ADMIN_PASSWORD secret.' }, 503);
        const body = await request.json().catch(() => ({}));
        if (!(await secretEqual(String(body.password || ''), env.ADMIN_PASSWORD))) return json({ error: 'Wrong admin password' }, 401);
        return json({ success: true });
      }
      if (path === '/admin') {
        if (!env.ADMIN_PASSWORD) return htmlPage('<h2>503 Locked</h2><p>Set ADMIN_PASSWORD secret in Worker settings.</p>', 503);
        return htmlPage(`
          <h2>Admin - Protected Link</h2>
          <div id="lock">
            <input id="password" type="password" placeholder="Admin Password">
            <button id="unlock">Unlock</button>
          </div>
          <div id="form" style="display:none">
            <input id="target" type="url" placeholder="Target URL (https://...)">
            <input id="site" placeholder="Shortener Site (optional)">
            <input id="api" type="password" placeholder="Shortener API Key (optional)">
            <label style="display:flex;align-items:center;gap:8px;margin:10px 0;font-size:13px;color:#d1d5db;cursor:pointer">
              <input id="entryRequired" type="checkbox" checked style="width:auto;margin:0">
              Require Entry Gate (Blocks Bypass Bots &amp; Nicktrick Toolkit)
            </label>
            <button id="create">Create Protected Link</button>
            <p id="result" style="word-break:break-all"></p>
          </div>
          <p id="msg" class="err"></p>
          <script>
            let pw = '';
            document.getElementById('unlock').onclick = async () => {
              pw = document.getElementById('password').value;
              const r = await fetch('/api/admin/unlock', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({ password: pw }) });
              if (r.ok) { document.getElementById('lock').style.display = 'none'; document.getElementById('form').style.display = 'block'; document.getElementById('msg').textContent = ''; }
              else document.getElementById('msg').textContent = 'Wrong admin password';
            };
            document.getElementById('create').onclick = async () => {
              const out = document.getElementById('result');
              const entryRequired = document.getElementById('entryRequired').checked;
              out.textContent = 'Creating...';
              const r = await fetch('/api/admin/generate', { method: 'POST', headers: {'content-type':'application/json'},
                body: JSON.stringify({ password: pw, url: document.getElementById('target').value, entryRequired,
                  site: document.getElementById('site').value || undefined, api: document.getElementById('api').value || undefined }) });
              const d = await r.json().catch(() => ({}));
              const link = d.data && ((entryRequired && d.data.entryLink) ? d.data.entryLink : d.data.shortenedLink);
              out.textContent = '';
              if (link && /^https?:\\/\\//i.test(link)) {
                out.appendChild(document.createTextNode(entryRequired ? 'SHARE THIS Anti-Bypass Link: ' : 'Protected Link: '));
                out.appendChild(document.createElement('br'));
                const a = document.createElement('a'); a.href = link; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = link; a.style.color = '#60a5fa';
                out.appendChild(a);
              } else {
                out.textContent = d.error || 'Failed';
              }
            };
          </script>`);
      }

      if (path.startsWith('/go/')) {
        const slug = path.slice(4).trim();
        if (!/^[a-zA-Z0-9_-]{6,64}$/.test(slug)) return htmlPage('<h2>404 Not Found</h2><p>This link does not exist.</p>', 404);
        if (botVerdict(request, env, { isNavigation: true })) return htmlPage('<h2>403 Forbidden</h2><p>Bypass tool or automated access blocked.</p>', 403);
        await ensureSchema(env);
        const row = await getLinkBySlug(env, slug);
        if (!row || !row.short_link || !isSafeHttpUrl(row.short_link)) return htmlPage('<h2>404 Not Found</h2><p>This link does not exist.</p>', 404);
        if (linkState(row) !== 'ok') return htmlPage('<h2>410 Link Expired</h2><p>This verify link has expired or was already used. Please get a new link from the bot.</p>', 410);
        const ua = request.headers.get('user-agent') || '';
        const entry = await createEntryCookie(env, { sid: row.sid, slug, ip, userAgent: ua });
        const secureFlag = url.protocol === 'https:' ? '; Secure' : '';
        const cookie = `${ENTRY_COOKIE}=${encodeURIComponent(entry.token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${entry.ttlSec}${secureFlag}`;
        return new Response(null, { status: 302, headers: baseHeaders({ location: row.short_link, 'set-cookie': cookie }) });
      }

      if (path === '/final.html') {
        if (botVerdict(request, env, { isNavigation: true })) return htmlPage('<h2>403 Forbidden</h2><p>Bypass tool or automated access blocked.</p>', 403);
        // Check signature first so unsigned probes always get plain 404 without leaking existence or touching DB.
        if (!(await verifySigned(env, url.searchParams))) return htmlPage('<h2>404 Not Found</h2><p>This link does not exist.</p>', 404);
        const sid = url.searchParams.get('sid') || url.searchParams.get('id');
        const ua = request.headers.get('user-agent') || '';
        const cookies = parseCookies(request.headers.get('cookie') || '');
        const refererOk = env.REQUIRE_REFERER === '0' || isAllowedReferer(request.headers.get('referer') || '', env, url.host);
        if (!refererOk) {
          const entryFallback = await verifyEntryCookie(env, { token: cookies[ENTRY_COOKIE], sid, ip, userAgent: ua, strictIp: env.STRICT_ENTRY_IP === '1', minEntrySec: 0 });
          if (!entryFallback.ok) {
            return htmlPage('<h2>403 Forbidden</h2><p>Direct access not allowed. Complete the shortener first.</p>', 403);
          }
        }
        await ensureSchema(env);
        if (!(await checkRateLimit(env, `final:${ip}`, 50, 5 * 60 * 1000))) {
          return htmlPage('<h2>429 Too Many Requests</h2><p>Please wait a moment and try again.</p>', 429);
        }
        const row = await getLink(env, sid);
        if (linkState(row) !== 'ok') return htmlPage('<h2>410 Link Expired</h2><p>This verify link has expired or was already used. Please get a new link from the bot.</p>', 410);
        if (row.entry_required || env.REQUIRE_ENTRY_COOKIE === '1') {
          const ec = await verifyEntryCookie(env, { token: cookies[ENTRY_COOKIE], sid, ip, userAgent: ua, strictIp: env.STRICT_ENTRY_IP === '1' });
          if (!ec.ok) {
            const msg = ec.error === 'entry_too_fast'
              ? `Please complete the shortener properly (wait ${ec.wait || 5}s).`
              : ec.error === 'entry_expired'
                ? 'Shortener session timed out (bypass bot detected). Please reopen the original link.'
                : 'Bypass detected: open the original link in this same browser and complete the shortener yourself.';
            return htmlPage(`<h2>403 Bypass Blocked</h2><p>${escapeHtml(msg)}</p>`, 403);
          }
        }
        if (!env.TURNSTILE_SITE_KEY || !env.TURNSTILE_SECRET_KEY) return htmlPage('<h2>500</h2><p>Verification is not configured.</p>', 500);

        const ps = await createPageSession(env, { sid, ip, userAgent: ua });
        const secureFlag = url.protocol === 'https:' ? '; Secure' : '';
        const cookie = `${PAGE_SESSION_COOKIE}=${encodeURIComponent(ps.token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=300${secureFlag}`;
        const enableCaptcha = env.ENABLE_CAPTCHA === '1';

        const captchaBlock = enableCaptcha ? `
          <div id="captcha" style="margin:12px 0"></div>
          <button type="button" id="refresh" style="background:#374151;color:#fff;margin:8px 0">Refresh captcha</button>
          <input id="answer" placeholder="ENTER CAPTCHA CODE" autocomplete="off" style="text-transform:uppercase">` : '';

        return htmlPage(`
          <h2>Final Verification</h2>
          <p class="muted">Complete the check below to unlock your link.</p>
          ${captchaBlock}
          <div id="turnstileWidget" style="display:flex;justify-content:center;min-height:65px;margin:16px 0"></div>
          <p id="shield" class="muted">Running browser integrity check...</p>
          <p id="msg" class="err"></p>
          <button id="go" disabled>Get My Link</button>
          <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
          <script>
            const q = new URLSearchParams(location.search);
            const sid = q.get('sid') || q.get('id');
            const PAGE_TOKEN = ${JSON.stringify(ps.token)};
            const POW_JTI = ${JSON.stringify(ps.jti)};
            const POW_SALT = ${JSON.stringify(ps.powSalt)};
            const POW_DIFF = ${JSON.stringify(ps.powDiff)};
            const SITE_KEY = ${JSON.stringify(escapeHtml(env.TURNSTILE_SITE_KEY))};
            const USE_CAPTCHA = ${enableCaptcha ? 'true' : 'false'};
            let captchaToken = '', turnstileToken = '', powNonce = '', powReady = false, widgetId = null;
            const goBtn = document.getElementById('go');
            const shield = document.getElementById('shield');
            function syncBtn(){ goBtn.disabled = !(turnstileToken && powReady); }
            function hasZeroBits(bytes, bits){
              const fb = bits >> 3; for(let i=0;i<fb;i++) if(bytes[i]!==0) return false;
              const rem = bits & 7; if(rem>0){ const m=(0xff<<(8-rem))&0xff; if((bytes[fb]&m)!==0) return false; }
              return true;
            }
            async function runPow(){
              if(!POW_DIFF || POW_DIFF<=0){ powNonce='0'; powReady=true; shield.textContent='Browser integrity verified'; shield.className='ok'; syncBtn(); return; }
              if(!window.crypto || !window.crypto.subtle){ document.getElementById('msg').textContent='HTTPS browser required.'; return; }
              const enc = new TextEncoder(), prefix = sid + ':' + POW_JTI + ':' + POW_SALT + ':';
              for(let i=0;i<5000000;i++){
                const cand = i.toString(16);
                const d = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(prefix + cand)));
                if(hasZeroBits(d, POW_DIFF)){ powNonce=cand; powReady=true; shield.textContent='Browser integrity verified'; shield.className='ok'; syncBtn(); return; }
                if((i&255)===255) await new Promise(r=>setTimeout(r,0));
              }
            }
            function renderWidget(){
              if(!window.turnstile){ setTimeout(renderWidget, 200); return; }
              widgetId = window.turnstile.render('#turnstileWidget', {
                sitekey: SITE_KEY, action: 'verify_link', cData: sid, theme: 'dark',
                callback: t => { turnstileToken = t; syncBtn(); },
                'expired-callback': () => { turnstileToken = ''; syncBtn(); },
                'error-callback': () => { turnstileToken = ''; syncBtn(); document.getElementById('msg').textContent='Turnstile failed to load.'; }
              });
            }
            async function loadCaptcha(){
              if(!USE_CAPTCHA) return;
              const r = await fetch('/api/captcha?' + q.toString(), { credentials: 'same-origin' });
              const d = await r.json().catch(()=>({}));
              document.getElementById('captcha').innerHTML = d.svg || '';
              captchaToken = d.captchaToken || d.token || '';
              const ans = document.getElementById('answer'); if(ans) ans.value='';
            }
            if(USE_CAPTCHA){ loadCaptcha(); document.getElementById('refresh').onclick = loadCaptcha; }
            runPow(); renderWidget();
            goBtn.onclick = async (ev) => {
              const msg = document.getElementById('msg');
              goBtn.disabled = true; msg.className='muted'; msg.textContent='Verifying...';
              const hl = Boolean(navigator.webdriver || window._phantom || window.__nightmare || window.__playwright || window.__puppeteer_evaluation_script__);
              const r = await fetch('/api/step2/validate', {
                method: 'POST', credentials: 'same-origin', headers: {'content-type':'application/json'},
                body: JSON.stringify({
                  sid, hash: q.get('hash'), nonce: q.get('nonce'),
                  pageToken: PAGE_TOKEN, powNonce,
                  telemetry: { wd: Boolean(navigator.webdriver), hl, tr: ev ? Boolean(ev.isTrusted) : true, sw: screen.width, sh: screen.height },
                  captchaAnswer: USE_CAPTCHA ? (document.getElementById('answer')?.value || '') : undefined,
                  captchaToken: USE_CAPTCHA ? captchaToken : undefined,
                  turnstileToken
                })
              });
              const d = await r.json().catch(() => ({}));
              if (d.destination && /^https?:\\/\\//i.test(d.destination)) { location.href = d.destination; }
              else {
                msg.className='err'; msg.textContent = d.error || 'Verification failed. Try again.';
                if (r.status === 403 && /reload|session/i.test(d.error || '')) setTimeout(()=>location.reload(), 1200);
                else { turnstileToken=''; if(window.turnstile && widgetId!==null) window.turnstile.reset(widgetId); syncBtn(); if(USE_CAPTCHA) loadCaptcha(); }
              }
            };
          </script>`, 200, { 'set-cookie': cookie }, true);
      }

      if (path === '/api/captcha') {
        if (botVerdict(request, env, { requireSameOrigin: true, host: url.host })) return json({ error: 'Forbidden' }, 403);
        if (!(await verifySigned(env, url.searchParams))) return json({ error: 'Link not found' }, 404);
        await ensureSchema(env);
        if (!(await checkRateLimit(env, `cap:${ip}`, 30, 5 * 60 * 1000))) return json({ error: 'Too many requests' }, 429);
        return json(await createCaptcha(env, url.searchParams.get('sid')));
      }

      if (path === '/api/step2/validate' && request.method === 'POST') {
        if (botVerdict(request, env, { requireSameOrigin: true, allowNoLang: true, host: url.host })) return json({ error: 'Forbidden' }, 403);
        const ct = (request.headers.get('content-type') || '').toLowerCase();
        if (!ct.includes('application/json')) return json({ error: 'Unsupported content type' }, 415);
        await ensureSchema(env);
        if (!(await checkRateLimit(env, `val:${ip}`, 40, 5 * 60 * 1000))) return json({ error: 'Too many verification attempts. Please wait.' }, 429);
        if (!env.TURNSTILE_SECRET_KEY) return json({ error: 'Verification is not configured' }, 500);

        const body = await request.json().catch(() => ({}));
        const sid = body.sid || body.linkId;
        if (!sid) return json({ error: 'Missing link identifier' }, 400);
        const row = await getLink(env, sid);
        if (!row) return json({ error: 'Link not found' }, 404);
        const expected = await signParams(env, sid, row.nonce, row.expires_at || '', !!row.one_time);
        if (!timingSafeEqual(expected, body.hash || '') || !timingSafeEqual(String(body.nonce || ''), String(row.nonce))) {
          return json({ error: 'Link not found' }, 404);
        }
        if (linkState(row) !== 'ok') return json({ error: 'This verify link has expired or was already used. Please get a new link from the bot.' }, 410);

        const cookies = parseCookies(request.headers.get('cookie') || '');
        const ps = await verifyPageSession(env, {
          cookieToken: cookies[PAGE_SESSION_COOKIE],
          bodyToken: body.pageToken,
          sid,
          ip,
          userAgent: request.headers.get('user-agent') || '',
          strictIp: env.STRICT_PAGE_IP === '1'
        });
        if (!ps.ok) {
          if (ps.error === 'too_fast') return json({ error: 'Please wait', wait: ps.wait || 2 }, 425);
          return json({ error: 'Session verification failed. Reload the page and try again.' }, 403);
        }
        if (row.entry_required || env.REQUIRE_ENTRY_COOKIE === '1') {
          const ec = await verifyEntryCookie(env, {
            token: cookies[ENTRY_COOKIE],
            sid,
            ip,
            userAgent: request.headers.get('user-agent') || '',
            strictIp: env.STRICT_ENTRY_IP === '1'
          });
          if (!ec.ok) {
            return json({
              error: ec.error === 'entry_expired'
                ? 'Shortener session timed out. Open the original link again.'
                : 'Bypass detected: open the original link in this browser first.'
            }, 403);
          }
        }
        if (!(await verifyPow({ sid, jti: ps.jti, powSalt: ps.powSalt, powDiff: ps.powDiff, powNonce: body.powNonce }))) {
          return json({ error: 'Browser challenge failed. Reload and try again.' }, 403);
        }
        if (!validateTelemetry(body.telemetry, { strictTrustedClick: env.STRICT_TRUSTED_CLICK === '1' })) {
          return json({ error: 'Automated browser detected.' }, 403);
        }

        const elapsed = (Date.now() - row.created_at) / 1000;
        if (elapsed < (row.min_wait || 10)) return json({ error: 'Please wait', wait: Math.ceil(row.min_wait - elapsed) }, 425);

        if (!(await consumeJti(env, ps.jti, sid, ps.exp))) {
          return json({ error: 'Verification session already used. Please reload the page.' }, 403);
        }

        if (env.ENABLE_CAPTCHA === '1') {
          if (!(await verifyCaptcha(env, sid, body.captchaAnswer, body.captchaToken))) {
            return json({ error: 'Captcha code wrong. Please try again.' }, 403);
          }
        }

        const okTs = await verifyTurnstile(env, body.turnstileToken, ip, {
          expectedHostname: url.hostname,
          expectedAction: 'verify_link',
          expectedCdata: sid
        });
        if (!okTs) {
          if (row.one_time) {
            const nextAttempts = (row.failed_attempts || 0) + 1;
            if (nextAttempts >= MAX_FAILED_LINK_ATTEMPTS) {
              await env.DB.prepare('UPDATE links SET failed_attempts = ?, used_at = ?, locked_at = ? WHERE sid = ? AND one_time = 1 AND used_at IS NULL')
                .bind(nextAttempts, Date.now(), Date.now(), sid).run();
            } else {
              await env.DB.prepare('UPDATE links SET failed_attempts = failed_attempts + 1 WHERE sid = ? AND one_time = 1 AND used_at IS NULL')
                .bind(sid).run();
            }
          }
          return json({ error: 'Verification failed. Please try again.' }, 403);
        }
        if (!isSafeHttpUrl(row.target_url)) return json({ error: 'Invalid destination URL' }, 400);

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
