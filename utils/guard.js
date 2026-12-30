// Defense-in-depth anti-bypass guard utilities for the Express/Vercel backend.
//
// Provides:
//   - Bot & headless UA / Fetch Metadata / Origin / Referer checks
//   - Signed, IP+UA+sid-bound, short-lived page-session tokens (cookie + body)
//   - SHA-256 Proof-of-Work challenge creation & verification
//   - Client telemetry / automation signal scoring
//   - Strict hostname validation (SSRF protection for dynamic shorteners)
//   - HTML escaping helper

const crypto = require('crypto');
const { linkSecret } = require('./linksign');

const PAGE_SESSION_COOKIE = 'ab_ps';
const ENTRY_COOKIE = 'ab_entry';
const PAGE_SESSION_TTL_MS = 5 * 60 * 1000;
const DEFAULT_MIN_DWELL_MS = 1500;
const DEFAULT_ENTRY_TTL_SEC = 360; // 6 min: forgiving for multi-page ads, still kills 420s bypass bots
const DEFAULT_MIN_ENTRY_SEC = 5;   // defeats instant API / cached shortener bypasses
const DEFAULT_POW_DIFFICULTY = 14; // leading zero bits (~16k SHA-256 hashes, fast on budget Android phones)
const MAX_FAILED_LINK_ATTEMPTS = 5;

const BOT_UA_RE = /(bot|crawler|spider|headless|phantom|puppeteer|playwright|selenium|curl|wget|python-requests|python-urllib|httpx|aiohttp|axios|node-fetch|undici|go-http|java\/|okhttp|libwww|scrapy|httpclient|insomnia|postman|got\/|restsharp|bypass)/i;

// Android WebView apps automatically send X-Requested-With: <package.name>.
// Normal Chrome never sends it. Block known bypass/extractor/toolkit/MITM apps.
const SUSPICIOUS_XRQ_RE = /(nicktrick|bypass|extractor|toolkit|httpcanary|packetcapture|charles|fiddler|proxyman)/i;

const PRIVATE_HOST_RE = /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|.*\.(local|internal|localhost))$/i;

function timingSafeEqualStr(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const ab = Buffer.from(a);
    const bb = Buffer.from(b);
    if (ab.length !== bb.length) return false;
    return crypto.timingSafeEqual(ab, bb);
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function hmacHex(secret, message) {
    return crypto.createHmac('sha256', secret).update(String(message)).digest('hex');
}

function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function hashBinding(value, label, env = process.env) {
    return hmacHex(linkSecret(env), `${label}:${String(value || '').trim().toLowerCase()}`).slice(0, 24);
}

// Normalize IP for session binding. For IPv6 addresses, bind to /64 prefix
// to avoid breaking legitimate mobile clients rotating privacy interface IDs.
function normalizeIp(ip) {
    const raw = String(ip || '').trim().replace(/^::ffff:/i, '');
    if (!raw) return '';
    if (raw.includes(':')) {
        return raw.split(':').slice(0, 4).join(':');
    }
    return raw;
}

function parseCookies(cookieHeader) {
    const out = {};
    if (!cookieHeader || typeof cookieHeader !== 'string') return out;
    for (const part of cookieHeader.split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        if (k) out[k] = decodeURIComponent(v);
    }
    return out;
}

function parseAllowedDomains(raw) {
    if (!raw || typeof raw !== 'string') return [];
    return raw
        .split(',')
        .map(s => s.trim().toLowerCase().replace(/^https?:\/\//i, '').replace(/\/.*$/, ''))
        .filter(Boolean);
}

function isAllowedReferer(referer, allowedDomains = [], requestHost = '') {
    if (!referer || typeof referer !== 'string') return false;
    let parsed;
    try {
        parsed = new URL(referer);
    } catch {
        return false;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const refHost = parsed.hostname.toLowerCase();
    const reqHostname = String(requestHost || '').split(':')[0].toLowerCase();
    // Self-referer from /final.html does not prove shortener completion
    if (reqHostname && refHost === reqHostname && /^\/final\.html/i.test(parsed.pathname)) {
        return false;
    }
    if (allowedDomains.length > 0) {
        return allowedDomains.some(d => refHost === d || refHost.endsWith('.' + d));
    }
    return true;
}

function isSafeShortenerHost(host) {
    if (typeof host !== 'string' || !host) return false;
    const lower = host.toLowerCase();
    if (PRIVATE_HOST_RE.test(lower)) return false;
    // Reject decimal/hex IP tricks and bare labels
    if (/^\d+$/.test(lower) || /^0x[0-9a-f]+$/i.test(lower)) return false;
    return /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(lower);
}

function isSafeHttpUrl(url) {
    if (typeof url !== 'string' || !url.trim()) return false;
    try {
        const parsed = new URL(url.trim());
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    } catch {
        return false;
    }
}

// Inspect request headers for obvious automated/bot clients.
// Returns a string reason code if blocked, or null if allowed.
function botSignalReason(req, options = {}) {
    const getHeader = (name) => {
        if (typeof req.get === 'function') return req.get(name) || '';
        if (req.headers && typeof req.headers.get === 'function') return req.headers.get(name) || '';
        if (req.headers) return req.headers[name.toLowerCase()] || '';
        return '';
    };

    const ua = String(getHeader('user-agent') || '');
    if (!ua || BOT_UA_RE.test(ua)) return 'bot-ua';
    if (!options.allowNoLang && !getHeader('accept-language')) return 'no-lang';

    // Android WebView apps expose their package name in X-Requested-With.
    const xrw = String(getHeader('x-requested-with') || '');
    if (xrw) {
        if (SUSPICIOUS_XRQ_RE.test(xrw)) return 'bypass-app-webview';
        if (options.blockWebView && !/telegram/i.test(xrw)) return 'webview-blocked';
    }

    if (options.isNavigation && options.strictFetchSite) {
        // Opt-in only (STRICT_FETCH_SITE=1): Android Chrome / Telegram Custom Tabs
        // and some ad-shortener redirects (JS / meta-refresh / intent hops) can emit
        // non-standard Sec-Fetch-* values. The signed /go/:slug entry cookie + page
        // session + PoW + Turnstile protect /final.html without false positives.
        const dest = String(getHeader('sec-fetch-dest') || '').toLowerCase();
        if (dest && dest !== 'document' && dest !== 'iframe') return 'bad-fetch-dest';
        const mode = String(getHeader('sec-fetch-mode') || '').toLowerCase();
        if (mode && mode !== 'navigate' && mode !== 'nested-navigate') return 'bad-fetch-mode';
        const sfs = String(getHeader('sec-fetch-site') || '').toLowerCase();
        const referer = String(getHeader('referer') || '');
        if (sfs === 'none' && referer) return 'forged-referer';
    }

    if (options.requireSameOrigin) {
        const secFetchSite = String(getHeader('sec-fetch-site') || '').toLowerCase();
        if (secFetchSite && secFetchSite !== 'same-origin') return 'cross-site-post';

        const origin = String(getHeader('origin') || '');
        const expectedHost = String(options.host || getHeader('host') || '').toLowerCase();
        if (origin && expectedHost) {
            try {
                const originHost = new URL(origin).host.toLowerCase();
                if (originHost !== expectedHost) return 'origin-mismatch';
            } catch {
                return 'bad-origin';
            }
        }
    }

    return null;
}

function getPowDifficulty(env = process.env) {
    const raw = parseInt(env.POW_DIFFICULTY, 10);
    if (!Number.isFinite(raw)) return DEFAULT_POW_DIFFICULTY;
    return Math.min(22, Math.max(0, raw));
}

function getMinDwellMs(env = process.env) {
    const raw = parseInt(env.MIN_DWELL_MS, 10);
    if (!Number.isFinite(raw) || raw < 0) return DEFAULT_MIN_DWELL_MS;
    return Math.min(30000, raw);
}

function hasLeadingZeroBits(hexHash, bits) {
    if (bits <= 0) return true;
    const fullBytes = Math.floor(bits / 4);
    for (let i = 0; i < fullBytes; i++) {
        if (hexHash[i] !== '0') return false;
    }
    const remBits = bits % 4;
    if (remBits > 0) {
        const nibble = parseInt(hexHash[fullBytes], 16);
        const mask = (0xF << (4 - remBits)) & 0xF;
        if ((nibble & mask) !== 0) return false;
    }
    return true;
}

function createPageSession({ sid, ip, userAgent, now = Date.now(), ttlMs = PAGE_SESSION_TTL_MS, powDiff }, env = process.env) {
    const jti = crypto.randomBytes(16).toString('hex');
    const powSalt = crypto.randomBytes(12).toString('hex');
    const diff = Number.isFinite(powDiff) ? powDiff : getPowDifficulty(env);
    const payload = {
        v: 1,
        sid,
        jti,
        iat: now,
        exp: now + ttlMs,
        iph: hashBinding(normalizeIp(ip), 'ip', env),
        uah: hashBinding(userAgent, 'ua', env),
        ps: powSalt,
        pd: diff
    };
    const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = hmacHex(linkSecret(env), `ps:${encoded}`);
    const token = `${encoded}.${sig}`;
    return { token, jti, powSalt, powDiff: diff, iat: now, exp: payload.exp };
}

function verifyPageSession({ cookieToken, bodyToken, sid, ip, userAgent, now = Date.now(), minDwellMs, strictIp = true }, env = process.env) {
    if (!cookieToken || !bodyToken || typeof cookieToken !== 'string' || typeof bodyToken !== 'string') {
        return { ok: false, error: 'missing_page_session' };
    }
    if (!timingSafeEqualStr(cookieToken, bodyToken)) {
        return { ok: false, error: 'page_session_mismatch' };
    }
    const dot = bodyToken.lastIndexOf('.');
    if (dot <= 0) return { ok: false, error: 'malformed_page_session' };
    const encoded = bodyToken.slice(0, dot);
    const sig = bodyToken.slice(dot + 1);
    const expectedSig = hmacHex(linkSecret(env), `ps:${encoded}`);
    if (!timingSafeEqualStr(sig, expectedSig)) {
        return { ok: false, error: 'invalid_page_session_sig' };
    }
    let payload;
    try {
        payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    } catch {
        return { ok: false, error: 'invalid_page_session_payload' };
    }
    if (!payload || payload.v !== 1 || !payload.jti || !payload.sid) {
        return { ok: false, error: 'invalid_page_session_fields' };
    }
    if (payload.sid !== sid) {
        return { ok: false, error: 'page_session_sid_mismatch' };
    }
    if (!Number.isFinite(payload.exp) || now > payload.exp) {
        return { ok: false, error: 'page_session_expired' };
    }
    if (strictIp) {
        const expectedIpHash = hashBinding(normalizeIp(ip), 'ip', env);
        if (!timingSafeEqualStr(payload.iph || '', expectedIpHash)) {
            return { ok: false, error: 'page_session_ip_mismatch' };
        }
    }
    const expectedUaHash = hashBinding(userAgent, 'ua', env);
    if (!timingSafeEqualStr(payload.uah || '', expectedUaHash)) {
        return { ok: false, error: 'page_session_ua_mismatch' };
    }
    const requiredDwell = Number.isFinite(minDwellMs) ? minDwellMs : getMinDwellMs(env);
    const dwell = now - (payload.iat || 0);
    if (dwell < requiredDwell) {
        return { ok: false, error: 'too_fast', wait: Math.ceil((requiredDwell - dwell) / 1000) };
    }
    return {
        ok: true,
        jti: payload.jti,
        powSalt: payload.ps,
        powDiff: payload.pd || 0,
        iat: payload.iat,
        exp: payload.exp
    };
}

function verifyPow({ sid, jti, powSalt, powDiff, powNonce }) {
    if (!powDiff || powDiff <= 0) return true;
    if (typeof powNonce !== 'string' || !/^[0-9a-fA-F]{1,32}$/.test(powNonce)) return false;
    const digest = sha256Hex(`${sid}:${jti}:${powSalt}:${powNonce}`);
    return hasLeadingZeroBits(digest, powDiff);
}

// Helper for tests and CLI diagnostics.
function solvePow({ sid, jti, powSalt, powDiff }, maxIter = 5000000) {
    if (!powDiff || powDiff <= 0) return '0';
    for (let i = 0; i < maxIter; i++) {
        const candidate = i.toString(16);
        const digest = sha256Hex(`${sid}:${jti}:${powSalt}:${candidate}`);
        if (hasLeadingZeroBits(digest, powDiff)) return candidate;
    }
    throw new Error('PoW limit exceeded');
}

// Evaluate lightweight browser telemetry envelope sent from final.html.
// Never relies on this alone — acts as an extra signal against headless automation.
function validateClientTelemetry(telemetry, options = {}) {
    const strictTrustedClick = options.strictTrustedClick !== false;
    if (!telemetry || typeof telemetry !== 'object') {
        return { ok: false, reason: 'missing_telemetry' };
    }
    if (telemetry.wd === true) return { ok: false, reason: 'webdriver' };
    if (telemetry.hl === true) return { ok: false, reason: 'headless_flag' };
    if (strictTrustedClick && telemetry.tr === false) return { ok: false, reason: 'untrusted_click' };
    const screenW = Number(telemetry.sw);
    const screenH = Number(telemetry.sh);
    if (Number.isFinite(screenW) && Number.isFinite(screenH) && (screenW === 0 || screenH === 0)) {
        return { ok: false, reason: 'zero_screen' };
    }
    return { ok: true };
}

function checkGenApiKey(req, env = process.env) {
    const requiredKey = (env.GEN_API_KEY || '').trim();
    if (!requiredKey) return true; // opt-in so existing bots keep working until configured
    const headerKey = (typeof req.get === 'function' ? req.get('x-api-key') : '') || '';
    const queryKey = (req.query && (req.query.apiKey || req.query.secret)) || '';
    const bodyKey = (req.body && (req.body.apiKey || req.body.secret)) || '';
    const provided = String(headerKey || bodyKey || queryKey).trim();
    if (!provided) return false;
    return timingSafeEqualStr(sha256Hex(provided), sha256Hex(requiredKey));
}

function getEntryTtlSec(env = process.env) {
    const raw = parseInt(env.ENTRY_TTL_SEC, 10);
    if (!Number.isFinite(raw) || raw < 30) return DEFAULT_ENTRY_TTL_SEC;
    return Math.min(1800, raw);
}

function getMinEntrySec(env = process.env) {
    const raw = parseInt(env.MIN_ENTRY_SEC, 10);
    if (!Number.isFinite(raw) || raw < 0) return DEFAULT_MIN_ENTRY_SEC;
    return Math.min(120, raw);
}

// Issued at GET /go/:slug before redirecting the user into the shortener.
// Uses SameSite=Lax so browsers send it back on the cross-site top-level GET
// redirect from the shortener to /final.html.
function createEntryCookie({ sid, slug, ip, userAgent, now = Date.now(), ttlSec }, env = process.env) {
    const ttl = Number.isFinite(ttlSec) ? ttlSec : getEntryTtlSec(env);
    const ejti = crypto.randomBytes(16).toString('hex');
    const payload = {
        v: 1,
        sid,
        slug: slug || '',
        ejti,
        iat: now,
        exp: now + ttl * 1000,
        iph: hashBinding(normalizeIp(ip), 'eip', env),
        uah: hashBinding(userAgent, 'eua', env)
    };
    const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = hmacHex(linkSecret(env), `entry:${encoded}`);
    return { token: `${encoded}.${sig}`, ejti, iat: now, exp: payload.exp, ttlSec: ttl };
}

function verifyEntryCookie({ token, sid, ip, userAgent, now = Date.now(), minEntrySec, strictIp = true }, env = process.env) {
    if (!token || typeof token !== 'string') return { ok: false, error: 'missing_entry_cookie' };
    const dot = token.lastIndexOf('.');
    if (dot <= 0) return { ok: false, error: 'malformed_entry_cookie' };
    const encoded = token.slice(0, dot);
    const sig = token.slice(dot + 1);
    const expectedSig = hmacHex(linkSecret(env), `entry:${encoded}`);
    if (!timingSafeEqualStr(sig, expectedSig)) return { ok: false, error: 'invalid_entry_sig' };
    let payload;
    try {
        payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    } catch {
        return { ok: false, error: 'invalid_entry_payload' };
    }
    if (!payload || payload.v !== 1 || !payload.ejti || !payload.sid) return { ok: false, error: 'invalid_entry_fields' };
    if (payload.sid !== sid) return { ok: false, error: 'entry_sid_mismatch' };
    if (!Number.isFinite(payload.exp) || now > payload.exp) return { ok: false, error: 'entry_expired' };
    if (strictIp && !timingSafeEqualStr(payload.iph || '', hashBinding(normalizeIp(ip), 'eip', env))) {
        return { ok: false, error: 'entry_ip_mismatch' };
    }
    if (!timingSafeEqualStr(payload.uah || '', hashBinding(userAgent, 'eua', env))) {
        return { ok: false, error: 'entry_ua_mismatch' };
    }
    const minSec = Number.isFinite(minEntrySec) ? minEntrySec : getMinEntrySec(env);
    const elapsedSec = (now - (payload.iat || 0)) / 1000;
    if (elapsedSec < minSec) {
        return { ok: false, error: 'entry_too_fast', wait: Math.ceil(minSec - elapsedSec) };
    }
    return { ok: true, ejti: payload.ejti, iat: payload.iat, exp: payload.exp, elapsedSec };
}

function buildCookieHeader(name, value, { maxAgeSec = 300, secure = true, sameSite = 'Strict' } = {}) {
    const parts = [
        `${name}=${encodeURIComponent(value)}`,
        'Path=/',
        'HttpOnly',
        `SameSite=${sameSite}`,
        `Max-Age=${maxAgeSec}`
    ];
    if (secure) parts.push('Secure');
    return parts.join('; ');
}

function securityHeaders({ isHtml = false, allowTurnstile = false } = {}) {
    const headers = {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'X-Robots-Tag': 'noindex, nofollow',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
        'Cache-Control': 'no-store, no-cache, must-revalidate, private'
    };
    if (isHtml) {
        if (allowTurnstile) {
            headers['Content-Security-Policy'] = [
                "default-src 'self'",
                "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com",
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
                "font-src 'self' https://fonts.gstatic.com data:",
                "frame-src https://challenges.cloudflare.com",
                "connect-src 'self' https://challenges.cloudflare.com",
                "img-src 'self' data:",
                "base-uri 'none'",
                "form-action 'self'",
                "frame-ancestors 'none'"
            ].join('; ');
        } else {
            headers['Content-Security-Policy'] = [
                "default-src 'self'",
                "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com",
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
                "font-src 'self' https://fonts.gstatic.com data:",
                "connect-src 'self'",
                "img-src 'self' data:",
                "base-uri 'none'",
                "form-action 'self'",
                "frame-ancestors 'none'"
            ].join('; ');
        }
    }
    return headers;
}

module.exports = {
    PAGE_SESSION_COOKIE,
    ENTRY_COOKIE,
    PAGE_SESSION_TTL_MS,
    DEFAULT_MIN_DWELL_MS,
    DEFAULT_ENTRY_TTL_SEC,
    DEFAULT_MIN_ENTRY_SEC,
    DEFAULT_POW_DIFFICULTY,
    MAX_FAILED_LINK_ATTEMPTS,
    BOT_UA_RE,
    SUSPICIOUS_XRQ_RE,
    timingSafeEqualStr,
    sha256Hex,
    hmacHex,
    escapeHtml,
    normalizeIp,
    parseCookies,
    parseAllowedDomains,
    isAllowedReferer,
    isSafeShortenerHost,
    isSafeHttpUrl,
    botSignalReason,
    getPowDifficulty,
    getMinDwellMs,
    getEntryTtlSec,
    getMinEntrySec,
    createPageSession,
    verifyPageSession,
    createEntryCookie,
    verifyEntryCookie,
    verifyPow,
    solvePow,
    validateClientTelemetry,
    checkGenApiKey,
    buildCookieHeader,
    securityHeaders
};
