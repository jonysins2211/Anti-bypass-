const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const {
    isAllowedReferer,
    isSafeShortenerHost,
    isSafeHttpUrl,
    botSignalReason,
    createPageSession,
    verifyPageSession,
    createEntryCookie,
    verifyEntryCookie,
    solvePow,
    verifyPow,
    validateClientTelemetry,
    checkGenApiKey,
    escapeHtml,
    securityHeaders
} = require('../utils/guard');
const { verifyTurnstileToken } = require('../utils/turnstile');
const { validateDragPath } = require('../utils/security');
const { normalizeShortenerSite, checkAdminPassword } = require('../utils/admin');
const { themedError } = require('../utils/renderer');

const ENV = { LINK_SECRET: 'super-strong-test-secret' };

test('page session enforces cookie+body match, sid, IP, UA, expiry, and dwell time', () => {
    const now = 1_700_000_000_000;
    const ps = createPageSession({ sid: 'sid-a', ip: '1.2.3.4', userAgent: 'Mozilla/5.0 Chrome/120', now, powDiff: 8 }, ENV);

    // Too fast (dwell time not met)
    const fast = verifyPageSession({
        cookieToken: ps.token, bodyToken: ps.token, sid: 'sid-a',
        ip: '1.2.3.4', userAgent: 'Mozilla/5.0 Chrome/120', now: now + 500, minDwellMs: 3000
    }, ENV);
    assert.strictEqual(fast.ok, false);
    assert.strictEqual(fast.error, 'too_fast');

    // Valid after dwell
    const ok = verifyPageSession({
        cookieToken: ps.token, bodyToken: ps.token, sid: 'sid-a',
        ip: '1.2.3.4', userAgent: 'Mozilla/5.0 Chrome/120', now: now + 4000, minDwellMs: 3000
    }, ENV);
    assert.strictEqual(ok.ok, true);
    assert.strictEqual(ok.jti, ps.jti);

    // Mismatched cookie / body
    assert.strictEqual(verifyPageSession({
        cookieToken: ps.token + 'x', bodyToken: ps.token, sid: 'sid-a',
        ip: '1.2.3.4', userAgent: 'Mozilla/5.0 Chrome/120', now: now + 4000, minDwellMs: 3000
    }, ENV).ok, false);

    // Wrong sid / IP / UA / expired
    assert.strictEqual(verifyPageSession({
        cookieToken: ps.token, bodyToken: ps.token, sid: 'sid-b',
        ip: '1.2.3.4', userAgent: 'Mozilla/5.0 Chrome/120', now: now + 4000, minDwellMs: 3000
    }, ENV).error, 'page_session_sid_mismatch');
    assert.strictEqual(verifyPageSession({
        cookieToken: ps.token, bodyToken: ps.token, sid: 'sid-a',
        ip: '5.6.7.8', userAgent: 'Mozilla/5.0 Chrome/120', now: now + 4000, minDwellMs: 3000
    }, ENV).error, 'page_session_ip_mismatch');
    assert.strictEqual(verifyPageSession({
        cookieToken: ps.token, bodyToken: ps.token, sid: 'sid-a',
        ip: '1.2.3.4', userAgent: 'curl/8.0', now: now + 4000, minDwellMs: 3000
    }, ENV).error, 'page_session_ua_mismatch');
    assert.strictEqual(verifyPageSession({
        cookieToken: ps.token, bodyToken: ps.token, sid: 'sid-a',
        ip: '1.2.3.4', userAgent: 'Mozilla/5.0 Chrome/120', now: now + 400_000, minDwellMs: 3000
    }, ENV).error, 'page_session_expired');
});

test('SHA-256 PoW solves and verifies, rejects tampered inputs', () => {
    const challenge = { sid: 'sid1', jti: 'jti1', powSalt: 'abc123', powDiff: 10 };
    const nonce = solvePow(challenge);
    assert.strictEqual(verifyPow({ ...challenge, powNonce: nonce }), true);
    assert.strictEqual(verifyPow({ ...challenge, sid: 'sid2', powNonce: nonce }), false);
    assert.strictEqual(verifyPow({ ...challenge, powNonce: 'not-hex!' }), false);
    assert.strictEqual(verifyPow({ ...challenge, powNonce: '' }), false);
});

test('referer validation blocks non-http, self /final.html, and disallowed domains', () => {
    assert.strictEqual(isAllowedReferer('https://vplink.in/abc', [], 'app.vercel.app'), true);
    assert.strictEqual(isAllowedReferer('javascript:alert(1)', [], 'app.vercel.app'), false);
    assert.strictEqual(isAllowedReferer('https://app.vercel.app/final.html?sid=1', [], 'app.vercel.app'), false);
    assert.strictEqual(isAllowedReferer('https://evil.example/x', ['vplink.in', 'adrinolinks.in'], 'app.vercel.app'), false);
    assert.strictEqual(isAllowedReferer('https://sub.vplink.in/go', ['vplink.in'], 'app.vercel.app'), true);
});

test('SSRF and unsafe URL guards block private hosts and javascript URLs', () => {
    for (const bad of ['localhost', '127.0.0.1', '169.254.169.254', '10.0.0.1', '192.168.1.1', '172.16.0.1', 'foo.internal', 'foo.local', '2130706433']) {
        assert.strictEqual(isSafeShortenerHost(bad), false, bad);
        assert.strictEqual(normalizeShortenerSite(bad), null, bad);
    }
    assert.strictEqual(isSafeShortenerHost('vplink.in'), true);
    assert.strictEqual(isSafeHttpUrl('https://t.me/Movie_Loverzz'), true);
    assert.strictEqual(isSafeHttpUrl('javascript:alert(1)'), false);
    assert.strictEqual(isSafeHttpUrl('data:text/html,<script>'), false);
});

test('botSignalReason blocks automation UAs, bad fetch metadata, and cross-site POSTs', () => {
    const mk = (headers) => ({ get: (k) => headers[k.toLowerCase()] || '' });
    assert.strictEqual(botSignalReason(mk({ 'user-agent': 'python-requests/2.31', 'accept-language': 'en' })), 'bot-ua');
    assert.strictEqual(botSignalReason(mk({ 'user-agent': 'Mozilla/5.0 Chrome/120' })), 'no-lang');
    assert.strictEqual(botSignalReason(mk({ 'user-agent': 'Mozilla/5.0 Chrome/120', 'accept-language': 'en', 'sec-fetch-dest': 'empty' }), { isNavigation: true }), null);
    assert.strictEqual(botSignalReason(mk({ 'user-agent': 'Mozilla/5.0 Chrome/120', 'accept-language': 'en', 'sec-fetch-dest': 'empty' }), { isNavigation: true, strictFetchSite: true }), 'bad-fetch-dest');
    assert.strictEqual(botSignalReason(mk({ 'user-agent': 'Mozilla/5.0 Chrome/120', 'accept-language': 'en', 'sec-fetch-site': 'cross-site' }), { requireSameOrigin: true }), 'cross-site-post');
    assert.strictEqual(botSignalReason(mk({ 'user-agent': 'Mozilla/5.0 Chrome/120', 'accept-language': 'en', 'origin': 'https://evil.com', 'host': 'app.vercel.app' }), { requireSameOrigin: true }), 'origin-mismatch');
    assert.strictEqual(botSignalReason(mk({ 'user-agent': 'Mozilla/5.0 Chrome/120', 'accept-language': 'en', 'sec-fetch-site': 'same-origin', 'origin': 'https://app.vercel.app', 'host': 'app.vercel.app' }), { requireSameOrigin: true }), null);
});

test('client telemetry rejects webdriver, headless flags, untrusted clicks, and zero screens', () => {
    assert.strictEqual(validateClientTelemetry({ wd: false, hl: false, tr: true, sw: 390, sh: 844 }).ok, true);
    assert.strictEqual(validateClientTelemetry({ wd: true, hl: false, tr: true, sw: 390, sh: 844 }).ok, false);
    assert.strictEqual(validateClientTelemetry({ wd: false, hl: true, tr: true, sw: 390, sh: 844 }).ok, false);
    assert.strictEqual(validateClientTelemetry({ wd: false, hl: false, tr: false, sw: 390, sh: 844 }).ok, false);
    assert.strictEqual(validateClientTelemetry({ wd: false, hl: false, tr: true, sw: 0, sh: 0 }).ok, false);
    assert.strictEqual(validateClientTelemetry(null).ok, false);
});

test('GEN_API_KEY check is opt-in and constant-time when enabled', () => {
    const mk = (header, body, query) => ({ get: () => header, body: body || {}, query: query || {} });
    assert.strictEqual(checkGenApiKey(mk(''), {}), true);
    assert.strictEqual(checkGenApiKey(mk(''), { GEN_API_KEY: 'my-secret' }), false);
    assert.strictEqual(checkGenApiKey(mk('wrong'), { GEN_API_KEY: 'my-secret' }), false);
    assert.strictEqual(checkGenApiKey(mk('my-secret'), { GEN_API_KEY: 'my-secret' }), true);
});

test('Turnstile binding rejects mismatched hostname, action, and cdata', async () => {
    const env = { TURNSTILE_SITE_KEY: 's', TURNSTILE_SECRET_KEY: 'sec' };
    const fetchOk = async () => ({
        ok: true,
        json: async () => ({ success: true, hostname: 'app.vercel.app', action: 'verify_link', cdata: 'sid-123' })
    });
    assert.strictEqual((await verifyTurnstileToken('t', '1.1.1.1', {
        env, fetchImpl: fetchOk, expectedHostname: 'app.vercel.app', expectedAction: 'verify_link', expectedCdata: 'sid-123', strictBinding: true
    })).success, true);
    assert.strictEqual((await verifyTurnstileToken('t', '1.1.1.1', {
        env, fetchImpl: fetchOk, expectedHostname: 'other.app'
    })).error, 'hostname_mismatch');
    assert.strictEqual((await verifyTurnstileToken('t', '1.1.1.1', {
        env, fetchImpl: fetchOk, expectedAction: 'other_action'
    })).error, 'action_mismatch');
    assert.strictEqual((await verifyTurnstileToken('t', '1.1.1.1', {
        env, fetchImpl: fetchOk, expectedCdata: 'sid-999'
    })).error, 'cdata_mismatch');
});

test('HTML escaping, security headers, admin hashing, and drag path monotonicity', () => {
    assert.strictEqual(escapeHtml('<script>"x"</script>'), '&lt;script&gt;&quot;x&quot;&lt;/script&gt;');
    assert.ok(!themedError('<img src=x>', '<script>alert(1)</script>').includes('<script>'));
    const h = securityHeaders({ isHtml: true, allowTurnstile: true });
    assert.strictEqual(h['X-Frame-Options'], 'DENY');
    assert.match(h['Content-Security-Policy'], /challenges\.cloudflare\.com/);
    assert.strictEqual(checkAdminPassword('exact-pw', { ADMIN_PASSWORD: 'exact-pw' }), true);
    assert.strictEqual(checkAdminPassword('exact-px', { ADMIN_PASSWORD: 'exact-pw' }), false);

    // Non-monotonic timestamps rejected
    const badPath = Array.from({ length: 10 }, (_, i) => ({ x: i * 5, y: i * 4, t: i === 5 ? 10 : i * 30 }));
    assert.strictEqual(validateDragPath(badPath, 300), false);
});

test('no hardcoded secrets remain in source files', () => {
    const core = fs.readFileSync(path.join(__dirname, '../routes/core.js'), 'utf8');
    const shortener = fs.readFileSync(path.join(__dirname, '../utils/shortener.js'), 'utf8');
    const captcha = fs.readFileSync(path.join(__dirname, '../utils/captcha.js'), 'utf8');
    const adminHtml = fs.readFileSync(path.join(__dirname, '../public/admin.html'), 'utf8');
    assert.ok(!core.includes('blaze_void_shield_2048'));
    assert.ok(!shortener.includes('f373d19dce6364ee63c8d6b684e523c9d3e7db82'));
    assert.ok(!captcha.includes("'dev-secret'"));
    assert.ok(!adminHtml.includes('.innerHTML'));
});

test('entry gate cookie blocks missing cookie, 420s bypass bot, instant bypass, wrong IP/UA/sid', () => {
    const now = 1_700_000_000_000;
    const entry = createEntryCookie({ sid: 'sid-1', slug: 'slug1234', ip: '103.1.2.3', userAgent: 'Mozilla/5.0 Chrome/120 Mobile', now, ttlSec: 240 }, ENV);

    // Missing cookie (user pasted extracted vplink.in -> final.html URL directly)
    assert.strictEqual(verifyEntryCookie({ token: '', sid: 'sid-1', ip: '103.1.2.3', userAgent: 'Mozilla/5.0 Chrome/120 Mobile', now: now + 30_000 }, ENV).error, 'missing_entry_cookie');
    // Instant bypass (< 8s)
    assert.strictEqual(verifyEntryCookie({ token: entry.token, sid: 'sid-1', ip: '103.1.2.3', userAgent: 'Mozilla/5.0 Chrome/120 Mobile', now: now + 2_000, minEntrySec: 8 }, ENV).error, 'entry_too_fast');
    // Slow bypass bot (420s > 240s TTL)
    assert.strictEqual(verifyEntryCookie({ token: entry.token, sid: 'sid-1', ip: '103.1.2.3', userAgent: 'Mozilla/5.0 Chrome/120 Mobile', now: now + 420_000, minEntrySec: 8 }, ENV).error, 'entry_expired');
    // Bypass bot solved on different IP (strict mode blocks)
    assert.strictEqual(verifyEntryCookie({ token: entry.token, sid: 'sid-1', ip: '185.9.9.9', userAgent: 'Mozilla/5.0 Chrome/120 Mobile', now: now + 45_000, minEntrySec: 8 }, ENV).error, 'entry_ip_mismatch');
    // Mobile 5G/hotspot IP rotation allowed when strictIp is false (cookie + UA + sid + timer still enforced)
    assert.strictEqual(verifyEntryCookie({ token: entry.token, sid: 'sid-1', ip: '185.9.9.9', userAgent: 'Mozilla/5.0 Chrome/120 Mobile', now: now + 45_000, minEntrySec: 8, strictIp: false }, ENV).ok, true);
    // Opened in different browser / toolkit WebView UA
    assert.strictEqual(verifyEntryCookie({ token: entry.token, sid: 'sid-1', ip: '103.1.2.3', userAgent: 'OtherBrowser/1.0', now: now + 45_000, minEntrySec: 8 }, ENV).error, 'entry_ua_mismatch');
    // Legitimate human finishing shortener in 45s in the same browser
    assert.strictEqual(verifyEntryCookie({ token: entry.token, sid: 'sid-1', ip: '103.1.2.3', userAgent: 'Mozilla/5.0 Chrome/120 Mobile', now: now + 45_000, minEntrySec: 8 }, ENV).ok, true);
});

test('blocks Nicktrick Toolkit WebView and forged Referer (Sec-Fetch-Site: none)', () => {
    const mk = (headers) => ({ get: (k) => headers[k.toLowerCase()] || '' });
    assert.strictEqual(botSignalReason(mk({
        'user-agent': 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile',
        'accept-language': 'en-IN',
        'x-requested-with': 'com.nicktrick.toolkit'
    })), 'bypass-app-webview');
    // Allowed by default so Telegram Custom Tabs / meta-refresh redirects don't 403
    assert.strictEqual(botSignalReason(mk({
        'user-agent': 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile',
        'accept-language': 'en-IN',
        'sec-fetch-site': 'none',
        'referer': 'https://vplink.in/V3Uo'
    }), { isNavigation: true }), null);
    // Blocked when strictFetchSite (STRICT_FETCH_SITE=1) is explicitly enabled
    assert.strictEqual(botSignalReason(mk({
        'user-agent': 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile',
        'accept-language': 'en-IN',
        'sec-fetch-site': 'none',
        'referer': 'https://vplink.in/V3Uo'
    }), { isNavigation: true, strictFetchSite: true }), 'forged-referer');
    assert.strictEqual(botSignalReason(mk({
        'user-agent': 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile',
        'accept-language': 'en-IN',
        'sec-fetch-site': 'cross-site',
        'sec-fetch-dest': 'document',
        'sec-fetch-mode': 'navigate',
        'referer': 'https://vplink.in/V3Uo'
    }), { isNavigation: true }), null);
});
