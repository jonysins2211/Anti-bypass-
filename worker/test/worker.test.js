import { test } from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import worker, {
  botVerdict,
  createCaptcha,
  verifyCaptcha,
  createPageSession,
  verifyPageSession,
  createEntryCookie,
  verifyEntryCookie,
  verifyPow,
  isAllowedReferer,
  normalizeShortenerSite
} from '../src/index.js';

const env = { LINK_SECRET: 'test-secret', TURNSTILE_SITE_KEY: 'site', TURNSTILE_SECRET_KEY: 'secret' };

function req(path, opts = {}) {
  return new Request('https://worker.example' + path, {
    ...opts,
    headers: { 'user-agent': 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile', 'accept-language': 'en-IN', ...(opts.headers || {}) }
  });
}

test('bot UA blocked, browser allowed', () => {
  assert.equal(botVerdict(req('/', { headers: { 'user-agent': 'python-requests/2.0' } })), 'bot-ua');
  assert.equal(botVerdict(req('/', { headers: { 'user-agent': 'undici' } })), 'bot-ua');
  assert.equal(botVerdict(req('/')), null);
  const r = req('/'); r.cf = { verifiedBot: true };
  assert.equal(botVerdict(r), 'verified-bot');
  const r2 = req('/'); r2.cf = { botManagement: { score: 5 } };
  assert.equal(botVerdict(r2), 'bot-score');
  const r3 = req('/'); r3.cf = { asn: 14061 };
  assert.equal(botVerdict(r3, { BLOCKED_ASNS: '14061,16509' }), 'blocked-asn');
});

test('captcha capital code verify, wrong fails', async () => {
  const { svg, token } = await createCaptcha(env, 'sid1');
  const code = [...svg.matchAll(/>([A-Z0-9])<\/text>/g)].map(m => m[1]).join('');
  assert.equal(code.length, 6);
  assert.equal(await verifyCaptcha(env, 'sid1', code.toLowerCase(), token), true);
  assert.equal(await verifyCaptcha(env, 'sid1', 'XXXXXX', token), false);
});

test('unsigned final link is 404, root redirects to channel, admin locked when unset', async () => {
  const res = await worker.fetch(req('/final.html?sid=abc'), env);
  assert.equal(res.status, 404);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  const root = await worker.fetch(req('/'), env);
  assert.equal(root.status, 302);
  assert.match(root.headers.get('location'), /t\.me\/Movie_Loverzz/);
  const adm = await worker.fetch(req('/admin'), env);
  assert.equal(adm.status, 503);
});

test('worker page session binds sid/IP/UA/dwell and PoW validates', async () => {
  const now = 1_700_000_000_000;
  const ps = await createPageSession(env, { sid: 's1', ip: '1.2.3.4', userAgent: 'UA', now, powDiff: 8 });
  assert.equal((await verifyPageSession(env, { cookieToken: ps.token, bodyToken: ps.token, sid: 's1', ip: '1.2.3.4', userAgent: 'UA', now: now + 500, minDwellMs: 3000 })).error, 'too_fast');
  const ok = await verifyPageSession(env, { cookieToken: ps.token, bodyToken: ps.token, sid: 's1', ip: '1.2.3.4', userAgent: 'UA', now: now + 4000, minDwellMs: 3000 });
  assert.equal(ok.ok, true);
  assert.equal((await verifyPageSession(env, { cookieToken: ps.token, bodyToken: ps.token, sid: 's2', ip: '1.2.3.4', userAgent: 'UA', now: now + 4000, minDwellMs: 3000 })).ok, false);

  let found = null;
  for (let i = 0; i < 100000; i++) {
    const c = i.toString(16);
    const h = crypto.createHash('sha256').update(`s1:${ps.jti}:${ps.powSalt}:${c}`).digest('hex');
    if (h.startsWith('00')) { found = c; break; }
  }
  assert.ok(found);
  assert.equal(await verifyPow({ sid: 's1', jti: ps.jti, powSalt: ps.powSalt, powDiff: 8, powNonce: found }), true);
  assert.equal(await verifyPow({ sid: 's1', jti: ps.jti, powSalt: ps.powSalt, powDiff: 8, powNonce: 'dead' }), false);
});

test('worker SSRF and referer guards', () => {
  assert.equal(normalizeShortenerSite('169.254.169.254'), null);
  assert.equal(normalizeShortenerSite('localhost'), null);
  assert.equal(normalizeShortenerSite('vplink.in'), 'vplink.in');
  assert.equal(isAllowedReferer('https://vplink.in/x', {}, 'worker.example'), true);
  assert.equal(isAllowedReferer('https://worker.example/final.html?sid=1', {}, 'worker.example'), false);
  assert.equal(isAllowedReferer('https://evil.example/x', { ALLOWED_SHORTENER_DOMAINS: 'vplink.in' }, 'worker.example'), false);
});

test('worker rejects direct signed /final.html without referer (403) and blocks cross-site validate', async () => {
  const sid = 'a'.repeat(32), nonce = 'b'.repeat(32);
  const key = crypto.createHmac('sha256', env.LINK_SECRET).update(`${sid}.${nonce}..0`).digest('hex').slice(0, 32);
  const noRef = await worker.fetch(req(`/final.html?sid=${sid}&hash=${key}&nonce=${nonce}`), env);
  assert.equal(noRef.status, 403);

  const crossSite = await worker.fetch(req('/api/step2/validate', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' },
    body: JSON.stringify({ sid })
  }), env);
  assert.equal(crossSite.status, 403);
});

test('worker entry gate blocks 420s bypass bot, IP mismatch, toolkit WebView, and forged referer', async () => {
  const now = 1_700_000_000_000;
  const entry = await createEntryCookie(env, { sid: 's1', slug: 'slug1234', ip: '1.2.3.4', userAgent: 'UA', now, ttlSec: 240 });
  assert.equal((await verifyEntryCookie(env, { token: entry.token, sid: 's1', ip: '1.2.3.4', userAgent: 'UA', now: now + 420_000, minEntrySec: 8 })).error, 'entry_expired');
  assert.equal((await verifyEntryCookie(env, { token: entry.token, sid: 's1', ip: '9.9.9.9', userAgent: 'UA', now: now + 30_000, minEntrySec: 8 })).error, 'entry_ip_mismatch');
  assert.equal((await verifyEntryCookie(env, { token: entry.token, sid: 's1', ip: '1.2.3.4', userAgent: 'UA', now: now + 30_000, minEntrySec: 8 })).ok, true);

  assert.equal(botVerdict(req('/final.html', { headers: { 'x-requested-with': 'com.nicktrick.toolkit' } })), 'bypass-app-webview');
  assert.equal(botVerdict(req('/final.html', { headers: { 'sec-fetch-site': 'none', 'referer': 'https://vplink.in/V3Uo' } }), env, { isNavigation: true }), null);
  assert.equal(botVerdict(req('/final.html', { headers: { 'sec-fetch-site': 'none', 'referer': 'https://vplink.in/V3Uo' } }), { ...env, STRICT_FETCH_SITE: '1' }, { isNavigation: true }), 'forged-referer');
});
