import { test } from 'node:test';
import assert from 'node:assert';
import worker, { botVerdict, createCaptcha, verifyCaptcha } from '../src/index.js';

const env = { LINK_SECRET: 'test-secret', TURNSTILE_SITE_KEY: 'site', TURNSTILE_SECRET_KEY: 'secret' };

function req(path, opts = {}) {
  return new Request('https://worker.example' + path, {
    ...opts,
    headers: { 'user-agent': 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile', 'accept-language': 'en-IN', ...(opts.headers || {}) }
  });
}

test('bot UA blocked, browser allowed', () => {
  assert.equal(botVerdict(req('/', { headers: { 'user-agent': 'python-requests/2.0' } })), 'bot-ua');
  assert.equal(botVerdict(req('/')), null);
  const r = req('/'); r.cf = { verifiedBot: true };
  assert.equal(botVerdict(r), 'verified-bot');
  const r2 = req('/'); r2.cf = { botManagement: { score: 5 } };
  assert.equal(botVerdict(r2), 'bot-score');
});

test('captcha capital code verify, wrong fails', async () => {
  const { svg, token } = await createCaptcha(env, 'sid1');
  const code = [...svg.matchAll(/>([A-Z0-9])<\/text>/g)].map(m => m[1]).join('');
  assert.equal(code.length, 6);
  assert.equal(await verifyCaptcha(env, 'sid1', code.toLowerCase(), token), true);
  assert.equal(await verifyCaptcha(env, 'sid1', 'XXXXXX', token), false);
});

test('unsigned final link is 404, root redirects to channel', async () => {
  const res = await worker.fetch(req('/final.html?sid=abc'), env);
  assert.equal(res.status, 404);
  const root = await worker.fetch(req('/'), env);
  assert.equal(root.status, 302);
  assert.match(root.headers.get('location'), /t\.me\/Movie_Loverzz/);
});
