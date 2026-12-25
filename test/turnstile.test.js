const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const { turnstileConfigured, verifyTurnstileToken, SITEVERIFY_URL } = require('../utils/turnstile');

const ENV = { TURNSTILE_SITE_KEY: 'site-key', TURNSTILE_SECRET_KEY: 'secret-key' };

test('configured only when both keys set', () => {
    assert.strictEqual(turnstileConfigured(ENV), true);
    assert.strictEqual(turnstileConfigured({ TURNSTILE_SITE_KEY: 'x' }), false);
    assert.strictEqual(turnstileConfigured({ TURNSTILE_SECRET_KEY: 'x' }), false);
    assert.strictEqual(turnstileConfigured({}), false);
    assert.strictEqual(turnstileConfigured({ TURNSTILE_SITE_KEY: ' ', TURNSTILE_SECRET_KEY: ' ' }), false);
});

test('missing secret or token fails closed without calling siteverify', async () => {
    let called = false;
    const fetchImpl = async () => { called = true; };
    assert.strictEqual((await verifyTurnstileToken('tok', '1.2.3.4', { env: {}, fetchImpl })).success, false);
    assert.strictEqual((await verifyTurnstileToken('', '1.2.3.4', { env: ENV, fetchImpl })).success, false);
    assert.strictEqual((await verifyTurnstileToken(null, '1.2.3.4', { env: ENV, fetchImpl })).success, false);
    assert.strictEqual(called, false);
});

test('valid token passes and posts secret/response/remoteip to siteverify', async () => {
    let seenUrl, seenBody;
    const fetchImpl = async (url, opts) => {
        seenUrl = url; seenBody = opts.body;
        return { ok: true, json: async () => ({ success: true }) };
    };
    const verdict = await verifyTurnstileToken('good-token', '1.2.3.4', { env: ENV, fetchImpl });
    assert.strictEqual(verdict.success, true);
    assert.strictEqual(seenUrl, SITEVERIFY_URL);
    const params = new URLSearchParams(seenBody);
    assert.strictEqual(params.get('secret'), 'secret-key');
    assert.strictEqual(params.get('response'), 'good-token');
    assert.strictEqual(params.get('remoteip'), '1.2.3.4');
});

test('rejected, http-error and network-error tokens fail closed', async () => {
    const rejected = async () => ({ ok: true, json: async () => ({ success: false, 'error-codes': ['invalid-input-response'] }) });
    assert.strictEqual((await verifyTurnstileToken('bad', null, { env: ENV, fetchImpl: rejected })).success, false);
    const httpErr = async () => ({ ok: false, json: async () => ({}) });
    assert.strictEqual((await verifyTurnstileToken('bad', null, { env: ENV, fetchImpl: httpErr })).success, false);
    const netErr = async () => { throw new Error('down'); };
    assert.strictEqual((await verifyTurnstileToken('bad', null, { env: ENV, fetchImpl: netErr })).success, false);
});

test('final page uses Turnstile widget, no drag game', () => {
    const html = fs.readFileSync(path.join(__dirname, '../public/final.html'), 'utf8');
    assert.ok(html.includes('challenges.cloudflare.com/turnstile/v0/api.js'));
    assert.ok(html.includes('TURNSTILE_SITE_KEY'));
    assert.ok(html.includes('turnstileToken'));
    assert.ok(!html.includes('gameCanvas'));
    assert.ok(!html.includes('Drag to aim'));
});

test('step2 validate verifies Turnstile server-side, drag check removed', () => {
    const core = fs.readFileSync(path.join(__dirname, '../routes/core.js'), 'utf8');
    const step2 = core.slice(core.indexOf("router.post('/api/step2/validate'"), core.indexOf('const rateLimit'));
    assert.ok(step2.includes('verifyTurnstileToken'));
    assert.ok(step2.includes('turnstileConfigured'));
    assert.ok(!step2.includes('validateDragPath'));
    assert.ok(!step2.includes('validateBasketballShot'));
    const finalRoute = core.slice(core.indexOf("router.get('/final.html'"), core.indexOf("router.post('/api/basketball/init'"));
    assert.ok(finalRoute.includes('TURNSTILE_SITE_KEY'));
    assert.ok(finalRoute.includes('not configured'));
});
