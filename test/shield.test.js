const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { step2Shield } = require('../middleware/shield');

function mockReqRes({ referer, id, userAgent = 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile', secFetchDest = 'document', secFetchMode = 'navigate' }) {
    const headers = {
        'referer': referer || '',
        'user-agent': userAgent,
        'accept-language': 'en-IN',
        'host': 'app.vercel.app',
        'sec-fetch-dest': secFetchDest,
        'sec-fetch-mode': secFetchMode,
    };
    const req = {
        query: id ? { id } : {},
        ip: '1.2.3.4',
        get: (name) => headers[String(name).toLowerCase()] || '',
    };
    const res = {
        statusCode: null,
        body: null,
        status(code) { this.statusCode = code; return this; },
        send(body) { this.body = body; return this; },
    };
    return { req, res };
}

test('direct access without referer is blocked', async () => {
    const { req, res } = mockReqRes({ referer: '', id: 'abc123' });
    let nextCalled = false;
    await step2Shield(req, res, () => { nextCalled = true; });
    assert.strictEqual(res.statusCode, 403);
    assert.strictEqual(nextCalled, false);
});

test('shortener completion (referer present, no Step 1) passes', async () => {
    const { req, res } = mockReqRes({ referer: 'https://vplink.in/xyz', id: 'abc123' });
    let nextCalled = false;
    await step2Shield(req, res, () => { nextCalled = true; });
    assert.strictEqual(nextCalled, true);
    assert.strictEqual(res.statusCode, null);
});

test('missing link id is a 400', async () => {
    const { req, res } = mockReqRes({ referer: 'https://vplink.in/xyz', id: null });
    let nextCalled = false;
    await step2Shield(req, res, () => { nextCalled = true; });
    assert.strictEqual(res.statusCode, 400);
    assert.strictEqual(nextCalled, false);
});

test('step2 validate has no Step 1 requirement, keeps wait + Turnstile checks', () => {
    const core = fs.readFileSync(path.join(__dirname, '../routes/core.js'), 'utf8');
    const step2 = core.slice(core.indexOf("router.post('/api/step2/validate'"), core.indexOf('const rateLimit'));
    assert.ok(!step2.includes('Step 1 required'));
    assert.ok(!step2.includes('Step1Completion'));
    assert.ok(!step2.includes('Session expired'));
    assert.ok(step2.includes('425'));
    assert.ok(step2.includes('minWaitTime'));
    assert.ok(step2.includes('verifyTurnstileToken'));
    assert.ok(!step2.includes('validateDragPath'));
});

test('root drag completion redirects only to Movie Loverzz channel', () => {
    const core = fs.readFileSync(path.join(__dirname, '../routes/core.js'), 'utf8');
    assert.ok(core.includes('let redirect = "https://t.me/Movie_Loverzz";'));
    assert.ok(!core.includes('Blaze_Updatez'));
    assert.ok(!core.includes('Bharath_boy'));
});

test('both 403 pages use modern shield UI and hide technical reason code', async () => {
    const direct = mockReqRes({ referer: '', id: 'abc123' });
    await step2Shield(direct.req, direct.res, () => {});
    assert.strictEqual(direct.res.statusCode, 403);
    assert.match(direct.res.body, /Verification Required/);
    assert.match(direct.res.body, /<svg[^>]*shield-icon/);
    assert.ok(!direct.res.body.includes('(code:'));

    const toolkit = mockReqRes({ referer: 'https://vplink.in/xyz', id: 'abc123' });
    const origGet = toolkit.req.get;
    toolkit.req.get = (name) => (String(name).toLowerCase() === 'x-requested-with' ? 'com.nicktrick.toolkit' : origGet(name));
    await step2Shield(toolkit.req, toolkit.res, () => {});
    assert.strictEqual(toolkit.res.statusCode, 403);
    assert.match(toolkit.res.body, /Security Shield/);
    assert.match(toolkit.res.body, /<svg[^>]*shield-icon/);
    assert.ok(!toolkit.res.body.includes('bypass-app-webview'));
    assert.ok(!toolkit.res.body.includes('(code:'));
    assert.ok(!toolkit.res.body.includes('container-type: inline-size'));
    assert.match(toolkit.res.body, /main\s*\{\s*width:\s*100%/);
    const imgIdx = toolkit.res.body.indexOf('/forbidden-banner.jpg');
    const shieldIdx = toolkit.res.body.indexOf('class="shield-icon"');
    assert.ok(imgIdx !== -1 && imgIdx < shieldIdx);
    assert.ok(direct.res.body.indexOf('/forbidden-banner.jpg') < direct.res.body.indexOf('class="shield-icon"'));
});

test('missing referer passes when visitor has a valid ab_entry cookie for same sid and browser UA', async () => {
    const { ENTRY_COOKIE, createEntryCookie } = require('../utils/guard');
    const ua = 'Mozilla/5.0 (Linux; Android 14) Chrome/120 Mobile';
    const entry = createEntryCookie({ sid: 'abc123', slug: 'slug1234', ip: '1.2.3.4', userAgent: ua });
    const { req, res } = mockReqRes({ referer: '', id: 'abc123', userAgent: ua });
    req.headers = { cookie: `${ENTRY_COOKIE}=${encodeURIComponent(entry.token)}` };
    let nextCalled = false;
    await step2Shield(req, res, () => { nextCalled = true; });
    assert.strictEqual(nextCalled, true);
    assert.strictEqual(res.statusCode, null);

    // Wrong sid cookie still blocked
    const wrong = mockReqRes({ referer: '', id: 'other999', userAgent: ua });
    wrong.headers = { cookie: `${ENTRY_COOKIE}=${encodeURIComponent(entry.token)}` };
    let wrongNext = false;
    await step2Shield(wrong.req, wrong.res, () => { wrongNext = true; });
    assert.strictEqual(wrongNext, false);
    assert.strictEqual(wrong.res.statusCode, 403);
});
