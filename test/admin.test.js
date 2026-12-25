const test = require('node:test');
const assert = require('node:assert');
const { adminConfigured, checkAdminPassword, normalizeShortenerSite, validTargetUrl } = require('../utils/admin');

test('locked when ADMIN_PASSWORD not set', () => {
    assert.strictEqual(adminConfigured({}), false);
    assert.strictEqual(adminConfigured({ ADMIN_PASSWORD: '' }), false);
    assert.strictEqual(checkAdminPassword('anything', {}), false);
});

test('password check accepts only exact password', () => {
    const env = { ADMIN_PASSWORD: 'secret123' };
    assert.strictEqual(adminConfigured(env), true);
    assert.strictEqual(checkAdminPassword('secret123', env), true);
    assert.strictEqual(checkAdminPassword('secret124', env), false);
    assert.strictEqual(checkAdminPassword('short', env), false);
    assert.strictEqual(checkAdminPassword('', env), false);
    assert.strictEqual(checkAdminPassword(undefined, env), false);
});

test('shortener site normalization', () => {
    assert.strictEqual(normalizeShortenerSite('vplink.in'), 'vplink.in');
    assert.strictEqual(normalizeShortenerSite('https://vplink.in/'), 'vplink.in');
    assert.strictEqual(normalizeShortenerSite('https://Vplink.in/api'), 'vplink.in');
    assert.strictEqual(normalizeShortenerSite('not a site'), null);
    assert.strictEqual(normalizeShortenerSite(''), null);
    assert.strictEqual(normalizeShortenerSite(undefined), null);
});

test('target URL validation', () => {
    assert.strictEqual(validTargetUrl('https://t.me/Movie_Loverzz'), true);
    assert.strictEqual(validTargetUrl('http://example.com/x'), true);
    assert.strictEqual(validTargetUrl('javascript:alert(1)'), false);
    assert.strictEqual(validTargetUrl('not-a-url'), false);
    assert.strictEqual(validTargetUrl(''), false);
});

test('admin page shows options only after password login', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const html = fs.readFileSync(path.join(__dirname, '../public/admin.html'), 'utf8');
    const core = fs.readFileSync(path.join(__dirname, '../routes/core.js'), 'utf8');
    assert.match(html, /#options \{ display:none; \}/);
    assert.match(html, /\/api\/admin\/login/);
    assert.ok(html.indexOf('id="loginForm"') < html.indexOf('id="options"'));
    assert.match(core, /router\.post\('\/api\/admin\/login'/);
});

test('shortener defaults from env, page values override', () => {
    const { resolveShortener } = require('../utils/admin');
    const env = { SHORTENER_SITE: 'vplink.in', SHORTENER_API_KEY: 'envkey' };
    assert.deepStrictEqual(resolveShortener('', '', env), { site: 'vplink.in', api: 'envkey' });
    assert.deepStrictEqual(resolveShortener(undefined, undefined, env), { site: 'vplink.in', api: 'envkey' });
    assert.deepStrictEqual(resolveShortener('other.in', 'pagekey', env), { site: 'other.in', api: 'pagekey' });
    assert.deepStrictEqual(resolveShortener('other.in', '', env), { site: 'other.in', api: 'envkey' });
    assert.strictEqual(resolveShortener('', '', {}), null);
    assert.strictEqual(resolveShortener('bad site', 'k', {}), null);
});
