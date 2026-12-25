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
