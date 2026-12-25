const test = require('node:test');
const assert = require('node:assert');
const { parseOneTimeParams, linkState } = require('../utils/onetime');

test('no params means unlimited, no expiry (admin links)', () => {
    assert.deepStrictEqual(parseOneTimeParams({}), { oneTime: false, expiresAt: null });
    assert.deepStrictEqual(parseOneTimeParams({ expireMinutes: 30 }), { oneTime: false, expiresAt: null });
    assert.strictEqual(linkState({ oneTime: false, usedAt: new Date(), expiresAt: new Date(0) }), 'ok');
    assert.strictEqual(linkState({}), 'ok');
});

test('oneTime with expireMinutes sets expiry from now', () => {
    const now = new Date('2026-12-26T00:00:00Z');
    const p = parseOneTimeParams({ oneTime: true, expireMinutes: 30 }, now);
    assert.strictEqual(p.oneTime, true);
    assert.strictEqual(p.expireMinutes, 30);
    assert.strictEqual(p.expiresAt.toISOString(), '2026-12-26T00:30:00.000Z');
    const q = parseOneTimeParams({ oneTime: 'true' }, now);
    assert.strictEqual(q.expireMinutes, 30);
});

test('used and expired states', () => {
    const now = new Date('2026-12-26T01:00:00Z');
    assert.strictEqual(linkState({ oneTime: true, usedAt: now, expiresAt: null }, now), 'used');
    assert.strictEqual(linkState({ oneTime: true, usedAt: null, expiresAt: new Date('2026-12-26T00:30:00Z') }, now), 'expired');
    assert.strictEqual(linkState({ oneTime: true, usedAt: null, expiresAt: new Date('2026-12-26T01:30:00Z') }, now), 'ok');
});

test('core wires one-time into bot endpoints only, admin stays unlimited', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const core = fs.readFileSync(path.join(__dirname, '../routes/core.js'), 'utf8');
    assert.match(core, /parseOneTimeParams\(\{ \.\.\.req\.query, \.\.\.req\.body \}\)/);
    assert.match(core, /oneTime: false, expiresAt: null, usedAt: null/);
    assert.match(core, /usedAt: null/);
    assert.match(core, /410/);
});
