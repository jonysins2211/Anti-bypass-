const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const {
    newSid, newNonce, signLink, verifySignedParams, verifyAgainstDoc, buildFinalUrl
} = require('../utils/linksign');

const env = { LINK_SECRET: 'test-secret' };

test('sid and nonce are long random hex', () => {
    assert.match(newSid(), /^[0-9a-f]{32}$/);
    assert.match(newNonce(), /^[0-9a-f]{32}$/);
    assert.notStrictEqual(newSid(), newSid());
});

test('bot one-time signed URL verifies, tampering fails', () => {
    const sid = newSid(), nonce = newNonce();
    const expiresAt = new Date('2026-12-26T01:00:00Z');
    const url = new URL(buildFinalUrl('https://x.vercel.app',
        { sid, nonce, expiresAt, oneTime: true }, env));
    const q = Object.fromEntries(url.searchParams);
    assert.strictEqual(q.sid, sid);
    assert.strictEqual(q.ot, '1');
    assert.strictEqual(q.exp, String(expiresAt.getTime()));
    assert.strictEqual(verifySignedParams(q, env), true);
    // tampered hash / nonce / expiry / sid all fail
    assert.strictEqual(verifySignedParams({ ...q, hash: '0'.repeat(32) }, env), false);
    assert.strictEqual(verifySignedParams({ ...q, nonce: newNonce() }, env), false);
    assert.strictEqual(verifySignedParams({ ...q, exp: String(expiresAt.getTime() + 3600000) }, env), false);
    assert.strictEqual(verifySignedParams({ ...q, sid: newSid() }, env), false);
    // missing pieces fail (unsigned old-style link)
    assert.strictEqual(verifySignedParams({ sid }, env), false);
    assert.strictEqual(verifySignedParams({}, env), false);
});

test('admin signed URL: hash+nonce required, no expiry/one-time params', () => {
    const sid = newSid(), nonce = newNonce();
    const url = new URL(buildFinalUrl('https://x.vercel.app',
        { sid, nonce, expiresAt: null, oneTime: false }, env));
    const q = Object.fromEntries(url.searchParams);
    assert.strictEqual(q.exp, undefined);
    assert.strictEqual(q.ot, undefined);
    assert.strictEqual(verifySignedParams(q, env), true);
    assert.strictEqual(verifySignedParams({ ...q, hash: undefined }, env), false);
});

test('verifyAgainstDoc uses stored nonce/expiry/oneTime', () => {
    const sid = newSid(), nonce = newNonce();
    const expiresAt = new Date('2026-12-26T01:00:00Z');
    const doc = { linkId: sid, nonce, expiresAt, oneTime: true };
    const hash = signLink({ sid, nonce, expiresAt, oneTime: true }, env);
    assert.strictEqual(verifyAgainstDoc(doc, { hash, nonce }, env), true);
    assert.strictEqual(verifyAgainstDoc(doc, { hash, nonce: newNonce() }, env), false);
    assert.strictEqual(verifyAgainstDoc(doc, { hash: 'f'.repeat(32), nonce }, env), false);
    // legacy doc without nonce never verifies
    assert.strictEqual(verifyAgainstDoc({ linkId: sid }, { hash, nonce }, env), false);
    // admin doc (unlimited) verifies with its hash, reusable
    const adminDoc = { linkId: sid, nonce, expiresAt: null, oneTime: false };
    const adminHash = signLink({ sid, nonce, expiresAt: null, oneTime: false }, env);
    assert.strictEqual(verifyAgainstDoc(adminDoc, { hash: adminHash, nonce }, env), true);
    assert.strictEqual(verifyAgainstDoc(adminDoc, { hash: adminHash, nonce }, env), true);
});

test('secret falls back to admin/turnstile secret derivation', () => {
    const sid = newSid(), nonce = newNonce();
    const a = signLink({ sid, nonce }, { ADMIN_PASSWORD: 'pw' });
    const b = signLink({ sid, nonce }, { ADMIN_PASSWORD: 'pw' });
    const c = signLink({ sid, nonce }, { TURNSTILE_SECRET_KEY: 'pw' });
    const d = signLink({ sid, nonce }, { LINK_SECRET: 'other' });
    assert.strictEqual(a, b);
    assert.strictEqual(a, c); // same derived secret either source
    assert.notStrictEqual(a, d);
});

test('core wires signed links into all generation + final + validate', () => {
    const core = fs.readFileSync(path.join(__dirname, '../routes/core.js'), 'utf8');
    assert.strictEqual((core.match(/buildFinalUrl\(baseUrl/g) || []).length, 3);
    assert.strictEqual((core.match(/const linkId = newSid\(\);/g) || []).length, 3);
    assert.ok(!core.includes('final.html?id='));
    assert.match(core, /verifySignedParams\(\{ sid, hash: req\.query\.hash/);
    assert.match(core, /verifyAgainstDoc\(linkDoc, \{ hash, nonce \}\)/);
    assert.match(core, /nonceConsumedAt: new Date\(\)/);
    assert.match(core, /404/);
    const html = fs.readFileSync(path.join(__dirname, '../public/final.html'), 'utf8');
    assert.match(html, /params\.get\('hash'\)/);
    assert.match(html, /params\.get\('nonce'\)/);
});
