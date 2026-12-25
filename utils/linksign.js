// Signed final links: /final.html?sid=..&hash=..&nonce=..(&exp=..&ot=1)
//
// The old final link carried only a short 6-char id, so a bypass tool
// that extracted it could open the final page directly and ids were
// guessable. Now every final link is signed:
//   sid   - long random id (128-bit), stored as linkId
//   nonce - long random value stored on the link document; for bot
//           one-time links it is consumed atomically on the first
//           successful verification, for admin links it is reusable
//           (unlimited channel posts) but still required
//   hash  - HMAC-SHA256 over sid + nonce + expiry + oneTime flag
//   exp   - expiry epoch ms (bot one-time links only), covered by hash
// Missing/invalid hash or nonce is a plain 404, like the link does
// not exist.
//
// Secret: LINK_SECRET env if set, otherwise derived from
// ADMIN_PASSWORD or TURNSTILE_SECRET_KEY (both already configured in
// production), so no new var is required. Setting a dedicated
// LINK_SECRET is still recommended; changing the secret invalidates
// previously issued final links.

const crypto = require('crypto');

let ephemeralSecret = null;

function linkSecret(env = process.env) {
    if (env.LINK_SECRET) return env.LINK_SECRET;
    const base = env.ADMIN_PASSWORD || env.TURNSTILE_SECRET_KEY || env.VOID_SECRET;
    if (base) {
        return crypto.createHash('sha256').update('link-sign:' + base).digest('hex');
    }
    // No configured secret at all: per-process random so links are
    // still unforgeable within this instance. Set LINK_SECRET (or
    // ADMIN_PASSWORD / TURNSTILE_SECRET_KEY) for stable links.
    if (!ephemeralSecret) ephemeralSecret = crypto.randomBytes(32).toString('hex');
    return ephemeralSecret;
}

function newSid() {
    return crypto.randomBytes(16).toString('hex');
}

function newNonce() {
    return crypto.randomBytes(16).toString('hex');
}

function newSlug() {
    return crypto.randomBytes(12).toString('hex');
}

function expiryMs(expiresAt) {
    if (!expiresAt) return 0;
    const ms = new Date(expiresAt).getTime();
    return Number.isFinite(ms) ? ms : 0;
}

function signLink({ sid, nonce, expiresAt = null, oneTime = false }, env = process.env) {
    const payload = `v1.${sid}.${nonce}.${expiryMs(expiresAt)}.${oneTime ? 1 : 0}`;
    return crypto.createHmac('sha256', linkSecret(env)).update(payload).digest('hex').slice(0, 32);
}

function timingSafeEqualStr(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

// Stateless check from URL params (final page GET): hash must cover
// exactly the sid/nonce/exp/ot presented.
function verifySignedParams({ sid, hash, nonce, exp, ot }, env = process.env) {
    if (!sid || !hash || !nonce) return false;
    const expiresAt = exp ? new Date(parseInt(exp, 10)) : null;
    if (exp && !Number.isFinite(expiresAt.getTime())) return false;
    const expected = signLink({ sid, nonce, expiresAt, oneTime: ot === '1' || ot === 1 || ot === true }, env);
    return timingSafeEqualStr(String(hash), expected);
}

// Authoritative check against the stored document (validate POST):
// nonce must be the stored one, and hash must cover the stored
// expiry/oneTime, not whatever the caller claims.
function verifyAgainstDoc(linkDoc, { hash, nonce }, env = process.env) {
    if (!linkDoc || !linkDoc.nonce || !hash || !nonce) return false;
    if (!timingSafeEqualStr(String(nonce), String(linkDoc.nonce))) return false;
    const expected = signLink({
        sid: linkDoc.linkId,
        nonce: linkDoc.nonce,
        expiresAt: linkDoc.expiresAt || null,
        oneTime: !!linkDoc.oneTime
    }, env);
    return timingSafeEqualStr(String(hash), expected);
}

function buildFinalUrl(baseUrl, { sid, nonce, expiresAt = null, oneTime = false }, env = process.env) {
    const hash = signLink({ sid, nonce, expiresAt, oneTime }, env);
    let url = `${baseUrl}/final.html?sid=${sid}&hash=${hash}&nonce=${nonce}`;
    if (oneTime) url += `&exp=${expiryMs(expiresAt)}&ot=1`;
    return url;
}

module.exports = {
    linkSecret, newSid, newNonce, newSlug,
    signLink, verifySignedParams, verifyAgainstDoc, buildFinalUrl
};
