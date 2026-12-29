const crypto = require('crypto');

function adminConfigured(env = process.env) {
    return typeof env.ADMIN_PASSWORD === 'string' && env.ADMIN_PASSWORD.length > 0;
}

// Constant-time password check using SHA-256 digests so neither content
// nor password length leaks via timing. Returns false when not configured.
function checkAdminPassword(provided, env = process.env) {
    if (!adminConfigured(env) || typeof provided !== 'string' || !provided) return false;
    const a = crypto.createHash('sha256').update(provided).digest();
    const b = crypto.createHash('sha256').update(env.ADMIN_PASSWORD).digest();
    return crypto.timingSafeEqual(a, b);
}

const PRIVATE_SHORTENER_RE = /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|.*\.(local|internal|localhost))$/i;

function normalizeShortenerSite(site) {
    if (typeof site !== 'string') return null;
    const cleaned = site.trim().replace(/^https?:\/\//i, '').replace(/[/?#].*$/, '').toLowerCase();
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(cleaned)) return null;
    if (PRIVATE_SHORTENER_RE.test(cleaned)) return null;
    return cleaned;
}

function validTargetUrl(url) {
    if (typeof url !== 'string' || !url.trim()) return false;
    try {
        const parsed = new URL(url.trim());
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    } catch (e) {
        return false;
    }
}

// Shortener site/API: admin page values win when given, otherwise the
// SHORTENER_SITE / SHORTENER_API_KEY environment defaults are used, so the
// admin does not have to type them every time.
function resolveShortener(site, api, env = process.env) {
    const cleanSite = normalizeShortenerSite(
        (typeof site === 'string' && site.trim()) ? site : env.SHORTENER_SITE);
    const cleanApi = (typeof api === 'string' && api.trim())
        ? api.trim()
        : (typeof env.SHORTENER_API_KEY === 'string' ? env.SHORTENER_API_KEY.trim() : '');
    if (!cleanSite || !cleanApi) return null;
    return { site: cleanSite, api: cleanApi };
}

module.exports = { adminConfigured, checkAdminPassword, normalizeShortenerSite, validTargetUrl, resolveShortener };
