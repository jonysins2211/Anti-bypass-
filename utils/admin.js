const crypto = require('crypto');

function adminConfigured(env = process.env) {
    return typeof env.ADMIN_PASSWORD === 'string' && env.ADMIN_PASSWORD.length > 0;
}

// Constant-time password check. Returns false when not configured,
// so the admin page/API stay locked until ADMIN_PASSWORD is set.
function checkAdminPassword(provided, env = process.env) {
    if (!adminConfigured(env) || typeof provided !== 'string' || !provided) return false;
    const a = Buffer.from(provided);
    const b = Buffer.from(env.ADMIN_PASSWORD);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
}

function normalizeShortenerSite(site) {
    if (typeof site !== 'string') return null;
    const cleaned = site.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(cleaned)) return null;
    return cleaned.toLowerCase();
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
