// Cloudflare Turnstile server-side verification.
// Fail closed: missing keys, missing token, network error, or a
// non-success siteverify response all reject.

const SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

function turnstileConfig(env = process.env) {
    return {
        siteKey: (env.TURNSTILE_SITE_KEY || '').trim(),
        secretKey: (env.TURNSTILE_SECRET_KEY || '').trim(),
    };
}

function turnstileConfigured(env = process.env) {
    const { siteKey, secretKey } = turnstileConfig(env);
    return Boolean(siteKey && secretKey);
}

async function verifyTurnstileToken(token, remoteIp, options = {}) {
    const env = options.env || process.env;
    const fetchImpl = options.fetchImpl || globalThis.fetch;
    const { secretKey } = turnstileConfig(env);

    if (!secretKey) return { success: false, error: 'not_configured' };
    if (!token || typeof token !== 'string') return { success: false, error: 'missing_token' };
    if (typeof fetchImpl !== 'function') return { success: false, error: 'no_fetch' };

    const body = new URLSearchParams();
    body.set('secret', secretKey);
    body.set('response', token);
    if (remoteIp) body.set('remoteip', remoteIp);

    try {
        const response = await fetchImpl(SITEVERIFY_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: body.toString(),
        });
        if (!response || !response.ok) return { success: false, error: 'siteverify_http' };
        const data = await response.json();
        if (data && data.success === true) return { success: true };
        return { success: false, error: 'siteverify_rejected', codes: (data && data['error-codes']) || [] };
    } catch (e) {
        return { success: false, error: 'siteverify_network' };
    }
}

module.exports = { SITEVERIFY_URL, turnstileConfig, turnstileConfigured, verifyTurnstileToken };
