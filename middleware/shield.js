const { themedError } = require('../utils/renderer');
const { botSignalReason, isAllowedReferer, parseAllowedDomains } = require('../utils/guard');

// Final-page shield for direct shortened links.
//
// Enforces:
//   1. Bot / headless UA & Fetch Metadata navigation checks
//   2. Valid http(s) Referer header (not self /final.html; optional domain allowlist
//      via ALLOWED_SHORTENER_DOMAINS comma-separated env var)
//   3. Required link identifier
//   4. Signature + page-session cookie + PoW + dwell time + Turnstile in route handlers
const step2Shield = async (req, res, next) => {
    const referer = req.get('Referer') || '';
    const linkId = req.query.sid || req.query.id;
    const host = (typeof req.get === 'function' ? req.get('host') : '') || '';

    const botReason = botSignalReason(req, {
        isNavigation: true,
        blockWebView: process.env.BLOCK_WEBVIEW_APPS === '1',
        strictFetchSite: process.env.STRICT_FETCH_SITE === '1'
    });
    if (botReason === 'bot-ua' || botReason === 'bad-fetch-dest' || botReason === 'bad-fetch-mode' ||
        botReason === 'bypass-app-webview' || botReason === 'webview-blocked' || botReason === 'forged-referer') {
        const xrw = String(req.get('x-requested-with') || '').slice(0, 60);
        console.warn('[shield] blocked final.html reason=%s dest=%s mode=%s sfs=%s hasRef=%s xrw=%s',
            botReason,
            req.get('sec-fetch-dest') || '',
            req.get('sec-fetch-mode') || '',
            req.get('sec-fetch-site') || '',
            Boolean(referer),
            xrw);
        return res.status(403).send(themedError('403 Forbidden',
            `Bypass tool or automated access blocked. Open the original link in a normal browser. (code: ${botReason})`));
    }

    const allowedDomains = parseAllowedDomains(process.env.ALLOWED_SHORTENER_DOMAINS);
    if (!referer || !isAllowedReferer(referer, allowedDomains, host)) {
        return res.status(403).send(themedError('403 Forbidden', 'Direct access not allowed. You must complete the shortener.'));
    }

    if (!linkId) {
        return res.status(400).send(themedError('400 Bad Request', 'Missing link identifier.', 400));
    }

    next();
};

module.exports = { step2Shield };
