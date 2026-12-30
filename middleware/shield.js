const { themedError, themedForbidden } = require('../utils/renderer');
const {
    ENTRY_COOKIE,
    parseCookies,
    botSignalReason,
    isAllowedReferer,
    parseAllowedDomains,
    verifyEntryCookie
} = require('../utils/guard');

// Final-page shield for direct shortened links.
//
// Enforces:
//   1. Bot / headless UA & known bypass-app WebView checks
//   2. Required link identifier
//   3. Valid http(s) Referer header OR a valid signed ab_entry cookie from /go/:slug
//      (so privacy browsers or shortener redirects that strip Referer still work
//      for real users, while direct pasted links without /go/:slug stay blocked)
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
        return res.status(403).send(themedForbidden(
            '403 Forbidden',
            'Bypass tool or automated access is blocked. Please open the original link in a normal browser.',
            {
                badge: 'Security Shield • 403',
                hint: 'Tip: Use Chrome or your default mobile browser without link-extractor or bypass apps.',
                icon: 'shield'
            }
        ));
    }

    if (!linkId) {
        return res.status(400).send(themedError('400 Bad Request', 'Missing link identifier.', 400));
    }

    const allowedDomains = parseAllowedDomains(process.env.ALLOWED_SHORTENER_DOMAINS);
    const refererOk = Boolean(referer) && isAllowedReferer(referer, allowedDomains, host);

    if (!refererOk) {
        // Real users who started at /go/:slug carry a signed ab_entry cookie even if
        // their browser (Brave/DuckDuckGo/Telegram) or an ad-shortener hop strips Referer.
        const cookieHeader = (req.headers && req.headers.cookie) || (typeof req.get === 'function' ? req.get('cookie') : '') || '';
        const cookies = parseCookies(cookieHeader);
        const entryCheck = verifyEntryCookie({
            token: cookies[ENTRY_COOKIE],
            sid: linkId,
            ip: req.ip,
            userAgent: req.get('User-Agent') || '',
            strictIp: process.env.STRICT_ENTRY_IP === '1',
            minEntrySec: 0 // timing itself is enforced inside GET /final.html
        });
        if (!entryCheck.ok) {
            console.warn('[shield] blocked final.html reason=missing_or_bad_referer hasRef=%s entryErr=%s',
                Boolean(referer), entryCheck.error);
            return res.status(403).send(themedForbidden(
                '403 Forbidden',
                'Direct access is not allowed. Please complete the shortener link to continue.',
                {
                    badge: 'Verification Required • 403',
                    hint: 'Open the original link first, finish the shortener steps, and you will be redirected back automatically.',
                    icon: 'lock'
                }
            ));
        }
    }

    next();
};

module.exports = { step2Shield };
