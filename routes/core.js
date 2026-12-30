const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const connectDB = require('../config/db');

const Link = require('../models/Link');
const Session = require('../models/AccessSession');
const BasketballChallenge = require('../models/BasketballChallenge');
const Step1Completion = require('../models/Step1Completion');
const UsedToken = require('../models/UsedToken');

const { validateBasketballShot } = require('../utils/physics');
const { validateDragPath, unpack } = require('../utils/security');
const { shortenUrl, shortenDynamic } = require('../utils/shortener');
const { themedError, themedForbidden } = require('../utils/renderer');
const { step2Shield } = require('../middleware/shield');
const { turnstileConfig, turnstileConfigured, verifyTurnstileToken } = require('../utils/turnstile');
const { parseOneTimeParams, linkState } = require('../utils/onetime');
const { linkSecret, newSid, newNonce, newSlug, buildFinalUrl, verifySignedParams, verifyAgainstDoc } = require('../utils/linksign');
const { adminConfigured, checkAdminPassword, normalizeShortenerSite, validTargetUrl, resolveShortener } = require('../utils/admin');
const {
    PAGE_SESSION_COOKIE,
    ENTRY_COOKIE,
    MAX_FAILED_LINK_ATTEMPTS,
    parseCookies,
    botSignalReason,
    createPageSession,
    verifyPageSession,
    createEntryCookie,
    verifyEntryCookie,
    verifyPow,
    validateClientTelemetry,
    checkGenApiKey,
    buildCookieHeader,
    securityHeaders
} = require('../utils/guard');

const HTML_CACHE = { index: null, final: null };

function applyHtmlHeaders(res, allowTurnstile) {
    const headers = securityHeaders({ isHtml: true, allowTurnstile });
    for (const [k, v] of Object.entries(headers)) {
        res.setHeader(k, v);
    }
}

function getCachedHtml(filename) {
    if (HTML_CACHE[filename]) return HTML_CACHE[filename];
    try {
        const content = fs.readFileSync(path.join(__dirname, '../public', filename + '.html'), 'utf8');
        HTML_CACHE[filename] = content;
        return content;
    } catch (e) {
        return null;
    }
}

function safeJsonInline(value) {
    return JSON.stringify(value)
        .replace(/</g, '\\u003c')
        .replace(/>/g, '\\u003e')
        .replace(/&/g, '\\u0026')
        .replace(/\u2028/g, '\\u2028')
        .replace(/\u2029/g, '\\u2029');
}

async function renderWithSecurity(res, filename, injections, { allowTurnstile = false } = {}) {
    try {
        let html = getCachedHtml(filename);
        if (!html) throw new Error("Template Load Error");

        applyHtmlHeaders(res, allowTurnstile);

        let injectionScript = '<script>';
        for (const [key, value] of Object.entries(injections)) {
            injectionScript += `window.${key}=${safeJsonInline(value)};\n`;
        }
        injectionScript += '</script>';

        if (html.includes('</head>')) {
            html = html.replace('</head>', `${injectionScript}\n</head>`);
        } else {
            html = injectionScript + html;
        }
        res.send(html);
    } catch (e) {
        res.status(500).send(themedError('500 Server Error', 'Security handshake failed. Please refresh.'));
    }
}

function derivePhysics(challengeId) {
    const visualGravity = 0.24 + (Math.random() * 0.02);
    const visualPower = 0.98 + (Math.random() * 0.04);
    const secret = process.env.VOID_SECRET || linkSecret();
    const hmac = crypto.createHmac('sha256', secret).update(challengeId).digest('hex');
    const salt1 = parseInt(hmac.substring(0, 4), 16) / 65535;
    const salt2 = parseInt(hmac.substring(4, 8), 16) / 65535;
    const realGravity = visualGravity + ((salt1 < 0.5 ? -1 : 1) * (0.015 + salt1 * 0.01));
    const realPower = visualPower + ((salt2 < 0.5 ? -1 : 1) * (0.02 + salt2 * 0.02));
    return { visualGravity, visualPower, realGravity, realPower };
}

function isHttpsRequest(req) {
    const proto = String(req.get('x-forwarded-proto') || req.protocol || '').toLowerCase();
    const host = String(req.get('host') || '').toLowerCase();
    return proto === 'https' || (!host.startsWith('localhost') && !host.startsWith('127.0.0.1') && host.includes('.'));
}

function sanitizeWaitTime(raw, fallback = 10) {
    const parsed = parseInt(raw, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(300, Math.max(0, parsed));
}

function getBaseUrl(req) {
    const host = req.get('host');
    const protocol = (req.protocol === 'http' && host && host.includes('.vercel.app')) ? 'https' : req.protocol;
    return `${protocol}://${host}`;
}

function shouldIncludeStep2Link() {
    return process.env.INCLUDE_STEP2_LINK === '1' || process.env.INCLUDE_STEP2_LINK === 'true';
}

router.get('/', async (req, res) => {
    const slug = req.query.s || req.query.v;
    const sessionToken = crypto.randomBytes(16).toString('hex');
    const challengeId = crypto.randomBytes(12).toString('hex');
    const nonce = crypto.randomBytes(16).toString('hex');

    const targetId = Math.floor(Math.random() * 10);
    const hoopX = Math.random();
    const hoopY = Math.random();
    const { visualGravity, visualPower, realGravity, realPower } = derivePhysics(challengeId);

    try {
        await connectDB();
        let activeLinkId = null;
        if (slug && typeof slug === 'string') {
            const linkDoc = await Link.findOne({ slug });
            if (linkDoc) activeLinkId = linkDoc.linkId;
        }

        const session = new Session({ ip: req.ip, token: sessionToken, activeLinkId });
        const challenge = new BasketballChallenge({
            challengeId, hoopX, hoopY, targetId, visualGravity, realGravity,
            visualPower, realPower, linkId: activeLinkId, nonce, isUsed: false
        });

        await Promise.all([session.save(), challenge.save()]);

        const initData = Buffer.from(JSON.stringify({
            cid: challengeId, hx: hoopX, hy: hoopY, tid: targetId, g: visualGravity, p: visualPower, n: nonce
        })).toString('base64');

        await renderWithSecurity(res, 'index', { SESSION_TOKEN: sessionToken, G_DATA: initData });
    } catch (e) {
        res.status(500).send(themedError('500 Server Error', 'Initialization failed.'));
    }
});

// Entry gate: users open /go/:slug FIRST before the shortener.
// Sets a signed HttpOnly SameSite=Lax cookie bound to this browser's IP, UA,
// link sid, and start time (expires in ENTRY_TTL_SEC, default 4 min — kills
// slow bypass bots like 420s Telegram bots) and 302-redirects to the shortener.
router.get('/go/:slug', async (req, res) => {
    const slug = String(req.params.slug || '').trim();
    if (!/^[a-zA-Z0-9_-]{6,64}$/.test(slug)) {
        return res.status(404).send(themedError('404 Not Found', 'This link does not exist.', 404));
    }
    const botReason = botSignalReason(req, {
        isNavigation: true,
        blockWebView: process.env.BLOCK_WEBVIEW_APPS === '1'
    });
    if (botReason === 'bot-ua' || botReason === 'bypass-app-webview' || botReason === 'webview-blocked') {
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
    try {
        await connectDB();
        const linkDoc = await Link.findOne({ slug });
        if (!linkDoc || !linkDoc.shortLink) {
            return res.status(404).send(themedError('404 Not Found', 'This link does not exist.', 404));
        }
        if (linkState(linkDoc) !== 'ok') {
            return res.status(410).send(themedError('410 Link Expired',
                'This verify link has expired or was already used. Please get a new link from the bot.', 410));
        }
        const entry = createEntryCookie({
            sid: linkDoc.linkId,
            slug,
            ip: req.ip,
            userAgent: req.get('User-Agent') || ''
        });
        res.setHeader('Set-Cookie', buildCookieHeader(ENTRY_COOKIE, entry.token, {
            maxAgeSec: entry.ttlSec,
            secure: isHttpsRequest(req),
            sameSite: 'Lax'
        }));
        return res.redirect(302, linkDoc.shortLink);
    } catch (e) {
        return res.status(503).send(themedError('503 Unavailable', 'Please try again in a moment.', 503));
    }
});

router.get('/final.html', step2Shield, async (req, res) => {
    // Signed link only: missing/invalid hash or nonce is a plain 404,
    // as if the link does not exist.
    const sid = req.query.sid || req.query.id;
    if (!verifySignedParams({ sid, hash: req.query.hash, nonce: req.query.nonce, exp: req.query.exp, ot: req.query.ot })) {
        return res.status(404).send(themedError('404 Not Found', 'This link does not exist.', 404));
    }
    try {
        await connectDB();
        const linkDoc = await Link.findOne({ linkId: sid });
        if (!linkDoc || linkState(linkDoc) !== 'ok') {
            return res.status(410).send(themedError('410 Link Expired',
                'This verify link has expired or was already used. Please get a new link from the bot.', 410));
        }
        const mustHaveEntry = Boolean(linkDoc.entryRequired) || process.env.REQUIRE_ENTRY_COOKIE === '1';
        if (mustHaveEntry) {
            const cookies = parseCookies(req.headers.cookie || '');
            const entryCheck = verifyEntryCookie({
                token: cookies[ENTRY_COOKIE],
                sid,
                ip: req.ip,
                userAgent: req.get('User-Agent') || '',
                strictIp: process.env.STRICT_ENTRY_IP === '1'
            });
            if (!entryCheck.ok) {
                console.warn('[entry] blocked GET /final.html reason=%s hasCookie=%s sid=%s',
                    entryCheck.error,
                    Boolean(cookies[ENTRY_COOKIE]),
                    String(sid || '').slice(0, 8));
                const msg = entryCheck.error === 'entry_too_fast'
                    ? `Please complete the shortener properly (wait ${entryCheck.wait || 5}s).`
                    : entryCheck.error === 'entry_expired'
                        ? 'Shortener session timed out (bypass bot detected). Please reopen the original link and try again.'
                        : 'Bypass detected: you must open the original link in this same browser and complete the shortener yourself.';
                const hint = entryCheck.error === 'entry_too_fast'
                    ? 'Wait for the shortener timer to finish completely before returning.'
                    : entryCheck.error === 'entry_expired'
                        ? 'Reopen the original /go/ link and finish the shortener within 6 minutes.'
                        : 'Tip: Open the original /go/ link and complete the shortener in this same browser without switching apps.';
                return res.status(403).send(themedForbidden('403 Bypass Blocked', msg, {
                    badge: 'Security Shield • 403',
                    hint,
                    icon: 'shield'
                }));
            }
        }
    } catch (e) {
        return res.status(503).send(themedError('503 Unavailable', 'Please try again in a moment.', 503));
    }
    if (!turnstileConfigured()) {
        return res.status(500).send(themedError('500 Server Error',
            'Verification is not configured. Set TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY in the server environment variables.'));
    }

    const pageSession = createPageSession({
        sid,
        ip: req.ip,
        userAgent: req.get('User-Agent') || ''
    });

    res.setHeader('Set-Cookie', buildCookieHeader(PAGE_SESSION_COOKIE, pageSession.token, {
        maxAgeSec: 300,
        secure: isHttpsRequest(req),
        sameSite: 'Strict'
    }));

    await renderWithSecurity(res, 'final', {
        TURNSTILE_SITE_KEY: turnstileConfig().siteKey,
        PAGE_SESSION_TOKEN: pageSession.token,
        POW_JTI: pageSession.jti,
        POW_SALT: pageSession.powSalt,
        POW_DIFF: pageSession.powDiff
    }, { allowTurnstile: true });
});

router.post('/api/basketball/init', async (req, res) => {
    try {
        await connectDB();
        const { sessionToken, slug: providedSlug } = req.body || {};

        let linkId = null;
        if (sessionToken && typeof sessionToken === 'string') {
            const existingSession = await Session.findOne({ token: sessionToken, ip: req.ip });
            if (existingSession && existingSession.activeLinkId) {
                linkId = existingSession.activeLinkId;
            }
        }
        if (!linkId) {
            let slug = (typeof providedSlug === 'string' && providedSlug) ? providedSlug : null;
            if (!slug) {
                const referer = req.get('Referer') || '';
                const match = referer.match(/[?&](s|v)=([^&]+)/);
                if (match) slug = match[2];
            }
            if (slug) {
                const linkDoc = await Link.findOne({ slug });
                if (linkDoc) linkId = linkDoc.linkId;
            }
        }

        const challengeId = crypto.randomBytes(12).toString('hex');
        const nonce = crypto.randomBytes(16).toString('hex');
        const hoopX = Math.random();
        const hoopY = Math.random();
        const { visualGravity, visualPower, realGravity, realPower } = derivePhysics(challengeId);

        const challenge = new BasketballChallenge({
            challengeId, hoopX, hoopY, visualGravity, realGravity,
            visualPower, realPower, linkId, nonce, isUsed: false
        });
        await challenge.save();

        res.json({ success: true, cid: challengeId, hx: hoopX, hy: hoopY, g: visualGravity, p: visualPower, n: nonce });
    } catch (error) {
        res.status(500).json({ error: 'Init failed' });
    }
});

router.post('/api/basketball/validate', async (req, res) => {
    try {
        await connectDB();
        const { challengeId, sessionToken, v } = req.body || {};
        if (!challengeId || !sessionToken || !v) {
            return res.status(403).json({ error: 'Invalid request' });
        }

        const session = await Session.findOne({ token: sessionToken, ip: req.ip });
        if (!session) return res.status(403).json({ error: 'Invalid session' });

        const challenge = await BasketballChallenge.findOneAndUpdate(
            { challengeId, isUsed: false }, { $set: { isUsed: true } }, { new: true }
        );

        if (!challenge) return res.status(403).json({ error: 'Request expired' });

        const decrypted = unpack(v, sessionToken, challenge.nonce);
        if (!decrypted) return res.status(403).json({ error: 'Handshake failed' });

        const { a: angle, p: power, d: dragDuration, dp: dragPath, sw: screenWidth, sh: screenHeight } = decrypted;

        if (!validateDragPath(dragPath, dragDuration)) {
            return res.status(403).json({ error: 'Abnormal behavior' });
        }

        const elapsedMs = Date.now() - new Date(challenge.createdAt).getTime();
        if (elapsedMs < 300) {
            return res.status(403).json({ error: 'Abnormal speed' });
        }

        const physics = { gravity: challenge.realGravity, powerScale: challenge.realPower };
        if (!validateBasketballShot(challenge.hoopX, challenge.hoopY, angle, power, screenWidth, screenHeight, physics)) {
            return res.json({ success: false, error: 'miss' });
        }

        const linkId = challenge.linkId || session.activeLinkId || null;

        let redirect = "https://t.me/Movie_Loverzz";
        if (linkId) {
            const linkDoc = await Link.findOne({ linkId });
            if (linkDoc && linkState(linkDoc) === 'ok' && linkDoc.shortLink) redirect = linkDoc.shortLink;
        }

        await Step1Completion.deleteMany({ ip: req.ip, linkId });
        await new Step1Completion({ ip: req.ip, linkId, userAgent: req.get('User-Agent') }).save();

        res.json({ success: true, redirect });
    } catch (error) {
        res.status(500).json({ error: 'Validation failed' });
    }
});


router.post('/api/step2/validate', async (req, res) => {
    try {
        const botReason = botSignalReason(req, { requireSameOrigin: true, allowNoLang: true });
        if (botReason) {
            console.warn('[step2] blocked reason=%s sfs=%s hasOrigin=%s',
                botReason,
                req.get('sec-fetch-site') || '',
                Boolean(req.get('origin')));
            return res.status(403).json({ error: 'Automated or cross-origin access denied.' });
        }

        if (!req.is('application/json')) {
            return res.status(415).json({ error: 'Unsupported content type' });
        }

        const { turnstileToken, hash, nonce, pageToken, powNonce, telemetry } = req.body || {};
        const linkId = (req.body && (req.body.sid || req.body.linkId)) || null;
        if (!linkId) return res.status(400).json({ error: 'Missing link identifier' });

        // Fail closed: no keys configured, no destination.
        if (!turnstileConfigured()) {
            return res.status(500).json({ error: 'Verification is not configured' });
        }

        await connectDB();
        const linkDoc = await Link.findOne({ linkId });
        if (!linkDoc) return res.status(404).json({ error: 'Link not found' });

        // Signed link only: hash must cover the stored nonce/expiry/
        // oneTime. Forged or unsigned requests get a plain 404 and
        // never reach the wait/Turnstile checks.
        if (!verifyAgainstDoc(linkDoc, { hash, nonce })) {
            return res.status(404).json({ error: 'Link not found' });
        }

        if (linkState(linkDoc) !== 'ok') {
            return res.status(410).json({ error: 'This verify link has expired or was already used. Please get a new link from the bot.' });
        }

        // Proof of actual /final.html page load: signed HttpOnly cookie + matching
        // body token + UA/sid binding + minimum dwell time on the page (IP check opt-in via STRICT_PAGE_IP=1).
        const cookies = parseCookies(req.headers.cookie || '');
        const ps = verifyPageSession({
            cookieToken: cookies[PAGE_SESSION_COOKIE],
            bodyToken: pageToken,
            sid: linkId,
            ip: req.ip,
            userAgent: req.get('User-Agent') || '',
            strictIp: process.env.STRICT_PAGE_IP === '1'
        });
        if (!ps.ok) {
            if (ps.error === 'too_fast') {
                return res.status(425).json({ error: 'Please wait', wait: ps.wait || 2 });
            }
            console.warn('[step2] page session failed reason=%s hasCookie=%s sid=%s',
                ps.error,
                Boolean(cookies[PAGE_SESSION_COOKIE]),
                String(linkId || '').slice(0, 8));
            return res.status(403).json({ error: 'Session verification failed. Reload the page and try again.' });
        }

        // Re-verify shortener entry-gate cookie on submission so a stolen/bypassed
        // final.html session cannot bypass the /go/:slug -> shortener flow.
        const mustHaveEntry = Boolean(linkDoc.entryRequired) || process.env.REQUIRE_ENTRY_COOKIE === '1';
        if (mustHaveEntry) {
            const entryCheck = verifyEntryCookie({
                token: cookies[ENTRY_COOKIE],
                sid: linkId,
                ip: req.ip,
                userAgent: req.get('User-Agent') || '',
                strictIp: process.env.STRICT_ENTRY_IP === '1'
            });
            if (!entryCheck.ok) {
                console.warn('[entry] blocked POST /api/step2/validate reason=%s hasCookie=%s sid=%s',
                    entryCheck.error,
                    Boolean(cookies[ENTRY_COOKIE]),
                    String(linkId || '').slice(0, 8));
                return res.status(403).json({
                    error: entryCheck.error === 'entry_expired'
                        ? 'Shortener session timed out. Open the original link again.'
                        : 'Bypass detected: open the original link in this browser first.'
                });
            }
        }

        // Client-side SHA-256 Proof-of-Work micro-challenge verification.
        if (!verifyPow({ sid: linkId, jti: ps.jti, powSalt: ps.powSalt, powDiff: ps.powDiff, powNonce })) {
            console.warn('[step2] pow failed sid=%s', String(linkId || '').slice(0, 8));
            return res.status(403).json({ error: 'Browser challenge failed. Reload and try again.' });
        }

        // Lightweight browser automation telemetry check.
        const telCheck = validateClientTelemetry(telemetry, {
            strictTrustedClick: process.env.STRICT_TRUSTED_CLICK === '1'
        });
        if (!telCheck.ok) {
            console.warn('[step2] telemetry failed reason=%s sid=%s', telCheck.reason, String(linkId || '').slice(0, 8));
            return res.status(403).json({ error: 'Automated browser detected.' });
        }

        // Minimum wait since link generation, so a link extracted and
        // opened instantly cannot pass.
        const elapsed = (new Date() - linkDoc.createdAt) / 1000;
        const minWait = linkDoc.minWaitTime || 10;
        if (elapsed < minWait) {
            return res.status(425).json({ error: 'Please wait', wait: Math.ceil(minWait - elapsed) });
        }

        // Consume page-session JTI atomically so even unlimited admin links cannot
        // replay a captured page-session + PoW + Turnstile payload.
        try {
            await UsedToken.create({ jti: ps.jti, sid: linkId, expiresAt: new Date(ps.exp) });
        } catch (dupErr) {
            if (dupErr && dupErr.code === 11000) {
                return res.status(403).json({ error: 'Verification session already used. Please reload the page.' });
            }
            throw dupErr;
        }

        const expectedHostname = String(req.get('host') || '').split(':')[0].toLowerCase();
        const verdict = await verifyTurnstileToken(turnstileToken, req.ip, {
            expectedHostname,
            expectedAction: 'verify_link',
            expectedCdata: linkId
        });
        if (!verdict.success) {
            // Auto-burn one-time link after repeated failed verification attempts.
            if (linkDoc.oneTime) {
                const updated = await Link.findOneAndUpdate(
                    { linkId, oneTime: true, usedAt: null },
                    { $inc: { failedAttempts: 1 } },
                    { new: true }
                );
                if (updated && updated.failedAttempts >= MAX_FAILED_LINK_ATTEMPTS) {
                    await Link.updateOne(
                        { linkId, oneTime: true, usedAt: null },
                        { $set: { usedAt: new Date(), lockedAt: new Date() } }
                    );
                }
            }
            return res.status(403).json({ error: 'Verification failed. Please try again.' });
        }

        if (!validTargetUrl(linkDoc.targetUrl)) {
            return res.status(400).json({ error: 'Invalid destination URL' });
        }

        if (linkDoc.oneTime) {
            // Atomic claim: only the first successful verification wins.
            const claimed = await Link.findOneAndUpdate(
                { linkId, oneTime: true, usedAt: null, nonce },
                { $set: { usedAt: new Date(), nonceConsumedAt: new Date() } }, { new: true });
            if (!claimed) {
                return res.status(410).json({ error: 'This verify link has expired or was already used. Please get a new link from the bot.' });
            }
        }

        res.json({ destination: linkDoc.targetUrl });
    } catch (error) {
        res.status(500).json({ error: 'Final verification failed' });
    }
});

const rateLimit = require('express-rate-limit');
const genLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 50,
    standardHeaders: true,
    legacyHeaders: true,
    statusCode: 429,
    message: { error: 'Too many requests, please try again later.' }
});

const step2Limiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 40,
    standardHeaders: true,
    legacyHeaders: true,
    statusCode: 429,
    message: { error: 'Too many verification attempts. Please wait a few minutes.' }
});

const basketballLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 40,
    standardHeaders: true,
    legacyHeaders: true,
    statusCode: 429,
    message: { error: 'Too many attempts. Please slow down.' }
});

const adminLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: true,
    statusCode: 429,
    message: { error: 'Too many requests, please try again later.' }
});

router.use('/api/step2/validate', step2Limiter);
router.use('/api/basketball', basketballLimiter);

/**
 * Generation endpoint for creating standard bypass links.
 * Creates a linked document in the database and returns the required URL paths.
 * Rate limited to 50 requests per 10 minutes.
 */
router.all('/api/generate', genLimiter, async (req, res) => {
    try {
        if (!checkGenApiKey(req)) {
            return res.status(401).json({ error: 'Invalid or missing API key' });
        }
        await connectDB();
        const targetUrl = req.query.url || (req.body && req.body.targetUrl);
        const waitTime = sanitizeWaitTime(req.query.wait ?? (req.body && req.body.wait), 10);

        if (!targetUrl) return res.status(400).json({ error: 'Missing targetUrl' });
        if (!validTargetUrl(targetUrl)) return res.status(400).json({ error: 'Invalid target URL' });

        const linkId = newSid();
        const baseUrl = getBaseUrl(req);

        const oneTimeParams = parseOneTimeParams({ ...req.query, ...req.body });
        const nonce = newNonce();
        const step2Url = buildFinalUrl(baseUrl, { sid: linkId, nonce, expiresAt: oneTimeParams.expiresAt, oneTime: oneTimeParams.oneTime });
        const shortLink = await shortenUrl(step2Url);
        const slug = newSlug();

        const entryRequired = req.query.entryRequired === '1' || req.query.entryRequired === 'true' ||
            (req.body && (req.body.entryRequired === true || req.body.entryRequired === 'true')) ||
            process.env.REQUIRE_ENTRY_COOKIE === '1';

        await new Link({ linkId, targetUrl: targetUrl.trim(), shortLink, slug, minWaitTime: waitTime, ...oneTimeParams, entryRequired, usedAt: null, nonce }).save();
        const entryLink = `${baseUrl}/go/${slug}`;
        const data = {
            linkId,
            entryLink,
            mainLink: entryRequired ? entryLink : `${baseUrl}/?s=${slug}`,
            shortenedLink: shortLink,
            minWaitTime: waitTime,
            entryRequired,
            oneTime: oneTimeParams.oneTime,
            expiresAt: oneTimeParams.expiresAt
        };
        if (shouldIncludeStep2Link()) data.step2Link = step2Url;
        res.json({ success: true, data });
    } catch (error) {
        res.status(500).json({ error: 'Gen failed' });
    }
});

/**
 * Generation endpoint for creating dynamic bypass links with custom shorteners.
 * Requires an API token and a site URL.
 * Rate limited to 50 requests per 10 minutes.
 */
router.all('/api/getlink', genLimiter, async (req, res) => {
    try {
        if (!checkGenApiKey(req)) {
            return res.status(401).json({ error: 'Invalid or missing API key' });
        }
        await connectDB();
        const { api, site, url: targetUrl } = { ...req.query, ...req.body };
        const waitTime = sanitizeWaitTime(req.query.wait ?? (req.body && req.body.wait), 10);

        if (!api || !site || !targetUrl) return res.status(400).json({ error: 'Missing params' });
        if (!validTargetUrl(targetUrl)) return res.status(400).json({ error: 'Invalid target URL' });
        const cleanSite = normalizeShortenerSite(site);
        if (!cleanSite) return res.status(400).json({ error: 'Invalid or disallowed shortener site' });

        const linkId = newSid();
        const baseUrl = getBaseUrl(req);

        const oneTimeParams = parseOneTimeParams({ ...req.query, ...req.body });
        const nonce = newNonce();
        const step2Url = buildFinalUrl(baseUrl, { sid: linkId, nonce, expiresAt: oneTimeParams.expiresAt, oneTime: oneTimeParams.oneTime });
        const shortLink = await shortenDynamic(step2Url, api, cleanSite);
        const slug = newSlug();

        const entryRequired = req.query.entryRequired === '1' || req.query.entryRequired === 'true' ||
            (req.body && (req.body.entryRequired === true || req.body.entryRequired === 'true')) ||
            process.env.REQUIRE_ENTRY_COOKIE === '1';

        await new Link({ linkId, targetUrl: targetUrl.trim(), shortLink, slug, minWaitTime: waitTime, ...oneTimeParams, entryRequired, usedAt: null, nonce }).save();
        const entryLink = `${baseUrl}/go/${slug}`;
        const data = {
            linkId,
            entryLink,
            mainLink: entryRequired ? entryLink : `${baseUrl}/?s=${slug}`,
            shortenedLink: shortLink,
            minWaitTime: waitTime,
            entryRequired,
            oneTime: oneTimeParams.oneTime,
            expiresAt: oneTimeParams.expiresAt
        };
        if (shouldIncludeStep2Link()) data.step2Link = step2Url;
        res.json({ success: true, data });
    } catch (error) {
        res.status(500).json({ error: 'GetLink failed' });
    }
});

/**
 * Admin page for creating protected links for external targets.
 * Locked unless ADMIN_PASSWORD is set in the environment.
 */
router.get('/admin', (req, res) => {
    if (!adminConfigured()) {
        return res.status(503).send(themedError('503 Locked',
            'Admin page is locked. Set ADMIN_PASSWORD in the server environment variables.'));
    }
    applyHtmlHeaders(res, false);
    res.sendFile(path.join(__dirname, '../public/admin.html'));
});

/**
 * Admin login check. The admin page shows only the password field first;
 * the options form appears only after this server-side check passes.
 */
router.post('/api/admin/login', adminLimiter, (req, res) => {
    if (!adminConfigured()) {
        return res.status(503).json({ error: 'Admin page is locked. Set ADMIN_PASSWORD.' });
    }
    const { password } = req.body || {};
    if (!checkAdminPassword(password)) {
        return res.status(401).json({ error: 'Wrong admin password' });
    }
    res.json({ success: true });
});

/**
 * Admin-only protected link generation. Wraps the final Turnstile page
 * in the admin's own shortener, so an external target gets the same
 * last-step protection as bot verify links. An existing direct
 * shortener link cannot be protected; this creates a new one.
 */
router.post('/api/admin/generate', adminLimiter, async (req, res) => {
    try {
        if (!adminConfigured()) {
            return res.status(503).json({ error: 'Admin page is locked. Set ADMIN_PASSWORD.' });
        }
        const { password, targetUrl, api, site } = req.body || {};
        if (!checkAdminPassword(password)) {
            return res.status(401).json({ error: 'Wrong admin password' });
        }
        if (!validTargetUrl(targetUrl)) {
            return res.status(400).json({ error: 'Invalid target URL' });
        }
        const shortener = resolveShortener(site, api);
        if (!shortener) {
            return res.status(400).json({ error: 'Missing shortener site or API key. Set SHORTENER_SITE and SHORTENER_API_KEY in server vars, or enter them here.' });
        }
        const waitTime = sanitizeWaitTime(req.body.wait, 10);
        // Default ON for admin links: share entryLink (/go/:slug) so bypass bots fail!
        const entryRequired = req.body.entryRequired !== false && req.body.entryRequired !== 'false';

        await connectDB();
        const linkId = newSid();
        const baseUrl = getBaseUrl(req);

        const nonce = newNonce();
        const step2Url = buildFinalUrl(baseUrl, { sid: linkId, nonce, expiresAt: null, oneTime: false });
        const shortLink = await shortenDynamic(step2Url, shortener.api, shortener.site);
        const slug = newSlug();

        // Admin external links: signed (hash+nonce required) + entry-gate cookie
        // bound to user browser/IP, unlimited uses, no expiry, never one-time.
        await new Link({ linkId, targetUrl: targetUrl.trim(), shortLink, slug, minWaitTime: waitTime, entryRequired, oneTime: false, expiresAt: null, usedAt: null, nonce }).save();
        const entryLink = `${baseUrl}/go/${slug}`;
        const data = { linkId, entryLink, shortenedLink: shortLink, minWaitTime: waitTime, entryRequired };
        if (shouldIncludeStep2Link()) data.step2Link = step2Url;
        res.json({ success: true, data });
    } catch (error) {
        res.status(500).json({ error: 'Protected link creation failed. Check shortener site/API.' });
    }
});

module.exports = router;
