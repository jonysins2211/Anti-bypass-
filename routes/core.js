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

const { validateBasketballShot } = require('../utils/physics');
const { validateDragPath, unpack } = require('../utils/security');
const { shortenUrl, shortenDynamic } = require('../utils/shortener');
const { themedError } = require('../utils/renderer');
const { step2Shield } = require('../middleware/shield');
const { turnstileConfig, turnstileConfigured, verifyTurnstileToken } = require('../utils/turnstile');
const { parseOneTimeParams, linkState } = require('../utils/onetime');
const { newSid, newNonce, newSlug, buildFinalUrl, verifySignedParams, verifyAgainstDoc } = require('../utils/linksign');
const { createCaptcha, verifyCaptcha } = require('../utils/captcha');
const { adminConfigured, checkAdminPassword, normalizeShortenerSite, validTargetUrl, resolveShortener } = require('../utils/admin');

const HTML_CACHE = { index: null, final: null };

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

async function renderWithSecurity(res, filename, injections) {
    try {
        let html = getCachedHtml(filename);
        if (!html) throw new Error("Template Load Error");

        let injectionScript = '<script>';
        for (const [key, value] of Object.entries(injections)) {
            injectionScript += `window.${key}=${JSON.stringify(value)};\n`;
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

router.get('/', async (req, res) => {
    const slug = req.query.s || req.query.v;
    const sessionToken = Math.random().toString(36).substring(2, 15);
    const challengeId = Math.random().toString(36).substring(2, 10);
    const nonce = crypto.randomBytes(16).toString('hex');

    const targetId = Math.floor(Math.random() * 10);
    const hoopX = Math.random();
    const hoopY = Math.random();
    const visualGravity = 0.24 + (Math.random() * 0.02);
    const visualPower = 0.98 + (Math.random() * 0.04);

    const secret = process.env.VOID_SECRET || "blaze_void_shield_2048";
    const hmac = crypto.createHmac('sha256', secret).update(challengeId).digest('hex');
    const salt1 = parseInt(hmac.substring(0, 4), 16) / 65535;
    const salt2 = parseInt(hmac.substring(4, 8), 16) / 65535;
    const realGravity = visualGravity + ((salt1 < 0.5 ? -1 : 1) * (0.015 + salt1 * 0.01));
    const realPower = visualPower + ((salt2 < 0.5 ? -1 : 1) * (0.02 + salt2 * 0.02));

    try {
        await connectDB();
        let activeLinkId = null;
        if (slug) {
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
        const state = linkState(linkDoc);
        if (state !== 'ok') {
            return res.status(410).send(themedError('410 Link Expired',
                'This verify link has expired or was already used. Please get a new link from the bot.', 410));
        }
    } catch (e) { /* DB hiccup: step2 validate still enforces */ }
    if (!turnstileConfigured()) {
        return res.status(500).send(themedError('500 Server Error',
            'Verification is not configured. Set TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY in the server environment variables.'));
    }
    await renderWithSecurity(res, 'final', { TURNSTILE_SITE_KEY: turnstileConfig().siteKey });
});

router.post('/api/basketball/init', async (req, res) => {
    try {
        await connectDB();
        const { sessionToken, slug: providedSlug, linkId: providedLinkId } = req.body;

        let linkId = providedLinkId;
        if (!linkId) {
            let slug = providedSlug;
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

        const challengeId = Math.random().toString(36).substring(2, 10);
        const nonce = crypto.randomBytes(16).toString('hex');
        const hoopX = Math.random();
        const hoopY = Math.random();
        const visualGravity = 0.24 + (Math.random() * 0.02);
        const visualPower = 0.98 + (Math.random() * 0.04);

        const secret = process.env.VOID_SECRET || "blaze_void_shield_2048";
        const hmac = crypto.createHmac('sha256', secret).update(challengeId).digest('hex');
        const salt1 = parseInt(hmac.substring(0, 4), 16) / 65535;
        const salt2 = parseInt(hmac.substring(4, 8), 16) / 65535;
        const realGravity = visualGravity + ((salt1 < 0.5 ? -1 : 1) * (0.015 + salt1 * 0.01));
        const realPower = visualPower + ((salt2 < 0.5 ? -1 : 1) * (0.02 + salt2 * 0.02));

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
        const { challengeId, sessionToken, v } = req.body;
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

        const physics = { gravity: challenge.realGravity, powerScale: challenge.realPower };
        if (!validateBasketballShot(challenge.hoopX, challenge.hoopY, angle, power, screenWidth, screenHeight, physics)) {
            return res.json({ success: false, error: 'miss' });
        }

        let linkId = challenge.linkId;
        if (sessionToken && !linkId) {
            const session = await Session.findOne({ token: sessionToken, ip: req.ip });
            if (session) linkId = session.activeLinkId;
        }

        let redirect = "https://t.me/Movie_Loverzz";
        if (linkId) {
            const linkDoc = await Link.findOne({ linkId });
            if (linkDoc && linkDoc.shortLink) redirect = linkDoc.shortLink;
        }

        await Step1Completion.deleteMany({ ip: req.ip, linkId });
        await new Step1Completion({ ip: req.ip, linkId, userAgent: req.get('User-Agent') }).save();

        res.json({ success: true, redirect });
    } catch (error) {
        res.status(500).json({ error: 'Validation failed' });
    }
});

router.get('/api/captcha', async (req, res) => {
    const sid = req.query.sid;
    if (!sid || !verifySignedParams({ sid, hash: req.query.hash, nonce: req.query.nonce, exp: req.query.exp, ot: req.query.ot })) {
        return res.status(404).json({ error: 'Link not found' });
    }
    const { svg, token } = createCaptcha(sid);
    res.json({ svg, captchaToken: token });
});

router.post('/api/step2/validate', async (req, res) => {
    try {
        const { turnstileToken, hash, nonce, captchaAnswer, captchaToken } = req.body || {};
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

        // Minimum wait since link generation, so a link extracted and
        // opened instantly cannot pass.
        const elapsed = (new Date() - linkDoc.createdAt) / 1000;
        const minWait = linkDoc.minWaitTime || 10;
        if (elapsed < minWait) {
            return res.status(425).json({ error: 'Please wait', wait: Math.ceil(minWait - elapsed) });
        }

        if (linkState(linkDoc) !== 'ok') {
            return res.status(410).json({ error: 'This verify link has expired or was already used. Please get a new link from the bot.' });
        }

        if (!verifyCaptcha(linkId, captchaAnswer, captchaToken)) {
            return res.status(403).json({ error: 'Captcha code wrong. Please try again.' });
        }

        const verdict = await verifyTurnstileToken(turnstileToken, req.ip);
        if (!verdict.success) {
            return res.status(403).json({ error: 'Verification failed. Please try again.' });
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

/**
 * Generation endpoint for creating standard bypass links.
 * Creates a linked document in the database and returns the required URL paths.
 * Rate limited to 50 requests per 10 minutes.
 */
router.all('/api/generate', genLimiter, async (req, res) => {
    try {
        await connectDB();
        const targetUrl = req.query.url || (req.body && req.body.targetUrl);
        const waitTime = parseInt(req.query.wait || (req.body && req.body.wait) || 10);

        if (!targetUrl) return res.status(400).json({ error: 'Missing targetUrl' });

        const linkId = newSid();
        const protocol = (req.protocol === 'http' && req.get('host').includes('.vercel.app')) ? 'https' : req.protocol;
        const baseUrl = `${protocol}://${req.get('host')}`;

        const oneTimeParams = parseOneTimeParams({ ...req.query, ...req.body });
        const nonce = newNonce();
        const step2Url = buildFinalUrl(baseUrl, { sid: linkId, nonce, expiresAt: oneTimeParams.expiresAt, oneTime: oneTimeParams.oneTime });
        const shortLink = await shortenUrl(step2Url);
        const slug = newSlug();

        await new Link({ linkId, targetUrl, shortLink, slug, minWaitTime: waitTime, ...oneTimeParams, usedAt: null, nonce }).save();
        res.json({
            success: true,
            data: {
                linkId,
                mainLink: `${baseUrl}/?s=${slug}`,
                step2Link: step2Url,
                shortenedLink: shortLink,
                minWaitTime: waitTime,
                oneTime: oneTimeParams.oneTime,
                expiresAt: oneTimeParams.expiresAt
            }
        });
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
        await connectDB();
        const { api, site, url: targetUrl } = { ...req.query, ...req.body };
        const waitTime = parseInt(req.query.wait || (req.body && req.body.wait) || 10);

        if (!api || !site || !targetUrl) return res.status(400).json({ error: 'Missing params' });

        const linkId = newSid();
        const protocol = (req.protocol === 'http' && req.get('host').includes('.vercel.app')) ? 'https' : req.protocol;
        const baseUrl = `${protocol}://${req.get('host')}`;

        const oneTimeParams = parseOneTimeParams({ ...req.query, ...req.body });
        const nonce = newNonce();
        const step2Url = buildFinalUrl(baseUrl, { sid: linkId, nonce, expiresAt: oneTimeParams.expiresAt, oneTime: oneTimeParams.oneTime });
        const shortLink = await shortenDynamic(step2Url, api, site);
        const slug = newSlug();

        await new Link({ linkId, targetUrl, shortLink, slug, minWaitTime: waitTime, ...oneTimeParams, usedAt: null, nonce }).save();
        res.json({
            success: true,
            data: {
                linkId,
                mainLink: `${baseUrl}/?s=${slug}`,
                step2Link: step2Url,
                shortenedLink: shortLink,
                minWaitTime: waitTime,
                oneTime: oneTimeParams.oneTime,
                expiresAt: oneTimeParams.expiresAt
            }
        });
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
    res.sendFile(path.join(__dirname, '../public/admin.html'));
});

const adminLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: true,
    statusCode: 429,
    message: { error: 'Too many requests, please try again later.' }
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
        const waitTime = Math.min(300, Math.max(0, parseInt(req.body.wait) || 10));

        await connectDB();
        const linkId = newSid();
        const protocol = (req.protocol === 'http' && req.get('host').includes('.vercel.app')) ? 'https' : req.protocol;
        const baseUrl = `${protocol}://${req.get('host')}`;

        const nonce = newNonce();
        const step2Url = buildFinalUrl(baseUrl, { sid: linkId, nonce, expiresAt: null, oneTime: false });
        const shortLink = await shortenDynamic(step2Url, shortener.api, shortener.site);
        const slug = newSlug();

        // Admin external links: signed (hash+nonce required) but
        // unlimited, no expiry, never one-time; nonce stays reusable.
        await new Link({ linkId, targetUrl: targetUrl.trim(), shortLink, slug, minWaitTime: waitTime, oneTime: false, expiresAt: null, usedAt: null, nonce }).save();
        res.json({
            success: true,
            data: { linkId, shortenedLink: shortLink, step2Link: step2Url, minWaitTime: waitTime }
        });
    } catch (error) {
        res.status(500).json({ error: 'Protected link creation failed. Check shortener site/API.' });
    }
});

module.exports = router;
