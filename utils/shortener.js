const axios = require('axios');
const { normalizeShortenerSite } = require('./admin');

const SHORTENER_TIMEOUT_MS = 10000;

/**
 * Shortens a given URL using the configured AD link shortener (e.g., adrinolinks).
 * Reads SHORTENER_API_TOKEN / SHORTENER_API_KEY and optional SHORTENER_SITE from env.
 * @param {string} longUrl - The original URL to shorten.
 * @returns {Promise<string>} The shortened URL, or the original if shortening fails or is unconfigured.
 */
const shortenUrl = async (longUrl) => {
    if (longUrl.includes('localhost') || longUrl.includes('127.0.0.1')) {
        return longUrl;
    }

    const apiToken = (process.env.SHORTENER_API_TOKEN || process.env.SHORTENER_API_KEY || '').trim();
    const site = normalizeShortenerSite(process.env.SHORTENER_SITE || 'adrinolinks.in');
    if (!apiToken || !site) {
        return longUrl;
    }

    try {
        const apiUrl = `https://${site}/api?api=${encodeURIComponent(apiToken)}&url=${encodeURIComponent(longUrl)}`;
        const response = await axios.get(apiUrl, { timeout: SHORTENER_TIMEOUT_MS, maxRedirects: 3 });
        const data = response.data || {};
        const short = data.shortenedUrl || data.shortened_url || data.short || (data.data && data.data.shortenedUrl);

        if ((data.status === 'success' || short) && /^https?:\/\//i.test(String(short || ''))) {
            return short;
        }
        return longUrl;
    } catch (error) {
        return longUrl;
    }
};

/**
 * Shortens a URL using a dynamic API token and validated site hostname.
 * @param {string} longUrl - The original URL.
 * @param {string} apiToken - The dynamic API token.
 * @param {string} siteUrl - The custom site hostname for the shortening service.
 * @returns {Promise<string>} The shortened URL.
 * @throws {Error} If site is unsafe or shortening fails.
 */
const shortenDynamic = async (longUrl, apiToken, siteUrl) => {
    if (!apiToken || !siteUrl) return longUrl;
    if (longUrl.includes('localhost') || longUrl.includes('127.0.0.1')) return longUrl;

    const cleanSite = normalizeShortenerSite(siteUrl);
    if (!cleanSite) {
        throw new Error('Invalid or disallowed shortener site');
    }

    const apiUrl = `https://${cleanSite}/api?api=${encodeURIComponent(String(apiToken).trim())}&url=${encodeURIComponent(longUrl)}`;
    const response = await axios.get(apiUrl, { timeout: SHORTENER_TIMEOUT_MS, maxRedirects: 3 });
    const data = response.data || {};
    const short = data.shortenedUrl || data.shortened_url || data.short || (data.data && data.data.shortenedUrl);

    if ((data.status === 'success' || short) && /^https?:\/\//i.test(String(short || ''))) {
        return short;
    }
    throw new Error(data.message || 'Shortening failed');
};

module.exports = { shortenUrl, shortenDynamic };
