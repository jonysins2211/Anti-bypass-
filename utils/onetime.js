// One-time + expiry for bot verify links only.
//
// Bot generation endpoints (/api/generate, /api/getlink) may pass
// oneTime=true and expireMinutes=N. The link then works once: after a
// successful final verification it is claimed (usedAt set) and any
// later attempt is rejected, and it stops working entirely after
// expireMinutes. Admin protected links never set these fields, so
// they stay unlimited with no expiry (channel posts keep working).

const DEFAULT_EXPIRE_MINUTES = 30;
const MAX_EXPIRE_MINUTES = 24 * 60;

function truthy(value) {
    return value === true || value === 1 ||
        (typeof value === 'string' && ['true', '1', 'yes'].includes(value.trim().toLowerCase()));
}

function parseOneTimeParams(input = {}, now = new Date()) {
    const oneTime = truthy(input.oneTime);
    if (!oneTime) return { oneTime: false, expiresAt: null };
    let minutes = parseInt(input.expireMinutes, 10);
    if (!Number.isFinite(minutes) || minutes <= 0) minutes = DEFAULT_EXPIRE_MINUTES;
    minutes = Math.min(MAX_EXPIRE_MINUTES, minutes);
    return { oneTime: true, expireMinutes: minutes, expiresAt: new Date(now.getTime() + minutes * 60000) };
}

// 'ok' | 'used' | 'expired' for a stored link document.
function linkState(link, now = new Date()) {
    if (!link || !link.oneTime) return 'ok';
    if (link.usedAt) return 'used';
    if (link.expiresAt && now.getTime() > new Date(link.expiresAt).getTime()) return 'expired';
    return 'ok';
}

module.exports = { parseOneTimeParams, linkState, DEFAULT_EXPIRE_MINUTES, MAX_EXPIRE_MINUTES };
