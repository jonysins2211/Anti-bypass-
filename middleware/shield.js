const { themedError } = require('../utils/renderer');

// Final-page shield for direct shortened links.
//
// The user opens the shortened (shortener) link directly, completes the
// shortener, and lands here. There is no Step 1 page before the
// shortener anymore, so no Step1Completion record exists. Protection at
// this last step is:
//   1. a Referer header (direct/bypassed access to final.html has none),
//   2. the final challenge validated in /api/step2/validate, and
//   3. the minimum wait time since the link was generated.
const step2Shield = async (req, res, next) => {
    const referer = req.get('Referer') || '';
    const linkId = req.query.sid || req.query.id;

    if (!referer) {
        return res.status(403).send(themedError('403 Forbidden', 'Direct access not allowed. You must complete the shortener.'));
    }

    if (!linkId) {
        return res.status(400).send(themedError('400 Bad Request', 'Missing link identifier.', 400));
    }

    next();
};

module.exports = { step2Shield };
