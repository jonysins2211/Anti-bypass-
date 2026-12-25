const mongoose = require('mongoose');

const LinkSchema = new mongoose.Schema({
    linkId: { type: String, unique: true },
    targetUrl: { type: String, required: true },
    shortLink: String,
    slug: { type: String, unique: true, index: true },
    minWaitTime: { type: Number, default: 10 },
    // Bot verify links only: one successful use, then dead; expiresAt
    // caps lifetime. Admin links leave these unset (unlimited).
    oneTime: { type: Boolean, default: false },
    expiresAt: { type: Date, default: null },
    usedAt: { type: Date, default: null },
    createdAt: { type: Date, default: Date.now }
});

module.exports = mongoose.model('Link', LinkSchema);
