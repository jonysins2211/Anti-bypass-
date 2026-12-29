const mongoose = require('mongoose');

// Stores consumed one-time page-session JTIs and rate/lockout keys.
// TTL automatically removes expired entries so storage stays bounded.
const UsedTokenSchema = new mongoose.Schema({
    jti: { type: String, required: true, unique: true },
    sid: { type: String, required: true, index: true },
    expiresAt: { type: Date, required: true, expires: 0 }
});

module.exports = mongoose.model('UsedToken', UsedTokenSchema);
