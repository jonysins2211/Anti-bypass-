const express = require('express');
const bodyParser = require('body-parser');
const path = require('path');
const connectDB = require('./config/db');
const { securityHeaders } = require('./utils/guard');

const app = express();
const PORT = process.env.PORT || 3000;

connectDB();

// Trust single proxy hop (Vercel / reverse proxy) without enabling spoofable unbounded trust.
app.set('trust proxy', 1);
app.disable('x-powered-by');

// Global hardening headers on every response.
app.use((req, res, next) => {
    const baseHeaders = securityHeaders({ isHtml: false });
    for (const [k, v] of Object.entries(baseHeaders)) {
        res.setHeader(k, v);
    }
    next();
});

app.use(bodyParser.json({ limit: '100kb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '100kb' }));

const coreRoutes = require('./routes/core');
app.use('/', coreRoutes);

// Never expose gated templates directly via express.static (including case variants).
app.use((req, res, next) => {
    const lower = req.path.toLowerCase();
    if (lower === '/final.html' || lower === '/admin.html' || lower === '/index.html') {
        return res.status(404).send('Not Found');
    }
    next();
});

app.use(express.static(path.join(__dirname, 'public'), {
    dotfiles: 'deny',
    index: false,
    maxAge: '1h'
}));

if (process.env.NODE_ENV !== 'production' || !process.env.VERCEL) {
    app.listen(PORT, () => {
    });
}

module.exports = app;
