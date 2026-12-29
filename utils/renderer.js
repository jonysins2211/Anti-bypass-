/**
 * Central UI Renderer for Backend Responses
 * Ensures all non-game pages (Errors, Blocks) match the Red Neon theme.
 */

const { escapeHtml } = require('./guard');

const themedError = (title, message, status = 403) => {
    const safeTitle = escapeHtml(title);
    const safeMessage = escapeHtml(message);
    return `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${safeTitle}</title>
    <link rel="icon" type="image/png" href="/favicon.png">
    <link rel="stylesheet" href="/shared.css">
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600&family=Outfit:wght@700;800&display=swap');
        
        .error-container {
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            height: 100vh;
            text-align: center;
            padding: 20px;
            background: radial-gradient(circle at center, #1a1a3e 0%, #0c0c1e 100%);
        }
        .error-card {
            background: rgba(0, 0, 0, 0.85);
            padding: 40px;
            border-radius: 24px;
            border: 1px solid rgba(255, 255, 255, 0.1);
            box-shadow: 0 15px 40px rgba(0, 0, 0, 0.5);
            max-width: 500px;
            width: 100%;
            backdrop-filter: blur(15px);
        }
        h2 {
            font-family: 'Outfit', sans-serif;
            font-size: 2.2rem;
            margin-bottom: 15px;
            background: linear-gradient(135deg, var(--primary-neon), var(--secondary-neon));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            text-transform: uppercase;
            letter-spacing: 2px;
        }
        p {
            font-family: 'Inter', sans-serif;
            color: #c0c0fb;
            font-size: 1.05rem;
            line-height: 1.6;
            opacity: 0.8;
        }
    </style>
</head>
<body>
    <div class="error-container">
        <div class="error-card">
            <h2>${safeTitle}</h2>
            <p>${safeMessage}</p>
        </div>
    </div>
</body>
</html>
`;
};

const themedForbidden = (title, message, { badge = 'Error 403', hint = '', icon = 'shield' } = {}) => {
    const safeTitle = escapeHtml(title);
    const safeMessage = escapeHtml(message);
    const safeBadge = escapeHtml(badge);
    const safeHint = hint ? `<p class="hint">${escapeHtml(hint)}</p>` : '';
    const iconSvg = icon === 'lock'
        ? `<svg class="shield-icon" viewBox="0 0 64 64" width="64" height="64" aria-hidden="true" focusable="false">
            <defs>
                <linearGradient id="sg" x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stop-color="#ff6b6b"/>
                    <stop offset="100%" stop-color="#ffa36b"/>
                </linearGradient>
            </defs>
            <path d="M32 6 12 14v16c0 13.5 8.5 25 20 28 11.5-3 20-14.5 20-28V14L32 6Z" fill="rgba(255,107,107,0.12)" stroke="url(#sg)" stroke-width="2.5" stroke-linejoin="round"/>
            <rect x="23" y="30" width="18" height="13" rx="3" fill="none" stroke="url(#sg)" stroke-width="2.5"/>
            <path d="M27 30v-4a5 5 0 0 1 10 0v4" fill="none" stroke="url(#sg)" stroke-width="2.5" stroke-linecap="round"/>
            <circle cx="32" cy="36.5" r="1.75" fill="#ffd93d"/>
        </svg>`
        : `<svg class="shield-icon" viewBox="0 0 64 64" width="64" height="64" aria-hidden="true" focusable="false">
            <defs>
                <linearGradient id="sg" x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stop-color="#ff6b6b"/>
                    <stop offset="100%" stop-color="#ffa36b"/>
                </linearGradient>
            </defs>
            <path d="M32 6 12 14v16c0 13.5 8.5 25 20 28 11.5-3 20-14.5 20-28V14L32 6Z" fill="rgba(255,107,107,0.12)" stroke="url(#sg)" stroke-width="2.5" stroke-linejoin="round"/>
            <path d="M25 25l14 14M39 25L25 39" fill="none" stroke="url(#sg)" stroke-width="3" stroke-linecap="round"/>
        </svg>`;

    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <title>${safeTitle}</title>
    <link rel="icon" type="image/png" href="/favicon.png">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Outfit:wght@700;800&display=swap" rel="stylesheet">
    <style>
        :root {
            color-scheme: dark;
            --in-oklab: ;
            --surface: rgba(19, 22, 46, 0.86);
            --border: rgba(255, 138, 128, 0.28);
            --text-main: #f4f5ff;
            --text-muted: #c2c6ec;
            --accent-a: #ff6b6b;
            --accent-b: #ffa36b;
            --accent-c: #ffd93d;
        }
        @supports (background: linear-gradient(in oklab, white, black)) {
            :root { --in-oklab: in oklab; }
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        html {
            min-height: 100%;
            background-color: #0b0d1f;
            background-image:
                radial-gradient(circle at 50% 0%, rgba(255, 107, 107, 0.16), transparent 48%),
                radial-gradient(circle, rgba(255, 255, 255, 0.05) 1px, transparent 1.5px),
                radial-gradient(circle at center, #1b1e44 0%, #0b0d1f 75%);
            background-size: 100% 100%, 28px 28px, 100% 100%;
            background-repeat: no-repeat, repeat, no-repeat;
        }
        body {
            font-family: 'Inter', system-ui, -apple-system, sans-serif;
            min-height: 100vh;
            min-height: 100dvh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
            color: var(--text-main);
            background: transparent;
            -webkit-font-smoothing: antialiased;
        }
        main {
            width: 100%;
            max-width: 420px;
        }
        .card {
            position: relative;
            width: 100%;
            padding: 22px 22px 28px;
            text-align: center;
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 14px;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 24px;
            backdrop-filter: blur(18px);
            -webkit-backdrop-filter: blur(18px);
            box-shadow:
                0 24px 60px rgba(0, 0, 0, 0.55),
                0 4px 16px rgba(255, 107, 107, 0.12),
                inset 0 1px 0 rgba(255, 255, 255, 0.08);
            overflow: hidden;
        }
        .card::before {
            content: "";
            position: absolute;
            top: 0;
            inset-inline: 18%;
            height: 2px;
            background: linear-gradient(90deg var(--in-oklab), transparent, var(--accent-a), var(--accent-b), transparent);
        }
        .hero-img {
            width: 100%;
            height: auto;
            display: block;
            border-radius: 16px;
            border: 1px solid rgba(255, 255, 255, 0.12);
            box-shadow: 0 12px 28px rgba(0, 0, 0, 0.45);
        }
        .shield-icon {
            width: 56px;
            height: 56px;
            filter: drop-shadow(0 8px 20px rgba(255, 107, 107, 0.35));
            margin-top: 2px;
        }
        header {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 10px;
        }
        .badge {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            padding: 5px 13px;
            border-radius: 999px;
            font-size: 0.72rem;
            font-weight: 600;
            letter-spacing: 0.1em;
            text-transform: uppercase;
            color: #ffb4a2;
            background: rgba(255, 107, 107, 0.14);
            border: 1px solid rgba(255, 107, 107, 0.34);
        }
        .badge-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: var(--accent-a);
            box-shadow: 0 0 8px var(--accent-a);
        }
        h1 {
            font-family: 'Outfit', system-ui, sans-serif;
            font-size: clamp(1.65rem, 6vw, 2.05rem);
            font-weight: 800;
            line-height: 1.15;
            letter-spacing: 0.04em;
            text-transform: uppercase;
            background: linear-gradient(90deg var(--in-oklab), var(--accent-a), var(--accent-c));
            -webkit-background-clip: text;
            background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .message {
            font-size: 0.98rem;
            line-height: 1.6;
            color: var(--text-muted);
            max-width: 34ch;
        }
        .hint {
            width: 100%;
            margin-top: 4px;
            padding: 12px 14px;
            font-size: 0.84rem;
            line-height: 1.5;
            color: #d6daff;
            background: rgba(255, 255, 255, 0.045);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 14px;
        }
        @media (forced-colors: active) {
            .card, .badge, .hint {
                border: 1px solid CanvasText;
                background: Canvas;
            }
            h1 {
                -webkit-text-fill-color: CanvasText;
                color: CanvasText;
            }
            .message, .hint, .badge { color: CanvasText; }
            .badge-dot { background: CanvasText; }
        }
        @media (max-width: 360px) {
            .card { padding: 18px 16px 24px; }
        }
    </style>
</head>
<body>
    <main>
        <article class="card" role="alert" aria-live="polite">
            <img class="hero-img" src="/forbidden-banner.jpg" alt="" width="495" height="263">
            ${iconSvg}
            <header>
                <span class="badge"><span class="badge-dot" aria-hidden="true"></span>${safeBadge}</span>
                <h1>${safeTitle}</h1>
            </header>
            <p class="message">${safeMessage}</p>
            ${safeHint}
        </article>
    </main>
</body>
</html>`;
};

module.exports = { themedError, themedForbidden };
