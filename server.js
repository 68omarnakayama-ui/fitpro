/**
 * FitPro – Secure Backend Proxy
 * ─────────────────────────────
 * • Keeps the Anthropic API key server-side (never exposed to the browser)
 * • Enforces rate-limiting per IP (no abuse)
 * • Validates & sanitizes every request body
 * • Adds strict HTTP security headers to every response
 * • Forces HTTPS in production
 *
 * Requirements:  Node.js ≥18
 * Install:       npm install express helmet express-rate-limit cors dotenv
 * Run dev:       node server.js
 * Run prod:      NODE_ENV=production node server.js
 */

require('dotenv').config();
const express   = require('express');
const helmet    = require('helmet');
const rateLimit = require('express-rate-limit');
const cors      = require('cors');
const https     = require('https');
const fs        = require('fs');
const path      = require('path');

const app  = express();
const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === 'production';

// ─── 1. HTTPS REDIRECT (production only) ─────────────────────────────────────
if (PROD) {
  app.use((req, res, next) => {
    if (req.headers['x-forwarded-proto'] !== 'https') {
      return res.redirect(301, `https://${req.headers.host}${req.url}`);
    }
    next();
  });
}

// ─── 2. SECURITY HEADERS via Helmet ──────────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc:     ["'self'"],
      scriptSrc:      ["'self'"],                           // no inline scripts in prod
      styleSrc:       ["'self'", 'https://fonts.googleapis.com', "'unsafe-inline'"],
      fontSrc:        ["'self'", 'https://fonts.gstatic.com'],
      imgSrc:         ["'self'", 'data:'],
      connectSrc:     ["'self'"],                           // block direct API calls from browser
      frameSrc:       ["'none'"],
      objectSrc:      ["'none'"],
      baseUri:        ["'self'"],
      ...(PROD ? { upgradeInsecureRequests: [] } : {}),
    },
  },
  crossOriginEmbedderPolicy: false,   // allow fonts etc.
  hsts: PROD ? { maxAge: 63072000, includeSubDomains: true, preload: true } : false,
}));

// ─── 3. CORS – only allow same origin ────────────────────────────────────────
app.use(cors({
  origin: PROD ? process.env.ALLOWED_ORIGIN || false : 'http://localhost:3000',
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'X-Request-Token'],
}));

// ─── 4. BODY PARSING (strict 32 KB limit) ────────────────────────────────────
app.use(express.json({ limit: '32kb' }));

// ─── 5. RATE LIMITING ────────────────────────────────────────────────────────
// Global: 200 requests / 15 min per IP
app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests – try again later.' },
}));

// AI route: stricter – 20 AI calls / 10 min per IP
const aiLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 20,
  message: { error: 'AI rate limit reached – please wait a few minutes.' },
});

// ─── 6. REQUEST TOKEN (simple anti-CSRF for SPA) ─────────────────────────────
// Client must include the token issued at page-load in every AI request.
const TOKEN_SECRET = process.env.TOKEN_SECRET || 'change-this-secret-in-env';
const crypto = require('crypto');

function issueToken() {
  const ts    = Date.now();
  const rand  = crypto.randomBytes(16).toString('hex');
  const sig   = crypto.createHmac('sha256', TOKEN_SECRET)
                       .update(`${ts}:${rand}`).digest('hex');
  return `${ts}.${rand}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [ts, rand, sig] = parts;
  // Token valid for 2 hours
  if (Date.now() - parseInt(ts, 10) > 7200000) return false;
  const expected = crypto.createHmac('sha256', TOKEN_SECRET)
                          .update(`${ts}:${rand}`).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

// ─── 7. STATIC FILES ─────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public'), {
  etag: true,
  maxAge: PROD ? '1d' : 0,
}));

// ─── 8. TOKEN ENDPOINT ───────────────────────────────────────────────────────
app.get('/api/token', (req, res) => {
  res.json({ token: issueToken() });
});

// ─── 9. ALLOWED AI ACTIONS (allowlist) ───────────────────────────────────────
const ALLOWED_ACTIONS = new Set([
  'generate_plan',
  'food_lookup',
  'substitutes',
  'pantry_sub',
]);

// ─── 10. AI PROXY ENDPOINT ───────────────────────────────────────────────────
app.post('/api/ai', aiLimiter, async (req, res) => {
  // a) Verify request token
  const token = req.headers['x-request-token'];
  if (!verifyToken(token)) {
    return res.status(403).json({ error: 'Invalid or expired request token.' });
  }

  // b) Validate body shape
  const { action, payload } = req.body || {};
  if (!action || !ALLOWED_ACTIONS.has(action)) {
    return res.status(400).json({ error: 'Invalid action.' });
  }
  if (!payload || typeof payload !== 'object') {
    return res.status(400).json({ error: 'Missing payload.' });
  }

  // c) Build the prompt server-side (never trust client prompts in full)
  let messages;
  try {
    messages = buildMessages(action, payload);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  // d) Forward to Anthropic – API key stays on server
  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method:  'POST',
      headers: {
        'Content-Type':  'application/json',
        'x-api-key':     process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model:      'claude-sonnet-4-20250514',
        max_tokens: 1000,
        messages,
      }),
    });

    if (!response.ok) {
      const err = await response.text();
      console.error('[AI proxy] Anthropic error:', response.status, err);
      return res.status(502).json({ error: 'AI service error.' });
    }

    const data = await response.json();
    const text = (data.content || []).map(b => b.text || '').join('');
    return res.json({ result: text });

  } catch (e) {
    console.error('[AI proxy] fetch error:', e);
    return res.status(503).json({ error: 'Could not reach AI service.' });
  }
});

// ─── 11. PROMPT BUILDER (server controls what goes to the LLM) ───────────────
function sanitizeStr(s, maxLen = 200) {
  if (typeof s !== 'string') return '';
  return s.replace(/[<>"'`]/g, '').trim().slice(0, maxLen);
}

function buildMessages(action, p) {
  switch (action) {

    case 'generate_plan': {
      const name    = sanitizeStr(p.name, 50);
      const age     = Math.min(Math.max(parseInt(p.age) || 25, 10), 100);
      const weight  = Math.min(Math.max(parseFloat(p.weight) || 70, 20), 300);
      const height  = Math.min(Math.max(parseFloat(p.height) || 170, 100), 250);
      const gender  = ['m','f','other'].includes(p.gender) ? p.gender : 'other';
      const goal    = sanitizeStr(p.goal, 30);
      const level   = sanitizeStr(p.level, 20);
      const days    = Math.min(Math.max(parseInt(p.days) || 3, 1), 7);
      const diet    = (Array.isArray(p.diet) ? p.diet : []).map(d => sanitizeStr(d, 30)).slice(0, 10);
      const injuries = sanitizeStr(p.injuries, 200);
      const bmi     = parseFloat(p.bmi) || 22;
      const tdee    = parseInt(p.tdee) || 2000;
      const lang    = sanitizeStr(p.lang, 5);
      const langName = lang === 'en' ? 'English' : lang === 'pt' ? 'Portuguese' : lang === 'fr' ? 'French' : 'Spanish';

      const glMap = { perder_grasa:'losing body fat and getting lean', ganar_musculo:'building muscle mass', tonificar:'toning and maintaining', resistencia:'improving endurance', salud_general:'general health and wellness' };
      return [{
        role: 'user',
        content: `You are an expert personal trainer and nutritionist. Create a personalized fitness plan in JSON. Language for all text fields: ${langName}.

USER: ${name}, ${age}yo, ${gender === 'm' ? 'male' : gender === 'f' ? 'female' : 'other'}, ${weight}kg, ${height}cm, BMI:${bmi.toFixed(1)}, TDEE:${tdee}kcal
Goal: ${glMap[goal] || goal}, Level: ${level}, Days/week: ${days}
Diet restrictions: ${diet.join(', ') || 'none'}, Injuries: ${injuries || 'none'}
IMPORTANT: The workout.days array MUST contain EXACTLY ${days} training day objects — no more, no fewer.

Return ONLY this JSON (no markdown):
{"motivational_message":"2-3 sentences mentioning name and goal","summary":"2 sentence plan summary","calories_target":number,"protein_g":number,"carbs_g":number,"fat_g":number,
"workout":{"name":"routine name","description":"brief focus description","frequency":"${days} days/week","days":[{"day":"Day 1 — Name","focus":"muscle group or type","exercises":[{"name":"exercise","sets":"4","reps":"8-10","rest":"90s","note":"brief tip"}]}, {"day":"Day 2 — Name","focus":"...","exercises":[...]}, ... EXACTLY ${days} day objects total]},
"nutrition":{"strategy":"2-3 sentence nutritional strategy","meals":{"breakfast":"detailed description with amounts","snack1":"mid-morning snack","lunch":"detailed lunch with amounts","snack2":"pre/post workout snack","dinner":"detailed dinner with amounts"}},
"tips":["tip1","tip2","tip3"],"weekly_goal":"specific 4-week goal"}`,
      }];
    }

    case 'food_lookup': {
      const query = sanitizeStr(p.query, 100);
      if (!query) throw new Error('Missing food query.');
      return [{
        role: 'user',
        content: `Nutritional info for "${query}" per 100g. Return ONLY JSON (no markdown): {"name":"official name","emoji":"representative emoji","cals":number,"protein":number,"carbs":number,"fat":number,"fiber":number,"cat":"category","note":"1 interesting nutritional fact"}`,
      }];
    }

    case 'substitutes': {
      const goal     = sanitizeStr(p.goal, 30);
      const diet     = (Array.isArray(p.diet) ? p.diet : []).map(d => sanitizeStr(d, 30)).join(', ');
      const label    = sanitizeStr(p.label, 60);
      const content  = sanitizeStr(p.content, 300);
      const lang     = sanitizeStr(p.lang, 5);
      const langName = lang === 'en' ? 'English' : lang === 'pt' ? 'Portuguese' : lang === 'fr' ? 'French' : 'Spanish';
      const glMap    = { perder_grasa:'fat loss', ganar_musculo:'muscle gain', tonificar:'toning', resistencia:'endurance', salud_general:'general health' };
      return [{
        role: 'user',
        content: `You are a nutritionist. The user's goal is ${glMap[goal] || goal} and restrictions: ${diet}. Their ${label} meal is: "${content}". Generate 4 food substitutes equally or more nutritious for their goal. Answer in ${langName}. Return ONLY JSON (no markdown): {"substitutes":[{"emoji":"🥗","name":"substitute name","replaces":"food it replaces","why":"why it's good for their goal in 1-2 sentences","macros":"Approx. Xcal · Xg protein · Xg carbs · Xg fat"}]}`,
      }];
    }

    case 'pantry_sub': {
      const pantry  = (Array.isArray(p.pantry) ? p.pantry : []).map(n => sanitizeStr(n, 60)).slice(0, 30).join(', ');
      const label   = sanitizeStr(p.label, 60);
      const content = sanitizeStr(p.content, 300);
      const goal    = sanitizeStr(p.goal, 30);
      const lang    = sanitizeStr(p.lang, 5);
      const langName = lang === 'en' ? 'English' : lang === 'pt' ? 'Portuguese' : lang === 'fr' ? 'French' : 'Spanish';
      const glMap   = { perder_grasa:'fat loss', ganar_musculo:'muscle gain', tonificar:'toning', resistencia:'endurance', salud_general:'general health' };
      return [{
        role: 'user',
        content: `The user has these foods in their pantry: ${pantry}. Their meal "${label}" contains: "${content}". Their fitness goal: ${glMap[goal] || goal}. Which pantry items work best as substitutes for ingredients in this meal? Answer in ${langName}. Return ONLY JSON (no markdown): {"matches":[{"pantry_item":"exact name from pantry list","replaces":"what it replaces in the meal","how":"brief preparation suggestion","benefit":"why it's good for their goal"}]}`,
      }];
    }

    default:
      throw new Error('Unknown action.');
  }
}

// ─── 12. 404 CATCH-ALL (serve app for SPA routing) ───────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── 13. START ────────────────────────────────────────────────────────────────
if (PROD && process.env.SSL_KEY && process.env.SSL_CERT) {
  // Self-managed HTTPS (optional – usually handled by Nginx/Cloudflare in prod)
  https.createServer({
    key:  fs.readFileSync(process.env.SSL_KEY),
    cert: fs.readFileSync(process.env.SSL_CERT),
  }, app).listen(443, () => console.log('FitPro HTTPS on :443'));
} else {
  app.listen(PORT, () => console.log(`FitPro server on http://localhost:${PORT}`));
}
