/**
 * Socially - OAuth backend
 * Author: Sherif Salah
 *
 * Minimal Express server that performs the OAuth "Authorization Code" flow
 * for Facebook Login on behalf of the Socially dashboard (a static site on
 * GitHub Pages that cannot safely hold the Meta App Secret).
 *
 * Flow:
 *   1. Frontend redirects the browser to  GET /auth/facebook
 *   2. We redirect to Facebook's OAuth dialog
 *   3. Facebook redirects back to GET /auth/facebook/callback?code=...
 *   4. We exchange the code for an access token (using the App Secret,
 *      which never leaves this server) and fetch the user's basic profile
 *   5. We store the token server-side in the user's session and send them
 *      back to the frontend
 *   6. The frontend calls GET /api/session to find out it's connected
 */

require('dotenv').config();

const express = require('express');
const session = require('express-session');
const cors = require('cors');
const crypto = require('crypto');
const fetch = require('node-fetch');

const {
  FACEBOOK_APP_ID,
  FACEBOOK_APP_SECRET,
  SESSION_SECRET,
  FRONTEND_URL,
  BACKEND_URL,
  PORT,
} = process.env;

const REQUIRED_ENV = {
  FACEBOOK_APP_ID,
  FACEBOOK_APP_SECRET,
  SESSION_SECRET,
  FRONTEND_URL,
  BACKEND_URL,
};
const missing = Object.entries(REQUIRED_ENV)
  .filter(([, v]) => !v)
  .map(([k]) => k);
if (missing.length) {
  console.error(
    `Missing required environment variables: ${missing.join(', ')}\n` +
      'Copy .env.example to .env (local) or set these in Render > Environment.'
  );
  process.exit(1);
}

const app = express();

// --- CORS ------------------------------------------------------------------
// The frontend lives on a different origin (GitHub Pages) than this
// backend (Render), so we need CORS with credentials enabled, and the
// session cookie needs SameSite=None; Secure to be sent cross-site.
//
// A browser's Origin header is always just scheme+host+port - never a
// path or a trailing slash - so we must compare against FRONTEND_URL's
// origin, not its raw value (FRONTEND_URL itself may legitimately carry a
// path, since it's also used to build the post-OAuth redirect URL below).
const FRONTEND_ORIGIN = new URL(FRONTEND_URL).origin;

app.use(
  cors({
    origin: FRONTEND_ORIGIN,
    credentials: true,
  })
);
app.use(express.json());

// --- Sessions -------------------------------------------------------------
// Default MemoryStore is fine for a single small Render instance used by
// one person. If you ever scale to multiple instances, swap this for a
// shared store (e.g. connect-redis).
const isProd = BACKEND_URL.startsWith('https://');
app.set('trust proxy', 1); // Render sits behind a proxy; needed for secure cookies
app.use(
  session({
    name: 'socially.sid',
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: isProd,
      sameSite: isProd ? 'none' : 'lax',
      maxAge: 1000 * 60 * 60 * 24 * 7, // 7 days
    },
  })
);

// Scopes requested from Facebook Login.
// NOTE: pages_show_list / instagram_basic / instagram_manage_* etc. require
// the Instagram Graph API and Pages API use cases to be added to the Meta
// app first (Meta for Developers > Use cases > Add use cases), and for
// those permissions to be approved via App Review before they'll work for
// anyone other than the app's own admins/testers in dev mode.
const FACEBOOK_SCOPES = ['public_profile', 'email'].join(',');

const FACEBOOK_REDIRECT_URI = `${BACKEND_URL}/auth/facebook/callback`;

function randomState() {
  return crypto.randomBytes(16).toString('hex');
}

// --- Health check --------------------------------------------------------
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'socially-backend' });
});

// --- Start Facebook OAuth ------------------------------------------------
app.get('/auth/facebook', (req, res) => {
  const state = randomState();
  req.session.oauthState = state;

  const url = new URL('https://www.facebook.com/v21.0/dialog/oauth');
  url.searchParams.set('client_id', FACEBOOK_APP_ID);
  url.searchParams.set('redirect_uri', FACEBOOK_REDIRECT_URI);
  url.searchParams.set('state', state);
  url.searchParams.set('scope', FACEBOOK_SCOPES);
  url.searchParams.set('response_type', 'code');

  res.redirect(url.toString());
});

// --- Facebook OAuth callback ---------------------------------------------
app.get('/auth/facebook/callback', async (req, res) => {
  const { code, state, error, error_description: errorDescription } = req.query;

  if (error) {
    console.error('Facebook OAuth error:', error, errorDescription);
    return res.redirect(
      `${FRONTEND_URL}/#/accounts?error=${encodeURIComponent(
        errorDescription || error
      )}`
    );
  }

  if (!code || !state || state !== req.session.oauthState) {
    return res.redirect(
      `${FRONTEND_URL}/#/accounts?error=${encodeURIComponent(
        'Invalid OAuth state. Please try connecting again.'
      )}`
    );
  }
  delete req.session.oauthState;

  try {
    // 1) Exchange the authorization code for a short-lived access token.
    const tokenUrl = new URL('https://graph.facebook.com/v21.0/oauth/access_token');
    tokenUrl.searchParams.set('client_id', FACEBOOK_APP_ID);
    tokenUrl.searchParams.set('client_secret', FACEBOOK_APP_SECRET);
    tokenUrl.searchParams.set('redirect_uri', FACEBOOK_REDIRECT_URI);
    tokenUrl.searchParams.set('code', code);

    const tokenResp = await fetch(tokenUrl.toString());
    const tokenData = await tokenResp.json();
    if (!tokenResp.ok || !tokenData.access_token) {
      throw new Error(
        `Token exchange failed: ${JSON.stringify(tokenData.error || tokenData)}`
      );
    }

    // 2) Exchange for a long-lived token (~60 days) so the user doesn't
    //    have to reconnect constantly.
    const longLivedUrl = new URL('https://graph.facebook.com/v21.0/oauth/access_token');
    longLivedUrl.searchParams.set('grant_type', 'fb_exchange_token');
    longLivedUrl.searchParams.set('client_id', FACEBOOK_APP_ID);
    longLivedUrl.searchParams.set('client_secret', FACEBOOK_APP_SECRET);
    longLivedUrl.searchParams.set('fb_exchange_token', tokenData.access_token);

    const longLivedResp = await fetch(longLivedUrl.toString());
    const longLivedData = await longLivedResp.json();
    const accessToken = longLivedData.access_token || tokenData.access_token;
    const expiresIn = longLivedData.expires_in || tokenData.expires_in || null;

    // 3) Fetch the user's basic profile.
    const meUrl = new URL('https://graph.facebook.com/v21.0/me');
    meUrl.searchParams.set('fields', 'id,name,email,picture');
    meUrl.searchParams.set('access_token', accessToken);
    const meResp = await fetch(meUrl.toString());
    const me = await meResp.json();
    if (!meResp.ok) {
      throw new Error(`Failed to fetch profile: ${JSON.stringify(me)}`);
    }

    // 4) Store server-side only. The frontend never sees the access token.
    req.session.facebook = {
      accessToken,
      expiresAt: expiresIn ? Date.now() + expiresIn * 1000 : null,
      profile: {
        id: me.id,
        name: me.name,
        email: me.email || null,
        picture: me.picture?.data?.url || null,
      },
      connectedAt: Date.now(),
    };

    return res.redirect(`${FRONTEND_URL}/#/accounts?connected=facebook`);
  } catch (err) {
    console.error('Facebook OAuth callback error:', err);
    return res.redirect(
      `${FRONTEND_URL}/#/accounts?error=${encodeURIComponent(
        'Something went wrong connecting your Facebook account.'
      )}`
    );
  }
});

// --- Session info for the frontend ---------------------------------------
app.get('/api/session', (req, res) => {
  const facebook = req.session.facebook;
  res.json({
    facebook: facebook
      ? {
          connected: true,
          profile: facebook.profile,
          connectedAt: facebook.connectedAt,
          expiresAt: facebook.expiresAt,
        }
      : { connected: false },
  });
});

// --- Disconnect -------------------------------------------------------------
app.post('/api/disconnect/facebook', (req, res) => {
  delete req.session.facebook;
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('socially.sid');
    res.json({ ok: true });
  });
});

const port = PORT || 3000;
app.listen(port, () => {
  console.log(`socially-backend listening on port ${port}`);
  console.log(`Facebook redirect_uri configured as: ${FACEBOOK_REDIRECT_URI}`);
});
