/**
 * Socially - OAuth backend
 * Author: Sherif Salah
 *
 * Minimal Express server that performs the OAuth "Authorization Code" flow
 * for Facebook Login and LinkedIn Login on behalf of the Socially dashboard
 * (a static site on GitHub Pages that cannot safely hold API secrets).
 *
 * Facebook flow:
 *   1. Frontend redirects the browser to  GET /auth/facebook
 *   2. We redirect to Facebook's OAuth dialog
 *   3. Facebook redirects back to GET /auth/facebook/callback?code=...
 *   4. We exchange the code for an access token (using the App Secret,
 *      which never leaves this server) and fetch the user's basic profile
 *   5. We store the token server-side in the user's session and send them
 *      back to the frontend
 *   6. The frontend calls GET /api/session to find out it's connected
 *
 * LinkedIn flow mirrors the Facebook flow above (see /auth/linkedin and
 * /auth/linkedin/callback), using LinkedIn's OpenID Connect userinfo
 * endpoint for the profile and the w_member_social scope + /rest/posts
 * endpoint to publish to the member's personal profile.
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
  LINKEDIN_CLIENT_ID,
  LINKEDIN_CLIENT_SECRET,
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

// LinkedIn credentials are optional at boot time (so the server doesn't go
// down while they're still being configured in Render). If they're not set,
// /auth/linkedin responds with a clear error instead of crashing.
const LINKEDIN_CONFIGURED = Boolean(LINKEDIN_CLIENT_ID && LINKEDIN_CLIENT_SECRET);
if (!LINKEDIN_CONFIGURED) {
  console.warn(
    'LINKEDIN_CLIENT_ID / LINKEDIN_CLIENT_SECRET not set - LinkedIn login is disabled until configured.'
  );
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

// Scopes requested from LinkedIn Login. openid/profile/email come from the
// self-serve "Sign In with LinkedIn using OpenID Connect" product;
// w_member_social (posting to the member's own profile) comes from the
// self-serve "Share on LinkedIn" product. Neither requires a Company Page
// business-use review - only LinkedIn's Developer Portal's app-creation
// step requires linking the app to *some* Page, which is purely
// administrative bookkeeping and unrelated to what the app can post to.
const LINKEDIN_SCOPES = ['openid', 'profile', 'email', 'w_member_social'].join(' ');
const LINKEDIN_REDIRECT_URI = `${BACKEND_URL}/auth/linkedin/callback`;
const LINKEDIN_API_VERSION = '202610'; // LinkedIn-Version header for /rest/* endpoints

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

// --- Start LinkedIn OAuth --------------------------------------------------
app.get('/auth/linkedin', (req, res) => {
  if (!LINKEDIN_CONFIGURED) {
    return res.redirect(
      `${FRONTEND_URL}/#/accounts?error=${encodeURIComponent(
        'LinkedIn login is not configured on the server yet.'
      )}`
    );
  }

  const state = randomState();
  req.session.linkedinOauthState = state;

  const url = new URL('https://www.linkedin.com/oauth/v2/authorization');
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', LINKEDIN_CLIENT_ID);
  url.searchParams.set('redirect_uri', LINKEDIN_REDIRECT_URI);
  url.searchParams.set('state', state);
  url.searchParams.set('scope', LINKEDIN_SCOPES);

  res.redirect(url.toString());
});

// --- LinkedIn OAuth callback -----------------------------------------------
app.get('/auth/linkedin/callback', async (req, res) => {
  const { code, state, error, error_description: errorDescription } = req.query;

  if (error) {
    console.error('LinkedIn OAuth error:', error, errorDescription);
    return res.redirect(
      `${FRONTEND_URL}/#/accounts?error=${encodeURIComponent(
        errorDescription || error
      )}`
    );
  }

  if (!code || !state || state !== req.session.linkedinOauthState) {
    return res.redirect(
      `${FRONTEND_URL}/#/accounts?error=${encodeURIComponent(
        'Invalid OAuth state. Please try connecting again.'
      )}`
    );
  }
  delete req.session.linkedinOauthState;

  try {
    // 1) Exchange the authorization code for an access token.
    const tokenResp = await fetch('https://www.linkedin.com/oauth/v2/accessToken', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: LINKEDIN_REDIRECT_URI,
        client_id: LINKEDIN_CLIENT_ID,
        client_secret: LINKEDIN_CLIENT_SECRET,
      }),
    });
    const tokenData = await tokenResp.json();
    if (!tokenResp.ok || !tokenData.access_token) {
      throw new Error(`Token exchange failed: ${JSON.stringify(tokenData)}`);
    }

    // 2) Fetch the member's profile via the OpenID Connect userinfo endpoint.
    const userinfoResp = await fetch('https://api.linkedin.com/v2/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    const userinfo = await userinfoResp.json();
    if (!userinfoResp.ok) {
      throw new Error(`Failed to fetch profile: ${JSON.stringify(userinfo)}`);
    }

    // 3) Store server-side only. The frontend never sees the access token.
    //    `sub` is the member's unique id, used to build their URN for posting.
    req.session.linkedin = {
      accessToken: tokenData.access_token,
      expiresAt: tokenData.expires_in ? Date.now() + tokenData.expires_in * 1000 : null,
      profile: {
        id: userinfo.sub,
        name: userinfo.name,
        email: userinfo.email || null,
        picture: userinfo.picture || null,
      },
      connectedAt: Date.now(),
    };

    return res.redirect(`${FRONTEND_URL}/#/accounts?connected=linkedin`);
  } catch (err) {
    console.error('LinkedIn OAuth callback error:', err);
    return res.redirect(
      `${FRONTEND_URL}/#/accounts?error=${encodeURIComponent(
        'Something went wrong connecting your LinkedIn account.'
      )}`
    );
  }
});

// --- Session info for the frontend ---------------------------------------
app.get('/api/session', (req, res) => {
  const facebook = req.session.facebook;
  const linkedin = req.session.linkedin;
  res.json({
    facebook: facebook
      ? {
          connected: true,
          profile: facebook.profile,
          connectedAt: facebook.connectedAt,
          expiresAt: facebook.expiresAt,
        }
      : { connected: false },
    linkedin: linkedin
      ? {
          connected: true,
          profile: linkedin.profile,
          connectedAt: linkedin.connectedAt,
          expiresAt: linkedin.expiresAt,
        }
      : { connected: false },
  });
});

// --- Disconnect -------------------------------------------------------------
app.post('/api/disconnect/facebook', (req, res) => {
  delete req.session.facebook;
  res.json({ ok: true });
});

app.post('/api/disconnect/linkedin', (req, res) => {
  delete req.session.linkedin;
  res.json({ ok: true });
});

// --- Post to LinkedIn -------------------------------------------------------
// Publishes a text post to the connected member's own LinkedIn profile using
// the w_member_social scope and LinkedIn's modern /rest/posts endpoint.
app.post('/api/post/linkedin', async (req, res) => {
  const linkedin = req.session.linkedin;
  if (!linkedin) {
    return res.status(401).json({ error: 'LinkedIn account is not connected.' });
  }

  const text = (req.body && req.body.text || '').trim();
  if (!text) {
    return res.status(400).json({ error: 'Post text is required.' });
  }

  try {
    const authorUrn = `urn:li:person:${linkedin.profile.id}`;
    const postResp = await fetch('https://api.linkedin.com/rest/posts', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${linkedin.accessToken}`,
        'Content-Type': 'application/json',
        'X-Restli-Protocol-Version': '2.0.0',
        'LinkedIn-Version': LINKEDIN_API_VERSION,
      },
      body: JSON.stringify({
        author: authorUrn,
        commentary: text,
        visibility: 'PUBLIC',
        distribution: {
          feedDistribution: 'MAIN_FEED',
          targetEntities: [],
          thirdPartyDistributionChannels: [],
        },
        lifecycleState: 'PUBLISHED',
        isReshareDisabledByAuthor: false,
      }),
    });

    if (!postResp.ok) {
      const errBody = await postResp.text();
      throw new Error(`LinkedIn post failed (${postResp.status}): ${errBody}`);
    }

    // A successful create returns 201 with the new post's URN in the
    // x-restli-id response header (empty body).
    const postId = postResp.headers.get('x-restli-id');
    return res.json({ ok: true, postId });
  } catch (err) {
    console.error('LinkedIn post error:', err);
    return res.status(502).json({ error: 'Failed to publish post to LinkedIn.' });
  }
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
  console.log(`LinkedIn redirect_uri configured as: ${LINKEDIN_REDIRECT_URI}`);
});
