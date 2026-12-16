# Socially Backend

Author: Sherif Salah

A small Express server that performs the OAuth "Authorization Code" exchange
for Facebook Login on behalf of the [Socially dashboard](https://sherifsalah1809-svg.github.io/socially-dashboard/),
which is a static site (GitHub Pages) and can't safely hold a Meta App
Secret.

## What it does

- `GET /auth/facebook` — redirects the browser to Facebook's login dialog
- `GET /auth/facebook/callback` — Facebook redirects here with a `code`;
  this server exchanges it for an access token (using the App Secret, which
  never reaches the browser), fetches the user's basic profile, stores the
  token in a server-side session, then redirects back to the frontend
- `GET /api/session` — the frontend calls this to check connection status
- `POST /api/disconnect/facebook` / `POST /api/logout` — disconnect / sign out

## One-time setup

1. **Get your Meta App Secret.**
   Go to https://developers.facebook.com/apps/1521841179855607/settings/basic/,
   click "Show" next to App secret, and copy it. Keep it private — never
   paste it into a chat, commit it to git, or put it in frontend code.

2. **Deploy to Render.**
   - Go to https://render.com and create a new **Web Service** from this
     repo.
   - Build command: `npm install`
   - Start command: `npm start`
   - Add the environment variables below (Render dashboard → your service →
     Environment).

3. **Environment variables** (see `.env.example` for local dev):

   | Variable | Value |
   |---|---|
   | `FACEBOOK_APP_ID` | `1521841179855607` |
   | `FACEBOOK_APP_SECRET` | *(the secret you copied above)* |
   | `SESSION_SECRET` | any long random string |
   | `FRONTEND_URL` | `https://sherifsalah1809-svg.github.io/socially-dashboard` |
   | `BACKEND_URL` | your Render service's public URL, e.g. `https://socially-backend.onrender.com` |

4. **Update the Meta app's redirect URI** if your Render URL differs from
   `https://socially-backend.onrender.com` — go to the Facebook Login
   settings page for the app and update "Valid OAuth Redirect URIs" to
   `<your-backend-url>/auth/facebook/callback`.

   Note: Meta's redirect URIs must use **HTTPS** — a plain `http://` entry
   (such as a `localhost` URL for local testing) will cause the *entire*
   save to silently fail with no error shown. Keep local-only URIs out of
   this field, or use a tool like `ngrok` to get an HTTPS tunnel for local
   testing instead.

## Local development

```bash
cp .env.example .env
# edit .env: paste your App Secret and a random SESSION_SECRET
npm install
npm start
```

The server listens on `http://localhost:3000` by default.

## What's NOT included yet

- **Instagram Graph API / Pages API** — these use cases need to be added to
  the Meta app first (Meta for Developers → Use cases → Add use cases),
  since Meta only allows one use case at app-creation time. Once added,
  extend `FACEBOOK_SCOPES` in `server.js` with `pages_show_list`,
  `instagram_basic`, etc., and add a route to fetch the user's connected
  Pages/Instagram Business accounts.
- **App Review** — permissions beyond the basics only work for the app's
  own admins/developers/testers until Meta approves the app for those
  scopes. Fine for personal use; required if other people will connect
  their accounts.
- **LinkedIn** — skipped for now; LinkedIn requires the app to be linked to
  a Company Page, not a personal profile.
