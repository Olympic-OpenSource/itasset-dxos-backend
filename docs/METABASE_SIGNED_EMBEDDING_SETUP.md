<!-- SPDX-License-Identifier: Apache-2.0 -->
# Metabase Signed Embedding (JWT) — Setup Guide

Endpoint: `GET /api/v1/analytics/embedded-url` (router `app/routers/analytics_embed.py`).
The backend signs a Metabase embed JWT (HS256, 600 s) for the signed-in user; the
frontend only receives the finished iframe URL and never the secret.

> The legacy endpoint `GET /api/v1/analytics/metabase/embed` is unchanged and keeps working.

## 1. How it works

```
Browser ──Bearer (Keycloak)──▶ APISIX ──▶ backend /api/v1/analytics/embedded-url
                                               │ role + department from Keycloak/DB
                                               ▼
                         JWT {resource:{dashboard:ID}, params:{...}, exp:now+600}
                         signed HS256 with METABASE_EMBEDDING_SECRET
Browser ◀── {iframe_url, expires_in:600, dashboard_id} ──┘
Browser ──iframe──▶ Metabase /embed/dashboard/<jwt>  (Metabase verifies the signature)
```

Response contract:

```json
{
  "iframe_url": "https://bi.example.com/embed/dashboard/<jwt>#bordered=false&titled=true",
  "expires_in": 600,
  "dashboard_id": 1
}
```

| Caller role | Result | Locked department param (if `METABASE_DEPARTMENT_PARAM` is set) |
|---|---|---|
| FinOps, IT_Admin | 200 | `[]` (all departments) or `[<department_id>]` when `?department_id=` is given |
| Lead | 200 | always `[<own department>]`; asking for another department → 403 |
| Lead, dashboard without department filter | 403 | — (prevents a Lead seeing company-wide data) |
| Staff / no ITAsset realm role | 403 | — |
| No / malformed / expired Bearer token | 401 | — |
| Embedding not configured | 503 | — (generic message, no secret or stack trace) |

The client can never choose the dashboard: it always comes from `METABASE_DEFAULT_DASHBOARD_ID`.

## 2. Metabase Admin (task P1-01)

1. Sign in to Metabase as an administrator.
2. **Admin settings → Embedding** → enable **Static embedding** (called **Guest embeds** in newer releases).
3. Copy the **Embedding secret key** (64 hex characters). Treat it like a password.
   - Alternatively set it before start-up with the Metabase env var `MB_EMBEDDING_SECRET_KEY`
     (the frontend repo's `bi/metabase/docker-compose.metabase.yml` maps `METABASE_EMBEDDING_SECRET_KEY` to it).
4. Open the FinOps/ITAM dashboard; the number in the URL `/dashboard/<ID>-...` is the dashboard ID.
5. Dashboard **Sharing → Embed → Static embedding** → **Publish**.
6. If the dashboard has a department filter, set that parameter to **Locked** and note its **slug**
   (e.g. `department_id`). Leave other filters *Disabled* unless the backend is changed to sign them —
   a filter set to *Editable* lets the viewer change it freely.

> Check the version you run (`GET /api/session/properties` → `version`). The compose file pins
> `v0.50.33`; a locally pulled `latest` image may be much newer and show different menu names.

## 3. Backend environment (`.env`, never committed)

| Variable | Example | Purpose |
|---|---|---|
| `METABASE_EMBEDDING_SECRET` | *(the 64-hex secret from step 2.3)* | HS256 signing key. Must equal Metabase's secret. |
| `METABASE_DEFAULT_DASHBOARD_ID` | `1` | Dashboard to embed (numeric id, or a 21-char entity id). |
| `METABASE_PUBLIC_URL` | `https://bi.example.com` | **Browser-facing** Metabase URL used in `iframe_url`. |
| `METABASE_SITE_URL` | `http://metabase:3000` | In-cluster URL (legacy endpoint health check); fallback for the public URL. |
| `METABASE_DEPARTMENT_PARAM` | `department_id` | Slug of the locked department filter; empty if the dashboard has none. |

Missing or placeholder (`changeme…`) secret, missing dashboard ID or missing URL → HTTP 503.
Apply changes with `docker compose up -d itasset-backend` (then `docker restart itasset-apisix`
if the gateway starts returning 502 after the container is recreated).

## 4. Frontend origin, CORS, CSP and `frame-ancestors`

- **CORS for the API** is handled by APISIX (`itasset-dxos-core/apisix/apisix.yaml`, route
  `backend-api-v1`, plugin `cors`) with an explicit origin list — FastAPI has no CORS middleware.
  Add each real frontend origin there; do not use `*` together with `allow_credential: true`.
  Review the regex `^https://itasset-dxos-frontend-[A-Za-z0-9.-]+\.vercel\.app$`: any Vercel
  project whose name starts with that prefix matches it.
- **Who may frame Metabase** is *not* controlled by CORS. Metabase serves `/embed/*` with
  `Content-Security-Policy: … frame-ancestors *;` (observed on the running instance), i.e. any site
  may frame a URL it holds; the JWT signature and the 10-minute expiry are what protect the data.
  To restrict framing to the frontend, rewrite only that directive in the reverse proxy in front of
  Metabase, keeping the rest of Metabase's CSP. **DX-OS implements this in APISIX**: route
  `metabase-embed` in `itasset-dxos-core/apisix/apisix.yaml` proxies only the embed paths and
  rewrites `frame-ancestors *` (see `itasset-dxos-core/docs/METABASE_EMBED_SECURITY.md`); set
  `METABASE_PUBLIC_URL` to the gateway URL. For other reverse proxies, an example for Caddy:

  ```caddyfile
  bi.example.com {
      @embed path /embed/*
      reverse_proxy @embed metabase:3000 {
          # regex find/replace on the response header: only frame-ancestors changes
          header_down Content-Security-Policy "frame-ancestors \*" "frame-ancestors https://app.example.com"
      }
      reverse_proxy metabase:3000
  }
  ```

  Nginx (needs the full header, so copy Metabase's current CSP and change only `frame-ancestors`):

  ```nginx
  location /embed/ {
      proxy_pass http://metabase:3000;
      proxy_hide_header Content-Security-Policy;
      add_header Content-Security-Policy "<Metabase CSP without frame-ancestors>; frame-ancestors https://app.example.com" always;
  }
  ```

  Non-embed Metabase pages keep `X-Frame-Options: DENY`; do not remove it.
- The frontend page itself needs `frame-src https://bi.example.com` if it sends a CSP.

## 5. Calling the endpoint

```bash
TOKEN=$(curl -s -X POST "$KEYCLOAK/realms/itasset-core/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=<client> -d username=<user> -d password=<password> | jq -r .access_token)

curl -s -H "Authorization: Bearer $TOKEN" https://api.example.com/api/v1/analytics/embedded-url
curl -s -H "Authorization: Bearer $TOKEN" "https://api.example.com/api/v1/analytics/embedded-url?department_id=<uuid>"
```

Frontend:

```tsx
const { iframe_url, expires_in } = await fetchEmbeddedAnalyticsUrl();
<iframe src={iframe_url} title="FinOps analytics" className="h-[80vh] w-full border-0" />
```

Re-request a new URL before `expires_in` elapses (e.g. after 540 s) or when the iframe reports
an expired token; never cache the URL across users or sessions.

## 6. Checking the JWT expiry

Decode the token part of `iframe_url` (between `/embed/dashboard/` and `#`) — it is a normal JWT:

```python
import time, jwt
claims = jwt.decode(token, options={"verify_signature": False})
print("seconds left:", claims["exp"] - int(time.time()), claims["resource"], claims["params"])
```

The payload carries only `resource`, `params` and `exp`; `exp` is the issue time + 600 s. Automated checks live in `tests/test_analytics_embed.py`.

## 7. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `503 Metabase signed embedding is not configured on backend` | Secret empty/`changeme…`, dashboard ID or public URL missing in backend `.env`. |
| iframe shows "Message seems corrupt or manipulated" | Backend secret ≠ Metabase embedding secret, or secret was regenerated in Metabase. |
| iframe shows "Embedding is not enabled" | Static embedding disabled in Admin, or the dashboard was not published for embedding. |
| "You must specify a value for :department_id in the JWT" | Filter is Locked but `METABASE_DEPARTMENT_PARAM` is empty. |
| "Unknown parameter :department_id" | `METABASE_DEPARTMENT_PARAM` set but the dashboard has no such locked filter. |
| "Token is expired" | URL older than 10 minutes — fetch a new one. |
| Browser: "Refused to display … in a frame" | Proxy `frame-ancestors` does not list the frontend origin, or the URL is a non-embed page. |
| iframe points to `http://metabase:3000` | `METABASE_PUBLIC_URL` not set; the in-cluster URL leaked through. |
| 403 for a Lead | Dashboard has no department filter configured, or Lead has no department in the DB. |
