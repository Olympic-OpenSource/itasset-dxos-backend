<!-- SPDX-License-Identifier: Apache-2.0 -->

# Backend Analytics & Metabase Contract (`/analytics`)

## 1. Existing, Enhanced, and New Endpoints

| Endpoint | Status | Notes |
|---|---|---|
| `GET /api/v1/assets` | Enhanced (backward-compatible) | Normalizes `monthly_cost` (`COALESCE(..., 0)`), `currency` (`USD` default, uppercase), `specs` (`{}` default); adds optional `limit` (max 1000) & `offset`. |
| `GET /api/v1/users` | Enhanced (backward-compatible) | Joins `departments` (`department_id`, `department_code`, `department_name`), normalizes `is_active`, enforces RBAC (`IT_Admin`/`FinOps` all, `Lead` dept, `Staff` self), adds optional `limit`/`offset`. |
| `GET /api/v1/finops/recommendations` | Enhanced (backward-compatible) | Adds `estimated_savings_usd` (`OPEN` only), `realized_savings_usd` (`EXECUTED` only), item `currency`, `updated_at`, and optional `status` filter. Preserves `online: false` fallback shape when plugin is offline. |
| `GET /api/v1/analytics/costs/summary` | New | Server-side KPI, multi-currency totals, department cost aggregation (`total_monthly_cost`, `average_monthly_cost`), idle resources (`avg cpu_utilization_percent < 5.0`), Shadow IT (`assigned_to IS NULL` and `status != 'AVAILABLE'`), offboarded owner detection (`is_active = false`), and `telemetry_available` / `utilization_note`. RBAC: `FinOps`, `IT_Admin`, `Lead` (dept-scoped). |
| `GET /api/v1/analytics/metabase/embed` | New | Signs HS256 JWT server-side for Metabase Signed Embedding (`embed_url`, `expires_at`, `dashboard_id`). Checks Metabase health (`/api/health`), scopes `Lead` with `department_id` param, never exposes `METABASE_EMBEDDING_SECRET`. RBAC: `FinOps`, `IT_Admin`, `Lead`. |

---

## 2. APISIX Gateway & Infrastructure (`itasset-dxos-core`)

APISIX routing, PostgreSQL schema/RLS (`01_schema.sql`, `03_rls_and_roles.sql`), and Metabase container live in `Olympic-OpenSource/itasset-dxos-core`.
Ensure APISIX forwards `/api/v1/*` (including `/api/v1/analytics/costs/summary` and `/api/v1/analytics/metabase/embed`) to `itasset-backend:8000` with:
- Upstream Keycloak OIDC/JWT validation
- CORS enabled for the frontend origin (`http://localhost:5173` / `http://localhost:3001`)
- Health check `/health`

---

## 3. Metabase & PostgreSQL `readonly_user` Setup

1. Metabase queries are defined in `itasset-dxos-frontend/bi/metabase/queries.sql`.
2. Connect Metabase to PostgreSQL using `readonly_user` (`SELECT` only — never `app_user` or superuser).
3. To enable Signed Embedding:
   - In Metabase Admin -> Settings -> Embedding -> Enable **Static Embedding** and copy the Embedding Secret Key.
   - Set backend environment variables (do **not** put the secret in `frontend/.env`):
     - `METABASE_SITE_URL=http://metabase:3000` (or browser-reachable Metabase URL)
     - `METABASE_EMBEDDING_SECRET=<your_secret>`
     - `METABASE_DEFAULT_DASHBOARD_ID=1`
     - `METABASE_EMBED_TTL_SECONDS=600`

---

## 4. Local Run & Verification

```bash
# Run unit/API tests
pytest -v

# Start backend + FinOps AI profile (requires dxos-net and Postgres/Keycloak from itasset-dxos-core)
docker compose --profile plugin-finops up -d --build
```
