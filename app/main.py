# SPDX-License-Identifier: Apache-2.0

import logging
import os
import secrets
import uuid
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional

import httpx
import psycopg
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import JSONResponse, Response
from psycopg import errors as pg_errors
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from app.analytics import build_metabase_embed_response, fetch_analytics_cost_summary
from app.auth import AuthContext, apply_rls_context, get_auth_context, get_pg_dsn
from app.chatbot import finops_chat_router, router as chatbot_router
from app.finops_csv import build_finops_csv, export_filename
from app.pricing import load_sandbox_quote
from app.routers.analytics_embed import router as analytics_embed_router
from app.routers.dxos_principles import router as dxos_principles_router
from app.ttl import annotate_asset_ttl, spec_cpu_and_memory
from plugins.invoice_compliance.router import router as invoice_router

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("itasset-backend")

INTERNAL_API_TOKEN = os.getenv("INTERNAL_API_TOKEN", "changeme_internal_api_token")
N8N_WEBHOOK_URL = os.getenv("N8N_WEBHOOK_URL", "").strip()
N8N_WEBHOOK_SECRET = os.getenv("N8N_WEBHOOK_SECRET", "")
PLUGIN_IAM_URL = os.getenv("PLUGIN_IAM_URL", "http://plugin-iam-lifecycle:8001").rstrip("/")
PLUGIN_INFRA_URL = os.getenv("PLUGIN_INFRA_URL", "http://plugin-infra-provisioner:8002").rstrip("/")
PLUGIN_FINOPS_URL = os.getenv("PLUGIN_FINOPS_URL", "http://plugin-finops-ai:8003").rstrip("/")
DIRECT_PLUGIN_DISPATCH = os.getenv("DIRECT_PLUGIN_DISPATCH", "false").lower() == "true"


def _get_service_secret(env_var: str, fallback_env: str = "INTERNAL_API_TOKEN") -> str:
    return (
        os.getenv(env_var, "").strip()
        or os.getenv(fallback_env, "").strip()
        or INTERNAL_API_TOKEN
    )

app = FastAPI(
    title="ITAsset DX-OS Backend Core",
    version="0.2.0",
    description="Layer 3 business logic, H-P-D-I APIs & internal lifecycle APIs for ITAsset DX-OS.",
)
app.include_router(chatbot_router)
app.include_router(finops_chat_router)
app.include_router(analytics_embed_router)
app.include_router(dxos_principles_router)
app.include_router(invoice_router)


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------


class OrphanAssetsRequest(BaseModel):
    username: Optional[str] = None
    reason: str = "HR offboarding"
    actor_id: Optional[str] = None


class ProvisionedAssetRequest(BaseModel):
    container_id: str
    expires_at: str
    request_id: str


class RevokedAssetRequest(BaseModel):
    container_id: str
    reason: str = "TTL expired"


class RequestSpec(BaseModel):
    cpu: float
    memory_mb: int


class CreateAssetRequest(BaseModel):
    asset_type: str
    asset_name: str
    spec: RequestSpec
    ttl_days: float
    reason: str
    renewal: bool = False
    source_asset_id: Optional[str] = None


class RequestDecisionBody(BaseModel):
    action: Literal["APPROVE", "REJECT"]
    comment: Optional[str] = ""


class InternalRequestDecisionBody(BaseModel):
    action: Literal["APPROVE", "REJECT"]
    comment: Optional[str] = ""
    approver_username: Optional[str] = None


class CreateAssetBody(BaseModel):
    asset_tag: str
    name: str
    asset_type: str
    department_id: str
    monthly_cost: float = Field(default=0.0, ge=0)
    assigned_to: Optional[str] = None
    specs: dict[str, Any] = Field(default_factory=dict)
    status: str = "AVAILABLE"
    currency: str = "USD"


class OffboardRequestBody(BaseModel):
    reason: str
    effective_date: Optional[str] = None


# ---------------------------------------------------------------------------
# Helpers & Poka-yoke Rules
# ---------------------------------------------------------------------------


def _as_uuid_or_none(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    with suppress(ValueError):
        return str(uuid.UUID(value))
    return None


def validate_poka_yoke_limits(req: CreateAssetRequest) -> None:
    """Enforce Poka-yoke guardrails on TTL, CPU, memory, and justification."""
    if req.ttl_days <= 0 or req.ttl_days > 14:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Poka-yoke: ttl_days must be > 0 and <= 14 days",
        )
    if req.spec.cpu <= 0 or req.spec.cpu > 4:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Poka-yoke: spec.cpu must be > 0 and <= 4 vCPU",
        )
    if req.spec.memory_mb <= 0 or req.spec.memory_mb > 4096:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Poka-yoke: spec.memory_mb must be > 0 and <= 4096 MB",
        )
    if not req.reason or len(req.reason.strip()) < 5:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Poka-yoke: reason must not be empty and must be at least 5 characters",
        )


def _verify_allowed_internal_tokens(
    provided: Optional[str],
    allowed_env_vars: tuple[str, ...],
) -> str:
    """Verify X-Internal-Token against a least-privilege set of allowed service token env vars."""
    expected_tokens = [
        val
        for var in allowed_env_vars
        if (val := os.getenv(var, "").strip())
    ]
    if not expected_tokens and INTERNAL_API_TOKEN:
        expected_tokens = [INTERNAL_API_TOKEN]
    if not expected_tokens:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal service token is not configured on backend",
        )
    if not provided or not any(secrets.compare_digest(provided, tok) for tok in expected_tokens):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Internal-Token",
        )
    return provided


def verify_internal_token(
    x_internal_token: Optional[str] = Header(default=None, alias="X-Internal-Token"),
) -> str:
    """Authenticate general internal callbacks (e.g., n8n) via X-Internal-Token."""
    return _verify_allowed_internal_tokens(x_internal_token, ("INTERNAL_API_TOKEN",))


def verify_iam_internal_token(
    x_internal_token: Optional[str] = Header(default=None, alias="X-Internal-Token"),
) -> str:
    """Authenticate callbacks specifically from plugin-iam-lifecycle."""
    return _verify_allowed_internal_tokens(
        x_internal_token,
        ("IAM_INTERNAL_TOKEN", "INTERNAL_API_TOKEN"),
    )


def verify_provisioner_internal_token(
    x_internal_token: Optional[str] = Header(default=None, alias="X-Internal-Token"),
) -> str:
    """Authenticate callbacks specifically from plugin-infra-provisioner."""
    return _verify_allowed_internal_tokens(
        x_internal_token,
        ("PROVISIONER_INTERNAL_TOKEN", "INTERNAL_API_TOKEN"),
    )


def _dispatch_n8n_event(event_type: str, payload: dict[str, Any], actor_id: Optional[str]) -> dict[str, Any]:
    """Best-effort webhook dispatch to n8n without failing the caller if workflow is absent."""
    if not N8N_WEBHOOK_URL:
        logger.warning("N8N_WEBHOOK_URL not configured; skipping event '%s'.", event_type)
        return {"status": "skipped", "reason": "N8N_WEBHOOK_URL not configured"}

    envelope = {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "tenant_id": "itasset-core",
        "actor_id": actor_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": payload,
    }
    headers = {"Content-Type": "application/json"}
    if N8N_WEBHOOK_SECRET:
        headers["X-DXOS-Webhook-Secret"] = N8N_WEBHOOK_SECRET

    try:
        resp = httpx.post(N8N_WEBHOOK_URL, json=envelope, headers=headers, timeout=3.0)
        if not resp.is_success:
            logger.warning("n8n webhook returned %s for event '%s'.", resp.status_code, event_type)
        return {"status": "sent" if resp.is_success else "warning", "http_status": resp.status_code}
    except Exception as exc:
        logger.warning("Failed to send n8n event '%s': %s", event_type, exc)
        return {"status": "warning", "error": str(exc)}


def _direct_dispatch_plugin(
    url: str,
    body: dict[str, Any],
    webhook_secret: Optional[str] = None,
) -> dict[str, Any]:
    """Optional direct plugin dispatch when DIRECT_PLUGIN_DISPATCH=true."""
    headers = {"Content-Type": "application/json"}
    if webhook_secret:
        headers["X-DXOS-Webhook-Secret"] = webhook_secret
    try:
        resp = httpx.post(url, json=body, headers=headers, timeout=15.0)
        return {
            "dispatched": True,
            "http_status": resp.status_code,
            "response": resp.json() if resp.headers.get("content-type", "").startswith("application/json") else resp.text,
        }
    except Exception as exc:
        logger.warning("Direct plugin dispatch to %s failed: %s", url, exc)
        return {"dispatched": False, "error": str(exc)}


def _reclaim_docker_sandbox(
    asset_id: str,
    container_id: Optional[str],
    reason: str,
) -> dict[str, Any]:
    """Call plugin-infra-provisioner's idempotent reclaim endpoint for FinOps Saga."""
    secret = _get_service_secret("PROVISIONER_WEBHOOK_SECRET", "N8N_WEBHOOK_SECRET")
    headers = {
        "Content-Type": "application/json",
        "X-DXOS-Webhook-Secret": secret,
    }
    resp = httpx.post(
        f"{PLUGIN_INFRA_URL}/webhooks/reclaim-sandbox",
        json={
            "asset_id": asset_id,
            "container_id": container_id,
            "reason": reason,
        },
        headers=headers,
        timeout=15.0,
    )
    if not resp.is_success:
        raise RuntimeError(
            f"plugin-infra-provisioner reclaim failed with HTTP {resp.status_code}: {resp.text[:200]}"
        )
    data = resp.json()
    if not data.get("verified"):
        raise RuntimeError(f"plugin-infra-provisioner did not verify container removal: {data}")
    return data


# ---------------------------------------------------------------------------
# Health (Liveness & Readiness — P1-4)
# ---------------------------------------------------------------------------


def _check_database_ready() -> bool:
    try:
        with psycopg.connect(get_pg_dsn(), connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                return cur.fetchone() == (1,)
    except Exception as exc:
        logger.warning("Database health check failed: %s", exc)
        return False


@app.get("/livez")
def livez() -> dict[str, Any]:
    """Liveness probe — returns 200 whenever the FastAPI process is serving."""
    return {"status": "alive", "service": "itasset-backend"}


@app.get("/ready")
@app.get("/health")
def health() -> Any:
    """Readiness & health probe — returns HTTP 503 when PostgreSQL is unreachable (P1-4)."""
    db_ok = _check_database_ready()
    payload = {
        "status": "ok" if db_ok else "degraded",
        "service": "itasset-backend",
        "database_connected": db_ok,
    }
    if not db_ok:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
    return payload


# ---------------------------------------------------------------------------
# 7 Public H-P-D-I API Groups (/api/v1/*)
# ---------------------------------------------------------------------------


# 1. Assets
@app.get("/api/v1/assets")
def list_assets(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    mine: bool = Query(
        default=False,
        description="Chỉ lọc các tài sản được gán trực tiếp cho người dùng hiện tại",
    ),
    limit: Optional[int] = Query(default=None, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    mine_user_uuid: Optional[str] = None
    if mine:
        mine_user_uuid = _as_uuid_or_none(auth.user_id)
        if not mine_user_uuid:
            return {"items": [], "count": 0}

    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)

            query = """
                SELECT id::TEXT, asset_tag, name, asset_type, status,
                       serial_or_external_id, department_id::TEXT, assigned_to::TEXT,
                       COALESCE(specs, '{}'::jsonb) AS specs,
                       COALESCE(monthly_cost, 0)::FLOAT AS monthly_cost,
                       COALESCE(UPPER(NULLIF(TRIM(currency), '')), 'USD') AS currency,
                       purchased_at, created_at, updated_at
                  FROM assets
                 WHERE TRUE
            """
            params: list[Any] = []
            if auth.role == "Staff" and auth.user_id:
                query += " AND (assigned_to = %s::UUID OR department_id = %s::UUID)"
                params.extend([auth.user_id, auth.department_id])
            if mine and mine_user_uuid:
                query += " AND assigned_to = %s::UUID"
                params.append(mine_user_uuid)
            if status_filter:
                query += " AND status = %s"
                params.append(status_filter.upper())
            if limit is not None or offset > 0:
                query += " ORDER BY created_at DESC LIMIT %s OFFSET %s"
                params.extend([limit or 500, offset])
            else:
                query += " ORDER BY created_at DESC LIMIT 500"

            cur.execute(query, params)
            items = [annotate_asset_ttl(row) for row in cur.fetchall()]

    return {"items": items, "count": len(items)}


@app.post("/api/v1/assets", status_code=status.HTTP_201_CREATED)
def create_asset(
    body: CreateAssetBody,
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    """Create a new IT asset directly (IT_Admin only) with duplicate check and audit entry."""
    if auth.role != "IT_Admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only IT_Admin can create assets directly",
        )

    dept_uuid = _as_uuid_or_none(body.department_id)
    if not dept_uuid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid department_id UUID",
        )

    assigned_uuid: Optional[str] = None
    if body.assigned_to is not None:
        assigned_uuid = _as_uuid_or_none(body.assigned_to)
        if not assigned_uuid:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid assigned_to UUID",
            )

    normalized_status = (body.status or "AVAILABLE").strip().upper()
    normalized_currency = (body.currency or "USD").strip().upper()

    with psycopg.connect(get_pg_dsn(), autocommit=False, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            try:
                cur.execute(
                    """
                    INSERT INTO assets (
                        asset_tag, name, asset_type, status, department_id,
                        assigned_to, specs, monthly_cost, currency
                    )
                    VALUES (%s, %s, %s, %s, %s::UUID, %s::UUID, %s::JSONB, %s, %s)
                    RETURNING id::TEXT, asset_tag, name, asset_type, status,
                              department_id::TEXT, assigned_to::TEXT, specs,
                              monthly_cost::FLOAT, currency, created_at, updated_at
                    """,
                    (
                        body.asset_tag.strip(),
                        body.name.strip(),
                        body.asset_type.strip(),
                        normalized_status,
                        dept_uuid,
                        assigned_uuid,
                        psycopg.types.json.Jsonb(body.specs or {}),
                        body.monthly_cost,
                        normalized_currency,
                    ),
                )
                created = cur.fetchone()
            except pg_errors.UniqueViolation as exc:
                conn.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Asset with asset_tag '{body.asset_tag}' already exists",
                ) from exc
            except pg_errors.ForeignKeyViolation as exc:
                conn.rollback()
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Referenced department_id or assigned_to user does not exist",
                ) from exc

            new_asset_id = created["id"]
            cur.execute(
                """
                INSERT INTO asset_audit_trail (
                    asset_id, actor_id, actor_username, action, entity_type, entity_id, payload
                )
                VALUES (%s::UUID, %s::UUID, %s, %s, %s, %s, %s::JSONB)
                RETURNING current_hash
                """,
                (
                    new_asset_id,
                    auth.user_id,
                    auth.username,
                    "ASSET_CREATED",
                    "asset",
                    new_asset_id,
                    psycopg.types.json.Jsonb(
                        {
                            "asset_tag": created["asset_tag"],
                            "name": created["name"],
                            "asset_type": created["asset_type"],
                            "status": created["status"],
                            "department_id": created["department_id"],
                            "monthly_cost": created["monthly_cost"],
                        }
                    ),
                ),
            )
            audit_hash = cur.fetchone()["current_hash"]
        conn.commit()

    return {**created, "audit_hash": audit_hash}


# 1b. Users Directory (Role-scoped for Offboarding & Team Views)
@app.get("/api/v1/users")
def list_users(
    is_active: Optional[bool] = Query(default=None),
    limit: Optional[int] = Query(default=None, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    """List users joined with departments and active_asset_count under strict RBAC."""
    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)

            query = """
                SELECT u.id::TEXT,
                       u.keycloak_sub,
                       u.username,
                       u.email,
                       u.full_name,
                       u.role,
                       u.department_id::TEXT,
                       d.code AS department_code,
                       d.name AS department_name,
                       COALESCE(u.is_active, TRUE) AS is_active,
                       COUNT(a.id)::INT AS active_asset_count,
                       u.created_at,
                       u.updated_at
                  FROM users u
                  LEFT JOIN departments d ON d.id = u.department_id
                  LEFT JOIN assets a ON a.assigned_to = u.id AND a.status <> 'REVOKED'
                 WHERE TRUE
            """
            params: list[Any] = []

            if auth.role in ("IT_Admin", "FinOps"):
                pass
            elif auth.role == "Lead":
                if not auth.department_id:
                    return {"items": [], "count": 0}
                query += " AND u.department_id = %s::UUID"
                params.append(auth.department_id)
            else:
                if not auth.user_id:
                    return {"items": [], "count": 0}
                query += " AND u.id = %s::UUID"
                params.append(auth.user_id)

            if is_active is not None:
                query += " AND u.is_active = %s"
                params.append(is_active)

            if limit is not None or offset > 0:
                query += " GROUP BY u.id, d.code, d.name ORDER BY u.username ASC LIMIT %s OFFSET %s"
                params.extend([limit or 500, offset])
            else:
                query += " GROUP BY u.id, d.code, d.name ORDER BY u.username ASC LIMIT 500"
            cur.execute(query, params)
            items = cur.fetchall()

    return {"items": items, "count": len(items)}


# 2. Asset Requests & Poka-yoke Guardrails
@app.get("/api/v1/requests")
def list_requests(
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            cur.execute(
                """
                SELECT id::TEXT, requester_id::TEXT, department_id::TEXT, asset_id::TEXT,
                       request_type, requested_specs, justification, status,
                       approver_id::TEXT, approved_at, created_at, updated_at
                  FROM asset_requests
                 ORDER BY created_at DESC
                """
            )
            items = cur.fetchall()
    return {"items": items, "count": len(items)}


@app.post("/api/v1/requests", status_code=status.HTTP_201_CREATED)
def create_request(
    body: CreateAssetRequest,
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    validate_poka_yoke_limits(body)
    if not auth.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is not provisioned in PostgreSQL users table",
        )

    cpu = body.spec.cpu
    memory_mb = body.spec.memory_mb
    source_asset_id = _as_uuid_or_none(body.source_asset_id) if body.renewal else None

    with psycopg.connect(get_pg_dsn(), autocommit=False, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)

            if body.renewal:
                if not source_asset_id:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="Poka-yoke: renewal requires source_asset_id",
                    )
                cur.execute(
                    """
                    SELECT id::TEXT, asset_tag, name, asset_type, specs,
                           assigned_to::TEXT AS assigned_to
                      FROM assets
                     WHERE id = %s::UUID
                    """,
                    (source_asset_id,),
                )
                source = cur.fetchone()
                if not source:
                    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
                if auth.role == "Staff" and source["assigned_to"] != auth.user_id:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="You can only renew assets assigned to you",
                    )
                copied_cpu, copied_memory = spec_cpu_and_memory(source["specs"] or {})
                if copied_cpu is None or copied_memory is None:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="Poka-yoke: source asset has no CPU/RAM configuration to renew",
                    )
                cpu = copied_cpu
                memory_mb = copied_memory
                if cpu > 4 or memory_mb > 4096:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="Poka-yoke: source asset exceeds sandbox CPU/RAM limits",
                    )

            quote = load_sandbox_quote(
                cur,
                department_id=auth.department_id,
                cpu=cpu,
                memory_mb=memory_mb,
                ttl_days=body.ttl_days,
                lock_department=True,
            )
            if not quote["available"]:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Poka-yoke: no matching cloud_pricing row for this CPU/RAM",
                )
            if not quote["within_budget"]:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=(
                        "Poka-yoke: department budget exceeded "
                        f"(current=${quote['current_spend']:.2f} + pending=${quote['pending_commit']:.2f} "
                        f"+ estimated=${quote['estimated_period_cost']:.2f} > limit=${quote['budget_limit']:.2f})"
                    ),
                )

            est_cost = float(quote["estimated_period_cost"])
            requested_specs = {
                "asset_name": body.asset_name,
                "cpu": cpu,
                "memory_mb": memory_mb,
                "ttl_days": body.ttl_days,
                "estimated_monthly_cost": est_cost,
                "estimated_period_cost": est_cost,
                "currency": quote["currency"],
                "provider": quote["provider"],
                "region": quote["region"],
                "instance_type": quote["instance_type"],
                "hourly_price": quote["hourly_price"],
                "catalog_monthly_price": quote["catalog_monthly_price"],
                "price_unit": "hour",
                "renewal": bool(body.renewal),
                "source_asset_id": source_asset_id,
            }

            cur.execute(
                """
                INSERT INTO asset_requests (
                    requester_id, department_id, asset_id, request_type,
                    requested_specs, justification, status
                )
                VALUES (%s::UUID, %s::UUID, %s::UUID, %s, %s::JSONB, %s, 'PENDING')
                RETURNING id::TEXT, status, created_at
                """,
                (
                    auth.user_id,
                    auth.department_id,
                    source_asset_id,
                    body.asset_type,
                    psycopg.types.json.Jsonb(requested_specs),
                    body.reason.strip(),
                ),
            )
            created = cur.fetchone()
            request_id = created["id"]

            cur.execute(
                """
                INSERT INTO asset_audit_trail (
                    actor_id, actor_username, action, entity_type, entity_id, payload
                )
                VALUES (%s::UUID, %s, %s, %s, %s, %s::JSONB)
                RETURNING current_hash
                """,
                (
                    auth.user_id,
                    auth.username,
                    "ASSET_REQUEST_CREATED",
                    "asset_request",
                    request_id,
                    psycopg.types.json.Jsonb(
                        {
                            "request_id": request_id,
                            "asset_type": body.asset_type,
                            "asset_name": body.asset_name,
                            "spec": requested_specs,
                        }
                    ),
                ),
            )
            audit_hash = cur.fetchone()["current_hash"]
        conn.commit()

    webhook_res = _dispatch_n8n_event(
        "asset.request.created",
        {
            "request_id": request_id,
            "requester": auth.username,
            "department_id": auth.department_id,
            "asset_type": body.asset_type,
            "asset_name": body.asset_name,
            "spec": requested_specs,
            "reason": body.reason.strip(),
        },
        auth.username,
    )

    return {
        "id": request_id,
        "status": created["status"],
        "estimated_monthly_cost": est_cost,
        "estimated_period_cost": est_cost,
        "currency": requested_specs.get("currency"),
        "provider": requested_specs.get("provider"),
        "region": requested_specs.get("region"),
        "instance_type": requested_specs.get("instance_type"),
        "hourly_price": requested_specs.get("hourly_price"),
        "audit_hash": audit_hash,
        "webhook": webhook_res,
    }


@app.get("/api/v1/sandbox/quote")
def get_sandbox_quote(
    cpu: float = Query(gt=0, le=4),
    memory_mb: int = Query(gt=0, le=4096),
    ttl_days: float = Query(gt=0, le=14),
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    """Live quote for the caller's own department. Price comes from cloud_pricing."""
    if not auth.department_id and auth.role not in ("IT_Admin", "FinOps"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Department is not assigned")
    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            return load_sandbox_quote(
                cur,
                department_id=auth.department_id,
                cpu=cpu,
                memory_mb=memory_mb,
                ttl_days=ttl_days,
                lock_department=False,
            )


@app.get("/api/v1/dashboard/summary")
def get_dashboard_summary(auth: AuthContext = Depends(get_auth_context)) -> dict[str, Any]:
    """Role-scoped home metrics. Cards the role cannot see are marked unauthorized and not queried broadly."""
    if not auth.user_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is not provisioned")

    can_dept = auth.role in ("Lead", "IT_Admin")
    can_savings = auth.role in ("FinOps", "IT_Admin")

    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            cur.execute(
                """
                SELECT COUNT(*)::INT AS n
                  FROM asset_requests
                 WHERE requester_id = %s::UUID
                   AND status = 'PENDING'
                """,
                (auth.user_id,),
            )
            my_pending = int(cur.fetchone()["n"])

            dept_pending = None
            if can_dept:
                if auth.role == "Lead":
                    cur.execute(
                        """
                        SELECT COUNT(*)::INT AS n
                          FROM asset_requests
                         WHERE status = 'PENDING'
                           AND department_id = %s::UUID
                        """,
                        (auth.department_id,),
                    )
                else:
                    cur.execute(
                        """
                        SELECT COUNT(*)::INT AS n
                          FROM asset_requests
                         WHERE status = 'PENDING'
                        """
                    )
                dept_pending = int(cur.fetchone()["n"])

            expiring_sql = """
                SELECT COUNT(*)::INT AS n
                  FROM assets
                 WHERE NULLIF(specs->>'expires_at', '') IS NOT NULL
                   AND (specs->>'expires_at')::TIMESTAMPTZ > NOW()
                   AND (specs->>'expires_at')::TIMESTAMPTZ <= NOW() + INTERVAL '2 days'
            """
            expiring_params: list[Any] = []
            if auth.role == "Staff":
                expiring_sql += " AND assigned_to = %s::UUID"
                expiring_params.append(auth.user_id)
            elif auth.role == "Lead":
                expiring_sql += " AND department_id = %s::UUID"
                expiring_params.append(auth.department_id)
            cur.execute(expiring_sql, expiring_params)
            expiring = int(cur.fetchone()["n"])

            open_savings = None
            if can_savings:
                cur.execute(
                    """
                    SELECT COALESCE(SUM(estimated_monthly_savings), 0)::FLOAT AS total
                      FROM finops_recommendations
                     WHERE UPPER(status) = 'OPEN'
                    """
                )
                open_savings = round(float(cur.fetchone()["total"]), 2)

    return {
        "my_pending_requests": {"authorized": True, "count": my_pending},
        "department_pending_requests": {
            "authorized": can_dept,
            "count": dept_pending,
        },
        "expiring_assets": {"authorized": True, "count": expiring},
        "open_finops_savings": {
            "authorized": can_savings,
            "amount": open_savings,
            "currency": "USD" if can_savings else None,
        },
    }


# 3. Request Decision (APPROVE / REJECT) - Shared Core Logic
def _process_request_decision(
    request_id: str,
    action: Literal["APPROVE", "REJECT"],
    comment: str,
    rls_role: str,
    rls_department_id: Optional[str],
    actor_id: Optional[str],
    actor_username: str,
) -> dict[str, Any]:
    req_uuid = _as_uuid_or_none(request_id)
    if not req_uuid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid request_id UUID")

    linked_asset_id: Optional[str] = None
    provision_payload: Optional[dict[str, Any]] = None

    with psycopg.connect(get_pg_dsn(), autocommit=False, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_role', %s, true)", (rls_role,))
            cur.execute("SELECT set_config('app.current_department_id', %s, true)", (rls_department_id or "",))

            cur.execute(
                """
                SELECT id::TEXT, requester_id::TEXT, department_id::TEXT, asset_id::TEXT,
                       request_type, requested_specs, status
                  FROM asset_requests
                 WHERE id = %s::UUID
                   FOR UPDATE
                """,
                (req_uuid,),
            )
            req_row = cur.fetchone()
            if not req_row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Request not found")

            if req_row["status"] != "PENDING":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Request {request_id} already processed with status '{req_row['status']}'",
                )

            new_status = "APPROVED" if action == "APPROVE" else "REJECTED"
            linked_asset_id = req_row["asset_id"]
            specs = req_row["requested_specs"] or {}

            if action == "APPROVE" and specs.get("renewal"):
                if not linked_asset_id:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="Renewal request is missing the source asset",
                    )
                ttl_days = float(specs.get("ttl_days") or 0)
                new_expiry = (datetime.now(timezone.utc) + timedelta(days=ttl_days)).isoformat()
                cur.execute(
                    """
                    UPDATE assets
                       SET specs = COALESCE(specs, '{}'::jsonb) || %s::jsonb,
                           updated_at = NOW()
                     WHERE id = %s::UUID
                    """,
                    (
                        psycopg.types.json.Jsonb(
                            {"expires_at": new_expiry, "renewed_from_request": request_id}
                        ),
                        linked_asset_id,
                    ),
                )
            elif action == "APPROVE" and not linked_asset_id:
                cur.execute(
                    "SELECT username FROM users WHERE id = %s::UUID",
                    (req_row["requester_id"],),
                )
                requester_row = cur.fetchone()
                owner_username = requester_row["username"] if requester_row else actor_username
                asset_name = specs.get("asset_name") or f"Sandbox-{request_id[:8]}"
                asset_tag = f"AST-{request_id[:8].upper()}"

                cur.execute(
                    """
                    INSERT INTO assets (
                        asset_tag, name, asset_type, status, department_id, assigned_to, specs, monthly_cost
                    )
                    VALUES (%s, %s, %s, 'APPROVED', %s::UUID, %s::UUID, %s::JSONB, %s)
                    RETURNING id::TEXT
                    """,
                    (
                        asset_tag,
                        asset_name,
                        req_row["request_type"],
                        req_row["department_id"],
                        req_row["requester_id"],
                        psycopg.types.json.Jsonb(specs),
                        float(specs.get("estimated_monthly_cost", 0.0)),
                    ),
                )
                linked_asset_id = cur.fetchone()["id"]
                provision_payload = {
                    "request_id": request_id,
                    "asset_id": linked_asset_id,
                    "asset_name": asset_name,
                    "owner": owner_username,
                    "department_id": req_row["department_id"],
                    "cpu_limit": float(specs.get("cpu", 0.5)),
                    "memory_mb": int(specs.get("memory_mb", 128)),
                    "ttl_days": float(specs.get("ttl_days", 7)),
                }

            cur.execute(
                """
                UPDATE asset_requests
                   SET status = %s,
                       asset_id = %s::UUID,
                       approver_id = %s::UUID,
                       approved_at = NOW(),
                       updated_at = NOW()
                 WHERE id = %s::UUID
                """,
                (new_status, linked_asset_id, actor_id, req_uuid),
            )

            cur.execute(
                """
                INSERT INTO asset_audit_trail (
                    asset_id, actor_id, actor_username, action, entity_type, entity_id, payload
                )
                VALUES (%s::UUID, %s::UUID, %s, %s, %s, %s, %s::JSONB)
                RETURNING current_hash
                """,
                (
                    linked_asset_id,
                    actor_id,
                    actor_username,
                    f"ASSET_REQUEST_{new_status}",
                    "asset_request",
                    request_id,
                    psycopg.types.json.Jsonb({"action": action, "comment": comment}),
                ),
            )
            audit_hash = cur.fetchone()["current_hash"]
        conn.commit()

    webhook_res = None
    plugin_res = None
    if action == "APPROVE" and provision_payload:
        webhook_res = _dispatch_n8n_event("asset.provision.approved", provision_payload, actor_username)
        if DIRECT_PLUGIN_DISPATCH:
            plugin_res = _direct_dispatch_plugin(
                f"{PLUGIN_INFRA_URL}/webhooks/provision-approved",
                {"actor_id": actor_username, "payload": provision_payload},
                webhook_secret=_get_service_secret("PROVISIONER_WEBHOOK_SECRET", "N8N_WEBHOOK_SECRET"),
            )

    return {
        "request_id": request_id,
        "status": new_status,
        "asset_id": linked_asset_id,
        "audit_hash": audit_hash,
        "webhook": webhook_res,
        "direct_plugin_dispatch": plugin_res,
    }


@app.post("/api/v1/requests/{request_id}/decision")
def decide_request(
    request_id: str,
    body: RequestDecisionBody,
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    if auth.role not in ("Lead", "IT_Admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only Lead or IT_Admin can approve or reject asset requests",
        )
    return _process_request_decision(
        request_id=request_id,
        action=body.action,
        comment=body.comment or "",
        rls_role=auth.role,
        rls_department_id=auth.department_id,
        actor_id=auth.user_id,
        actor_username=auth.username,
    )


# 4. HR Offboard Trigger
@app.post("/api/v1/hr/offboard/{user_id}")
def trigger_hr_offboard(
    user_id: str,
    body: OffboardRequestBody,
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    if auth.role != "IT_Admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only IT_Admin can initiate HR offboarding",
        )

    target_uuid = _as_uuid_or_none(user_id)
    target_username = user_id
    with psycopg.connect(get_pg_dsn(), autocommit=False, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            if target_uuid:
                cur.execute(
                    "SELECT id::TEXT, username FROM users WHERE id = %s::UUID OR keycloak_sub = %s LIMIT 1",
                    (target_uuid, user_id),
                )
            else:
                cur.execute(
                    "SELECT id::TEXT, username FROM users WHERE keycloak_sub = %s OR username = %s LIMIT 1",
                    (user_id, user_id),
                )
            u_row = cur.fetchone()
            if u_row:
                target_username = u_row["username"]

            cur.execute(
                """
                INSERT INTO asset_audit_trail (
                    actor_id, actor_username, action, entity_type, entity_id, payload
                )
                VALUES (%s::UUID, %s, %s, %s, %s, %s::JSONB)
                RETURNING current_hash
                """,
                (
                    auth.user_id,
                    auth.username,
                    "HR_OFFBOARD_INITIATED",
                    "user",
                    user_id,
                    psycopg.types.json.Jsonb(
                        {
                            "target_user_id": user_id,
                            "target_username": target_username,
                            "reason": body.reason,
                            "effective_date": body.effective_date,
                        }
                    ),
                ),
            )
            audit_hash = cur.fetchone()["current_hash"]
        conn.commit()

    offboard_payload = {
        "user_id": user_id,
        "username": target_username,
        "reason": body.reason,
        "effective_date": body.effective_date,
    }
    webhook_res = _dispatch_n8n_event("hr.employee.offboarded", offboard_payload, auth.username)
    plugin_res = None
    if DIRECT_PLUGIN_DISPATCH:
        plugin_res = _direct_dispatch_plugin(
            f"{PLUGIN_IAM_URL}/webhooks/hr-offboard",
            {
                "event_type": "hr.employee.offboarded",
                "actor_id": auth.username,
                "payload": {"user_id": user_id, "username": target_username, "reason": body.reason},
            },
            webhook_secret=_get_service_secret("IAM_WEBHOOK_SECRET", "N8N_WEBHOOK_SECRET"),
        )

    return {
        "status": "initiated",
        "target_user_id": user_id,
        "target_username": target_username,
        "audit_hash": audit_hash,
        "webhook": webhook_res,
        "direct_plugin_dispatch": plugin_res,
    }


# 5. Audit Trail & Native PostgreSQL SHA-256 Chain Verification
@app.get("/api/v1/audit/trail")
def get_audit_trail(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, event_id::TEXT, asset_id::TEXT, actor_id::TEXT, actor_username,
                       action, entity_type, entity_id, payload, prev_hash, current_hash, created_at
                  FROM asset_audit_trail
                 ORDER BY id DESC
                 LIMIT %s OFFSET %s
                """,
                (limit, offset),
            )
            items = cur.fetchall()
    return {"items": items, "count": len(items)}


@app.get("/api/v1/audit/verify")
def verify_audit_chain(_auth: AuthContext = Depends(get_auth_context)) -> dict[str, Any]:
    """Verify SHA-256 hash chain natively in PostgreSQL matching 02_audit_trail.sql."""
    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                WITH ordered AS (
                    SELECT
                        id,
                        prev_hash,
                        current_hash,
                        LAG(current_hash) OVER (ORDER BY id ASC) AS expected_prev_hash,
                        ENCODE(
                            DIGEST(
                                CONCAT_WS(
                                    '|',
                                    COALESCE(prev_hash, 'GENESIS'),
                                    COALESCE(event_id::TEXT, ''),
                                    COALESCE(asset_id::TEXT, ''),
                                    COALESCE(actor_id::TEXT, ''),
                                    COALESCE(actor_username, ''),
                                    COALESCE(action, ''),
                                    COALESCE(entity_type, ''),
                                    COALESCE(entity_id, ''),
                                    COALESCE(payload::TEXT, '{}'),
                                    COALESCE(TO_CHAR(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), '')
                                ),
                                'sha256'
                            ),
                            'hex'
                        ) AS expected_hash
                    FROM asset_audit_trail
                )
                SELECT
                    id,
                    current_hash,
                    (prev_hash = COALESCE(expected_prev_hash, 'GENESIS') AND current_hash = expected_hash) AS is_valid
                FROM ordered
                ORDER BY id ASC
                """
            )
            rows = cur.fetchall()

    broken_ids = [r["id"] for r in rows if not r["is_valid"]]
    last_hash = rows[-1]["current_hash"] if rows else None
    return {
        "valid": len(broken_ids) == 0,
        "total_records": len(rows),
        "broken_ids": broken_ids,
        "last_hash": last_hash,
    }


# 6. FinOps Status & Recommendations (Graceful Offline Fallback)
def _probe_finops_plugin() -> bool:
    try:
        resp = httpx.get(f"{PLUGIN_FINOPS_URL}/health", timeout=2.0)
        return resp.is_success
    except Exception:
        return False


def _get_finops_payload(auth: AuthContext, status_filter: Optional[str] = None) -> dict[str, Any]:
    online = _probe_finops_plugin()
    if not online:
        return {"online": False, "total_savings_usd": 0, "items": []}

    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            query = """
                SELECT fr.id::TEXT, fr.asset_id::TEXT, a.asset_tag, a.name AS asset_name, a.asset_type,
                       fr.recommendation_type,
                       COALESCE(fr.current_monthly_cost, 0)::FLOAT AS current_monthly_cost,
                       COALESCE(fr.estimated_monthly_savings, 0)::FLOAT AS estimated_monthly_savings,
                       COALESCE(UPPER(NULLIF(TRIM(a.currency), '')), 'USD') AS currency,
                       fr.confidence_score::FLOAT,
                       fr.rationale, fr.ai_model, fr.status, fr.created_at, fr.resolved_at,
                       COALESCE(fr.resolved_at, fr.created_at) AS updated_at
                  FROM finops_recommendations fr
                  LEFT JOIN assets a ON a.id = fr.asset_id
                 WHERE TRUE
            """
            params: list[Any] = []
            if status_filter:
                query += " AND UPPER(fr.status) = %s"
                params.append(status_filter.strip().upper())
            query += " ORDER BY fr.created_at DESC"
            cur.execute(query, params)
            items = cur.fetchall()
    estimated_savings = round(
        sum(float(i["estimated_monthly_savings"] or 0) for i in items if (i.get("status") or "").upper() == "OPEN"),
        2,
    )
    realized_savings = round(
        sum(float(i["estimated_monthly_savings"] or 0) for i in items if (i.get("status") or "").upper() == "EXECUTED"),
        2,
    )
    return {
        "online": True,
        "total_savings_usd": estimated_savings,
        "estimated_savings_usd": estimated_savings,
        "realized_savings_usd": realized_savings,
        "items": items,
    }


@app.get("/api/v1/finops/status")
def get_finops_status(auth: AuthContext = Depends(get_auth_context)) -> dict[str, Any]:
    return _get_finops_payload(auth)


@app.get("/api/v1/finops/recommendations")
def get_finops_recommendations(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    return _get_finops_payload(auth, status_filter=status_filter)


@app.get("/api/v1/finops/recommendations/export")
def export_finops_recommendations(auth: AuthContext = Depends(get_auth_context)) -> Response:
    """Download every OPEN recommendation visible to this role. Closed rows are excluded."""
    if auth.role not in ("FinOps", "IT_Admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only FinOps or IT_Admin can export recommendations",
        )
    with psycopg.connect(get_pg_dsn(), row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)
            cur.execute(
                """
                SELECT fr.recommendation_type, fr.status, fr.rationale, fr.created_at,
                       COALESCE(fr.current_monthly_cost, 0)::FLOAT AS current_monthly_cost,
                       COALESCE(fr.estimated_monthly_savings, 0)::FLOAT AS estimated_monthly_savings,
                       COALESCE(UPPER(NULLIF(TRIM(a.currency), '')), 'USD') AS currency,
                       a.asset_tag,
                       a.specs->>'provider' AS provider,
                       d.name AS department_name
                  FROM finops_recommendations fr
                  LEFT JOIN assets a ON a.id = fr.asset_id
                  LEFT JOIN departments d ON d.id = a.department_id
                 WHERE UPPER(fr.status) = 'OPEN'
                 ORDER BY fr.created_at DESC
                """
            )
            items = cur.fetchall()
    body = build_finops_csv(items)
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{export_filename()}"'},
    )


@app.get("/api/v1/analytics/costs/summary")
def get_analytics_costs_summary(auth: AuthContext = Depends(get_auth_context)) -> dict[str, Any]:
    return fetch_analytics_cost_summary(auth)


@app.get("/api/v1/analytics/metabase/embed")
def get_metabase_embed(
    dashboard_id: Optional[int] = Query(default=None, ge=1),
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    return build_metabase_embed_response(auth, dashboard_id=dashboard_id)


@app.post("/api/v1/finops/scan")
def scan_finops(auth: AuthContext = Depends(get_auth_context)) -> Any:
    if auth.role not in ("FinOps", "IT_Admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only FinOps or IT_Admin can trigger FinOps AI scan",
        )
    finops_token = _get_service_secret("FINOPS_INTERNAL_TOKEN")
    try:
        resp = httpx.post(
            f"{PLUGIN_FINOPS_URL}/analyze",
            headers={"X-Service-Token": finops_token},
            timeout=180.0,
        )
        if not resp.is_success:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"online": False, "detail": "FinOps AI plugin is offline"},
            )
        return {"online": True, **resp.json()}
    except Exception:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"online": False, "detail": "FinOps AI plugin is offline"},
        )


# 7. FinOps Execute Recommendation (Saga / Reconciliation — P1-3)
@app.post("/api/v1/finops/execute/{rec_id}")
def execute_finops_recommendation(
    rec_id: str,
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    if auth.role not in ("FinOps", "IT_Admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only FinOps or IT_Admin can execute FinOps recommendations",
        )
    rec_uuid = _as_uuid_or_none(rec_id)
    if not rec_uuid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid rec_id UUID")

    with psycopg.connect(get_pg_dsn(), autocommit=False, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)

            cur.execute(
                """
                SELECT id::TEXT, asset_id::TEXT, recommendation_type, estimated_monthly_savings::FLOAT, status
                  FROM finops_recommendations
                 WHERE id = %s::UUID
                   FOR UPDATE
                """,
                (rec_uuid,),
            )
            rec_row = cur.fetchone()
            if not rec_row:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="FinOps recommendation not found",
                )
            if rec_row["status"] == "EXECUTED":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Recommendation {rec_id} is already EXECUTED",
                )

            asset_id = rec_row["asset_id"]
            asset_row: Optional[dict[str, Any]] = None
            container_id: Optional[str] = None
            asset_type: Optional[str] = None
            if asset_id:
                cur.execute(
                    """
                    SELECT id::TEXT, asset_tag, asset_type, status, serial_or_external_id, specs
                      FROM assets
                     WHERE id = %s::UUID
                       FOR UPDATE
                    """,
                    (asset_id,),
                )
                asset_row = cur.fetchone()
                if asset_row:
                    asset_type = asset_row.get("asset_type")
                    specs = asset_row.get("specs") or {}
                    if isinstance(specs, dict):
                        container_id = specs.get("container_id") or None
                    if not container_id and asset_type == "SANDBOX_CONTAINER":
                        container_id = asset_row.get("serial_or_external_id") or None

            # Phase 2 (Saga): If this is a real Docker sandbox, verify container removal
            # via plugin-infra-provisioner BEFORE committing EXECUTED/REVOKED in PostgreSQL.
            is_docker_sandbox = bool(container_id) or asset_type == "SANDBOX_CONTAINER"
            remediation_mode = "SIMULATED_CLOUD_ASSET"
            infra_verified = False
            reclaim_status = "not_applicable"

            if is_docker_sandbox and asset_id:
                try:
                    reclaim_res = _reclaim_docker_sandbox(
                        asset_id=asset_id,
                        container_id=container_id,
                        reason=f"FinOps recommendation {rec_id} ({rec_row['recommendation_type']})",
                    )
                    remediation_mode = "DOCKER_CONTAINER_TERMINATED"
                    infra_verified = True
                    reclaim_status = str(reclaim_res.get("status", "reclaimed"))
                except Exception as exc:
                    # Saga reconciliation: keep recommendation OPEN & asset unchanged; record failed audit.
                    logger.error(
                        "FinOps Execute Saga failed for rec=%s asset=%s container=%s: %s",
                        rec_id,
                        asset_id,
                        container_id,
                        exc,
                    )
                    cur.execute(
                        """
                        INSERT INTO asset_audit_trail (
                            asset_id, actor_id, actor_username, action, entity_type, entity_id, payload
                        )
                        VALUES (%s::UUID, %s::UUID, %s, %s, %s, %s, %s::JSONB)
                        """,
                        (
                            asset_id,
                            auth.user_id,
                            auth.username,
                            "FINOPS_EXECUTE_FAILED",
                            "finops_recommendation",
                            rec_id,
                            psycopg.types.json.Jsonb(
                                {
                                    "recommendation_id": rec_id,
                                    "asset_id": asset_id,
                                    "container_id": container_id,
                                    "error": str(exc),
                                }
                            ),
                        ),
                    )
                    conn.commit()
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=(
                            "Infrastructure reclaim failed before DB state transition; "
                            "recommendation remains OPEN and can be safely retried."
                        ),
                    ) from exc
            elif asset_type == "SAAS_LICENSE":
                remediation_mode = "SAAS_LICENSE_REVOKED"
                infra_verified = False
                reclaim_status = "ledger_only"

            # Phase 3: Commit DB state transition only after infra step is verified (or N/A)
            cur.execute(
                """
                UPDATE finops_recommendations
                   SET status = 'EXECUTED',
                       resolved_at = NOW()
                 WHERE id = %s::UUID
                """,
                (rec_uuid,),
            )

            if asset_id:
                cur.execute(
                    """
                    UPDATE assets
                       SET status = 'REVOKED',
                           updated_at = NOW()
                     WHERE id = %s::UUID
                    """,
                    (asset_id,),
                )

            cur.execute(
                """
                INSERT INTO asset_audit_trail (
                    asset_id, actor_id, actor_username, action, entity_type, entity_id, payload
                )
                VALUES (%s::UUID, %s::UUID, %s, %s, %s, %s, %s::JSONB)
                RETURNING current_hash
                """,
                (
                    asset_id,
                    auth.user_id,
                    auth.username,
                    "FINOPS_RECOMMENDATION_EXECUTED",
                    "finops_recommendation",
                    rec_id,
                    psycopg.types.json.Jsonb(
                        {
                            "recommendation_id": rec_id,
                            "recommendation_type": rec_row["recommendation_type"],
                            "estimated_monthly_savings": rec_row["estimated_monthly_savings"],
                            "remediation_mode": remediation_mode,
                            "infra_verified": infra_verified,
                            "container_id": container_id,
                            "reclaim_status": reclaim_status,
                        }
                    ),
                ),
            )
            audit_hash = cur.fetchone()["current_hash"]
        conn.commit()

    return {
        "recommendation_id": rec_id,
        "status": "EXECUTED",
        "asset_id": asset_id,
        "asset_status": "REVOKED" if asset_id else None,
        "remediation_mode": remediation_mode,
        "infra_verified": infra_verified,
        "container_id": container_id,
        "reclaim_status": reclaim_status,
        "audit_hash": audit_hash,
    }


# ---------------------------------------------------------------------------
# Internal Service-to-Service Endpoints (X-Internal-Token only)
# ---------------------------------------------------------------------------


@app.post("/api/v1/internal/requests/{request_id}/decision")
def internal_decide_request(
    request_id: str,
    body: InternalRequestDecisionBody,
    _token: str = Depends(verify_internal_token),
) -> dict[str, Any]:
    """Internal decision endpoint for n8n/Telegram callbacks authenticated via X-Internal-Token."""
    actor_username = body.approver_username or "n8n-chat-approver"
    approver_id: Optional[str] = None
    if body.approver_username:
        with psycopg.connect(get_pg_dsn(), connect_timeout=5) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id::TEXT FROM users WHERE username = %s LIMIT 1",
                    (body.approver_username,),
                )
                row = cur.fetchone()
                if row:
                    approver_id = row[0]

    return _process_request_decision(
        request_id=request_id,
        action=body.action,
        comment=body.comment or "",
        rls_role="System",
        rls_department_id="",
        actor_id=approver_id,
        actor_username=actor_username,
    )


@app.post("/api/v1/internal/users/{user_id}/orphan-assets")
def orphan_user_assets(
    user_id: str,
    body: Optional[OrphanAssetsRequest] = Body(default=None),
    _token: str = Depends(verify_iam_internal_token),
) -> dict[str, Any]:
    """Transition all assets assigned to user_id to ORPHANED and record audit trail."""
    req = body or OrphanAssetsRequest()
    user_uuid = _as_uuid_or_none(user_id)

    with psycopg.connect(get_pg_dsn(), autocommit=False) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_role', 'System', true)")

            if user_uuid:
                cur.execute(
                    """
                    SELECT id, username
                      FROM users
                     WHERE id = %s::UUID OR keycloak_sub = %s OR username = %s
                     LIMIT 1
                    """,
                    (user_uuid, user_id, req.username or user_id),
                )
            else:
                cur.execute(
                    """
                    SELECT id, username
                      FROM users
                     WHERE keycloak_sub = %s OR username = %s
                     LIMIT 1
                    """,
                    (user_id, req.username or user_id),
                )

            user_row = cur.fetchone()
            db_user_id = user_row[0] if user_row else None
            resolved_username = user_row[1] if user_row else (req.username or user_id)

            orphaned_ids: list[str] = []
            if db_user_id:
                cur.execute(
                    "UPDATE users SET is_active = FALSE, updated_at = NOW() WHERE id = %s",
                    (db_user_id,),
                )
                cur.execute(
                    """
                    UPDATE assets
                       SET status = 'ORPHANED',
                           updated_at = NOW()
                     WHERE assigned_to = %s
                       AND status <> 'ORPHANED'
                    RETURNING id::TEXT
                    """,
                    (db_user_id,),
                )
                orphaned_ids = [r[0] for r in cur.fetchall()]

            actor_username = req.actor_id or "plugin-iam-lifecycle"
            actor_uuid: Optional[str] = None
            candidate_actor_uuid = _as_uuid_or_none(req.actor_id)
            if candidate_actor_uuid:
                cur.execute(
                    "SELECT id::TEXT FROM users WHERE id = %s::UUID LIMIT 1",
                    (candidate_actor_uuid,),
                )
                actor_row = cur.fetchone()
                if actor_row:
                    actor_uuid = actor_row[0]
            elif req.actor_id:
                cur.execute(
                    "SELECT id::TEXT FROM users WHERE username = %s LIMIT 1",
                    (req.actor_id,),
                )
                actor_row = cur.fetchone()
                if actor_row:
                    actor_uuid = actor_row[0]

            cur.execute(
                """
                INSERT INTO asset_audit_trail (
                    actor_id, actor_username, action, entity_type, entity_id, payload
                )
                VALUES (%s::UUID, %s, %s, %s, %s, %s::JSONB)
                RETURNING current_hash
                """,
                (
                    actor_uuid,
                    actor_username,
                    "IAM_OFFBOARD_ORPHANED",
                    "user",
                    user_id,
                    psycopg.types.json.Jsonb(
                        {
                            "user_id": user_id,
                            "username": resolved_username,
                            "reason": req.reason,
                            "updated_count": len(orphaned_ids),
                            "orphaned_asset_ids": orphaned_ids,
                        }
                    ),
                ),
            )
            audit_hash = cur.fetchone()[0]
        conn.commit()

    return {
        "status": "ok",
        "user_id": user_id,
        "db_user_id": str(db_user_id) if db_user_id else None,
        "updated_count": len(orphaned_ids),
        "orphaned_asset_ids": orphaned_ids,
        "audit_hash": audit_hash,
    }


@app.patch("/api/v1/internal/assets/{asset_id}/provisioned")
def mark_asset_provisioned(
    asset_id: str,
    body: ProvisionedAssetRequest,
    _token: str = Depends(verify_provisioner_internal_token),
) -> dict[str, Any]:
    """Update asset to PROVISIONED, persist container_id, and record audit trail."""
    asset_uuid = _as_uuid_or_none(asset_id)
    req_uuid = _as_uuid_or_none(body.request_id)

    with psycopg.connect(get_pg_dsn(), autocommit=False) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_role', 'System', true)")

            asset_updated = False
            if asset_uuid:
                cur.execute(
                    """
                    UPDATE assets
                       SET status = 'PROVISIONED',
                           serial_or_external_id = %s,
                           specs = COALESCE(specs, '{}'::jsonb) || %s::jsonb,
                           updated_at = NOW()
                     WHERE id = %s::UUID
                    RETURNING id::TEXT
                    """,
                    (
                        body.container_id,
                        psycopg.types.json.Jsonb(
                            {
                                "container_id": body.container_id,
                                "expires_at": body.expires_at,
                                "request_id": body.request_id,
                            }
                        ),
                        asset_uuid,
                    ),
                )
                asset_updated = cur.fetchone() is not None

            if req_uuid:
                cur.execute(
                    """
                    UPDATE asset_requests
                       SET status = 'PROVISIONED',
                           updated_at = NOW()
                     WHERE id = %s::UUID
                    """,
                    (req_uuid,),
                )

            cur.execute(
                """
                INSERT INTO asset_audit_trail (
                    asset_id, actor_username, action, entity_type, entity_id, payload
                )
                VALUES (%s::UUID, %s, %s, %s, %s, %s::JSONB)
                RETURNING current_hash
                """,
                (
                    asset_uuid if asset_updated else None,
                    "plugin-infra-provisioner",
                    "SANDBOX_PROVISIONED",
                    "asset",
                    asset_id,
                    psycopg.types.json.Jsonb(
                        {
                            "asset_id": asset_id,
                            "container_id": body.container_id,
                            "expires_at": body.expires_at,
                            "request_id": body.request_id,
                            "asset_updated": asset_updated,
                        }
                    ),
                ),
            )
            audit_hash = cur.fetchone()[0]
        conn.commit()

    return {
        "status": "ok",
        "asset_id": asset_id,
        "asset_status": "PROVISIONED",
        "container_id": body.container_id,
        "asset_updated": asset_updated,
        "audit_hash": audit_hash,
    }


@app.patch("/api/v1/internal/assets/{asset_id}/revoked")
def mark_asset_revoked(
    asset_id: str,
    body: RevokedAssetRequest,
    _token: str = Depends(verify_provisioner_internal_token),
) -> dict[str, Any]:
    """Update asset to REVOKED after sandbox TTL expiration and record audit trail."""
    asset_uuid = _as_uuid_or_none(asset_id)

    with psycopg.connect(get_pg_dsn(), autocommit=False) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_role', 'System', true)")

            asset_updated = False
            matched_asset_uuid: Optional[str] = None
            if asset_uuid:
                cur.execute(
                    """
                    UPDATE assets
                       SET status = 'REVOKED',
                           specs = COALESCE(specs, '{}'::jsonb) || %s::jsonb,
                           updated_at = NOW()
                     WHERE id = %s::UUID
                    RETURNING id::TEXT
                    """,
                    (
                        psycopg.types.json.Jsonb(
                            {
                                "revoked_container_id": body.container_id,
                                "revoked_reason": body.reason,
                            }
                        ),
                        asset_uuid,
                    ),
                )
                row = cur.fetchone()
                if row:
                    asset_updated = True
                    matched_asset_uuid = row[0]
            else:
                cur.execute(
                    """
                    UPDATE assets
                       SET status = 'REVOKED',
                           specs = COALESCE(specs, '{}'::jsonb) || %s::jsonb,
                           updated_at = NOW()
                     WHERE serial_or_external_id = %s
                    RETURNING id::TEXT
                    """,
                    (
                        psycopg.types.json.Jsonb(
                            {
                                "revoked_container_id": body.container_id,
                                "revoked_reason": body.reason,
                            }
                        ),
                        body.container_id,
                    ),
                )
                row = cur.fetchone()
                if row:
                    asset_updated = True
                    matched_asset_uuid = row[0]

            cur.execute(
                """
                INSERT INTO asset_audit_trail (
                    asset_id, actor_username, action, entity_type, entity_id, payload
                )
                VALUES (%s::UUID, %s, %s, %s, %s, %s::JSONB)
                RETURNING current_hash
                """,
                (
                    matched_asset_uuid,
                    "plugin-infra-provisioner",
                    "SANDBOX_REVOKED",
                    "asset",
                    asset_id,
                    psycopg.types.json.Jsonb(
                        {
                            "asset_id": asset_id,
                            "container_id": body.container_id,
                            "reason": body.reason,
                            "asset_updated": asset_updated,
                        }
                    ),
                ),
            )
            audit_hash = cur.fetchone()[0]
        conn.commit()

    return {
        "status": "ok",
        "asset_id": asset_id,
        "asset_status": "REVOKED",
        "container_id": body.container_id,
        "asset_updated": asset_updated,
        "audit_hash": audit_hash,
    }
