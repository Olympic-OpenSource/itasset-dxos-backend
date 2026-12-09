# SPDX-License-Identifier: Apache-2.0

import hmac
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("plugin-iam-lifecycle")

KEYCLOAK_URL = os.getenv("KEYCLOAK_URL", "http://keycloak:8080").rstrip("/")
KEYCLOAK_REALM = os.getenv("KEYCLOAK_REALM", "itasset-core")
KEYCLOAK_CLIENT_ID = os.getenv("KEYCLOAK_CLIENT_ID", "backend-service")
KEYCLOAK_CLIENT_SECRET = os.getenv("KEYCLOAK_CLIENT_SECRET", "changeme_keycloak_client_secret")
KEYCLOAK_ADMIN_USER = os.getenv("KEYCLOAK_ADMIN_USER", "admin")
KEYCLOAK_ADMIN_PASSWORD = os.getenv("KEYCLOAK_ADMIN_PASSWORD", "changeme_keycloak_admin_password")
KEYCLOAK_AUTH_MODE = os.getenv("KEYCLOAK_AUTH_MODE", "client_credentials")

BACKEND_BASE_URL = os.getenv("BACKEND_BASE_URL", "http://itasset-backend:8000").rstrip("/")
INTERNAL_API_TOKEN = os.getenv("INTERNAL_API_TOKEN", "changeme_internal_api_token")
IAM_INTERNAL_TOKEN = os.getenv("IAM_INTERNAL_TOKEN", "").strip() or INTERNAL_API_TOKEN
N8N_ALERT_WEBHOOK_URL = os.getenv("N8N_ALERT_WEBHOOK_URL", "").strip()
N8N_WEBHOOK_SECRET = os.getenv("N8N_WEBHOOK_SECRET", "")
IAM_WEBHOOK_SECRET = os.getenv("IAM_WEBHOOK_SECRET", "").strip() or N8N_WEBHOOK_SECRET
APP_ENV = os.getenv("APP_ENV", "development").strip().lower()

_PROCESSED_EVENTS: dict[str, float] = {}
_EVENT_TTL_SECONDS = 3600


def _expected_iam_secret() -> str:
    return os.getenv("IAM_WEBHOOK_SECRET", "").strip() or IAM_WEBHOOK_SECRET


def verify_iam_webhook_token(
    x_webhook_secret: Optional[str] = Header(default=None, alias="X-DXOS-Webhook-Secret"),
    x_service_token: Optional[str] = Header(default=None, alias="X-Service-Token"),
) -> str:
    """Require a valid service-scoped secret for HR offboarding webhooks."""
    expected = _expected_iam_secret()
    if not expected or (APP_ENV == "production" and expected.lower().startswith("changeme")):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="IAM webhook authentication secret is not configured",
        )
    provided = (x_webhook_secret or x_service_token or "").strip()
    if not provided:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-DXOS-Webhook-Secret or X-Service-Token header",
        )
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid IAM webhook credential",
        )
    return provided


def _record_event_once(event_id: str) -> bool:
    """Return True if event_id is new; False if replayed within TTL window."""
    now = time.monotonic()
    expired = [eid for eid, ts in _PROCESSED_EVENTS.items() if now - ts > _EVENT_TTL_SECONDS]
    for eid in expired:
        _PROCESSED_EVENTS.pop(eid, None)
    if event_id in _PROCESSED_EVENTS:
        return False
    _PROCESSED_EVENTS[event_id] = now
    return True

app = FastAPI(
    title="ITAsset DX-OS IAM Lifecycle Plugin",
    version="0.1.0",
    description="Event-driven HR offboarding kill-switch for Keycloak & IT assets.",
)


class OffboardPayload(BaseModel):
    user_id: Optional[str] = None
    username: str
    reason: str = "HR offboarding"


class HrOffboardEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_type: str = "hr.employee.offboarded"
    tenant_id: str = "default"
    actor_id: Optional[str] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    payload: OffboardPayload


async def _get_keycloak_admin_token(client: httpx.AsyncClient) -> str:
    """Obtain an admin/service-account bearer token from Keycloak."""
    if KEYCLOAK_AUTH_MODE == "master_admin":
        token_url = f"{KEYCLOAK_URL}/realms/master/protocol/openid-connect/token"
        data = {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": KEYCLOAK_ADMIN_USER,
            "password": KEYCLOAK_ADMIN_PASSWORD,
        }
    else:
        token_url = f"{KEYCLOAK_URL}/realms/{KEYCLOAK_REALM}/protocol/openid-connect/token"
        data = {
            "grant_type": "client_credentials",
            "client_id": KEYCLOAK_CLIENT_ID,
            "client_secret": KEYCLOAK_CLIENT_SECRET,
        }

    resp = await client.post(token_url, data=data)
    if resp.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to obtain Keycloak token ({resp.status_code}): {resp.text}",
        )
    token = resp.json().get("access_token")
    if not token:
        raise HTTPException(status_code=502, detail="Keycloak token response missing access_token")
    return token


async def _resolve_keycloak_user_id(
    client: httpx.AsyncClient,
    headers: dict[str, str],
    user_id: Optional[str],
    username: str,
) -> str:
    """Look up real Keycloak UUID via exact username query before Admin mutations."""
    users_base = f"{KEYCLOAK_URL}/admin/realms/{KEYCLOAK_REALM}/users"
    search = await client.get(
        users_base,
        params={"username": username, "exact": "true"},
        headers=headers,
    )
    if search.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"Keycloak user lookup failed ({search.status_code}): {search.text}",
        )
    matches = search.json()
    if matches:
        return matches[0]["id"]

    if user_id:
        probe = await client.get(f"{users_base}/{user_id}", headers=headers)
        if probe.status_code == 200:
            return user_id

    raise HTTPException(
        status_code=404,
        detail=f"Keycloak user '{username}' (id={user_id}) not found in realm '{KEYCLOAK_REALM}'",
    )


async def _disable_and_logout_keycloak_user(event: HrOffboardEvent) -> dict[str, Any]:
    """Disable the user account and terminate all active Keycloak sessions."""
    async with httpx.AsyncClient(timeout=10.0) as client:
        token = await _get_keycloak_admin_token(client)
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        kc_user_id = await _resolve_keycloak_user_id(
            client, headers, event.payload.user_id, event.payload.username
        )

        user_url = f"{KEYCLOAK_URL}/admin/realms/{KEYCLOAK_REALM}/users/{kc_user_id}"
        disable_resp = await client.put(user_url, headers=headers, json={"enabled": False})
        if disable_resp.status_code not in (200, 204):
            raise HTTPException(
                status_code=502,
                detail=f"Keycloak disable user failed ({disable_resp.status_code}): {disable_resp.text}",
            )

        logout_resp = await client.post(f"{user_url}/logout", headers=headers)
        if logout_resp.status_code not in (200, 204):
            raise HTTPException(
                status_code=502,
                detail=f"Keycloak session logout failed ({logout_resp.status_code}): {logout_resp.text}",
            )

    return {"keycloak_user_id": kc_user_id, "enabled": False, "sessions_revoked": True}


async def _mark_assets_orphaned_via_backend(
    event: HrOffboardEvent, kc_user_id: str
) -> dict[str, Any]:
    """Call backend internal API with X-Internal-Token to orphan assets and write audit log."""
    target_user_id = event.payload.user_id or kc_user_id
    url = f"{BACKEND_BASE_URL}/api/v1/internal/users/{target_user_id}/orphan-assets"
    headers = {
        "Content-Type": "application/json",
        "X-Internal-Token": IAM_INTERNAL_TOKEN,
    }
    body = {
        "username": event.payload.username,
        "reason": event.payload.reason,
        "actor_id": event.actor_id or "plugin-iam-lifecycle",
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(url, json=body, headers=headers)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Backend internal API unreachable at {url}: {exc}",
        ) from exc

    if not resp.is_success:
        raise HTTPException(
            status_code=502,
            detail=f"Backend internal orphan-assets failed ({resp.status_code}): {resp.text}",
        )
    return resp.json()


async def _send_n8n_alert(
    event: HrOffboardEvent, kc_user_id: str, orphan_result: dict[str, Any]
) -> dict[str, Any]:
    """Send offboarding alert to n8n webhook with safe fallback if unconfigured."""
    if not N8N_ALERT_WEBHOOK_URL:
        logger.info("N8N_ALERT_WEBHOOK_URL not configured; skipping alert dispatch.")
        return {"status": "skipped", "reason": "N8N_ALERT_WEBHOOK_URL not set"}

    headers = {"Content-Type": "application/json"}
    if N8N_WEBHOOK_SECRET:
        headers["X-DXOS-Webhook-Secret"] = N8N_WEBHOOK_SECRET

    body = {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "severity": "high",
        "username": event.payload.username,
        "keycloak_user_id": kc_user_id,
        "reason": event.payload.reason,
        "orphan_result": orphan_result,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(N8N_ALERT_WEBHOOK_URL, json=body, headers=headers)
            return {
                "status": "sent" if resp.is_success else "failed",
                "http_status": resp.status_code,
            }
    except Exception as exc:
        logger.warning("Failed to dispatch n8n alert: %s", exc)
        return {"status": "failed", "error": str(exc)}


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "plugin-iam-lifecycle"}


@app.post("/webhooks/hr-offboard")
async def handle_hr_offboard(
    event: HrOffboardEvent,
    _auth: str = Depends(verify_iam_webhook_token),
) -> dict[str, Any]:
    if not _record_event_once(event.event_id):
        return {
            "status": "already_processed",
            "event_id": event.event_id,
            "idempotent_replay": True,
        }
    kc_result = await _disable_and_logout_keycloak_user(event)
    orphan_result = await _mark_assets_orphaned_via_backend(event, kc_result["keycloak_user_id"])
    alert_result = await _send_n8n_alert(event, kc_result["keycloak_user_id"], orphan_result)

    return {
        "status": "completed",
        "event_id": event.event_id,
        "keycloak": kc_result,
        "assets": orphan_result,
        "alert": alert_result,
    }
