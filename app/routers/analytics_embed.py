# SPDX-License-Identifier: Apache-2.0
"""Metabase signed (static/guest) embedding: GET /api/v1/analytics/embedded-url.

The backend signs a short-lived HS256 JWT with the Metabase embedding secret so the
frontend can render the dashboard in an <iframe> without ever seeing the secret.

Security model
- Caller identity comes from the existing Keycloak dependency (`get_auth_context`).
- The dashboard is fixed by server configuration; clients cannot pick another one.
- Department scope is derived from the authenticated user, never trusted from the client:
  a Lead always gets a locked `[own_department]` filter; global roles (FinOps, IT_Admin)
  may narrow to one department or see all (`[]` turns a locked filter off in Metabase).
- Staff has no access to company-wide BI (same rule as the legacy embed endpoint).

The legacy endpoint `/api/v1/analytics/metabase/embed` is left untouched.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Optional
from uuid import UUID

import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel

from app.auth import AuthContext, get_auth_context

logger = logging.getLogger("itasset-backend.analytics_embed")

router = APIRouter(prefix="/api/v1/analytics", tags=["analytics"])

EMBED_TTL_SECONDS = 600
EMBED_ALGORITHM = "HS256"
EMBED_ALLOWED_ROLES = ("FinOps", "IT_Admin", "Lead")
GLOBAL_SCOPE_ROLES = ("FinOps", "IT_Admin")
IFRAME_FRAGMENT = "#bordered=false&titled=true"


class EmbeddedUrlResponse(BaseModel):
    iframe_url: str
    expires_in: int
    dashboard_id: int | str


def _config_error() -> HTTPException:
    # Deliberately generic: never echo which secret/value is missing or its content.
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Metabase signed embedding is not configured on backend",
    )


def _load_config() -> tuple[str, str, int | str, str]:
    """Return (public_site_url, secret, dashboard_id, department_param) or raise 503."""
    # Browser-facing URL. METABASE_SITE_URL is often the in-cluster address (http://metabase:3000),
    # which an end-user browser cannot open, so a separate public URL takes precedence.
    site_url = (
        os.getenv("METABASE_PUBLIC_URL", "").strip() or os.getenv("METABASE_SITE_URL", "").strip()
    ).rstrip("/")
    secret = os.getenv("METABASE_EMBEDDING_SECRET", "").strip()
    dashboard_raw = os.getenv("METABASE_DEFAULT_DASHBOARD_ID", "").strip()
    department_param = os.getenv("METABASE_DEPARTMENT_PARAM", "").strip()

    if not site_url or not site_url.startswith(("http://", "https://")):
        logger.error("Metabase embedding misconfigured: public site URL missing or invalid")
        raise _config_error()
    if not secret or secret.lower().startswith("changeme"):
        logger.error("Metabase embedding misconfigured: embedding secret missing or placeholder")
        raise _config_error()
    if not dashboard_raw:
        logger.error("Metabase embedding misconfigured: dashboard id missing")
        raise _config_error()

    dashboard_id: int | str
    if dashboard_raw.isdigit():
        dashboard_id = int(dashboard_raw)
        if dashboard_id <= 0:
            logger.error("Metabase embedding misconfigured: dashboard id must be positive")
            raise _config_error()
    else:
        # Metabase also accepts entity ids (21-char NanoID) as the resource id.
        dashboard_id = dashboard_raw
    return site_url, secret, dashboard_id, department_param


def _resolve_params(
    auth: AuthContext,
    requested_department: Optional[UUID],
    department_param: str,
) -> dict[str, Any]:
    """Build locked params from the authenticated user; reject attempts to widen scope."""
    if auth.role == "Lead":
        if not department_param:
            # Without a department filter on the dashboard a Lead would see company-wide data.
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Dashboard is not department-scoped; Lead access is not permitted",
            )
        if not auth.department_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Lead account has no department assigned",
            )
        if requested_department is not None and str(requested_department) != auth.department_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Lead can only view analytics of their own department",
            )
        return {department_param: [auth.department_id]}

    # Global roles (FinOps, IT_Admin)
    if requested_department is not None:
        if not department_param:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Dashboard does not support department filtering",
            )
        return {department_param: [str(requested_department)]}
    return {department_param: []} if department_param else {}


@router.get("/embedded-url", response_model=EmbeddedUrlResponse)
def get_embedded_url(
    department_id: Optional[UUID] = Query(
        default=None,
        description="Optional department filter. Lead: must equal own department. FinOps/IT_Admin: any.",
    ),
    auth: AuthContext = Depends(get_auth_context),
) -> EmbeddedUrlResponse:
    """Return a signed Metabase dashboard iframe URL valid for 600 seconds."""
    if auth.role not in EMBED_ALLOWED_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only FinOps, IT_Admin, or Lead can view the analytics dashboard",
        )

    site_url, secret, dashboard_id, department_param = _load_config()
    params = _resolve_params(auth, department_id, department_param)

    payload = {
        "resource": {"dashboard": dashboard_id},
        "params": params,
        "exp": int(time.time()) + EMBED_TTL_SECONDS,
    }
    token = jwt.encode(payload, secret, algorithm=EMBED_ALGORITHM)
    return EmbeddedUrlResponse(
        iframe_url=f"{site_url}/embed/dashboard/{token}{IFRAME_FRAGMENT}",
        expires_in=EMBED_TTL_SECONDS,
        dashboard_id=dashboard_id,
    )
