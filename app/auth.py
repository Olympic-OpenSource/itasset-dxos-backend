# SPDX-License-Identifier: Apache-2.0

import base64
import json
import os
import time
from dataclasses import dataclass
from typing import Optional

import psycopg
from fastapi import Header, HTTPException, status

ALLOWED_ROLES = ("IT_Admin", "FinOps", "Lead", "Staff")

POSTGRES_HOST = os.getenv("POSTGRES_HOST", "postgres")
POSTGRES_PORT = os.getenv("POSTGRES_PORT", "5432")
POSTGRES_DB = os.getenv("POSTGRES_DB", "itasset_dxos")
POSTGRES_APP_USER = os.getenv("POSTGRES_APP_USER") or os.getenv("POSTGRES_USER", "app_user")
POSTGRES_APP_PASSWORD = os.getenv("POSTGRES_APP_PASSWORD") or os.getenv(
    "POSTGRES_PASSWORD", "changeme_postgres_app_password"
)


def get_pg_dsn() -> str:
    return (
        f"host={POSTGRES_HOST} port={POSTGRES_PORT} dbname={POSTGRES_DB} "
        f"user={POSTGRES_APP_USER} password={POSTGRES_APP_PASSWORD}"
    )


@dataclass(frozen=True)
class AuthContext:
    user_id: Optional[str]
    keycloak_sub: str
    username: str
    role: str
    roles: tuple[str, ...]
    department_id: Optional[str]


def _b64url_decode_json(segment: str) -> dict:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.urlsafe_b64decode(segment + padding)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JWT segment is not a JSON object")
    return data


def decode_bearer_claims(authorization: Optional[str]) -> dict:
    """Decode JWT claims from Authorization: Bearer <token> header (verified upstream by APISIX)."""
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
        )
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Authorization header format; expected Bearer token",
        )

    token = parts[1].strip()
    segments = token.split(".")
    if len(segments) != 3:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed JWT token",
        )

    try:
        _b64url_decode_json(segments[0])
        claims = _b64url_decode_json(segments[1])
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid JWT encoding: {exc}",
        ) from exc

    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and exp < time.time():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT token has expired",
        )

    if not claims.get("sub") or not claims.get("preferred_username"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT missing required claims (sub, preferred_username)",
        )
    return claims


def extract_primary_role(claims: dict) -> tuple[str, tuple[str, ...]]:
    realm_roles = claims.get("realm_access", {}).get("roles", [])
    if not isinstance(realm_roles, list):
        realm_roles = []
    matched = tuple(r for r in ALLOWED_ROLES if r in realm_roles)
    if not matched:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User lacks a valid ITAsset DX-OS realm role",
        )
    return matched[0], matched


def apply_rls_context(cur: psycopg.Cursor, auth: AuthContext) -> None:
    """Bind session RLS GUCs inside the active PostgreSQL transaction."""
    cur.execute("SELECT set_config('app.current_role', %s, true)", (auth.role,))
    cur.execute(
        "SELECT set_config('app.current_department_id', %s, true)",
        (auth.department_id or "",),
    )


def get_auth_context(
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> AuthContext:
    """FastAPI dependency resolving JWT claims and PostgreSQL user/department context."""
    claims = decode_bearer_claims(authorization)
    sub = str(claims["sub"])
    username = str(claims["preferred_username"])
    primary_role, matched_roles = extract_primary_role(claims)

    db_user_id: Optional[str] = None
    db_department_id: Optional[str] = None
    with psycopg.connect(get_pg_dsn(), connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::TEXT, department_id::TEXT, is_active
                  FROM users
                 WHERE keycloak_sub = %s OR username = %s
                 ORDER BY CASE WHEN keycloak_sub = %s THEN 0 ELSE 1 END
                 LIMIT 1
                """,
                (sub, username, sub),
            )
            row = cur.fetchone()
            if row:
                db_user_id, db_department_id, is_active = row[0], row[1], row[2]
                if is_active is False:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="User account is deactivated or offboarded",
                    )

    return AuthContext(
        user_id=db_user_id,
        keycloak_sub=sub,
        username=username,
        role=primary_role,
        roles=matched_roles,
        department_id=db_department_id,
    )
