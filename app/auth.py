# SPDX-License-Identifier: Apache-2.0

import os
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Optional

import jwt
import psycopg
from fastapi import Header, HTTPException, status

ALLOWED_ROLES = ("IT_Admin", "FinOps", "Lead", "Staff")
ALLOWED_JWT_ALGORITHMS = ("RS256",)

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


def _get_jwks_url() -> str:
    explicit = os.getenv("KEYCLOAK_JWKS_URL", "").strip()
    if explicit:
        return explicit
    kc_url = os.getenv("KEYCLOAK_URL", "http://keycloak:8080").strip().rstrip("/")
    realm = os.getenv("KEYCLOAK_REALM", "itasset-core").strip()
    return f"{kc_url}/realms/{realm}/protocol/openid-connect/certs"


def _get_allowed_issuers() -> set[str]:
    explicit = os.getenv("KEYCLOAK_ALLOWED_ISSUERS", "").strip()
    if explicit:
        return {item.strip().rstrip("/") for item in explicit.split(",") if item.strip()}
    kc_url = os.getenv("KEYCLOAK_URL", "http://keycloak:8080").strip().rstrip("/")
    realm = os.getenv("KEYCLOAK_REALM", "itasset-core").strip()
    return {
        f"{kc_url}/realms/{realm}",
        f"http://localhost:8080/realms/{realm}",
        f"http://127.0.0.1:8080/realms/{realm}",
        f"https://auth.103.82.27.179.nip.io/realms/{realm}",
    }


@lru_cache(maxsize=4)
def _get_jwk_client(jwks_url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300, timeout=5)


def _get_signing_key(token: str) -> Any:
    """Resolve the RSA public key for the token's `kid` from Keycloak JWKS."""
    client = _get_jwk_client(_get_jwks_url())
    return client.get_signing_key_from_jwt(token).key


@dataclass(frozen=True)
class AuthContext:
    user_id: Optional[str]
    keycloak_sub: str
    username: str
    role: str
    roles: tuple[str, ...]
    department_id: Optional[str]


def decode_bearer_claims(authorization: Optional[str]) -> dict:
    """Verify RS256 JWT signature (JWKS), issuer, expiry and required claims independently."""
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
    if len(token.split(".")) != 3:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed JWT token",
        )

    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid JWT header: {exc}",
        ) from exc

    alg = str(header.get("alg") or "")
    if alg not in ALLOWED_JWT_ALGORITHMS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Unsupported JWT algorithm '{alg}'; RS256 is required",
        )

    try:
        signing_key = _get_signing_key(token)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unable to verify JWT signing key against JWKS",
        ) from exc

    expected_aud = os.getenv("KEYCLOAK_EXPECTED_AUDIENCE", "").strip()
    decode_options: dict[str, Any] = {
        "require": ["exp", "sub", "iss"],
        "verify_signature": True,
        "verify_exp": True,
        "verify_aud": bool(expected_aud),
    }
    decode_kwargs: dict[str, Any] = {
        "algorithms": list(ALLOWED_JWT_ALGORITHMS),
        "options": decode_options,
    }
    if expected_aud:
        decode_kwargs["audience"] = expected_aud

    try:
        claims = jwt.decode(token, signing_key, **decode_kwargs)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT token has expired",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid JWT signature or claims: {exc}",
        ) from exc

    issuer = str(claims.get("iss") or "").rstrip("/")
    if issuer not in _get_allowed_issuers():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT issuer is not trusted",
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
    """FastAPI dependency resolving verified JWT claims and PostgreSQL user/department context."""
    claims = decode_bearer_claims(authorization)
    sub = str(claims["sub"])
    username = str(claims["preferred_username"])
    primary_role, matched_roles = extract_primary_role(claims)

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
            if not row:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="User account is not registered in ITAsset DX-OS directory",
                )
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
