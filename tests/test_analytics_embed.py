# SPDX-License-Identifier: Apache-2.0
"""GET /api/v1/analytics/embedded-url — Metabase signed embedding (HS256 JWT, 600 s).

Authentication runs through the real `get_auth_context` dependency; only the PostgreSQL
user lookup is faked, so role and department checks are exercised for real.
"""

import time
from contextlib import contextmanager
from typing import Optional
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

_TEST_RSA_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_TEST_RSA_PUBLIC_KEY = _TEST_RSA_PRIVATE_KEY.public_key()

SECRET = "test-embedding-secret-0123456789abcdef0123456789abcdef"
SITE = "https://bi.example.test"
URL = "/api/v1/analytics/embedded-url"
DEPT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
DEPT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


def _bearer(role: Optional[str], username: str = "user01", exp_offset: int = 300) -> dict[str, str]:
    claims = {
        "sub": f"kc-{username}",
        "preferred_username": username,
        "iss": "http://keycloak:8080/realms/itasset-core",
        "exp": int(time.time()) + exp_offset,
        "realm_access": {"roles": [role] if role else ["offline_access"]},
    }
    token = jwt.encode(claims, _TEST_RSA_PRIVATE_KEY, algorithm="RS256", headers={"kid": "test-kid"})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(autouse=True)
def _mock_jwks_key(monkeypatch):
    monkeypatch.setattr("app.auth._get_signing_key", lambda _token: _TEST_RSA_PUBLIC_KEY)


@contextmanager
def _db_user(department_id: Optional[str]):
    """Fake only the users-table lookup inside get_auth_context."""
    cursor = MagicMock()
    cursor.fetchone.return_value = ("11111111-1111-4111-8111-111111111111", department_id, True)
    conn = MagicMock()
    conn.__enter__.return_value = conn
    conn.cursor.return_value.__enter__.return_value = cursor
    with patch("app.auth.psycopg.connect", return_value=conn):
        yield


@pytest.fixture
def metabase_env(monkeypatch):
    monkeypatch.setenv("METABASE_PUBLIC_URL", SITE)
    monkeypatch.setenv("METABASE_SITE_URL", "http://metabase:3000")
    monkeypatch.setenv("METABASE_EMBEDDING_SECRET", SECRET)
    monkeypatch.setenv("METABASE_DEFAULT_DASHBOARD_ID", "7")
    monkeypatch.setenv("METABASE_DEPARTMENT_PARAM", "department_id")


def _token_of(iframe_url: str) -> str:
    path = urlsplit(iframe_url).path
    assert path.startswith("/embed/dashboard/")
    return path.rsplit("/", 1)[-1]


# --- API contract & JWT -----------------------------------------------------------------


def test_contract_and_signed_jwt(metabase_env):
    with _db_user(DEPT_A):
        before = int(time.time())
        resp = client.get(URL, headers=_bearer("FinOps"))
    assert resp.status_code == 200
    body = resp.json()
    assert set(body) == {"iframe_url", "expires_in", "dashboard_id"}
    assert body["expires_in"] == 600
    assert body["dashboard_id"] == 7 and isinstance(body["dashboard_id"], int)
    assert body["iframe_url"].startswith(f"{SITE}/embed/dashboard/")
    assert body["iframe_url"].endswith("#bordered=false&titled=true")
    # Browser-facing URL wins over the in-cluster METABASE_SITE_URL
    assert "metabase:3000" not in body["iframe_url"]

    token = _token_of(body["iframe_url"])
    assert jwt.get_unverified_header(token)["alg"] == "HS256"
    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    assert claims["resource"] == {"dashboard": 7}
    assert before + 600 <= claims["exp"] <= int(time.time()) + 600
    # Global role: locked department filter switched off ([] = all departments)
    assert claims["params"] == {"department_id": []}
    # Only the documented claims; nothing user-identifying in the payload
    assert set(claims) == {"resource", "params", "exp"}
    assert SECRET not in resp.text


def test_jwt_rejected_with_wrong_secret_and_after_expiry(metabase_env):
    with _db_user(None):
        token = _token_of(client.get(URL, headers=_bearer("IT_Admin")).json()["iframe_url"])
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(token, "another-secret-0123456789abcdef0123456789", algorithms=["HS256"])
    # Negative leeway == "verify as if 601 s had passed": the token must be expired by then.
    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(token, SECRET, algorithms=["HS256"], leeway=-601)
    # ...but still valid 590 s from now.
    jwt.decode(token, SECRET, algorithms=["HS256"], leeway=-590)


def test_client_cannot_choose_dashboard(metabase_env):
    with _db_user(None):
        resp = client.get(URL, params={"dashboard_id": 99, "resource": "x"}, headers=_bearer("FinOps"))
    claims = jwt.decode(_token_of(resp.json()["iframe_url"]), SECRET, algorithms=["HS256"])
    assert claims["resource"] == {"dashboard": 7}


# --- Authentication / authorization --------------------------------------------------------


def test_missing_bearer_token_is_401(metabase_env):
    assert client.get(URL).status_code == 401


@pytest.mark.parametrize("header", ["Bearer not-a-jwt", "Basic abc", "Bearer a.b.c"])
def test_invalid_token_is_401(metabase_env, header):
    assert client.get(URL, headers={"Authorization": header}).status_code == 401


def test_expired_keycloak_token_is_401(metabase_env):
    assert client.get(URL, headers=_bearer("FinOps", username="x", exp_offset=-5)).status_code == 401


def test_user_without_realm_role_is_403(metabase_env):
    assert client.get(URL, headers=_bearer(None)).status_code == 403


def test_staff_is_403(metabase_env):
    with _db_user(DEPT_A):
        assert client.get(URL, headers=_bearer("Staff")).status_code == 403


def test_deactivated_user_is_403(metabase_env):
    cursor = MagicMock()
    cursor.fetchone.return_value = ("u-1", DEPT_A, False)
    conn = MagicMock()
    conn.__enter__.return_value = conn
    conn.cursor.return_value.__enter__.return_value = cursor
    with patch("app.auth.psycopg.connect", return_value=conn):
        assert client.get(URL, headers=_bearer("FinOps")).status_code == 403


# --- Department scope ------------------------------------------------------------------------


def test_lead_gets_only_own_department(metabase_env):
    with _db_user(DEPT_A):
        resp = client.get(URL, headers=_bearer("Lead"))
    assert resp.status_code == 200
    claims = jwt.decode(_token_of(resp.json()["iframe_url"]), SECRET, algorithms=["HS256"])
    assert claims["params"] == {"department_id": [DEPT_A]}


def test_lead_cannot_request_other_department(metabase_env):
    with _db_user(DEPT_A):
        resp = client.get(URL, params={"department_id": DEPT_B}, headers=_bearer("Lead"))
        same = client.get(URL, params={"department_id": DEPT_A}, headers=_bearer("Lead"))
    assert resp.status_code == 403
    assert same.status_code == 200


def test_lead_without_department_or_unscoped_dashboard_is_403(metabase_env, monkeypatch):
    with _db_user(None):
        assert client.get(URL, headers=_bearer("Lead")).status_code == 403
    monkeypatch.setenv("METABASE_DEPARTMENT_PARAM", "")
    with _db_user(DEPT_A):
        assert client.get(URL, headers=_bearer("Lead")).status_code == 403


def test_global_role_may_narrow_to_one_department(metabase_env):
    with _db_user(None):
        resp = client.get(URL, params={"department_id": DEPT_B}, headers=_bearer("IT_Admin"))
    claims = jwt.decode(_token_of(resp.json()["iframe_url"]), SECRET, algorithms=["HS256"])
    assert claims["params"] == {"department_id": [DEPT_B]}


def test_department_must_be_uuid(metabase_env):
    with _db_user(DEPT_A):
        assert client.get(URL, params={"department_id": "' OR 1=1"}, headers=_bearer("FinOps")).status_code == 422


def test_unscoped_dashboard_sends_no_params(metabase_env, monkeypatch):
    monkeypatch.setenv("METABASE_DEPARTMENT_PARAM", "")
    with _db_user(None):
        resp = client.get(URL, headers=_bearer("FinOps"))
        narrowed = client.get(URL, params={"department_id": DEPT_A}, headers=_bearer("FinOps"))
    claims = jwt.decode(_token_of(resp.json()["iframe_url"]), SECRET, algorithms=["HS256"])
    assert claims["params"] == {}
    assert narrowed.status_code == 400


# --- Configuration ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "var,value",
    [
        ("METABASE_EMBEDDING_SECRET", ""),
        ("METABASE_EMBEDDING_SECRET", "changeme_metabase_embedding_secret"),
        ("METABASE_DEFAULT_DASHBOARD_ID", ""),
        ("METABASE_DEFAULT_DASHBOARD_ID", "0"),
    ],
)
def test_missing_config_is_503_without_leaking(metabase_env, monkeypatch, var, value):
    monkeypatch.setenv(var, value)
    with _db_user(None):
        resp = client.get(URL, headers=_bearer("FinOps"))
    assert resp.status_code == 503
    assert resp.json() == {"detail": "Metabase signed embedding is not configured on backend"}
    assert SECRET not in resp.text and "Traceback" not in resp.text


def test_missing_site_url_is_503(metabase_env, monkeypatch):
    monkeypatch.setenv("METABASE_PUBLIC_URL", "")
    monkeypatch.setenv("METABASE_SITE_URL", "")
    with _db_user(None):
        assert client.get(URL, headers=_bearer("FinOps")).status_code == 503


def test_falls_back_to_site_url_and_entity_id(metabase_env, monkeypatch):
    monkeypatch.setenv("METABASE_PUBLIC_URL", "")
    monkeypatch.setenv("METABASE_SITE_URL", "http://localhost:3000/")
    monkeypatch.setenv("METABASE_DEFAULT_DASHBOARD_ID", "Xq3Lk9uVnB2wP0aR7sT1y")
    with _db_user(None):
        body = client.get(URL, headers=_bearer("FinOps")).json()
    assert body["iframe_url"].startswith("http://localhost:3000/embed/dashboard/")
    assert body["dashboard_id"] == "Xq3Lk9uVnB2wP0aR7sT1y"


# --- Routing -----------------------------------------------------------------------------------


def test_openapi_lists_new_and_legacy_endpoints():
    paths = client.get("/openapi.json").json()["paths"]
    assert "/api/v1/analytics/embedded-url" in paths
    assert "/api/v1/analytics/metabase/embed" in paths
    routes = [r.path for r in app.routes if getattr(r, "path", "") == URL]
    assert routes == [URL]
