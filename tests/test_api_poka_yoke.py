# SPDX-License-Identifier: Apache-2.0

from unittest.mock import MagicMock, patch

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.auth import AuthContext, decode_bearer_claims, get_auth_context
from app.main import app

client = TestClient(app)

_TEST_RSA_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_TEST_RSA_PUBLIC_KEY = _TEST_RSA_PRIVATE_KEY.public_key()


def _make_jwt(payload: dict) -> str:
    body = {"iss": "http://keycloak:8080/realms/itasset-core", **payload}
    return jwt.encode(body, _TEST_RSA_PRIVATE_KEY, algorithm="RS256", headers={"kid": "test-kid"})


def _staff_ctx() -> AuthContext:
    return AuthContext(
        user_id="11111111-1111-1111-1111-111111111111",
        keycloak_sub="kc-staff-01",
        username="staff01",
        role="Staff",
        roles=("Staff",),
        department_id="22222222-2222-2222-2222-222222222222",
    )


def _lead_ctx() -> AuthContext:
    return AuthContext(
        user_id="44444444-4444-4444-4444-444444444444",
        keycloak_sub="kc-lead-01",
        username="lead01",
        role="Lead",
        roles=("Lead",),
        department_id="22222222-2222-2222-2222-222222222222",
    )


def _admin_ctx() -> AuthContext:
    return AuthContext(
        user_id="55555555-5555-5555-5555-555555555555",
        keycloak_sub="kc-admin-01",
        username="admin01",
        role="IT_Admin",
        roles=("IT_Admin",),
        department_id="22222222-2222-2222-2222-222222222222",
    )


def _finops_ctx() -> AuthContext:
    return AuthContext(
        user_id="33333333-3333-3333-3333-333333333333",
        keycloak_sub="kc-finops-01",
        username="finops01",
        role="FinOps",
        roles=("FinOps",),
        department_id="22222222-2222-2222-2222-222222222222",
    )


def test_missing_auth_returns_401() -> None:
    resp = client.get("/api/v1/assets")
    assert resp.status_code == 401


def test_decode_bearer_claims_valid_jwt() -> None:
    token = _make_jwt(
        {
            "sub": "sub-123",
            "preferred_username": "staff01",
            "realm_access": {"roles": ["Staff"]},
            "exp": 4102444800,
        }
    )
    with patch("app.auth._get_signing_key", return_value=_TEST_RSA_PUBLIC_KEY):
        claims = decode_bearer_claims(f"Bearer {token}")
    assert claims["preferred_username"] == "staff01"


def test_poka_yoke_rejects_excess_ttl_cpu_memory_and_short_reason() -> None:
    app.dependency_overrides[get_auth_context] = _staff_ctx
    try:
        base_payload = {
            "asset_type": "vm",
            "asset_name": "dev-sandbox",
            "spec": {"cpu": 2, "memory_mb": 1024},
            "ttl_days": 7,
            "reason": "Need sandbox for integration tests",
        }

        r1 = client.post("/api/v1/requests", json={**base_payload, "ttl_days": 15})
        assert r1.status_code == 422
        assert "ttl_days" in r1.json()["detail"]

        r2 = client.post("/api/v1/requests", json={**base_payload, "ttl_days": 0})
        assert r2.status_code == 422

        r3 = client.post("/api/v1/requests", json={**base_payload, "spec": {"cpu": 8, "memory_mb": 1024}})
        assert r3.status_code == 422
        assert "cpu" in r3.json()["detail"]

        r4 = client.post("/api/v1/requests", json={**base_payload, "spec": {"cpu": 2, "memory_mb": 8192}})
        assert r4.status_code == 422
        assert "memory_mb" in r4.json()["detail"]

        r5 = client.post("/api/v1/requests", json={**base_payload, "reason": "hi  "})
        assert r5.status_code == 422
        assert "reason" in r5.json()["detail"]
    finally:
        app.dependency_overrides.clear()


def test_poka_yoke_rejects_budget_exceeded() -> None:
    app.dependency_overrides[get_auth_context] = _staff_ctx
    try:
        mock_cur = MagicMock()
        mock_cur.fetchone.side_effect = [
            {
                "provider": "azure",
                "region": "eastus",
                "instance_type": "Standard_B1s",
                "vcpu": 1,
                "memory_gb": 1.0,
                "hourly_price": 1.0,
                "monthly_price": 730.0,
                "currency": "USD",
            },
            {"budget_limit": 50.0},
            {"current_spend": 40.0},
            {"pending_commit": 0.0},
        ]
        mock_conn = MagicMock()
        mock_conn.__enter__.return_value = mock_conn
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        with patch("app.main.psycopg.connect", return_value=mock_conn):
            resp = client.post(
                "/api/v1/requests",
                json={
                    "asset_type": "vm",
                    "asset_name": "budget-breaker",
                    "spec": {"cpu": 2, "memory_mb": 1024},
                    "ttl_days": 3,
                    "reason": "Testing budget limit guardrail",
                },
            )
            assert resp.status_code == 422
            assert "budget exceeded" in resp.json()["detail"]
    finally:
        app.dependency_overrides.clear()


def test_rbac_staff_forbidden_on_decision_offboard_and_finops_execute() -> None:
    app.dependency_overrides[get_auth_context] = _staff_ctx
    try:
        r1 = client.post(
            "/api/v1/requests/11111111-1111-1111-1111-111111111111/decision",
            json={"action": "APPROVE", "comment": "self-approve"},
        )
        assert r1.status_code == 403

        r2 = client.post(
            "/api/v1/hr/offboard/staff01",
            json={"reason": "unauthorized"},
        )
        assert r2.status_code == 403

        r3 = client.post("/api/v1/finops/execute/11111111-1111-1111-1111-111111111111")
        assert r3.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_get_users_rbac_scoping() -> None:
    try:
        # Staff -> scoped by u.id = auth.user_id
        mock_cur = MagicMock()
        mock_cur.fetchall.return_value = [{"username": "staff01", "is_active": True, "active_asset_count": 1}]
        mock_conn = MagicMock()
        mock_conn.__enter__.return_value = mock_conn
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        app.dependency_overrides[get_auth_context] = _staff_ctx
        with patch("app.main.psycopg.connect", return_value=mock_conn):
            r_staff = client.get("/api/v1/users")
            assert r_staff.status_code == 200
            sql_staff, params_staff = mock_cur.execute.call_args[0]
            assert "u.id = %s::UUID" in sql_staff
            assert params_staff == ["11111111-1111-1111-1111-111111111111"]

        # Lead -> scoped by u.department_id = auth.department_id
        mock_cur.reset_mock()
        app.dependency_overrides[get_auth_context] = _lead_ctx
        with patch("app.main.psycopg.connect", return_value=mock_conn):
            r_lead = client.get("/api/v1/users")
            assert r_lead.status_code == 200
            sql_lead, params_lead = mock_cur.execute.call_args[0]
            assert "u.department_id = %s::UUID" in sql_lead
            assert params_lead == ["22222222-2222-2222-2222-222222222222"]

        # IT_Admin -> sees all users (no u.id or u.department_id restriction)
        mock_cur.reset_mock()
        app.dependency_overrides[get_auth_context] = _admin_ctx
        with patch("app.main.psycopg.connect", return_value=mock_conn):
            r_admin = client.get("/api/v1/users")
            assert r_admin.status_code == 200
            sql_admin, params_admin = mock_cur.execute.call_args[0]
            assert "u.id = %s::UUID" not in sql_admin
            assert "u.department_id = %s::UUID" not in sql_admin
            assert params_admin == []
    finally:
        app.dependency_overrides.clear()


def test_post_assets_staff_forbidden_403() -> None:
    app.dependency_overrides[get_auth_context] = _staff_ctx
    try:
        resp = client.post(
            "/api/v1/assets",
            json={
                "asset_tag": "AST-FORBIDDEN-01",
                "name": "Unauthorized VM",
                "asset_type": "vm",
                "department_id": "22222222-2222-2222-2222-222222222222",
                "monthly_cost": 15.0,
            },
        )
        assert resp.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_internal_decision_requires_valid_internal_token() -> None:
    req_id = "11111111-1111-1111-1111-111111111111"
    r_missing = client.post(
        f"/api/v1/internal/requests/{req_id}/decision",
        json={"action": "APPROVE", "approver_username": "lead01"},
    )
    assert r_missing.status_code == 401

    r_wrong = client.post(
        f"/api/v1/internal/requests/{req_id}/decision",
        headers={"X-Internal-Token": "invalid-secret"},
        json={"action": "APPROVE", "approver_username": "lead01"},
    )
    assert r_wrong.status_code == 401


def test_finops_offline_graceful_fallback_returns_200() -> None:
    app.dependency_overrides[get_auth_context] = _finops_ctx
    try:
        with patch("app.main._probe_finops_plugin", return_value=False):
            r_status = client.get("/api/v1/finops/status")
            r_recs = client.get("/api/v1/finops/recommendations")
            assert r_status.status_code == 200
            assert r_status.json() == {"online": False, "total_savings_usd": 0, "items": []}
            assert r_recs.status_code == 200
            assert r_recs.json() == {"online": False, "total_savings_usd": 0, "items": []}
    finally:
        app.dependency_overrides.clear()


def test_period_cost_uses_hourly_price_not_hardcoded_formula() -> None:
    from app.pricing import period_cost_usd

    assert period_cost_usd(0.05, 7) == round(0.05 * 24 * 7, 2)
    assert period_cost_usd(0.05, 7) != round(2.0 * 20.0 + (2048 / 1024.0) * 5.0, 2)


def test_get_auth_context_blocks_offboarded_inactive_user_and_allows_active_user() -> None:
    token = _make_jwt(
        {
            "sub": "kc-sub-ac2",
            "preferred_username": "staff_offboard_01",
            "realm_access": {"roles": ["Staff"]},
            "exp": 4102444800,
        }
    )

    mock_auth_cur = MagicMock()
    mock_auth_conn = MagicMock()
    mock_auth_conn.__enter__.return_value = mock_auth_conn
    mock_auth_conn.cursor.return_value.__enter__.return_value = mock_auth_cur

    # 1. Inactive user (is_active=False) -> must be rejected with HTTP 403 even with valid JWT
    mock_auth_cur.fetchone.return_value = (
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
        False,
    )
    app.dependency_overrides.clear()
    with (
        patch("app.auth._get_signing_key", return_value=_TEST_RSA_PUBLIC_KEY),
        patch("app.auth.psycopg.connect", return_value=mock_auth_conn),
    ):
        resp_blocked = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {token}"})
        assert resp_blocked.status_code == 403
        assert resp_blocked.json()["detail"] == "User account is deactivated or offboarded"

    # 2. Active user (is_active=True) -> allowed through get_auth_context
    mock_auth_cur.fetchone.return_value = (
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
        True,
    )
    mock_main_cur = MagicMock()
    mock_main_cur.fetchall.return_value = []
    mock_main_conn = MagicMock()
    mock_main_conn.__enter__.return_value = mock_main_conn
    mock_main_conn.cursor.return_value.__enter__.return_value = mock_main_cur

    with (
        patch("app.auth._get_signing_key", return_value=_TEST_RSA_PUBLIC_KEY),
        patch("app.auth.psycopg.connect", return_value=mock_auth_conn),
        patch("app.main.psycopg.connect", return_value=mock_main_conn),
    ):
        resp_ok = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {token}"})
        assert resp_ok.status_code == 200


def test_finops_scan_rbac_blocks_staff_and_lead_with_403() -> None:
    try:
        for role_ctx in (_staff_ctx, _lead_ctx):
            app.dependency_overrides[get_auth_context] = role_ctx
            resp = client.post("/api/v1/finops/scan")
            assert resp.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_finops_scan_offline_returns_503() -> None:
    app.dependency_overrides[get_auth_context] = _finops_ctx
    try:
        with patch("app.main.httpx.post", side_effect=httpx.ConnectError("connection refused")):
            resp = client.post("/api/v1/finops/scan")
            assert resp.status_code == 503
            assert resp.json() == {"online": False, "detail": "FinOps AI plugin is offline"}
    finally:
        app.dependency_overrides.clear()


def test_finops_scan_online_returns_200_with_plugin_payload() -> None:
    app.dependency_overrides[get_auth_context] = _finops_ctx
    mock_resp = MagicMock()
    mock_resp.is_success = True
    mock_resp.json.return_value = {
        "status": "ok",
        "created_count": 0,
        "skipped_existing_open": 32,
        "breakdown": {"zombie_vm": 20, "orphaned": 6, "unused_saas": 6},
    }
    try:
        with patch("app.main.httpx.post", return_value=mock_resp) as mock_post:
            resp = client.post("/api/v1/finops/scan")
            assert resp.status_code == 200
            data = resp.json()
            assert data["online"] is True
            assert data["created_count"] == 0
            assert data["skipped_existing_open"] == 32
            mock_post.assert_called_once()
            assert mock_post.call_args.kwargs.get("timeout") == 180.0
    finally:
        app.dependency_overrides.clear()
