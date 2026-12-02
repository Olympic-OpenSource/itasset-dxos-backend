# SPDX-License-Identifier: Apache-2.0

import base64
import json
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.auth import AuthContext, decode_bearer_claims, get_auth_context
from app.main import app, estimate_monthly_cost

client = TestClient(app)


def _make_jwt(payload: dict) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{header}.{body}.signature"


def _staff_ctx() -> AuthContext:
    return AuthContext(
        user_id="11111111-1111-1111-1111-111111111111",
        keycloak_sub="kc-staff-01",
        username="staff01",
        role="Staff",
        roles=("Staff",),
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

        # ttl_days > 14
        bad_ttl = {**base_payload, "ttl_days": 15}
        r1 = client.post("/api/v1/requests", json=bad_ttl)
        assert r1.status_code == 422
        assert "ttl_days" in r1.json()["detail"]

        # ttl_days <= 0
        zero_ttl = {**base_payload, "ttl_days": 0}
        r2 = client.post("/api/v1/requests", json=zero_ttl)
        assert r2.status_code == 422

        # cpu > 4
        bad_cpu = {**base_payload, "spec": {"cpu": 8, "memory_mb": 1024}}
        r3 = client.post("/api/v1/requests", json=bad_cpu)
        assert r3.status_code == 422
        assert "cpu" in r3.json()["detail"]

        # memory_mb > 4096
        bad_mem = {**base_payload, "spec": {"cpu": 2, "memory_mb": 8192}}
        r4 = client.post("/api/v1/requests", json=bad_mem)
        assert r4.status_code == 422
        assert "memory_mb" in r4.json()["detail"]

        # short reason (< 5 chars)
        bad_reason = {**base_payload, "reason": "hi  "}
        r5 = client.post("/api/v1/requests", json=bad_reason)
        assert r5.status_code == 422
        assert "reason" in r5.json()["detail"]
    finally:
        app.dependency_overrides.clear()


def test_poka_yoke_rejects_budget_exceeded() -> None:
    app.dependency_overrides[get_auth_context] = _staff_ctx
    try:
        mock_cur = MagicMock()
        mock_cur.fetchone.side_effect = [
            {"budget_limit": 50.0},
            {"current_spend": 40.0},
        ]
        mock_conn = MagicMock()
        mock_conn.__enter__.return_value = mock_conn
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        with patch("app.main.psycopg.connect", return_value=mock_conn):
            # 2 vCPU + 1024MB = 2*20 + 5 = $45 -> 40 + 45 = $85 > $50 limit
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


def test_estimate_monthly_cost_deterministic() -> None:
    assert estimate_monthly_cost(2.0, 2048) == 50.0
