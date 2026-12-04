# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
import hmac
import json
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.analytics import compute_cost_summary_from_rows
from app.auth import AuthContext, get_auth_context
from app.main import app

client = TestClient(app)


def _finops_ctx() -> AuthContext:
    return AuthContext(
        user_id="33333333-3333-3333-3333-333333333333",
        keycloak_sub="kc-finops-01",
        username="finops01",
        role="FinOps",
        roles=("FinOps",),
        department_id="22222222-2222-2222-2222-222222222222",
    )


def _lead_ctx() -> AuthContext:
    return AuthContext(
        user_id="44444444-4444-4444-4444-444444444444",
        keycloak_sub="kc-lead-01",
        username="lead01",
        role="Lead",
        roles=("Lead",),
        department_id="dept-eng-01",
    )


def _staff_ctx() -> AuthContext:
    return AuthContext(
        user_id="11111111-1111-1111-1111-111111111111",
        keycloak_sub="kc-staff-01",
        username="staff01",
        role="Staff",
        roles=("Staff",),
        department_id="dept-eng-01",
    )


def _mock_pg_with_fetchall(sequences: list[list[dict]]):
    cur = MagicMock()
    cur.fetchall.side_effect = sequences
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.__enter__.return_value = conn
    return conn, cur


@contextmanager
def _override_auth(ctx: AuthContext):
    app.dependency_overrides[get_auth_context] = lambda: ctx
    try:
        yield
    finally:
        app.dependency_overrides.clear()


def test_assets_endpoint_normalizes_cost_currency_and_specs() -> None:
    rows = [
        {
            "id": "asset-1",
            "asset_tag": "VM-01",
            "name": "sandbox-api",
            "asset_type": "CLOUD_VM",
            "status": "IN_USE",
            "serial_or_external_id": None,
            "department_id": "dept-1",
            "assigned_to": "user-1",
            "specs": {},
            "monthly_cost": 120.5,
            "currency": "USD",
            "purchased_at": None,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        }
    ]
    conn, cur = _mock_pg_with_fetchall([rows])
    with _override_auth(_finops_ctx()), patch("app.main.psycopg.connect", return_value=conn):
        resp = client.get("/api/v1/assets?limit=100&offset=0")
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 1
    assert body["items"][0]["monthly_cost"] == 120.5
    assert body["items"][0]["currency"] == "USD"
    sql_executed = cur.execute.call_args[0][0]
    assert "COALESCE(monthly_cost, 0)" in sql_executed
    assert "COALESCE(UPPER(NULLIF(TRIM(currency), '')), 'USD')" in sql_executed


def test_users_endpoint_returns_department_and_active_status_and_scopes_lead() -> None:
    lead_rows = [
        {
            "id": "u-1",
            "username": "alice",
            "department_id": "dept-eng-01",
            "department_code": "ENG",
            "department_name": "Engineering",
            "is_active": True,
            "active_asset_count": 2,
        },
        {
            "id": "u-2",
            "username": "bob",
            "department_id": "dept-eng-01",
            "department_code": "ENG",
            "department_name": "Engineering",
            "is_active": False,
            "active_asset_count": 1,
        },
    ]
    conn, cur = _mock_pg_with_fetchall([lead_rows])
    with _override_auth(_lead_ctx()), patch("app.main.psycopg.connect", return_value=conn):
        resp = client.get("/api/v1/users")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert len(items) == 2
    assert items[0]["department_name"] == "Engineering"
    assert items[0]["is_active"] is True
    assert items[1]["is_active"] is False
    assert "u.department_id = %s::UUID" in cur.execute.call_args[0][0]


def test_finops_recommendations_distinguishes_estimated_and_realized_savings() -> None:
    rec_rows = [
        {
            "id": "rec-open",
            "asset_id": "a-1",
            "asset_tag": "VM-01",
            "asset_name": "idle-vm",
            "asset_type": "CLOUD_VM",
            "recommendation_type": "IDLE_RESOURCE",
            "current_monthly_cost": 100.0,
            "estimated_monthly_savings": 75.0,
            "currency": "USD",
            "confidence_score": 0.9,
            "rationale": "CPU < 5%",
            "ai_model": "qwen2.5:1.5b",
            "status": "OPEN",
            "created_at": "2026-12-01T00:00:00Z",
            "resolved_at": None,
            "updated_at": "2026-12-01T00:00:00Z",
        },
        {
            "id": "rec-exec",
            "asset_id": "a-2",
            "asset_tag": "VM-02",
            "asset_name": "reclaimed-vm",
            "asset_type": "CLOUD_VM",
            "recommendation_type": "OFFBOARDED_ACCOUNT",
            "current_monthly_cost": 80.0,
            "estimated_monthly_savings": 80.0,
            "currency": "USD",
            "confidence_score": 0.99,
            "rationale": "User offboarded",
            "ai_model": "rule-engine",
            "status": "EXECUTED",
            "created_at": "2026-12-01T00:00:00Z",
            "resolved_at": "2026-12-02T00:00:00Z",
            "updated_at": "2026-12-02T00:00:00Z",
        },
    ]
    conn, _ = _mock_pg_with_fetchall([rec_rows])
    with (
        _override_auth(_finops_ctx()),
        patch("app.main._probe_finops_plugin", return_value=True),
        patch("app.main.psycopg.connect", return_value=conn),
    ):
        resp = client.get("/api/v1/finops/recommendations")
    assert resp.status_code == 200
    body = resp.json()
    assert body["online"] is True
    assert body["estimated_savings_usd"] == 75.0
    assert body["realized_savings_usd"] == 80.0
    assert body["total_savings_usd"] == 75.0
    assert body["items"][0]["currency"] == "USD"


def test_finops_recommendations_offline_returns_empty_payload() -> None:
    with _override_auth(_finops_ctx()), patch("app.main._probe_finops_plugin", return_value=False):
        resp = client.get("/api/v1/finops/recommendations")
    assert resp.status_code == 200
    body = resp.json()
    assert body == {"online": False, "total_savings_usd": 0, "items": []}


def test_compute_cost_summary_handles_currency_idle_shadow_it_and_offboarded() -> None:
    assets = [
        {
            "id": "a1",
            "asset_tag": "VM-1",
            "name": "eng-vm",
            "asset_type": "CLOUD_VM",
            "status": "IN_USE",
            "department_id": "d-eng",
            "department_code": "ENG",
            "department_name": "Engineering",
            "assigned_to": "u1",
            "owner_username": "alice",
            "owner_is_active": True,
            "monthly_cost": 100.0,
            "currency": "usd",
        },
        {
            "id": "a2",
            "asset_tag": "VM-2",
            "name": "offboarded-vm",
            "asset_type": "CLOUD_VM",
            "status": "IN_USE",
            "department_id": "d-eng",
            "department_code": "ENG",
            "department_name": "Engineering",
            "assigned_to": "u2",
            "owner_username": "bob",
            "owner_is_active": False,
            "monthly_cost": 50.0,
            "currency": "USD",
        },
        {
            "id": "a3",
            "asset_tag": "SAAS-1",
            "name": "shadow-saas",
            "asset_type": "SAAS_LICENSE",
            "status": "IN_USE",
            "department_id": "d-ops",
            "department_code": "OPS",
            "department_name": "Operations",
            "assigned_to": None,
            "owner_username": None,
            "owner_is_active": None,
            "monthly_cost": 500000.0,
            "currency": "VND",
        },
        {
            "id": "a4",
            "asset_tag": "POOL-1",
            "name": "spare-pool",
            "asset_type": "CLOUD_VM",
            "status": "AVAILABLE",
            "department_id": "d-ops",
            "department_code": "OPS",
            "department_name": "Operations",
            "assigned_to": None,
            "owner_username": None,
            "owner_is_active": None,
            "monthly_cost": 20.0,
            "currency": "USD",
        },
    ]
    telemetry = [
        {
            "asset_id": "a1",
            "asset_tag": "VM-1",
            "asset_name": "eng-vm",
            "monthly_cost": 100.0,
            "currency": "USD",
            "avg_cpu_pct": 2.4,
            "sample_count": 12,
        }
    ]
    recs = [
        {"id": "r1", "status": "OPEN", "estimated_monthly_savings": 70.0},
        {"id": "r2", "status": "EXECUTED", "estimated_monthly_savings": 45.0},
    ]

    summary = compute_cost_summary_from_rows(assets, telemetry, recs)
    assert summary["asset_count"] == 4
    assert summary["idle_asset_count"] == 1
    assert summary["shadow_it_count"] == 1
    assert summary["offboarded_asset_count"] == 1
    assert summary["estimated_savings"] == 70.0
    assert summary["realized_savings"] == 45.0
    assert summary["telemetry_available"] is True
    assert len(summary["currency_totals"]) == 2
    eng_dept = next(d for d in summary["department_costs"] if d["department_code"] == "ENG")
    assert eng_dept["total_monthly_cost"] == 150.0
    assert eng_dept["average_monthly_cost"] == 75.0


def test_analytics_summary_endpoint_forbids_staff_and_reports_missing_telemetry() -> None:
    with _override_auth(_staff_ctx()):
        resp = client.get("/api/v1/analytics/costs/summary")
    assert resp.status_code == 403

    conn, _ = _mock_pg_with_fetchall([[], [], []])
    with _override_auth(_finops_ctx()), patch("app.analytics.psycopg.connect", return_value=conn):
        resp = client.get("/api/v1/analytics/costs/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["telemetry_available"] is False
    assert "telemetry_metrics" in body["utilization_note"]


def test_metabase_embed_signs_jwt_without_leaking_secret_and_handles_errors(monkeypatch) -> None:
    with _override_auth(_staff_ctx()):
        resp = client.get("/api/v1/analytics/metabase/embed?dashboard_id=1")
    assert resp.status_code == 403

    monkeypatch.delenv("METABASE_SITE_URL", raising=False)
    monkeypatch.delenv("METABASE_EMBEDDING_SECRET", raising=False)
    with _override_auth(_finops_ctx()):
        resp = client.get("/api/v1/analytics/metabase/embed?dashboard_id=1")
    assert resp.status_code == 503

    monkeypatch.setenv("METABASE_SITE_URL", "http://metabase:3000")
    monkeypatch.setenv("METABASE_EMBEDDING_SECRET", "super_test_secret_123")

    with _override_auth(_finops_ctx()):
        invalid_resp = client.get("/api/v1/analytics/metabase/embed?dashboard_id=0")
    assert invalid_resp.status_code == 422

    with (
        _override_auth(_finops_ctx()),
        patch("app.analytics.httpx.get", side_effect=httpx_connect_error()),
    ):
        down_resp = client.get("/api/v1/analytics/metabase/embed?dashboard_id=2")
    assert down_resp.status_code == 503

    ok_health = MagicMock()
    ok_health.is_success = True
    with (
        _override_auth(_lead_ctx()),
        patch("app.analytics.httpx.get", return_value=ok_health),
    ):
        ok_resp = client.get("/api/v1/analytics/metabase/embed?dashboard_id=2")
    assert ok_resp.status_code == 200
    data = ok_resp.json()
    assert "super_test_secret_123" not in json.dumps(data)
    assert data["dashboard_id"] == 2
    assert data["embed_url"].startswith("http://metabase:3000/embed/dashboard/")
    token = data["embed_url"].split("/embed/dashboard/")[1].split("#")[0]
    header_b64, payload_b64, sig_b64 = token.split(".")
    expected_sig = base64.urlsafe_b64encode(
        hmac.new(
            b"super_test_secret_123",
            f"{header_b64}.{payload_b64}".encode("ascii"),
            hashlib.sha256,
        ).digest()
    ).rstrip(b"=").decode("ascii")
    assert hmac.compare_digest(sig_b64, expected_sig)
    padded = payload_b64 + "=" * ((4 - len(payload_b64) % 4) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    assert claims["resource"] == {"dashboard": 2}
    assert claims["params"] == {"department_id": "dept-eng-01"}


def httpx_connect_error() -> Exception:
    import httpx

    return httpx.ConnectError("Connection refused")
