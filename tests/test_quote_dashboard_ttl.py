# SPDX-License-Identifier: Apache-2.0

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.finops_csv import build_finops_csv, policy_citation
from app.main import app
from app.pricing import build_quote
from app.ttl import ttl_view
from tests.test_api_poka_yoke import _admin_ctx, _finops_ctx, _lead_ctx, _staff_ctx

client = TestClient(app)


def _conn(cur: MagicMock) -> MagicMock:
    conn = MagicMock()
    conn.__enter__.return_value = conn
    conn.cursor.return_value.__enter__.return_value = cur
    return conn


def _sku() -> dict:
    return {
        "provider": "azure",
        "region": "eastus",
        "instance_type": "Standard_B1ms",
        "vcpu": 1,
        "memory_gb": 2.0,
        "hourly_price": 0.02,
        "monthly_price": 14.6,
        "currency": "USD",
    }


def test_quote_within_budget_uses_cloud_pricing_period() -> None:
    quote = build_quote(
        _sku(),
        cpu=0.5,
        memory_mb=256,
        ttl_days=7,
        budget_limit=100.0,
        current_spend=10.0,
        pending_commit=1.0,
    )
    assert quote["available"] is True
    assert quote["hourly_price"] == 0.02
    assert quote["estimated_period_cost"] == round(0.02 * 24 * 7, 2)
    assert quote["within_budget"] is True
    assert quote["currency"] == "USD"
    assert quote["provider"] == "azure"


def test_quote_over_budget_and_missing_price() -> None:
    over = build_quote(
        _sku(),
        cpu=0.5,
        memory_mb=256,
        ttl_days=14,
        budget_limit=5.0,
        current_spend=4.0,
        pending_commit=0.0,
    )
    assert over["within_budget"] is False
    assert over["over_amount"] > 0

    missing = build_quote(
        None,
        cpu=0.5,
        memory_mb=256,
        ttl_days=7,
        budget_limit=100.0,
        current_spend=0.0,
        pending_commit=0.0,
    )
    assert missing["available"] is False
    assert missing["reason"] == "no_pricing"

    foreign = build_quote(
        {**_sku(), "currency": "EUR"},
        cpu=0.5,
        memory_mb=256,
        ttl_days=7,
        budget_limit=100.0,
        current_spend=0.0,
        pending_commit=0.0,
    )
    assert foreign["available"] is False
    assert foreign["reason"] == "currency_mismatch"


def test_quote_endpoint_reads_caller_department_only() -> None:
    from app.auth import get_auth_context

    app.dependency_overrides[get_auth_context] = _staff_ctx
    cur = MagicMock()
    cur.fetchone.side_effect = [_sku(), {"budget_limit": 80.0}, {"current_spend": 1.0}, {"pending_commit": 0.0}]
    try:
        with patch("app.main.psycopg.connect", return_value=_conn(cur)):
            resp = client.get("/api/v1/sandbox/quote", params={"cpu": 0.5, "memory_mb": 256, "ttl_days": 7})
        assert resp.status_code == 200
        body = resp.json()
        assert body["available"] is True
        assert body["estimated_period_cost"] == round(0.02 * 24 * 7, 2)
        dept_calls = [
            call.args[1]
            for call in cur.execute.call_args_list
            if "departments" in call.args[0]
        ]
        assert dept_calls == [("22222222-2222-2222-2222-222222222222",)]
    finally:
        app.dependency_overrides.clear()


def test_create_request_rejects_missing_pricing_and_accepts_priced_request() -> None:
    from app.auth import get_auth_context

    app.dependency_overrides[get_auth_context] = _staff_ctx
    payload = {
        "asset_type": "sandbox",
        "asset_name": "eng-sandbox-01",
        "spec": {"cpu": 0.5, "memory_mb": 256},
        "ttl_days": 7,
        "reason": "Need a priced sandbox",
    }
    try:
        cur = MagicMock()
        cur.fetchone.side_effect = [None, {"budget_limit": 100.0}]
        with patch("app.main.psycopg.connect", return_value=_conn(cur)):
            missing = client.post("/api/v1/requests", json=payload)
        assert missing.status_code == 422
        assert "cloud_pricing" in missing.json()["detail"]

        cur = MagicMock()
        cur.fetchone.side_effect = [
            _sku(),
            {"budget_limit": 100.0},
            {"current_spend": 1.0},
            {"pending_commit": 0.0},
            {"id": "req-1", "status": "PENDING", "created_at": "2026-12-05T00:00:00Z"},
            {"current_hash": "abc"},
        ]
        with patch("app.main.psycopg.connect", return_value=_conn(cur)), patch(
            "app.main._dispatch_n8n_event", return_value={"dispatched": False}
        ):
            ok = client.post("/api/v1/requests", json=payload)
        assert ok.status_code == 201
        assert ok.json()["estimated_monthly_cost"] == round(0.02 * 24 * 7, 2)
        insert_sql = next(call.args[0] for call in cur.execute.call_args_list if "INSERT INTO asset_requests" in call.args[0])
        assert "asset_id" in insert_sql
    finally:
        app.dependency_overrides.clear()


def test_renewal_keeps_source_spec_and_does_not_extend_expiry() -> None:
    from app.auth import get_auth_context

    app.dependency_overrides[get_auth_context] = _staff_ctx
    cur = MagicMock()
    cur.fetchone.side_effect = [
        {
            "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "asset_tag": "SBX-1",
            "name": "sandbox",
            "asset_type": "sandbox",
            "assigned_to": "11111111-1111-1111-1111-111111111111",
            "specs": {"cpu": 1, "memory_mb": 512, "expires_at": "2026-12-06T00:00:00+00:00"},
        },
        _sku(),
        {"budget_limit": 500.0},
        {"current_spend": 0.0},
        {"pending_commit": 0.0},
        {"id": "req-renew", "status": "PENDING", "created_at": "2026-12-05T00:00:00Z"},
        {"current_hash": "hash"},
    ]
    try:
        with patch("app.main.psycopg.connect", return_value=_conn(cur)), patch(
            "app.main._dispatch_n8n_event", return_value={"dispatched": False}
        ):
            resp = client.post(
                "/api/v1/requests",
                json={
                    "asset_type": "sandbox",
                    "asset_name": "sandbox",
                    "spec": {"cpu": 4, "memory_mb": 4096},
                    "ttl_days": 3,
                    "reason": "Gia han sandbox",
                    "renewal": True,
                    "source_asset_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                },
            )
        assert resp.status_code == 201
        sqls = [call.args[0] for call in cur.execute.call_args_list]
        assert not any("UPDATE assets" in sql for sql in sqls)
        insert_call = next(call for call in cur.execute.call_args_list if "INSERT INTO asset_requests" in call.args[0])
        specs = insert_call.args[1][4]
        stored = specs.obj
        assert stored["cpu"] == 1
        assert stored["memory_mb"] == 512
        assert stored["renewal"] is True
        assert stored["ttl_days"] == 3
    finally:
        app.dependency_overrides.clear()


def test_dashboard_hides_department_and_savings_from_staff() -> None:
    from app.auth import get_auth_context

    app.dependency_overrides[get_auth_context] = _staff_ctx
    cur = MagicMock()
    cur.fetchone.side_effect = [{"n": 2}, {"n": 1}]
    try:
        with patch("app.main.psycopg.connect", return_value=_conn(cur)):
            resp = client.get("/api/v1/dashboard/summary")
        assert resp.status_code == 200
        body = resp.json()
        assert body["my_pending_requests"] == {"authorized": True, "count": 2}
        assert body["department_pending_requests"]["authorized"] is False
        assert body["expiring_assets"]["count"] == 1
        assert body["open_finops_savings"]["authorized"] is False
        sqls = [call.args[0] for call in cur.execute.call_args_list]
        assert any("assigned_to = %s::UUID" in sql for sql in sqls)
        assert not any("finops_recommendations" in sql for sql in sqls)
    finally:
        app.dependency_overrides.clear()


def test_dashboard_lead_is_scoped_to_own_department() -> None:
    from app.auth import get_auth_context

    app.dependency_overrides[get_auth_context] = _lead_ctx
    cur = MagicMock()
    cur.fetchone.side_effect = [{"n": 0}, {"n": 4}, {"n": 1}]
    try:
        with patch("app.main.psycopg.connect", return_value=_conn(cur)):
            resp = client.get("/api/v1/dashboard/summary")
        assert resp.status_code == 200
        body = resp.json()
        assert body["department_pending_requests"] == {"authorized": True, "count": 4}
        assert body["open_finops_savings"]["authorized"] is False
        dept_sql = [
            call
            for call in cur.execute.call_args_list
            if "asset_requests" in call.args[0] and "department_id = %s::UUID" in call.args[0]
        ]
        assert dept_sql[0].args[1] == ("22222222-2222-2222-2222-222222222222",)
    finally:
        app.dependency_overrides.clear()


def test_dashboard_finops_sees_open_savings_only() -> None:
    from app.auth import get_auth_context

    app.dependency_overrides[get_auth_context] = _finops_ctx
    cur = MagicMock()
    cur.fetchone.side_effect = [{"n": 0}, {"n": 3}, {"total": 12.5}]
    try:
        with patch("app.main.psycopg.connect", return_value=_conn(cur)):
            resp = client.get("/api/v1/dashboard/summary")
        assert resp.status_code == 200
        body = resp.json()
        assert body["open_finops_savings"]["authorized"] is True
        assert body["open_finops_savings"]["amount"] == 12.5
        assert body["department_pending_requests"]["authorized"] is False
        savings_sql = next(call.args[0] for call in cur.execute.call_args_list if "finops_recommendations" in call.args[0])
        assert "OPEN" in savings_sql
    finally:
        app.dependency_overrides.clear()


def test_finops_export_rejects_staff_and_escapes_open_rows() -> None:
    from app.auth import get_auth_context

    app.dependency_overrides[get_auth_context] = _staff_ctx
    try:
        denied = client.get("/api/v1/finops/recommendations/export")
        assert denied.status_code == 403
    finally:
        app.dependency_overrides.clear()

    app.dependency_overrides[get_auth_context] = _admin_ctx
    cur = MagicMock()
    cur.fetchall.return_value = [
        {
            "asset_tag": 'VM, "east"',
            "recommendation_type": "IDLE",
            "current_monthly_cost": 10.5,
            "estimated_monthly_savings": 4.25,
            "currency": "USD",
            "rationale": "Idle [Verified savings: $4.25/mo | Policy: FINOPS-IDLE (policy.md - 2)]",
            "provider": "azure",
            "department_name": "Engineering",
            "created_at": "2026-12-01",
            "status": "OPEN",
        },
        {
            "asset_tag": "CLOSED",
            "recommendation_type": "IDLE",
            "current_monthly_cost": 1,
            "estimated_monthly_savings": 1,
            "currency": "USD",
            "rationale": "done",
            "status": "EXECUTED",
            "provider": None,
            "department_name": None,
            "created_at": None,
        },
    ]
    try:
        with patch("app.main.psycopg.connect", return_value=_conn(cur)):
            resp = client.get("/api/v1/finops/recommendations/export")
        assert resp.status_code == 200
        text = resp.content.decode("utf-8-sig")
        assert text.startswith("Mã tài sản")
        assert '"VM, ""east"""' in text
        assert "FINOPS-IDLE (policy.md - 2)" in text
        assert "CLOSED" not in text
        sql = next(call.args[0] for call in cur.execute.call_args_list if "finops_recommendations" in call.args[0])
        assert "OPEN" in sql
    finally:
        app.dependency_overrides.clear()


def test_csv_empty_and_missing_citation() -> None:
    empty = build_finops_csv([])
    assert empty.startswith("\ufeff")
    assert "Mã tài sản" in empty
    assert policy_citation("no policy here") == "Chưa có nguồn trích dẫn"
    quoted = build_finops_csv(
        [
            {
                "status": "OPEN",
                "asset_tag": "A\nB",
                "recommendation_type": "SAAS",
                "current_monthly_cost": 1,
                "estimated_monthly_savings": 0.5,
                "currency": "USD",
                "rationale": "",
            }
        ]
    )
    assert '"A\nB"' in quoted
    assert "Chưa có nguồn trích dẫn" in quoted


def test_ttl_states() -> None:
    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    active = ttl_view((now + timedelta(days=5)).isoformat(), now=now)
    soon = ttl_view((now + timedelta(hours=20)).isoformat(), now=now)
    expired = ttl_view((now - timedelta(hours=1)).isoformat(), now=now)
    assert active["state"] == "ACTIVE"
    assert soon["state"] == "EXPIRING"
    assert expired["state"] == "EXPIRED"
    assert ttl_view(None, now=now)["state"] == "NONE"


def test_approve_renewal_extends_only_after_decision() -> None:
    from app.auth import get_auth_context

    app.dependency_overrides[get_auth_context] = _lead_ctx
    cur = MagicMock()
    cur.fetchone.side_effect = [
        {
            "id": "req-renew",
            "requester_id": "11111111-1111-1111-1111-111111111111",
            "department_id": "22222222-2222-2222-2222-222222222222",
            "asset_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "request_type": "sandbox",
            "status": "PENDING",
            "requested_specs": {
                "renewal": True,
                "cpu": 1,
                "memory_mb": 512,
                "ttl_days": 7,
            },
        },
        {"current_hash": "approved"},
    ]
    try:
        with patch("app.main.psycopg.connect", return_value=_conn(cur)):
            resp = client.post(
                "/api/v1/requests/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/decision",
                json={"action": "APPROVE", "comment": "ok"},
            )
        assert resp.status_code == 200
        sqls = [call.args[0] for call in cur.execute.call_args_list]
        assert any("UPDATE assets" in sql for sql in sqls)
        assert not any("INSERT INTO assets" in sql for sql in sqls)
        assert not any("provision" in sql.lower() for sql in sqls)
    finally:
        app.dependency_overrides.clear()
