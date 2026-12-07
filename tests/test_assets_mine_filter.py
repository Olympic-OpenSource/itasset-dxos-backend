# SPDX-License-Identifier: Apache-2.0

from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.auth import AuthContext, get_auth_context
from app.main import app

client = TestClient(app)


def _make_ctx(
    role: str,
    user_id: str | None = "44444444-4444-4444-4444-444444444444",
    department_id: str | None = "22222222-2222-2222-2222-222222222222",
) -> AuthContext:
    return AuthContext(
        user_id=user_id,
        keycloak_sub=f"kc-{role.lower()}-01",
        username=f"{role.lower()}01",
        role=role,
        roles=(role,),
        department_id=department_id,
    )


def _mock_pg_with_rows(rows: list[dict]):
    cur = MagicMock()
    cur.fetchall.return_value = rows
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


def _sample_asset(asset_id: str, assigned_to: str | None, status_val: str = "ACTIVE") -> dict:
    return {
        "id": asset_id,
        "asset_tag": f"AST-{asset_id[:4]}",
        "name": f"Asset {asset_id[:4]}",
        "asset_type": "vm",
        "status": status_val,
        "serial_or_external_id": None,
        "department_id": "22222222-2222-2222-2222-222222222222",
        "assigned_to": assigned_to,
        "specs": {"cpu": 2, "memory_mb": 1024},
        "monthly_cost": 45.0,
        "currency": "USD",
        "purchased_at": None,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }


def _last_asset_query(cur: MagicMock) -> tuple[str, list]:
    for call in reversed(cur.execute.call_args_list):
        sql = call.args[0]
        if "FROM assets" in sql:
            params = call.args[1] if len(call.args) > 1 else []
            return sql, list(params)
    raise AssertionError("No SELECT ... FROM assets query was executed")


@pytest.mark.parametrize("role", ["Lead", "IT_Admin", "FinOps"])
@pytest.mark.parametrize("query_string", ["", "?mine=false"])
def test_default_and_mine_false_preserve_v1_behavior(role: str, query_string: str) -> None:
    ctx = _make_ctx(role)
    rows = [
        _sample_asset("aaaa0001-0000-0000-0000-000000000001", ctx.user_id),
        _sample_asset("aaaa0002-0000-0000-0000-000000000002", "99999999-9999-9999-9999-999999999999"),
    ]
    conn, cur = _mock_pg_with_rows(rows)

    with _override_auth(ctx), patch("app.main.psycopg.connect", return_value=conn):
        resp = client.get(f"/api/v1/assets{query_string}")

    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 2
    assert len(body["items"]) == 2
    sql, params = _last_asset_query(cur)
    assert "AND assigned_to = %s::UUID" not in sql
    assert params == []


@pytest.mark.parametrize("role", ["Lead", "IT_Admin", "FinOps"])
def test_mine_true_filters_by_current_user_id_for_managers(role: str) -> None:
    ctx = _make_ctx(role, user_id="55555555-5555-5555-5555-555555555555")
    own_row = _sample_asset("bbbb0001-0000-0000-0000-000000000001", ctx.user_id)
    conn, cur = _mock_pg_with_rows([own_row])

    with _override_auth(ctx), patch("app.main.psycopg.connect", return_value=conn):
        resp = client.get("/api/v1/assets?mine=true")

    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 1
    assert len(body["items"]) == 1
    assert body["items"][0]["assigned_to"] == ctx.user_id
    sql, params = _last_asset_query(cur)
    assert "AND assigned_to = %s::UUID" in sql
    assert params == [ctx.user_id]


def test_mine_true_returns_empty_list_when_user_has_no_assets() -> None:
    ctx = _make_ctx("IT_Admin", user_id="66666666-6666-6666-6666-666666666666")
    conn, cur = _mock_pg_with_rows([])

    with _override_auth(ctx), patch("app.main.psycopg.connect", return_value=conn):
        resp = client.get("/api/v1/assets?mine=true")

    assert resp.status_code == 200
    assert resp.json() == {"items": [], "count": 0}
    sql, params = _last_asset_query(cur)
    assert "AND assigned_to = %s::UUID" in sql
    assert params == [ctx.user_id]


def test_mine_true_handles_missing_user_id_gracefully() -> None:
    ctx = _make_ctx("FinOps", user_id=None)

    with _override_auth(ctx), patch("app.main.psycopg.connect") as mock_connect:
        resp = client.get("/api/v1/assets?mine=true")

    assert resp.status_code == 200
    assert resp.json() == {"items": [], "count": 0}
    mock_connect.assert_not_called()


def test_staff_role_keeps_rls_for_both_mine_false_and_mine_true() -> None:
    ctx = _make_ctx(
        "Staff",
        user_id="11111111-1111-1111-1111-111111111111",
        department_id="22222222-2222-2222-2222-222222222222",
    )
    own_row = _sample_asset("cccc0001-0000-0000-0000-000000000001", ctx.user_id)

    conn_false, cur_false = _mock_pg_with_rows([own_row])
    with _override_auth(ctx), patch("app.main.psycopg.connect", return_value=conn_false):
        resp_false = client.get("/api/v1/assets?mine=false")
    assert resp_false.status_code == 200
    assert resp_false.json()["count"] == 1
    sql_false, params_false = _last_asset_query(cur_false)
    assert "AND (assigned_to = %s::UUID OR department_id = %s::UUID)" in sql_false
    assert "AND assigned_to = %s::UUID" not in sql_false
    assert params_false == [ctx.user_id, ctx.department_id]

    conn_true, cur_true = _mock_pg_with_rows([own_row])
    with _override_auth(ctx), patch("app.main.psycopg.connect", return_value=conn_true):
        resp_true = client.get("/api/v1/assets?mine=true")
    assert resp_true.status_code == 200
    assert resp_true.json()["count"] == 1
    sql_true, params_true = _last_asset_query(cur_true)
    assert "AND (assigned_to = %s::UUID OR department_id = %s::UUID)" in sql_true
    assert "AND assigned_to = %s::UUID" in sql_true
    assert params_true == [ctx.user_id, ctx.department_id, ctx.user_id]
    rls_calls = [c.args for c in cur_true.execute.call_args_list if "set_config" in c.args[0]]
    assert len(rls_calls) == 2
    assert rls_calls[0][1] == ("Staff",)


def test_mine_true_combines_with_status_and_pagination() -> None:
    ctx = _make_ctx("Lead", user_id="44444444-4444-4444-4444-444444444444")
    own_active = _sample_asset("dddd0001-0000-0000-0000-000000000001", ctx.user_id, status_val="ACTIVE")
    conn, cur = _mock_pg_with_rows([own_active])

    with _override_auth(ctx), patch("app.main.psycopg.connect", return_value=conn):
        resp = client.get("/api/v1/assets?mine=true&status=active&limit=10&offset=5")

    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 1
    sql, params = _last_asset_query(cur)
    assert "AND assigned_to = %s::UUID" in sql
    assert "AND status = %s" in sql
    assert "ORDER BY created_at DESC LIMIT %s OFFSET %s" in sql
    assert params == [ctx.user_id, "ACTIVE", 10, 5]


def test_openapi_schema_documents_mine_query_parameter() -> None:
    schema = client.get("/openapi.json").json()
    params = schema["paths"]["/api/v1/assets"]["get"]["parameters"]
    mine_param = next((p for p in params if p["name"] == "mine"), None)
    assert mine_param is not None
    assert mine_param["in"] == "query"
    assert mine_param["schema"]["default"] is False
    assert mine_param["schema"]["type"] == "boolean"
    assert "gán trực tiếp" in mine_param["description"]
