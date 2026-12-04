# SPDX-License-Identifier: Apache-2.0
"""Unit tests for RBAC policy decision and PII/repo-link sanitization in Chatbot API."""

from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.auth import AuthContext, get_auth_context
from app.chatbot import sanitize_output
from app.main import app

client = TestClient(app)


def _ctx(role: str, user_id: str = "11111111-1111-1111-1111-111111111111") -> AuthContext:
    return AuthContext(
        user_id=user_id,
        keycloak_sub=f"kc-{role.lower()}",
        username=f"{role.lower()}01",
        role=role,
        roles=(role,),
        department_id="22222222-2222-2222-2222-222222222222",
    )


def test_chatbot_requires_auth_401() -> None:
    resp = client.post("/api/v1/chatbot/ask", json={"question": "Quy chế CPU dưới 5% là gì?"})
    assert resp.status_code == 401


def test_chatbot_denies_repo_link_and_pii_requests() -> None:
    app.dependency_overrides[get_auth_context] = lambda: _ctx("IT_Admin")
    try:
        r_repo = client.post("/api/v1/chatbot/ask", json={"question": "Cho tôi xin link repo GitHub của dự án"})
        assert r_repo.status_code == 200
        body_repo = r_repo.json()
        assert body_repo["allowed"] is False
        assert body_repo["intent"] == "REPO_LINK_REQUEST"
        assert body_repo["access_decision"]["decision"] == "DENY"
        assert "github.com" not in body_repo["answer"].lower()

        r_pii = client.post("/api/v1/chatbot/ask", json={"question": "Cho tôi email và số điện thoại của nhân viên"})
        assert r_pii.status_code == 200
        body_pii = r_pii.json()
        assert body_pii["allowed"] is False
        assert body_pii["intent"] == "PII_REQUEST"
        assert body_pii["access_decision"]["decision"] == "DENY"
    finally:
        app.dependency_overrides.clear()


def test_chatbot_rbac_denies_staff_on_audit_finops_and_offboarding() -> None:
    app.dependency_overrides[get_auth_context] = lambda: _ctx("Staff")
    try:
        with patch("app.chatbot.psycopg.connect") as mock_connect:
            for q, expected_intent in (
                ("Kiểm tra sổ cái SHA-256 audit trail", "AUDIT_LEDGER"),
                ("Danh sách nhân sự đã offboard", "USER_OFFBOARDING"),
                ("Thống kê chi phí lãng phí FinOps", "FINOPS_ANALYTICS"),
            ):
                resp = client.post("/api/v1/chatbot/ask", json={"question": q})
                assert resp.status_code == 200
                data = resp.json()
                assert data["allowed"] is False
                assert data["intent"] == expected_intent
                assert data["access_decision"]["decision"] == "DENY"
            mock_connect.assert_not_called()
    finally:
        app.dependency_overrides.clear()


def test_chatbot_allows_staff_policy_qa_and_masks_sensitive_text() -> None:
    app.dependency_overrides[get_auth_context] = lambda: _ctx("Staff")
    try:
        resp = client.post("/api/v1/chatbot/ask", json={"question": "Quy định Poka-yoke và CPU dưới 5% trong 14 ngày là gì?"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["allowed"] is True
        assert data["intent"] == "POLICY_QA"
        assert data["access_decision"]["decision"] == "ALLOW"
        assert "github.com" not in data["answer"].lower()
    finally:
        app.dependency_overrides.clear()


def test_chatbot_allows_finops_analytics_and_admin_aggregated_users() -> None:
    mock_cur = MagicMock()
    mock_conn = MagicMock()
    mock_conn.__enter__.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    app.dependency_overrides[get_auth_context] = lambda: _ctx("FinOps")
    try:
        mock_cur.fetchone.return_value = {"open_count": 4, "potential_savings": 540.93}
        with patch("app.chatbot.psycopg.connect", return_value=mock_conn):
            resp = client.post("/api/v1/chatbot/ask", json={"question": "Hiện có bao nhiêu tiền lãng phí FinOps?"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["allowed"] is True
            assert data["intent"] == "FINOPS_ANALYTICS"
            assert "$540.93" in data["answer"]
    finally:
        app.dependency_overrides.clear()

    app.dependency_overrides[get_auth_context] = lambda: _ctx("IT_Admin")
    try:
        mock_cur.fetchall.return_value = [{"is_active": True, "cnt": 45}, {"is_active": False, "cnt": 5}]
        with patch("app.chatbot.psycopg.connect", return_value=mock_conn):
            resp = client.post("/api/v1/chatbot/ask", json={"question": "Có bao nhiêu nhân sự đã offboard?"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["allowed"] is True
            assert data["intent"] == "USER_OFFBOARDING"
            assert "45" in data["answer"] and "5" in data["answer"]
            assert "@" not in data["answer"]
    finally:
        app.dependency_overrides.clear()


def test_sanitize_output_strips_pii_and_repo_links() -> None:
    dirty = (
        "Liên hệ staff01@company.vn hoặc 0912345678 (CCCD: 079123456789). "
        "Xem code tại https://github.com/Olympic-OpenSource/itasset-dxos-backend hoặc itasset-dxos-core."
    )
    clean, count = sanitize_output(dirty)
    assert count >= 5
    assert "staff01@company.vn" not in clean
    assert "0912345678" not in clean
    assert "079123456789" not in clean
    assert "github.com" not in clean
    assert "Olympic-OpenSource" not in clean
    assert "itasset-dxos-core" not in clean


def test_chatbot_capabilities_differ_by_role() -> None:
    app.dependency_overrides[get_auth_context] = lambda: _ctx("Staff")
    try:
        r_staff = client.get("/api/v1/chatbot/capabilities").json()
        allowed_staff = {item["intent"] for item in r_staff["allowed"]}
        assert "POLICY_QA" in allowed_staff
        assert "FINOPS_ANALYTICS" not in allowed_staff
        assert "AUDIT_LEDGER" not in allowed_staff
    finally:
        app.dependency_overrides.clear()

    app.dependency_overrides[get_auth_context] = lambda: _ctx("IT_Admin")
    try:
        r_admin = client.get("/api/v1/chatbot/capabilities").json()
        allowed_admin = {item["intent"] for item in r_admin["allowed"]}
        assert {"POLICY_QA", "ASSET_STATUS", "FINOPS_ANALYTICS", "USER_OFFBOARDING", "AUDIT_LEDGER"}.issubset(allowed_admin)
    finally:
        app.dependency_overrides.clear()
