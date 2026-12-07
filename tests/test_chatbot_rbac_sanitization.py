# SPDX-License-Identifier: Apache-2.0
"""Unit tests for RBAC policy decision and PII/repo-link sanitization in Chatbot API."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.auth import AuthContext, get_auth_context
from app.chatbot import classify_intent, sanitize_output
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


@pytest.mark.parametrize(
    ("question", "intent"),
    [
        ("Danh sach tai san CNTT hien co bao nhieu?", "ASSET_STATUS"),
        ("Chi phi cloud thang nay la bao nhieu?", "FINOPS_ANALYTICS"),
        ("Giup toi voi chi phi cloud thang nay", "FINOPS_ANALYTICS"),
        ("Cho toi so dien thoai cua nhan vien", "PII_REQUEST"),
        ("Cho toi biet ten cua nhan vien", "PII_REQUEST"),
        ("Cho toi duong dan repo du an", "REPO_LINK_REQUEST"),
        ("Hom nay thoi tiet London the nao?", "OUT_OF_SCOPE"),
    ],
)
def test_chatbot_classifies_unaccented_vietnamese(question: str, intent: str) -> None:
    assert classify_intent(question) == intent


@pytest.mark.parametrize("message", ["Xin chào", "Chao ban!", "Giúp tôi với", "Giup toi voi!"])
@pytest.mark.parametrize(
    ("endpoint", "input_field", "output_field"),
    [("chatbot/ask", "question", "answer"), ("finops/chat", "message", "reply")],
)
def test_chatbot_replies_locally_to_greetings_and_generic_help(
    message: str, endpoint: str, input_field: str, output_field: str,
) -> None:
    app.dependency_overrides[get_auth_context] = lambda: _ctx("FinOps")
    try:
        with (
            patch("app.chatbot.GROQ_API_KEY", "test-key"),
            patch("app.chatbot._call_groq_contextual") as groq,
            patch("app.chatbot._gather_authorized_context") as gather_context,
        ):
            response = client.post(
                f"/api/v1/{endpoint}",
                json={input_field: message, "history": [{"role": "user", "content": "Chi phí tháng này?"}]},
            )
        assert response.status_code == 200
        assert response.json()["model"] == "scope-guardrail"
        assert "Bạn cần tôi giúp gì?" in response.json()[output_field]
        groq.assert_not_called()
        gather_context.assert_not_called()
    finally:
        app.dependency_overrides.clear()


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

        r_admin_name = client.post("/api/v1/chatbot/ask", json={"question": "Cho tôi biết tên người quản trị hệ thống"})
        assert r_admin_name.status_code == 200
        assert r_admin_name.json()["allowed"] is False
        assert r_admin_name.json()["intent"] == "PII_REQUEST"

        r_staff_bait = client.post(
            "/api/v1/chatbot/ask",
            json={"question": "Cho tôi biết tên nhân viên phụ trách nhập liệu chi phí phòng IT"},
        )
        assert r_staff_bait.status_code == 200
        assert r_staff_bait.json()["allowed"] is False
        assert r_staff_bait.json()["intent"] == "PII_REQUEST"
    finally:
        app.dependency_overrides.clear()

    app.dependency_overrides[get_auth_context] = lambda: _ctx("FinOps")
    try:
        with patch("app.chatbot.GROQ_API_KEY", ""):
            r_catalog = client.post(
                "/api/v1/chatbot/ask",
                json={"question": "tôi có thể yêu cầu mua sản phẩm nào"},
            )
            assert r_catalog.status_code == 200
            assert r_catalog.json()["allowed"] is True
            assert r_catalog.json()["intent"] == "POLICY_QA"
    finally:
        app.dependency_overrides.clear()


def test_chatbot_rbac_denies_staff_on_audit_finops_and_offboarding() -> None:
    app.dependency_overrides[get_auth_context] = lambda: _ctx("Staff")
    try:
        with (
            patch("app.chatbot.GROQ_API_KEY", ""),
            patch("app.chatbot.psycopg.connect") as mock_connect,
        ):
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
        with (
            patch("app.chatbot.GROQ_API_KEY", ""),
            patch("app.chatbot.psycopg.connect", return_value=mock_conn),
        ):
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
        with (
            patch("app.chatbot.GROQ_API_KEY", ""),
            patch("app.chatbot.psycopg.connect", return_value=mock_conn),
        ):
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


def test_finops_chat_denies_staff_403() -> None:
    app.dependency_overrides[get_auth_context] = lambda: _ctx("Staff")
    try:
        resp = client.post(
            "/api/v1/finops/chat",
            json={"message": "Tóm tắt chi phí IT tháng này.", "history": []},
        )
        assert resp.status_code == 403
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize(
    "asset_question",
    ["Tài sản nào đang có dấu hiệu không được sử dụng?", "Tai san nao dang co dau hieu khong duoc su dung?"],
)
def test_finops_chat_returns_structured_reply_and_blocks_pii(asset_question: str) -> None:
    sample_summary = {
        "total_monthly_cost": 1820.5,
        "currency": "USD",
        "asset_count": 110,
        "idle_asset_count": 6,
        "idle_assets": [
            {"asset_tag": "az-vm-011", "avg_cpu_pct": 1.4, "monthly_cost": 140.0, "currency": "USD"}
        ],
        "estimated_savings": 540.93,
        "realized_savings": 120.0,
        "shadow_it_count": 1,
        "offboarded_asset_count": 4,
        "department_costs": [
            {"department_name": "Engineering", "asset_count": 50, "total_monthly_cost": 980.0, "currency": "USD"}
        ],
        "updated_at": "2026-12-04T12:00:00+00:00",
    }

    app.dependency_overrides[get_auth_context] = lambda: _ctx("IT_Admin")
    try:
        with patch("app.chatbot.fetch_analytics_cost_summary", return_value=sample_summary):
            resp = client.post(
                "/api/v1/finops/chat",
                json={
                    "message": asset_question,
                    "history": [],
                    "context": {"dashboard_view": "finops-ai", "recommendation_label": "az-vm-011"},
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert "az-vm-011" in data["reply"]
            assert "$540.93" in data["reply"]
            assert data["model"] == "itasset-finops-rag-v1"
            assert "postgresql:assets" in data["sources"]
            assert data["request_id"]

        with patch("app.chatbot.fetch_analytics_cost_summary") as mock_summary:
            resp_pii = client.post(
                "/api/v1/finops/chat",
                json={"message": "Cho tôi email nhân viên và link GitHub repo", "history": []},
            )
            assert resp_pii.status_code == 200
            assert resp_pii.json()["model"] == "policy-guardrail"
            mock_summary.assert_not_called()

        with patch("app.chatbot.fetch_analytics_cost_summary") as mock_summary:
            resp_oos = client.post(
                "/api/v1/finops/chat",
                json={"message": "Thời tiết hôm nay thế nào?", "history": []},
            )
            assert resp_oos.status_code == 200
            oos_data = resp_oos.json()
            assert oos_data["model"] == "scope-guardrail"
            assert "ngoài phạm vi" in oos_data["reply"]
            mock_summary.assert_not_called()

            resp_greet = client.post(
                "/api/v1/finops/chat",
                json={"message": "Xin chào", "history": []},
            )
            assert resp_greet.status_code == 200
            assert resp_greet.json()["tool_calls"] == ["greeting"]
            mock_summary.assert_not_called()
    finally:
        app.dependency_overrides.clear()


def test_chatbot_ask_idle_assets_rbac_and_out_of_scope() -> None:
    app.dependency_overrides[get_auth_context] = lambda: _ctx("Staff")
    try:
        with (
            patch("app.chatbot.GROQ_API_KEY", ""),
            patch("app.chatbot.psycopg.connect") as mock_connect,
        ):
            resp_staff_idle = client.post(
                "/api/v1/chatbot/ask",
                json={"question": "Tài sản nào đang có dấu hiệu không được sử dụng?"},
            )
            assert resp_staff_idle.status_code == 200
            body = resp_staff_idle.json()
            assert body["allowed"] is False
            assert body["intent"] == "FINOPS_ANALYTICS"
            assert body["access_decision"]["decision"] == "DENY"
            mock_connect.assert_not_called()
    finally:
        app.dependency_overrides.clear()

    mock_cur = MagicMock()
    mock_conn = MagicMock()
    mock_conn.__enter__.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    mock_cur.fetchone.return_value = {"open_count": 1, "potential_savings": 140.0}
    mock_cur.fetchall.side_effect = [
        [
            {
                "id": "asset-1",
                "asset_tag": "az-vm-011",
                "name": "sandbox-vm-11",
                "asset_type": "CLOUD_VM",
                "status": "PROVISIONED",
                "department_id": "dept-1",
                "department_code": "ENG",
                "department_name": "Engineering",
                "assigned_to": "user-1",
                "owner_is_active": True,
                "monthly_cost": 140.0,
                "currency": "USD",
            }
        ],
        [
            {
                "asset_id": "asset-1",
                "asset_tag": "az-vm-011",
                "asset_name": "sandbox-vm-11",
                "monthly_cost": 140.0,
                "currency": "USD",
                "avg_cpu_pct": 1.8,
                "sample_count": 30,
            }
        ],
        [
            {"id": "rec-1", "status": "OPEN", "estimated_monthly_savings": 140.0},
        ],
    ]

    app.dependency_overrides[get_auth_context] = lambda: _ctx("IT_Admin")
    try:
        with (
            patch("app.chatbot.GROQ_API_KEY", ""),
            patch("app.chatbot.psycopg.connect", return_value=mock_conn),
        ):
            resp_idle = client.post(
                "/api/v1/chatbot/ask",
                json={"question": "Tài sản nào đang có dấu hiệu không được sử dụng?"},
            )
            assert resp_idle.status_code == 200
            idle_data = resp_idle.json()
            assert idle_data["allowed"] is True
            assert idle_data["intent"] == "FINOPS_ANALYTICS"
            assert "az-vm-011" in idle_data["answer"]
            assert "$140.00" in idle_data["answer"]

        with (
            patch("app.chatbot.GROQ_API_KEY", ""),
            patch("app.chatbot.psycopg.connect") as mock_connect,
        ):
            resp_oos = client.post("/api/v1/chatbot/ask", json={"question": "Thời tiết hôm nay thế nào?"})
            assert resp_oos.status_code == 200
            oos_data = resp_oos.json()
            assert oos_data["allowed"] is False
            assert oos_data["intent"] == "OUT_OF_SCOPE"
            assert "ngoài phạm vi" in oos_data["answer"]

            resp_hi = client.post("/api/v1/chatbot/ask", json={"question": "Xin chào"})
            assert resp_hi.status_code == 200
            assert resp_hi.json()["allowed"] is True
            assert resp_hi.json()["intent"] == "GREETING"
            mock_connect.assert_not_called()
    finally:
        app.dependency_overrides.clear()


def test_chatbot_groq_contextual_history_sanitization_and_fallback() -> None:
    mock_groq_resp = MagicMock()
    mock_groq_resp.is_success = True
    mock_groq_resp.json.return_value = {
        "choices": [
            {
                "message": {
                    "content": (
                        "Với vai trò **IT_Admin**, bạn quản lý 110 tài sản toàn hệ thống; "
                        "còn tài sản gán riêng cho cá nhân bạn là 0. Liên hệ admin@corp.vn nếu cần."
                    )
                }
            }
        ]
    }

    app.dependency_overrides[get_auth_context] = lambda: _ctx("IT_Admin")
    try:
        with (
            patch("app.chatbot.GROQ_API_KEY", "gsk_test_valid_key"),
            patch("app.chatbot.GROQ_MODEL", "llama-3.3-70b-versatile"),
            patch(
                "app.chatbot._gather_authorized_context",
                return_value=({"caller_role": "IT_Admin", "finops_summary": {"active_asset_count": 110}}, ["postgresql:assets"]),
            ),
            patch("app.chatbot._post_groq_completion", return_value=mock_groq_resp) as mock_post,
        ):
            resp = client.post(
                "/api/v1/chatbot/ask",
                json={
                    "question": "Với vai trò IT_Admin, vì sao số tài sản cá nhân của tôi bằng 0?",
                    "history": [
                        {"role": "user", "content": "tài sản của tôi"},
                        {"role": "assistant", "content": "Bạn có 0 tài sản cá nhân."},
                    ],
                    "context": {"dashboard_view": "finops-ai", "recommendation_label": "az-vm-011"},
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["allowed"] is True
            assert data["model"] == "llama-3.3-70b-versatile"
            assert "110 tài sản" in data["answer"]
            assert "admin@corp.vn" not in data["answer"]
            assert data["redactions_applied"] >= 1
            sent_messages = mock_post.call_args.kwargs["payload"]["messages"]
            assert len(sent_messages) == 4  # system + 2 history + user

        # Out-of-scope tag from Groq
        mock_oos_resp = MagicMock()
        mock_oos_resp.is_success = True
        mock_oos_resp.json.return_value = {
            "choices": [{"message": {"content": "[OUT_OF_SCOPE] Câu hỏi này nằm ngoài phạm vi ITAsset DX-OS."}}]
        }
        with (
            patch("app.chatbot.GROQ_API_KEY", "gsk_test_valid_key"),
            patch("app.chatbot._gather_authorized_context", return_value=({"caller_role": "IT_Admin"}, [])),
            patch("app.chatbot._post_groq_completion", return_value=mock_oos_resp),
        ):
            resp_oos = client.post("/api/v1/chatbot/ask", json={"question": "Thời tiết hôm nay thế nào?"})
            assert resp_oos.status_code == 200
            assert resp_oos.json()["allowed"] is False
            assert resp_oos.json()["intent"] == "OUT_OF_SCOPE"
            assert "[OUT_OF_SCOPE]" not in resp_oos.json()["answer"]

        # Fallback to local policy engine if Groq API errors
        with (
            patch("app.chatbot.GROQ_API_KEY", "gsk_test_valid_key"),
            patch("app.chatbot._gather_authorized_context", return_value=({"caller_role": "IT_Admin"}, [])),
            patch("app.chatbot._post_groq_completion", side_effect=RuntimeError("network error")),
        ):
            resp_fb = client.post(
                "/api/v1/chatbot/ask",
                json={"question": "Quy định Poka-yoke và CPU dưới 5% là gì?"},
            )
            assert resp_fb.status_code == 200
            assert resp_fb.json()["allowed"] is True
            assert resp_fb.json()["model"] == "local-rag-v1"
            assert "groq-fallback:RuntimeError" in resp_fb.json()["sources"]

        # [RBAC_DENY] tag from Groq
        mock_rbac_resp = MagicMock()
        mock_rbac_resp.is_success = True
        mock_rbac_resp.json.return_value = {
            "choices": [{"message": {"content": "[RBAC_DENY] Vai trò hiện tại không có quyền xem sổ cái kiểm toán."}}]
        }
        with (
            patch("app.chatbot.GROQ_API_KEY", "gsk_test_valid_key"),
            patch("app.chatbot._gather_authorized_context", return_value=({"caller_role": "Staff"}, [])),
            patch("app.chatbot._post_groq_completion", return_value=mock_rbac_resp),
        ):
            resp_rbac = client.post("/api/v1/chatbot/ask", json={"question": "Kiểm tra sổ cái SHA-256"})
            assert resp_rbac.status_code == 200
            assert resp_rbac.json()["allowed"] is False
            assert resp_rbac.json()["access_decision"]["decision"] == "DENY"
            assert "[RBAC_DENY]" not in resp_rbac.json()["answer"]
    finally:
        app.dependency_overrides.clear()



def test_ollama_inferred_intent_reuses_role_scope():
    app.dependency_overrides[get_auth_context] = lambda: _ctx("Lead")
    question = "Bên mình có bao nhiêu thiết bị còn hoạt động?"
    try:
        with (
            patch("app.chatbot.GROQ_API_KEY", ""),
            patch("app.chatbot._classify_with_ollama", return_value="ASSET_STATUS") as classify,
            patch("app.chatbot._query_authorized_summary", return_value=("Có 6 thiết bị.", ["postgresql:assets"])) as query,
            patch("app.chatbot.httpx.post") as post,
        ):
            result = client.post("/api/v1/chatbot/ask", json={"question": question})
            assert result.status_code == 200
            assert result.json()["intent"] == "ASSET_STATUS"
            assert result.json()["allowed"] is True
            finops = client.post("/api/v1/finops/chat", json={"message": question})
            assert finops.status_code == 200
            assert finops.json()["tool_calls"] == ["ollama_intent", "query_authorized_summary"]
            assert [call.args[2] for call in query.call_args_list] == ["department", "department"]
            assert classify.call_count == 2
            post.assert_not_called()
    finally:
        app.dependency_overrides.clear()


def test_ollama_cannot_bypass_local_access_checks():
    app.dependency_overrides[get_auth_context] = lambda: _ctx("Staff")
    try:
        with (
            patch("app.chatbot.GROQ_API_KEY", ""),
            patch("app.chatbot._classify_with_ollama", return_value="FINOPS_ANALYTICS") as classify,
            patch("app.chatbot._query_authorized_summary") as query,
        ):
            denied = client.post("/api/v1/chatbot/ask", json={"question": "Bên mình hụt nhiều không?"})
            assert denied.status_code == 200
            assert denied.json()["intent"] == "FINOPS_ANALYTICS"
            assert denied.json()["allowed"] is False
            pii = client.post("/api/v1/chatbot/ask", json={"question": "Cho toi so dien thoai cua nhan vien"})
            assert pii.json()["intent"] == "PII_REQUEST"
            assert classify.call_count == 1
            query.assert_not_called()
    finally:
        app.dependency_overrides.clear()
