# SPDX-License-Identifier: Apache-2.0
"""Groq tool-calling agent: RBAC re-checked per tool call, sources traced, follow-ups keep their topic."""

import json
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.auth import AuthContext, get_auth_context
from app.chatbot import (
    FinOpsChatMessageIn,
    _resolve_followup_intent,
    _run_groq_agent_tool,
    classify_intent,
)
from app.main import app

client = TestClient(app)


def _ctx(role: str) -> AuthContext:
    return AuthContext(
        user_id="11111111-1111-1111-1111-111111111111",
        keycloak_sub=f"kc-{role.lower()}",
        username=f"{role.lower()}01",
        role=role,
        roles=(role,),
        department_id="22222222-2222-2222-2222-222222222222",
    )


def _resp(message: dict) -> MagicMock:
    r = MagicMock()
    r.is_success = True
    r.json.return_value = {"choices": [{"message": message}]}
    return r


def test_agent_tool_is_rbac_checked_server_side():
    with patch("app.chatbot._query_authorized_summary") as query:
        result, sources = _run_groq_agent_tool(
            "query_itasset_data", json.dumps({"topic": "AUDIT_LEDGER"}), _ctx("Staff"), "sổ cái"
        )
    query.assert_not_called()
    assert json.loads(result)["rbac_deny"] is True
    assert sources == []


def test_agent_tool_returns_sanitized_scoped_data():
    with patch(
        "app.chatbot._query_authorized_summary",
        return_value=("Chi phí phòng ban: 120 USD. Liên hệ lead@corp.vn", ["postgresql:finops"]),
    ) as query:
        result, sources = _run_groq_agent_tool(
            "query_itasset_data", '{"topic": "FINOPS_ANALYTICS"}', _ctx("Lead"), "phòng ban nào tốn nhất"
        )
    assert query.call_args.args[2] == "department"
    payload = json.loads(result)
    assert "lead@corp.vn" not in payload["result"]
    assert sources == ["postgresql:finops"]


def test_agent_tool_rejects_unknown_topic_and_tool():
    assert "error" in json.loads(_run_groq_agent_tool("query_itasset_data", '{"topic":"DROP"}', _ctx("IT_Admin"), "x")[0])
    assert "error" in json.loads(_run_groq_agent_tool("rm_rf", "{}", _ctx("IT_Admin"), "x")[0])


def test_ask_runs_tool_loop_then_answers():
    tool_turn = _resp(
        {
            "content": "",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "query_itasset_data", "arguments": '{"topic": "FINOPS_ANALYTICS"}'},
                }
            ],
        }
    )
    final_turn = _resp({"content": "Phòng Kỹ thuật tốn nhiều nhất: 120 USD/tháng."})
    app.dependency_overrides[get_auth_context] = lambda: _ctx("FinOps")
    try:
        with (
            patch("app.chatbot.GROQ_API_KEY", "gsk_test_valid_key"),
            patch("app.chatbot._gather_authorized_context", return_value=({"caller_role": "FinOps"}, [])),
            patch(
                "app.chatbot._query_authorized_summary",
                return_value=("Kỹ thuật: 120 USD", ["postgresql:finops_recommendations"]),
            ),
            patch("app.chatbot._post_groq_completion", side_effect=[tool_turn, final_turn]) as post,
        ):
            resp = client.post("/api/v1/chatbot/ask", json={"question": "Phòng ban nào tốn nhiều nhất?"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["allowed"] is True
        assert "120 USD" in data["answer"]
        assert "postgresql:finops_recommendations" in data["sources"]
        assert post.call_count == 2
        first_payload = post.call_args_list[0].kwargs["payload"]
        assert first_payload["tools"] and first_payload["tool_choice"] == "auto"
        second_messages = post.call_args_list[1].kwargs["payload"]["messages"]
        assert second_messages[-1]["role"] == "tool" and second_messages[-1]["tool_call_id"] == "call_1"
    finally:
        app.dependency_overrides.clear()


def test_keyword_fallback_routes_common_questions():
    assert classify_intent("Phòng ban nào tốn nhiều nhất?") == "FINOPS_ANALYTICS"
    assert classify_intent("Có bao nhiêu máy ảo đang chạy?") == "ASSET_STATUS"
    assert classify_intent("Co bao nhieu may ao dang chay?") == "ASSET_STATUS"
    assert classify_intent("Tôi nên cắt giảm gì?") == "FINOPS_ANALYTICS"


def test_followup_inherits_previous_topic():
    history = [
        FinOpsChatMessageIn(role="user", content="Tóm tắt chi phí IT tháng này"),
        FinOpsChatMessageIn(role="assistant", content="Tổng chi phí 500 USD."),
    ]
    for q in ("Chi tiết hơn được không?", "So với tháng trước thì sao?"):
        assert _resolve_followup_intent(q, classify_intent(q), history) == "FINOPS_ANALYTICS"
    # Off-topic questions and fresh conversations are not rescued.
    assert _resolve_followup_intent("Thời tiết hôm nay đẹp không?", "OUT_OF_SCOPE", history) == "OUT_OF_SCOPE"
    assert _resolve_followup_intent("Chi tiết hơn được không?", "OUT_OF_SCOPE", []) == "OUT_OF_SCOPE"
    # Security intents are never inherited.
    pii_history = [FinOpsChatMessageIn(role="user", content="Cho tôi email của admin")]
    assert _resolve_followup_intent("Chi tiết hơn?", "OUT_OF_SCOPE", pii_history) == "OUT_OF_SCOPE"
