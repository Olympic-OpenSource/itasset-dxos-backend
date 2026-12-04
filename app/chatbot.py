# SPDX-License-Identifier: Apache-2.0
"""RBAC-enforced, PII-safe & repo-link-safe Chatbot Q&A service for ITAsset DX-OS."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Optional

import httpx
import psycopg
from fastapi import APIRouter, Depends
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from app.auth import AuthContext, apply_rls_context, get_auth_context, get_pg_dsn

POLICIES_DIR = Path(__file__).resolve().parent.parent / "data" / "policies"
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "").strip().rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:1.5b")
CHATBOT_USE_OLLAMA = os.getenv("CHATBOT_USE_OLLAMA", "false").lower() == "true"

# Regex patterns for strict output sanitization (Defense-in-Depth)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+84|0)(?:3|5|7|8|9)\d(?:[\s.-]?\d){7}(?!\d)")
_ID_CARD_RE = re.compile(r"(?i)(?:cccd|cmnd|identity\s*id|căn\s*cước)\s*[:#]?\s*\d{9,12}")
_REPO_URL_RE = re.compile(
    r"(?:https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/[^\s)\]>\"']+|"
    r"git@(?:github\.com|gitlab\.com|bitbucket\.org):[^\s)\]>\"']+)",
    re.IGNORECASE,
)
_REPO_SLUG_RE = re.compile(
    r"\b(?:Olympic-OpenSource/[A-Za-z0-9_.-]+|"
    r"itasset-dxos-(?:core|backend|frontend)(?:/[^\s)\]>\"']*)?)\b",
    re.IGNORECASE,
)


class ChatbotAskRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)
    session_id: Optional[str] = Field(default=None, max_length=128)


class AccessDecisionOut(BaseModel):
    decision: Literal["ALLOW", "DENY"]
    role: str
    scope: str
    resource: str
    reason: str


class ChatbotAskResponse(BaseModel):
    answer: str
    allowed: bool
    intent: str
    access_decision: AccessDecisionOut
    sources: list[str] = Field(default_factory=list)
    redactions_applied: int = 0


@dataclass(frozen=True)
class IntentRule:
    resource: str
    allowed_roles: dict[str, str]  # role -> scope ("self" | "department" | "global" | "public_policy")
    deny_reason: str


INTENT_RULES: dict[str, IntentRule] = {
    "REPO_LINK_REQUEST": IntentRule(
        resource="repository_links",
        allowed_roles={},
        deny_reason="Chính sách bảo mật Chatbot không cho phép cung cấp đường dẫn kho mã nguồn (repository URL) của dự án.",
    ),
    "PII_REQUEST": IntentRule(
        resource="personal_data",
        allowed_roles={},
        deny_reason="Chính sách bảo mật Chatbot nghiêm cấm truy xuất hoặc hiển thị thông tin cá nhân (email, số điện thoại, họ tên, CCCD).",
    ),
    "POLICY_QA": IntentRule(
        resource="policies",
        allowed_roles={
            "Staff": "public_policy",
            "Lead": "public_policy",
            "IT_Admin": "public_policy",
            "FinOps": "public_policy",
        },
        deny_reason="Vai trò hiện tại không có quyền tra cứu quy chế.",
    ),
    "ASSET_STATUS": IntentRule(
        resource="assets",
        allowed_roles={
            "Staff": "self",
            "Lead": "department",
            "IT_Admin": "global",
            "FinOps": "global",
        },
        deny_reason="Vai trò hiện tại không được phép truy vấn danh sách tài sản.",
    ),
    "REQUEST_STATUS": IntentRule(
        resource="asset_requests",
        allowed_roles={
            "Staff": "self",
            "Lead": "department",
            "IT_Admin": "global",
        },
        deny_reason="Chỉ Staff (đơn cá nhân), Lead (phòng ban) hoặc IT_Admin mới được phép xem trạng thái đơn yêu cầu.",
    ),
    "FINOPS_ANALYTICS": IntentRule(
        resource="finops_recommendations",
        allowed_roles={
            "Lead": "department",
            "IT_Admin": "global",
            "FinOps": "global",
        },
        deny_reason="Dữ liệu phân tích chi phí FinOps & tài nguyên lãng phí chỉ dành cho vai trò FinOps, IT_Admin hoặc Lead (theo phòng ban).",
    ),
    "USER_OFFBOARDING": IntentRule(
        resource="users",
        allowed_roles={
            "Lead": "department",
            "IT_Admin": "global",
        },
        deny_reason="Dữ liệu nhân sự & trạng thái Offboarding chỉ dành cho IT_Admin hoặc Lead (phạm vi phòng ban, đã ẩn PII).",
    ),
    "AUDIT_LEDGER": IntentRule(
        resource="asset_audit_trail",
        allowed_roles={
            "Lead": "department",
            "IT_Admin": "global",
            "FinOps": "global",
        },
        deny_reason="Nhật ký kiểm toán SHA-256 chỉ dành cho vai trò Lead, IT_Admin hoặc FinOps.",
    ),
}


def classify_intent(question: str) -> str:
    """Classify the user's question into a governed intent before any data lookup."""
    q = question.lower()
    if any(k in q for k in ("github", "gitlab", "bitbucket", "link repo", "url repo", "đường dẫn repo", "kho mã nguồn", "clone ", "source repo")):
        return "REPO_LINK_REQUEST"
    if any(k in q for k in ("email", "số điện thoại", "sdt", "phone", "cccd", "cmnd", "họ tên", "thông tin cá nhân", "pii", "địa chỉ nhà")):
        return "PII_REQUEST"
    if any(k in q for k in ("audit", "sổ cái", "sha-256", "sha256", "chuỗi băm", "hash chain")):
        return "AUDIT_LEDGER"
    if any(k in q for k in ("offboard", "nghỉ việc", "nhân sự", "nhân viên", "user", "tài khoản bị khóa")):
        return "USER_OFFBOARDING"
    if any(k in q for k in ("finops", "tiết kiệm", "lãng phí", "chi phí", "zombie", "cost", "pricing", "ngân sách")):
        if any(k in q for k in ("quy chế", "quy định", "tiêu chuẩn", "hướng dẫn", "ngưỡng", "chính sách", "policy")):
            return "POLICY_QA"
        return "FINOPS_ANALYTICS"
    if any(k in q for k in ("đơn", "yêu cầu", "request", "approve", "duyệt", "reject", "chờ duyệt")):
        if any(k in q for k in ("cách", "quy trình", "giới hạn", "poka-yoke", "tối đa", "bao nhiêu ngày")):
            return "POLICY_QA"
        return "REQUEST_STATUS"
    if any(k in q for k in ("tài sản của tôi", "máy của tôi", "my asset", "danh sách tài sản", "tài sản đang", "orphaned", "sandbox đang chạy")):
        return "ASSET_STATUS"
    return "POLICY_QA"


def evaluate_access(role: str, intent: str) -> AccessDecisionOut:
    """Evaluate RBAC access policy for the requested intent prior to answering."""
    rule = INTENT_RULES.get(intent, INTENT_RULES["POLICY_QA"])
    scope = rule.allowed_roles.get(role)
    if not scope:
        return AccessDecisionOut(
            decision="DENY",
            role=role,
            scope="none",
            resource=rule.resource,
            reason=rule.deny_reason,
        )
    return AccessDecisionOut(
        decision="ALLOW",
        role=role,
        scope=scope,
        resource=rule.resource,
        reason=f"Vai trò '{role}' được phép truy cập '{rule.resource}' ở phạm vi '{scope}'.",
    )


def sanitize_output(text: str) -> tuple[str, int]:
    """Strip any PII (emails, phones, ID cards) and project repository URLs/slugs."""
    redactions = 0
    for pattern, replacement in (
        (_REPO_URL_RE, "[REDACTED_REPO_LINK]"),
        (_REPO_SLUG_RE, "[REDACTED_REPO_REF]"),
        (_EMAIL_RE, "[REDACTED_EMAIL]"),
        (_PHONE_RE, "[REDACTED_PHONE]"),
        (_ID_CARD_RE, "[REDACTED_ID]"),
    ):
        text, count = pattern.subn(replacement, text)
        redactions += count
    return text, redactions


def _search_policies(question: str, top_k: int = 2) -> tuple[str, list[str]]:
    """Retrieve the most relevant policy sections from /data/policies/*.md."""
    if not POLICIES_DIR.is_dir():
        return (
            "Hệ thống áp dụng quy chuẩn Poka-yoke (tối đa 4 vCPU, 4096 MB RAM, 14 ngày TTL), "
            "ISO/IEC 27001 A.9.2.6 (khóa phiên tức thì khi nghỉ việc) và FinOps (CPU < 5% trong 14 ngày, SaaS > 30 ngày).",
            [],
        )

    terms = [t for t in re.findall(r"[a-zA-Z0-9À-ỹ_-]{2,}", question.lower()) if len(t) >= 2]
    scored_sections: list[tuple[int, str, str]] = []

    for md_file in sorted(POLICIES_DIR.glob("*.md")):
        raw_text = md_file.read_text(encoding="utf-8", errors="replace")
        sections = re.split(r"(?m)^##+\s+", raw_text)
        for sec in sections:
            clean = sec.strip()
            if not clean or clean.startswith("<!--"):
                continue
            low = clean.lower()
            score = sum(1 for t in terms if t in low)
            if score > 0:
                scored_sections.append((score, md_file.name, clean))

    if not scored_sections:
        return (
            "Các quy chế chính của hệ thống: (1) Xin cấp sandbox tối đa 4 vCPU, 4096 MB RAM, TTL <= 14 ngày (Poka-yoke); "
            "(2) Máy chủ CPU < 5% liên tục 14 ngày sẽ được đề xuất thu hồi/hạ cấu hình; "
            "(3) License SaaS không sử dụng > 30 ngày bị thu hồi; "
            "(4) Offboarding kích hoạt Kill-switch khóa Keycloak và gắn cờ ORPHANED theo ISO/IEC 27001 A.9.2.6.",
            [],
        )

    scored_sections.sort(key=lambda item: item[0], reverse=True)
    picked = scored_sections[:top_k]
    sources = list(dict.fromkeys(fname for _, fname, _ in picked))
    snippets = []
    for _, fname, sec in picked:
        lines = [ln.strip() for ln in sec.splitlines() if ln.strip() and not ln.strip().startswith("<!--")]
        snippets.append(f"[{fname}] " + " ".join(lines[:4])[:420])
    return "\n\n".join(snippets), sources


def _query_authorized_summary(intent: str, auth: AuthContext, scope: str) -> tuple[str, list[str]]:
    """Query PostgreSQL strictly within the authorized RBAC + RLS scope without selecting PII columns."""
    with psycopg.connect(get_pg_dsn(), connect_timeout=5, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            apply_rls_context(cur, auth)

            if intent == "ASSET_STATUS":
                if scope == "self":
                    cur.execute(
                        """
                        SELECT status, COUNT(*)::INT AS cnt
                          FROM assets
                         WHERE assigned_to = %s::UUID
                         GROUP BY status
                         ORDER BY status
                        """,
                        (auth.user_id,),
                    )
                else:
                    cur.execute(
                        """
                        SELECT status, COUNT(*)::INT AS cnt
                          FROM assets
                         GROUP BY status
                         ORDER BY status
                        """
                    )
                rows = cur.fetchall()
                summary = ", ".join(f"{r['status']}: {r['cnt']}" for r in rows) or "0 tài sản"
                return f"Thống kê tài sản trong phạm vi '{scope}': {summary}.", ["postgresql:assets"]

            if intent == "REQUEST_STATUS":
                if scope == "self":
                    cur.execute(
                        """
                        SELECT status, COUNT(*)::INT AS cnt
                          FROM asset_requests
                         WHERE requester_id = %s::UUID
                         GROUP BY status
                         ORDER BY status
                        """,
                        (auth.user_id,),
                    )
                else:
                    cur.execute(
                        """
                        SELECT status, COUNT(*)::INT AS cnt
                          FROM asset_requests
                         GROUP BY status
                         ORDER BY status
                        """
                    )
                rows = cur.fetchall()
                summary = ", ".join(f"{r['status']}: {r['cnt']}" for r in rows) or "0 yêu cầu"
                return f"Trạng thái yêu cầu cấp phát trong phạm vi '{scope}': {summary}.", ["postgresql:asset_requests"]

            if intent == "FINOPS_ANALYTICS":
                cur.execute(
                    """
                    SELECT COUNT(*)::INT AS open_count,
                           COALESCE(SUM(estimated_monthly_savings), 0)::FLOAT AS potential_savings
                      FROM finops_recommendations
                     WHERE status = 'OPEN'
                    """
                )
                row = cur.fetchone() or {"open_count": 0, "potential_savings": 0.0}
                return (
                    f"Hiện có {row['open_count']} khuyến nghị FinOps đang mở (OPEN) "
                    f"với tổng mức tiết kiệm ước tính ${row['potential_savings']:.2f}/tháng.",
                    ["postgresql:finops_recommendations"],
                )

            if intent == "USER_OFFBOARDING":
                # Explicitly aggregate counts ONLY — never return names, usernames, or emails (0 PII).
                if scope == "department":
                    cur.execute(
                        """
                        SELECT is_active, COUNT(*)::INT AS cnt
                          FROM users
                         WHERE department_id = %s::UUID
                         GROUP BY is_active
                        """,
                        (auth.department_id,),
                    )
                else:
                    cur.execute(
                        """
                        SELECT is_active, COUNT(*)::INT AS cnt
                          FROM users
                         GROUP BY is_active
                        """
                    )
                rows = cur.fetchall()
                active = sum(r["cnt"] for r in rows if r["is_active"])
                offboarded = sum(r["cnt"] for r in rows if not r["is_active"])
                return (
                    f"Thống kê trạng thái tài khoản (ẩn danh, phạm vi '{scope}'): "
                    f"Đang hoạt động = {active}, Đã offboard = {offboarded}.",
                    ["postgresql:users (aggregated)"],
                )

            if intent == "AUDIT_LEDGER":
                cur.execute("SELECT COUNT(*)::INT AS total_records FROM asset_audit_trail")
                row = cur.fetchone() or {"total_records": 0}
                return (
                    f"Sổ cái bất biến SHA-256 hiện ghi nhận {row['total_records']} bản ghi kiểm toán.",
                    ["postgresql:asset_audit_trail"],
                )

    return "Không có dữ liệu phù hợp.", []


def _maybe_polish_with_ollama(question: str, context: str) -> str:
    """Optionally polish the authorized, redacted context with local Ollama without exposing secrets."""
    if not (CHATBOT_USE_OLLAMA and OLLAMA_BASE_URL):
        return context
    prompt = (
        "Bạn là trợ lý nội bộ ITAsset DX-OS. Chỉ trả lời ngắn gọn bằng tiếng Việt dựa trên ngữ cảnh sau. "
        "Tuyệt đối không bịa đặt, không đưa thông tin cá nhân, không đưa URL/link repository.\n\n"
        f"Ngữ cảnh:\n{context}\n\nCâu hỏi: {question}\nTrả lời:"
    )
    try:
        resp = httpx.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False},
            timeout=10.0,
        )
        if resp.is_success:
            generated = (resp.json().get("response") or "").strip()
            if generated:
                return generated
    except Exception:
        pass
    return context


router = APIRouter(prefix="/api/v1/chatbot", tags=["chatbot"])


@router.get("/capabilities")
def get_chatbot_capabilities(
    auth: AuthContext = Depends(get_auth_context),
) -> dict[str, Any]:
    """Return what intents and scopes the authenticated caller's role is permitted to query."""
    allowed_intents = []
    denied_intents = []
    for intent_name in INTENT_RULES:
        decision = evaluate_access(auth.role, intent_name)
        entry = {
            "intent": intent_name,
            "resource": decision.resource,
            "scope": decision.scope,
        }
        if decision.decision == "ALLOW":
            allowed_intents.append(entry)
        else:
            denied_intents.append({**entry, "reason": decision.reason})

    return {
        "role": auth.role,
        "allowed": allowed_intents,
        "denied": denied_intents,
        "privacy_guardrails": {
            "pii_redaction": True,
            "repository_link_blocking": True,
        },
    }


@router.post("/ask", response_model=ChatbotAskResponse)
def ask_chatbot(
    body: ChatbotAskRequest,
    auth: AuthContext = Depends(get_auth_context),
) -> ChatbotAskResponse:
    """Answer user questions only after RBAC policy decision and PII/repo-link sanitization."""
    intent = classify_intent(body.question)
    decision = evaluate_access(auth.role, intent)

    if decision.decision == "DENY":
        safe_reason, redactions = sanitize_output(decision.reason)
        return ChatbotAskResponse(
            answer=f"Truy cập bị từ chối: {safe_reason}",
            allowed=False,
            intent=intent,
            access_decision=decision,
            sources=[],
            redactions_applied=redactions,
        )

    if intent == "POLICY_QA":
        raw_answer, sources = _search_policies(body.question)
    else:
        try:
            raw_answer, sources = _query_authorized_summary(intent, auth, decision.scope)
        except Exception:
            raw_answer, sources = _search_policies(body.question)

    polished = _maybe_polish_with_ollama(body.question, raw_answer)
    safe_answer, redactions = sanitize_output(polished)
    return ChatbotAskResponse(
        answer=safe_answer,
        allowed=True,
        intent=intent,
        access_decision=decision,
        sources=sources,
        redactions_applied=redactions,
    )
