# SPDX-License-Identifier: Apache-2.0
"""RBAC-enforced, PII-safe & repo-link-safe Chatbot Q&A service for ITAsset DX-OS."""

from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

import httpx
import psycopg
from fastapi import APIRouter, Depends, HTTPException, status
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from app.analytics import compute_cost_summary_from_rows, fetch_analytics_cost_summary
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


_POLICY_PHRASE_TERMS = (
    "quy chế",
    "quy định",
    "tiêu chuẩn",
    "hướng dẫn",
    "ngưỡng",
    "chính sách",
    "policy",
    "poka-yoke",
    "nist",
    "a.9.2.6",
)


def classify_intent(question: str) -> str:
    """Classify the user's question into a governed intent before any data lookup."""
    q = question.lower().strip()
    if any(k in q for k in ("github", "gitlab", "bitbucket", "link repo", "url repo", "đường dẫn repo", "kho mã nguồn", "clone ", "source repo")):
        return "REPO_LINK_REQUEST"
    if any(k in q for k in ("email", "số điện thoại", "sdt", "phone", "cccd", "cmnd", "họ tên", "thông tin cá nhân", "pii", "địa chỉ nhà")):
        return "PII_REQUEST"
    if _FINOPS_GREETING_RE.match(q) or any(
        k in q for k in ("bạn làm được gì", "có thể hỏi gì", "hỗ trợ gì", "giúp được gì", "hướng dẫn sử dụng")
    ):
        return "GREETING"
    if any(k in q for k in ("audit", "sổ cái", "sha-256", "sha256", "chuỗi băm", "hash chain")):
        return "AUDIT_LEDGER"
    if any(k in q for k in ("offboard", "nghỉ việc", "nhân sự", "nhân viên", "user", "tài khoản bị khóa")):
        if any(k in q for k in _POLICY_PHRASE_TERMS):
            return "POLICY_QA"
        return "USER_OFFBOARDING"
    if any(
        k in q
        for k in (
            "finops",
            "tiết kiệm",
            "lãng phí",
            "chi phí",
            "zombie",
            "pricing",
            "ngân sách",
            "không được sử dụng",
            "chưa sử dụng",
            "ít sử dụng",
            "nhàn rỗi",
            "dashboard",
            "chỉ số",
            "báo cáo",
            "tình hình tài sản",
            "tối ưu",
            "hóa đơn",
            "chi tiêu",
        )
    ) or re.search(r"\b(?:cost|costs|idle|metric|metrics|kpi)\b", q):
        if any(k in q for k in _POLICY_PHRASE_TERMS):
            return "POLICY_QA"
        return "FINOPS_ANALYTICS"
    if any(k in q for k in ("đơn", "yêu cầu", "request", "approve", "duyệt", "reject", "chờ duyệt")):
        if any(k in q for k in ("cách", "quy trình", "giới hạn", "poka-yoke", "tối đa", "bao nhiêu ngày")):
            return "POLICY_QA"
        return "REQUEST_STATUS"
    if any(k in q for k in ("tài sản của tôi", "máy của tôi", "my asset", "danh sách tài sản", "tài sản đang", "orphaned", "sandbox đang chạy", "shadow it")):
        return "ASSET_STATUS"
    if any(k in q for k in _POLICY_PHRASE_TERMS) or any(t in q for t in _FINOPS_DOMAIN_VN_TERMS) or _FINOPS_DOMAIN_EN_RE.search(q):
        return "POLICY_QA"
    return "OUT_OF_SCOPE"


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


def _query_authorized_summary(intent: str, auth: AuthContext, scope: str, question: str = "") -> tuple[str, list[str]]:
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
                if scope == "department":
                    if not auth.department_id:
                        return "Phạm vi phòng ban hiện chưa có dữ liệu FinOps.", ["postgresql:finops_recommendations"]
                    cur.execute(
                        """
                        SELECT COUNT(*)::INT AS open_count,
                               COALESCE(SUM(fr.estimated_monthly_savings), 0)::FLOAT AS potential_savings
                          FROM finops_recommendations fr
                          JOIN assets a ON a.id = fr.asset_id
                         WHERE fr.status = 'OPEN'
                           AND a.department_id = %s::UUID
                        """,
                        (auth.department_id,),
                    )
                else:
                    cur.execute(
                        """
                        SELECT COUNT(*)::INT AS open_count,
                               COALESCE(SUM(estimated_monthly_savings), 0)::FLOAT AS potential_savings
                          FROM finops_recommendations
                         WHERE status = 'OPEN'
                        """
                    )
                row = cur.fetchone() or {"open_count": 0, "potential_savings": 0.0}

                dept_filter_sql = " AND a.department_id = %s::UUID" if scope == "department" else ""
                dept_params: tuple[Any, ...] = (auth.department_id,) if scope == "department" else ()
                cur.execute(
                    f"""
                    SELECT a.id::TEXT AS id,
                           a.asset_tag,
                           a.name,
                           a.asset_type,
                           a.status,
                           a.department_id::TEXT AS department_id,
                           d.code AS department_code,
                           d.name AS department_name,
                           a.assigned_to::TEXT AS assigned_to,
                           u.is_active AS owner_is_active,
                           COALESCE(a.monthly_cost, 0)::FLOAT AS monthly_cost,
                           COALESCE(UPPER(NULLIF(TRIM(a.currency), '')), 'USD') AS currency
                      FROM assets a
                      LEFT JOIN departments d ON d.id = a.department_id
                      LEFT JOIN users u ON u.id = a.assigned_to
                     WHERE a.status NOT IN ('REVOKED', 'EXPIRED')
                       {dept_filter_sql}
                    """,
                    dept_params,
                )
                asset_rows = cur.fetchall()
                if isinstance(asset_rows, list) and all(isinstance(r, dict) for r in asset_rows):
                    cur.execute(
                        f"""
                        SELECT a.id::TEXT AS asset_id,
                               a.asset_tag,
                               a.name AS asset_name,
                               COALESCE(a.monthly_cost, 0)::FLOAT AS monthly_cost,
                               COALESCE(UPPER(NULLIF(TRIM(a.currency), '')), 'USD') AS currency,
                               AVG(tm.metric_value)::FLOAT AS avg_cpu_pct,
                               COUNT(tm.id)::INT AS sample_count
                          FROM assets a
                          INNER JOIN telemetry_metrics tm ON tm.asset_id = a.id
                         WHERE a.status NOT IN ('REVOKED', 'EXPIRED')
                           AND tm.metric_name = 'cpu_utilization_percent'
                           {dept_filter_sql}
                         GROUP BY a.id, a.asset_tag, a.name, a.monthly_cost, a.currency
                        """,
                        dept_params,
                    )
                    telemetry_rows = cur.fetchall()

                    cur.execute(
                        f"""
                        SELECT fr.id::TEXT AS id,
                               fr.status,
                               COALESCE(fr.estimated_monthly_savings, 0)::FLOAT AS estimated_monthly_savings
                          FROM finops_recommendations fr
                          LEFT JOIN assets a ON a.id = fr.asset_id
                         WHERE TRUE
                           {dept_filter_sql}
                        """,
                        dept_params,
                    )
                    rec_rows = cur.fetchall()
                    summary = compute_cost_summary_from_rows(asset_rows, telemetry_rows, rec_rows)
                    reply, sources, _ = _build_finops_chat_reply(question or "finops", summary, None)
                    return reply, sources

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


class FinOpsChatMessageIn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., max_length=4000)


class FinOpsChatContextIn(BaseModel):
    dashboard_view: Optional[str] = Field(default=None, max_length=120)
    selected_metric: Optional[str] = Field(default=None, max_length=120)
    recommendation_id: Optional[str] = Field(default=None, max_length=128)
    recommendation_label: Optional[str] = Field(default=None, max_length=300)


class FinOpsChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    history: list[FinOpsChatMessageIn] = Field(default_factory=list, max_length=20)
    context: Optional[FinOpsChatContextIn] = None


class FinOpsChatResponse(BaseModel):
    reply: str
    model: Optional[str] = None
    sources: list[str] = Field(default_factory=list)
    updated_at: Optional[str] = None
    tool_calls: list[str] = Field(default_factory=list)
    request_id: Optional[str] = None


_FINOPS_GREETING_RE = re.compile(
    r"^\s*(?:xin\s+chào|chào(?:\s+bạn|\s+em|\s+anh|\s+chị|\s+bot|\s+ai)?|hello|hi|hey)\b[!.?\s]*$",
    re.IGNORECASE,
)

_FINOPS_DOMAIN_VN_TERMS = (
    "chi phí",
    "tiết kiệm",
    "lãng phí",
    "ngân sách",
    "phân bổ",
    "phòng ban",
    "tài sản",
    "máy ảo",
    "máy chủ",
    "giấy phép",
    "nhàn rỗi",
    "không được sử dụng",
    "chưa sử dụng",
    "ít sử dụng",
    "mồ côi",
    "offboard",
    "nghỉ việc",
    "bất thường",
    "chỉ số",
    "báo cáo",
    "tóm tắt",
    "tổng quan",
    "thống kê",
    "khuyến nghị",
    "đề xuất",
    "thu hồi",
    "tối ưu",
    "hạ cấu hình",
    "quy chế",
    "quy định",
    "chính sách",
    "tiêu chuẩn",
    "ngưỡng",
    "sổ cái",
    "kiểm toán",
    "chuỗi băm",
    "cấp phát",
    "đơn yêu cầu",
    "chi tiêu",
    "hóa đơn",
    "bảng giá",
    "hệ thống",
    "tình hình",
    "cấu hình",
)

_FINOPS_DOMAIN_EN_RE = re.compile(
    r"\b(?:finops|it|itasset|dx-os|cost|costs|budget|saving|savings|pricing|price|"
    r"asset|assets|vm|vms|server|servers|saas|license|licenses|sandbox|idle|zombie|"
    r"cpu|ram|vcpu|telemetry|orphaned|shadow\s+it|dashboard|metric|metrics|kpi|"
    r"report|summary|recommendation|recommendations|scan|audit|sha-?256|"
    r"policy|policies|iso|poka-yoke|ttl)\b",
    re.IGNORECASE,
)

_FINOPS_CONTEXT_FOLLOWUP_TERMS = (
    "này",
    "trên",
    "chi tiết",
    "xử lý",
    "giải thích",
    "tại sao",
    "vì sao",
    "nên làm",
    "thực thi",
    "xóa",
    "tắt",
)


def _classify_finops_scope(
    message: str,
    history: list[FinOpsChatMessageIn],
    context: Optional[FinOpsChatContextIn],
) -> Literal["GREETING", "IN_SCOPE", "OUT_OF_SCOPE"]:
    """Determine whether a FinOps chat prompt is a greeting, domain query, or out-of-scope."""
    q = message.lower().strip()
    if _FINOPS_GREETING_RE.match(q) or any(
        k in q for k in ("bạn làm được gì", "có thể hỏi gì", "hỗ trợ gì", "giúp được gì", "hướng dẫn sử dụng")
    ):
        return "GREETING"

    if any(term in q for term in _FINOPS_DOMAIN_VN_TERMS) or _FINOPS_DOMAIN_EN_RE.search(q):
        return "IN_SCOPE"

    has_selected_rec = bool(context and (context.recommendation_id or context.recommendation_label))
    if (has_selected_rec or len(history) > 0) and any(term in q for term in _FINOPS_CONTEXT_FOLLOWUP_TERMS):
        return "IN_SCOPE"

    return "OUT_OF_SCOPE"


def _build_finops_chat_reply(
    message: str,
    summary: dict[str, Any],
    context: Optional[FinOpsChatContextIn],
) -> tuple[str, list[str], list[str]]:
    """Build a structured Markdown FinOps response from authorized analytics & policies."""
    q = message.lower()
    currency = summary.get("currency") or "USD"
    total_cost = float(summary.get("total_monthly_cost") or 0.0)
    asset_count = int(summary.get("asset_count") or 0)
    idle_count = int(summary.get("idle_asset_count") or 0)
    idle_assets = list(summary.get("idle_assets") or [])
    est_savings = float(summary.get("estimated_savings") or 0.0)
    realized_savings = float(summary.get("realized_savings") or 0.0)
    shadow_count = int(summary.get("shadow_it_count") or 0)
    offboarded_count = int(summary.get("offboarded_asset_count") or 0)
    dept_costs = list(summary.get("department_costs") or [])

    sources = [
        "postgresql:assets",
        "postgresql:telemetry_metrics",
        "postgresql:finops_recommendations",
    ]
    tool_calls = ["fetch_analytics_cost_summary"]
    lines: list[str] = []

    if context and (context.recommendation_label or context.recommendation_id):
        focus_label = context.recommendation_label or context.recommendation_id
        lines.append(f"> Ngữ cảnh đang chọn: **{focus_label}**\n")

    if any(k in q for k in ("quy chế", "quy định", "chính sách", "policy", "iso", "poka-yoke")):
        policy_text, policy_sources = _search_policies(message)
        sources.extend(s for s in policy_sources if s not in sources)
        tool_calls.append("search_policies")
        lines.append("### Quy chế & Ngưỡng quản trị FinOps / Bảo mật")
        lines.append(policy_text)
        lines.append(
            f"\n**Áp dụng hiện tại:** {idle_count} tài sản idle (CPU < 5%), "
            f"{offboarded_count} tài sản offboarded, tiết kiệm mở **${est_savings:,.2f}/tháng**."
        )
        return "\n".join(lines), sources, tool_calls

    if any(k in q for k in ("giải thích", "chỉ số", "dashboard", "metric")):
        lines.extend(
            [
                "### Giải thích các chỉ số trên Dashboard FinOps",
                f"- **Tổng chi phí tháng (`total_monthly_cost`)**: Tổng chi phí dự kiến của **{asset_count}** tài sản đang hoạt động = **{total_cost:,.2f} {currency}/tháng**.",
                f"- **Tài sản Idle (`idle_asset_count`)**: Các tài nguyên có mức sử dụng CPU trung bình **< 5%** trong telemetry (hiện có **{idle_count}** tài sản).",
                f"- **Tiết kiệm ước tính (`estimated_savings`)**: Tổng chi phí có thể thu hồi từ các khuyến nghị `OPEN` = **${est_savings:,.2f}/tháng**.",
                f"- **Đã tối ưu (`realized_savings`)**: Mức tiết kiệm đã thực thi (`EXECUTED`) = **${realized_savings:,.2f}/tháng**.",
                f"- **Bất thường sở hữu**: **{offboarded_count}** tài sản thuộc nhân sự đã offboard (`ISO/IEC 27001 A.9.2.6`) và **{shadow_count}** tài sản chưa gán chủ sở hữu (`Shadow IT`).",
            ]
        )
        return "\n".join(lines), sources, tool_calls

    if any(
        k in q
        for k in (
            "không được sử dụng",
            "idle",
            "nhàn rỗi",
            "zombie",
            "tiết kiệm",
            "lãng phí",
            "orphaned",
            "shadow it",
            "tối ưu",
        )
    ):
        lines.append("### Phân tích tài sản nhàn rỗi & cơ hội tiết kiệm chi phí")
        lines.append(
            f"- Phát hiện **{idle_count}** tài sản có CPU trung bình < 5%, "
            f"**{offboarded_count}** tài sản gắn với nhân sự đã offboard, và **{shadow_count}** tài sản chưa có chủ sở hữu."
        )
        lines.append(
            f"- Tổng tiềm năng tiết kiệm từ khuyến nghị `OPEN`: **${est_savings:,.2f}/tháng** "
            f"(đã thu hồi `EXECUTED`: **${realized_savings:,.2f}/tháng**)."
        )
        if idle_assets:
            lines.append("\n**Top tài sản CPU thấp nổi bật:**")
            for item in idle_assets[:5]:
                tag = item.get("asset_tag") or item.get("name") or "N/A"
                cpu = float(item.get("avg_cpu_pct") or 0.0)
                cost = float(item.get("monthly_cost") or 0.0)
                curr = item.get("currency") or currency
                lines.append(f"- `{tag}`: CPU TB **{cpu:.2f}%** — chi phí **{cost:,.2f} {curr}/tháng**")
        else:
            lines.append("- Hiện chưa ghi nhận VM nào có CPU trung bình dưới 5% trong dữ liệu telemetry.")
        lines.append("\nBạn có thể bấm **Quét AI** hoặc duyệt thu hồi các khuyến nghị ở bảng bên trái để giải phóng ngân sách.")
        return "\n".join(lines), sources, tool_calls

    # Default / Cost summary / Why cost increased / Asset report
    lines.append("### Tóm tắt tình hình chi phí & tài sản IT")
    lines.append(
        f"- **Quy mô đang vận hành:** **{asset_count}** tài sản hoạt động, tổng chi phí **{total_cost:,.2f} {currency}/tháng**."
    )
    lines.append(
        f"- **Điểm nóng lãng phí / rủi ro:** **{idle_count}** tài sản idle (CPU < 5%), "
        f"**{offboarded_count}** tài sản nhân sự đã offboard, **{shadow_count}** tài sản Shadow IT."
    )
    lines.append(
        f"- **Hiệu quả FinOps:** Tiềm năng tiết kiệm đang mở **${est_savings:,.2f}/tháng** | "
        f"Đã thực thi **${realized_savings:,.2f}/tháng**."
    )
    if dept_costs:
        lines.append("\n**Phân bổ chi phí theo phòng ban:**")
        for dept in dept_costs[:5]:
            d_name = dept.get("department_name") or dept.get("department_code") or "Chưa phân bổ"
            d_cnt = int(dept.get("asset_count") or 0)
            d_cost = float(dept.get("total_monthly_cost") or 0.0)
            d_curr = dept.get("currency") or currency
            lines.append(f"- **{d_name}**: {d_cnt} tài sản — **{d_cost:,.2f} {d_curr}/tháng**")
    if any(k in q for k in ("tăng", "vì sao", "nguyên nhân")):
        lines.append(
            "\n**Nguyên nhân chính khiến chi phí đội lên:** các VM cấu hình cao chạy dưới tải (< 5% CPU), "
            "tài nguyên chưa thu hồi sau khi nhân sự offboard (`ORPHANED`), và các tài sản chưa gắn chủ sở hữu."
        )
    return "\n".join(lines), sources, tool_calls


router = APIRouter(prefix="/api/v1/chatbot", tags=["chatbot"])
finops_chat_router = APIRouter(prefix="/api/v1/finops", tags=["finops"])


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

    if intent == "GREETING":
        return ChatbotAskResponse(
            answer=(
                "Xin chào! Tôi là **ITAsset FinOps & Governance Assistant**.\n\n"
                "Bạn có thể hỏi tôi về:\n"
                "- **Chi phí & tài sản nhàn rỗi (FinOps)**: tóm tắt chi phí tháng, VM có `CPU < 5%`, tài sản `ORPHANED` và mức tiết kiệm\n"
                "- **Tài sản & đơn cấp phát**: trạng thái tài sản hoặc đơn yêu cầu theo đúng quyền vai trò\n"
                "- **Quy chế hệ thống**: Poka-yoke, ISO/IEC 27001 A.9.2.6, Shadow IT và chính sách ngân sách"
            ),
            allowed=True,
            intent="GREETING",
            access_decision=AccessDecisionOut(
                decision="ALLOW",
                role=auth.role,
                scope="public_policy",
                resource="assistant",
                reason="Lời chào giới thiệu phạm vi hỗ trợ của trợ lý ITAsset DX-OS.",
            ),
            sources=[],
            redactions_applied=0,
        )

    if intent == "OUT_OF_SCOPE":
        return ChatbotAskResponse(
            answer=(
                "Câu hỏi này **nằm ngoài phạm vi hỗ trợ** của **ITAsset FinOps & Governance Assistant**.\n\n"
                "Tôi chỉ hỗ trợ các nội dung về quản trị tài sản IT, tối ưu chi phí (FinOps), kiểm toán và quy chế nội bộ, ví dụ:\n"
                "- *Tóm tắt chi phí IT tháng này.*\n"
                "- *Tài sản nào đang có dấu hiệu không được sử dụng?*\n"
                "- *Tôi có thể tiết kiệm chi phí ở đâu?*\n"
                "- *Quy định Poka-yoke và CPU dưới 5% trong 14 ngày là gì?*"
            ),
            allowed=False,
            intent="OUT_OF_SCOPE",
            access_decision=AccessDecisionOut(
                decision="DENY",
                role=auth.role,
                scope="none",
                resource="out_of_scope",
                reason="Câu hỏi nằm ngoài phạm vi quản trị tài sản IT, FinOps và quy chế hệ thống.",
            ),
            sources=[],
            redactions_applied=0,
        )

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
            raw_answer, sources = _query_authorized_summary(intent, auth, decision.scope, body.question)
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


@finops_chat_router.post("/chat", response_model=FinOpsChatResponse)
def finops_chat(
    body: FinOpsChatRequest,
    auth: AuthContext = Depends(get_auth_context),
) -> FinOpsChatResponse:
    """FinOps Assistant endpoint consumed by the frontend FinOpsChatbot UI."""
    message = body.message.strip()
    if not message:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Nội dung câu hỏi không được để trống.",
        )

    if auth.role not in ("FinOps", "IT_Admin", "Lead"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ vai trò FinOps, IT_Admin hoặc Lead mới có quyền sử dụng trợ lý FinOps.",
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    req_id = str(uuid.uuid4())
    intent = classify_intent(message)

    if intent in ("REPO_LINK_REQUEST", "PII_REQUEST"):
        rule = INTENT_RULES[intent]
        safe_reason, _ = sanitize_output(rule.deny_reason)
        return FinOpsChatResponse(
            reply=f"Truy cập bị từ chối: {safe_reason}",
            model="policy-guardrail",
            sources=[],
            updated_at=now_iso,
            tool_calls=["policy_guardrail"],
            request_id=req_id,
        )

    scope_kind = _classify_finops_scope(message, body.history, body.context)
    if scope_kind == "GREETING":
        return FinOpsChatResponse(
            reply=(
                "Xin chào! Tôi là **ITAsset FinOps Assistant**.\n\n"
                "Bạn có thể hỏi tôi về:\n"
                "- **Chi phí & ngân sách IT**: tóm tắt chi phí tháng, phân bổ theo phòng ban, nguyên nhân tăng chi phí\n"
                "- **Tối ưu tài nguyên**: phát hiện VM nhàn rỗi (`CPU < 5%`), `ORPHANED`, `Shadow IT` và mức tiết kiệm mở\n"
                "- **Chỉ số Dashboard & quy chế**: giải thích KPI FinOps, quy chuẩn Poka-yoke và ISO/IEC 27001 A.9.2.6"
            ),
            model="scope-guardrail",
            sources=[],
            updated_at=now_iso,
            tool_calls=["greeting"],
            request_id=req_id,
        )

    if scope_kind == "OUT_OF_SCOPE":
        return FinOpsChatResponse(
            reply=(
                "Câu hỏi này **nằm ngoài phạm vi hỗ trợ** của **ITAsset FinOps Assistant**.\n\n"
                "Tôi chỉ hỗ trợ phân tích dữ liệu và giải đáp về **quản trị tài sản IT & tối ưu chi phí (FinOps)**, ví dụ:\n"
                "- Tóm tắt chi phí IT tháng này và phân bổ theo phòng ban\n"
                "- Tài sản nào đang có dấu hiệu không được sử dụng (`CPU < 5%`, `ORPHANED`, `Shadow IT`)\n"
                "- Giải thích các chỉ số trên Dashboard và khuyến nghị tiết kiệm chi phí\n"
                "- Tra cứu quy chế Poka-yoke, FinOps và ISO/IEC 27001 A.9.2.6"
            ),
            model="scope-guardrail",
            sources=[],
            updated_at=now_iso,
            tool_calls=["scope_guardrail"],
            request_id=req_id,
        )

    try:
        summary = fetch_analytics_cost_summary(auth)
        raw_reply, sources, tool_calls = _build_finops_chat_reply(message, summary, body.context)
        updated_at = summary.get("updated_at") or now_iso
    except HTTPException:
        raise
    except Exception:
        policy_reply, policy_sources = _search_policies(message)
        raw_reply = f"Không thể truy vấn số liệu trực tiếp lúc này. Dưới đây là quy chế liên quan:\n\n{policy_reply}"
        sources = policy_sources
        tool_calls = ["search_policies"]
        updated_at = now_iso

    polished = _maybe_polish_with_ollama(message, raw_reply)
    safe_reply, _ = sanitize_output(polished)
    model_name = f"ollama:{OLLAMA_MODEL}" if (CHATBOT_USE_OLLAMA and OLLAMA_BASE_URL and polished != raw_reply) else "itasset-finops-rag-v1"

    return FinOpsChatResponse(
        reply=safe_reply,
        model=model_name,
        sources=sources,
        updated_at=updated_at,
        tool_calls=tool_calls,
        request_id=req_id,
    )
